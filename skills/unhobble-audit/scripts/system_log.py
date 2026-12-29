#!/usr/bin/env python3
"""System observability: scrubbed JSONL log, health ledger, and ATTENTION.md sync.

Depends strictly on Python 3.9+ stdlib and `failure_store`.
"""

from __future__ import annotations

import datetime as dt
import json
import math
import os
from pathlib import Path
import re
import secrets
import shlex
from typing import Any

import failure_store

SCHEMA_VERSION = 1
LOG_FILENAME = "system.log.jsonl"
ROTATED_LOG_FILENAME = "system.log.1.jsonl"
HEALTH_FILENAME = "automation_health.json"
ATTENTION_FILENAME = "ATTENTION.md"
MAX_LOG_BYTES = 1_048_576

VALID_STATUSES = (
    "ok_green",
    "regression_detected",
    "action_needed",
    "skipped_no_impact",
    "skipped_dedup",
    "skipped_branch",
    "skipped_paused",
    "skipped_no_adapter",
    "error",
)
_COMPLETED = ("ok_green", "regression_detected", "action_needed")
_SEVERITIES = ("error", "regression", "action", "warning")
_SEVERITY_ORDER = {s: i for i, s in enumerate(_SEVERITIES)}

STATUS_LABELS = {
    "ok_green": "正常通过",
    "regression_detected": "检测到退步",
    "action_needed": "需要处理",
    "skipped_no_impact": "无影响跳过",
    "skipped_dedup": "去重跳过",
    "skipped_branch": "非目标分支跳过",
    "skipped_paused": "已暂停跳过",
    "skipped_no_adapter": "缺适配器跳过",
    "error": "执行出错",
}
HEALTH_STATE_LABELS = {
    "never_run": "尚未运行",
    "attention_needed": "需要人工关注",
    "degraded": "运行降级",
    "stale": "绿灯已过期",
    "healthy": "健康正常",
}
SEVERITY_LABELS = {"error": "错误", "regression": "退步", "action": "待处理", "warning": "警告"}
_CLI_BASE = "python3 skills/unhobble-audit/scripts/evolve_harness.py"


def make_run_id(prefix: str = "run") -> str:
    clean = re.sub(r"[^A-Za-z0-9_-]+", "-", str(prefix or "run").strip()).strip("-") or "run"
    return f"{clean}-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%S')}-{secrets.token_hex(3)}"


def _validate_status(status: str) -> str:
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise ValueError(f"Invalid status {status!r}; must be one of {VALID_STATUSES}")
    return status


def _nonneg_int(val: Any) -> int:
    if val is None or isinstance(val, bool):
        return 0
    try:
        return max(0, int(val))
    except (TypeError, ValueError):
        return 0


def _scrub(val: Any, max_chars: int = failure_store.MAX_EVIDENCE_CHARS, depth: int = 0) -> Any:
    if val is None or isinstance(val, (bool, int)):
        return val
    if isinstance(val, float):
        return val if math.isfinite(val) else None
    if isinstance(val, (str, Path)) or depth >= 12:
        return failure_store.scrub_text(str(val), max_chars=max_chars)
    if isinstance(val, dict):
        return {failure_store.scrub_text(str(k), max_chars=200): _scrub(v, max_chars=max_chars, depth=depth + 1) for k, v in val.items()}
    if isinstance(val, (list, tuple)):
        return [_scrub(x, max_chars=max_chars, depth=depth + 1) for x in val]
    if isinstance(val, set):
        return [_scrub(x, max_chars=max_chars, depth=depth + 1) for x in sorted(val, key=str)]
    return failure_store.scrub_text(str(val), max_chars=max_chars)


def _sanitize_items(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if isinstance(raw, dict):
            item = _scrub(raw)
            if not isinstance(item, dict):
                continue
            sev = str(item.get("severity") or "warning").strip().lower()
            item["severity"] = sev if sev in _SEVERITIES else "warning"
            item["title"] = failure_store.scrub_text(str(raw.get("title") or ""), max_chars=160) or "自动化告警"
            item["summary"] = failure_store.scrub_text(str(raw.get("summary") or ""), max_chars=400)
            item["next_cmd"] = failure_store.scrub_text(str(raw.get("next_cmd") or ""), max_chars=300)
            out.append(item)
        elif isinstance(raw, str) and raw.strip():
            out.append({"severity": "warning", "title": failure_store.scrub_text(raw, max_chars=160), "summary": "", "next_cmd": ""})
    return out


def _parse_iso_utc(raw: Any) -> dt.datetime | None:
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    return (parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)).astimezone(dt.timezone.utc)


def _next_component_health(prev: dict[str, Any], *, ts: str, status: str, run_id: str, calls_used: int, calls_saved: int, reason: str, error: str | None, fingerprint: str | None, attention_items: list[dict[str, Any]] | None) -> dict[str, Any]:
    prev_err = _nonneg_int(prev.get("consecutive_errors"))
    prev_na = _nonneg_int(prev.get("consecutive_no_adapter_skips"))
    if status == "error":
        next_err, next_na = prev_err + 1, prev_na
    elif status == "skipped_no_adapter":
        next_err, next_na = prev_err, prev_na + 1
    elif status in _COMPLETED:
        next_err, next_na = 0, 0
    else:
        next_err, next_na = prev_err, prev_na

    if error is not None:
        clean_error = failure_store.scrub_text(str(error), max_chars=failure_store.MAX_EVIDENCE_CHARS) or None
    else:
        clean_error = None if status in _COMPLETED else prev.get("last_error")

    if attention_items is not None:
        next_att = _sanitize_items(attention_items)
    else:
        next_att = [] if status == "ok_green" else _sanitize_items(prev.get("attention_items"))

    return {
        "last_run_at": ts,
        "last_run_id": failure_store.scrub_text(str(run_id or ""), max_chars=120),
        "last_status": status,
        "last_reason": failure_store.scrub_text(reason, max_chars=failure_store.MAX_EVIDENCE_CHARS),
        "last_error": clean_error,
        "last_fingerprint": (failure_store.scrub_text(str(fingerprint), max_chars=120) or None) if fingerprint is not None else prev.get("last_fingerprint"),
        "last_verified_green_at": ts if status == "ok_green" else prev.get("last_verified_green_at"),
        "consecutive_errors": next_err,
        "consecutive_no_adapter_skips": next_na,
        "total_runs": _nonneg_int(prev.get("total_runs")) + 1,
        "total_calls_used": _nonneg_int(prev.get("total_calls_used")) + _nonneg_int(calls_used),
        "total_calls_saved": _nonneg_int(prev.get("total_calls_saved")) + _nonneg_int(calls_saved),
        "attention_items": next_att,
    }


def _collect_active_attention(health: dict[str, Any]) -> list[dict[str, Any]]:
    comps = health.get("components")
    if not isinstance(comps, dict):
        return []
    out: list[dict[str, Any]] = []
    for name in sorted(comps):
        comp = comps.get(name)
        if not isinstance(comp, dict):
            continue
        cname = failure_store.scrub_text(str(name), max_chars=120)
        qname = shlex.quote(cname)
        st = str(comp.get("last_status") or "")
        meta = {
            "component": cname,
            "last_run_at": failure_store.scrub_text(str(comp.get("last_run_at") or ""), max_chars=64),
            "last_run_id": failure_store.scrub_text(str(comp.get("last_run_id") or ""), max_chars=120),
        }
        explicit = _sanitize_items(comp.get("attention_items"))
        out.extend({**meta, "severity": i["severity"], "title": i["title"], "summary": i["summary"], "next_cmd": i["next_cmd"]} for i in explicit)
        sevs = {i["severity"] for i in explicit}
        err_txt = failure_store.scrub_text(str(comp.get("last_error") or ""), max_chars=300)
        rsn_txt = failure_store.scrub_text(str(comp.get("last_reason") or ""), max_chars=300)
        skip_n = max(1, _nonneg_int(comp.get("consecutive_no_adapter_skips")))

        # Table-driven anti-silent-failure fallback guards.
        guards = (
            (st == "error" or _nonneg_int(comp.get("consecutive_errors")) > 0, "error" not in sevs, "error",
             f"{cname} 最近一次运行报错", err_txt or rsn_txt or "查看日志定位错误。", f"{_CLI_BASE} logs --component {qname} --status error"),
            (st == "skipped_no_adapter" or _nonneg_int(comp.get("consecutive_no_adapter_skips")) > 0, not sevs.intersection({"warning", "action", "error"}), "warning",
             f"{cname} 缺适配器跳过（连续 {skip_n} 次）", rsn_txt or "未配置 UNHOBBLE_ADAPTER，未执行行为验证。", f"export UNHOBBLE_ADAPTER='<adapter-cmd>' && {_CLI_BASE} auto-check --force"),
            (st == "regression_detected", "regression" not in sevs, "regression",
             f"{cname} 检测到退步", rsn_txt or "请复核最新自动检查报告。", f"{_CLI_BASE} logs --component {qname}"),
            (st == "action_needed", not explicit, "action",
             f"{cname} 有待确认动作", rsn_txt or "存在待人工确认候选项。", f"{_CLI_BASE} health"),
        )
        for cond, missing, sev, title, summary, cmd in guards:
            if cond and missing:
                out.append({**meta, "severity": sev, "title": title, "summary": summary, "next_cmd": cmd})
                break
    out.sort(key=lambda it: (_SEVERITY_ORDER.get(it["severity"], 9), it["component"], it["title"]))
    return out


def _render_attention_md(items: list[dict[str, Any]], updated_at: str) -> str:
    lines = ["# 自动化告警", f"- 更新：`{updated_at}`｜共 `{len(items)}` 项｜日志：`{LOG_FILENAME}`｜健康：`{HEALTH_FILENAME}`", ""]
    for idx, it in enumerate(items, 1):
        sev = it["severity"]
        lines.append(f"## {idx}. [{SEVERITY_LABELS.get(sev, sev)}] `{it['component']}` — {it['title']}")
        lines.append(f"- {it['summary'].replace(chr(10), ' ').strip() or '见系统日志'}")
        if it.get("next_cmd"):
            lines.append(f"- 下一步：`{it['next_cmd']}`")
        lines.append("")
    lines.append(f"完成有效 `ok_green` 后本文件自动清除（历史轮转：`{ROTATED_LOG_FILENAME}`）。")
    return "\n".join(lines).rstrip() + "\n"


def _compute_metrics_7d(logs: list[dict[str, Any]]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    used = saved = 0
    durs: list[int] = []
    for e in logs:
        st = str(e.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        used += _nonneg_int(e.get("calls_used"))
        saved += _nonneg_int(e.get("calls_saved"))
        d = e.get("duration_ms")
        if isinstance(d, (int, float)) and not isinstance(d, bool) and math.isfinite(float(d)):
            durs.append(max(0, int(d)))
    return {
        "runs": len(logs),
        "errors": by_status.get("error", 0),
        "regressions": by_status.get("regression_detected", 0),
        "calls_used": used,
        "calls_saved": saved,
        "avg_duration_ms": round(sum(durs) / len(durs), 1) if durs else None,
        "by_status": by_status,
    }


def _classify_health_state(comps: dict[str, Any], *, stale_days: int, now_utc: dt.datetime) -> tuple[str, str | None, bool, bool]:
    if not comps:
        return "never_run", None, False, False
    greens = [(p, str(c.get("last_verified_green_at"))) for c in comps.values() if (p := _parse_iso_utc(c.get("last_verified_green_at"))) is not None]
    latest_dt, latest_iso = max(greens, key=lambda x: x[0]) if greens else (None, None)
    has_att = any(c.get("last_status") in ("regression_detected", "action_needed") or bool(c.get("attention_items")) for c in comps.values())
    has_deg = any(c.get("last_status") in ("error", "skipped_no_adapter") or _nonneg_int(c.get("consecutive_errors")) > 0 or _nonneg_int(c.get("consecutive_no_adapter_skips")) >= 2 for c in comps.values())
    is_stale = latest_dt is None or (now_utc - latest_dt) > dt.timedelta(days=stale_days)
    state = "attention_needed" if has_att else ("degraded" if has_deg else ("stale" if is_stale else "healthy"))
    silent_skip = any(c.get("last_status") == "skipped_no_adapter" or _nonneg_int(c.get("consecutive_no_adapter_skips")) > 0 for c in comps.values()) or (is_stale and any(str(c.get("last_status") or "").startswith("skipped_") for c in comps.values()))
    return state, latest_iso, is_stale, silent_skip


def _load_health_unlocked(state_dir: Path) -> dict[str, Any]:
    path = state_dir / HEALTH_FILENAME
    empty = {"schema_version": SCHEMA_VERSION, "updated_at": None, "components": {}}
    if path.is_symlink() or not path.is_file():
        return empty
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return empty
    if not isinstance(data, dict) or not isinstance(data.get("components"), dict):
        return empty
    return {"schema_version": _nonneg_int(data.get("schema_version")) or SCHEMA_VERSION, "updated_at": data.get("updated_at"), "components": {str(k): v for k, v in data["components"].items() if isinstance(v, dict)}}


def log_event(state_dir: Path, *, event: str, component: str, status: str, run_id: str | None = None, duration_ms: int | None = None, calls_used: int = 0, calls_saved: int = 0, reason: str = "", details: dict[str, Any] | None = None) -> dict[str, Any]:
    _validate_status(status)
    base = Path(state_dir)
    scrubbed_details = _scrub(details) if details is not None else {}
    entry = {
        "ts": failure_store.now_iso(),
        "run_id": failure_store.scrub_text(str(run_id), max_chars=120) if run_id is not None else None,
        "event": failure_store.scrub_text(str(event or ""), max_chars=120),
        "component": failure_store.scrub_text(str(component or ""), max_chars=120),
        "status": status,
        "duration_ms": None if (duration_ms is None or isinstance(duration_ms, bool)) else max(0, int(duration_ms)),
        "calls_used": _nonneg_int(calls_used),
        "calls_saved": _nonneg_int(calls_saved),
        "reason": failure_store.scrub_text(reason, max_chars=failure_store.MAX_EVIDENCE_CHARS),
        "details": scrubbed_details if isinstance(scrubbed_details, dict) else {"value": scrubbed_details},
    }
    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
    with failure_store.state_lock(base):
        log_path = failure_store.assert_allowed_write_path(base / LOG_FILENAME, base)
        rot_path = failure_store.assert_allowed_write_path(base / ROTATED_LOG_FILENAME, base)
        if log_path.exists() and log_path.stat().st_size >= MAX_LOG_BYTES:
            os.replace(log_path, rot_path)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    return entry


def record_health(state_dir: Path, *, component: str, status: str, run_id: str, calls_used: int = 0, calls_saved: int = 0, reason: str = "", error: str | None = None, fingerprint: str | None = None, attention_items: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    _validate_status(status)
    base = Path(state_dir)
    cname = failure_store.scrub_text(str(component or ""), max_chars=120)
    if not cname:
        raise ValueError("component must be a non-empty string")
    with failure_store.state_lock(base):
        ts = failure_store.now_iso()
        health = _load_health_unlocked(base)
        prev = health["components"].get(cname)
        health["components"][cname] = _next_component_health(
            prev if isinstance(prev, dict) else {},
            ts=ts, status=status, run_id=run_id, calls_used=calls_used, calls_saved=calls_saved,
            reason=reason, error=error, fingerprint=fingerprint, attention_items=attention_items,
        )
        health.update(schema_version=SCHEMA_VERSION, updated_at=ts)
        failure_store.atomic_write_json(base / HEALTH_FILENAME, health, state_dir=base)
        sync_attention_md(base, health)
        return health


def sync_attention_md(state_dir: Path, health: dict[str, Any]) -> Path | None:
    base = Path(state_dir)
    att_path = failure_store.assert_allowed_write_path(base / ATTENTION_FILENAME, base)
    hdict = health if isinstance(health, dict) else {}
    items = _collect_active_attention(hdict)
    if not items:
        if att_path.exists():
            att_path.unlink()
        return None
    updated_at = failure_store.scrub_text(str(hdict.get("updated_at") or failure_store.now_iso()), max_chars=64)
    failure_store.atomic_write_text(att_path, _render_attention_md(items, updated_at), state_dir=base)
    return att_path


def _read_matching_log_file(path: Path, *, component: str | None, status: str | None, event: str | None, cutoff_utc: dt.datetime | None) -> list[dict[str, Any]]:
    if path.is_symlink() or not path.is_file():
        return []
    matches: list[dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw in fh:
                try:
                    entry = json.loads(raw)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if (component and entry.get("component") != component) or (status and entry.get("status") != status) or (event and entry.get("event") != event):
                    continue
                if cutoff_utc is not None:
                    ts_dt = _parse_iso_utc(entry.get("ts"))
                    if ts_dt is None or ts_dt < cutoff_utc:
                        continue
                matches.append(entry)
    except OSError:
        return []
    return matches


def read_logs(state_dir: Path, *, limit: int = 50, component: str | None = None, status: str | None = None, event: str | None = None, since_hours: float | None = None) -> list[dict[str, Any]]:
    if limit <= 0:
        return []
    base = Path(state_dir)
    cutoff = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=float(since_hours))) if since_hours is not None else None
    active = _read_matching_log_file(base / LOG_FILENAME, component=component, status=status, event=event, cutoff_utc=cutoff)
    if len(active) >= limit:
        return active[-limit:]
    rotated = _read_matching_log_file(base / ROTATED_LOG_FILENAME, component=component, status=status, event=event, cutoff_utc=cutoff)
    return rotated[-(limit - len(active)):] + active


def summarize_health(state_dir: Path, *, stale_days: int = 14) -> dict[str, Any]:
    base = Path(state_dir)
    health = _load_health_unlocked(base)
    comps = dict(health.get("components") or {})
    metrics_7d = _compute_metrics_7d(read_logs(base, limit=5000, since_hours=168))
    state, green_iso, stale, silent_skip = _classify_health_state(comps, stale_days=stale_days, now_utc=dt.datetime.now(dt.timezone.utc))
    att_file = base / ATTENTION_FILENAME
    att_exists = att_file.is_file() and not att_file.is_symlink()
    return {
        "health_state": state, "updated_at": health.get("updated_at"), "stale_days": stale_days,
        "last_verified_green_at": green_iso, "stale_warning": stale, "silent_skip_warning": silent_skip,
        "attention_md_exists": att_exists, "attention_md_path": str(att_file) if att_exists else None,
        "metrics_7d": metrics_7d, "components": comps,
    }


def _md_cell(text: Any, max_chars: int = 72) -> str:
    raw = str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    return ((raw[: max_chars - 1].rstrip() + "…") if (max_chars > 0 and len(raw) > max_chars) else raw) or "-"


def format_logs_markdown(entries: list[dict[str, Any]]) -> str:
    if not entries:
        return "## 自动化系统日志\n\n- 暂无匹配记录。\n"
    used = sum(_nonneg_int(e.get("calls_used")) for e in entries)
    saved = sum(_nonneg_int(e.get("calls_saved")) for e in entries)
    lines = ["## 自动化系统日志", f"- `{len(entries)}` 条｜调用 `{used}`｜节省 `{saved}`", "",
             "| 时间 | 组件 | 事件 | 状态 | 耗时 | 调用/节省 | 说明 |", "| --- | --- | --- | --- | --- | --- | --- |"]
    for e in entries:
        st = str(e.get("status") or "-")
        d = e.get("duration_ms")
        dur = f"{int(d)}ms" if isinstance(d, (int, float)) and not isinstance(d, bool) else "-"
        lines.append(
            f"| {_md_cell(str(e.get('ts') or '')[:19].replace('T', ' '), 24)} | `{_md_cell(e.get('component'), 24)}` "
            f"| `{_md_cell(e.get('event'), 32)}` | {STATUS_LABELS.get(st, st)} | {dur} "
            f"| {_nonneg_int(e.get('calls_used'))}/{_nonneg_int(e.get('calls_saved'))} | {_md_cell(e.get('reason'), 64)} |"
        )
    return "\n".join(lines).rstrip() + "\n"


def format_health_markdown(summary: dict[str, Any]) -> str:
    state = str(summary.get("health_state") or "never_run")
    m = summary.get("metrics_7d") or {}
    comps = summary.get("components") or {}
    avg = m.get("avg_duration_ms")
    avg_txt = f"{avg}ms" if isinstance(avg, (int, float)) and not isinstance(avg, bool) else "-"
    lines = [
        "## 自动化运行健康概览",
        f"- 状态：**{HEALTH_STATE_LABELS.get(state, state)}** (`{state}`)｜最近绿灯：`{summary.get('last_verified_green_at') or '无'}`",
        f"- 7 天：`{m.get('runs', 0)}` 条｜错误 `{m.get('errors', 0)}`｜退步 `{m.get('regressions', 0)}`｜调用 `{m.get('calls_used', 0)}`｜节省 `{m.get('calls_saved', 0)}`｜均耗时 `{avg_txt}`",
    ]
    if summary.get("stale_warning"):
        lines.append(f"- 过期告警：超 `{summary.get('stale_days', 14)}` 天未通过有效 `ok_green`。")
    if summary.get("silent_skip_warning"):
        lines.append("- 静默跳过告警：存在缺适配器或长期跳过运行。")
    if summary.get("attention_md_exists"):
        lines.append(f"- 待处理：`{ATTENTION_FILENAME}`")
    if not comps:
        return "\n".join(lines) + "\n"
    lines.extend(["", "| 组件 | 状态 | 最近运行 | 最近绿灯 | 错误/缺适配器 | 运行/调用/节省 |", "| --- | --- | --- | --- | --- | --- |"])
    notes: list[str] = []
    for name in sorted(comps):
        c = comps[name]
        if not isinstance(c, dict):
            continue
        st = str(c.get("last_status") or "-")
        lines.append(
            f"| `{_md_cell(name, 24)}` | {STATUS_LABELS.get(st, st)} | {_md_cell(str(c.get('last_run_at') or '')[:19].replace('T', ' '), 24)} "
            f"| {_md_cell(str(c.get('last_verified_green_at') or '')[:19].replace('T', ' '), 24)} "
            f"| {_nonneg_int(c.get('consecutive_errors'))}/{_nonneg_int(c.get('consecutive_no_adapter_skips'))} "
            f"| {_nonneg_int(c.get('total_runs'))}/{_nonneg_int(c.get('total_calls_used'))}/{_nonneg_int(c.get('total_calls_saved'))} |"
        )
        if c.get("last_error"):
            notes.append(f"- [`{name}`·错误] {_md_cell(c['last_error'], 140)}")
        for it in c.get("attention_items") or []:
            if isinstance(it, dict):
                notes.append(f"- [`{name}`·{SEVERITY_LABELS.get(str(it.get('severity') or ''), '告警')}] {_md_cell(it.get('title'), 100)}")
    if notes:
        lines.extend(["", "### 待关注项", *notes])
    return "\n".join(lines).rstrip() + "\n"
