#!/usr/bin/env python3
"""System-level observability: scrubbed JSONL event log, health ledger, and ATTENTION.md sync.

Provides structured logging with bounded 1 MiB rotation, anti-silent-failure health
tracking (`last_verified_green_at` updates ONLY on `ok_green`), and synchronized
`ATTENTION.md` alerts strictly within the configured `state_dir` write boundary.
Depends strictly on Python stdlib and `failure_store`.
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

_COMPLETED_RUN_STATUSES = ("ok_green", "regression_detected", "action_needed")
_VALID_SEVERITIES = ("error", "regression", "action", "warning")
_SEVERITY_ORDER = {"error": 0, "regression": 1, "action": 2, "warning": 3}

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

SEVERITY_LABELS = {
    "error": "错误",
    "regression": "退步",
    "action": "待处理",
    "warning": "警告",
}


# --- Pure Validation, Scrubbing, Parsing, and State Transition Helpers ---


def make_run_id(prefix: str = "run") -> str:
    """Return a short, collision-resistant, lexicographically sortable UTC run ID."""
    clean_prefix = re.sub(r"[^A-Za-z0-9_-]+", "-", str(prefix or "run").strip()).strip("-") or "run"
    stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S")
    return f"{clean_prefix}-{stamp}-{secrets.token_hex(3)}"


def _validate_status(status: str) -> str:
    if not isinstance(status, str) or status not in VALID_STATUSES:
        raise ValueError(f"Invalid status {status!r}; must be one of {VALID_STATUSES}")
    return status


def _nonneg_int(value: Any) -> int:
    if value is None or isinstance(value, bool):
        return 0
    try:
        return max(0, int(value))
    except (TypeError, ValueError):
        return 0


def _scrub_value(value: Any, *, max_chars: int = failure_store.MAX_EVIDENCE_CHARS, _depth: int = 0) -> Any:
    """Recursively scrub all strings via `failure_store.scrub_text` and coerce to JSON-safe types."""
    if value is None or isinstance(value, (bool, int)):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, str):
        return failure_store.scrub_text(value, max_chars=max_chars)
    if isinstance(value, Path):
        return failure_store.scrub_text(str(value), max_chars=max_chars)
    if _depth >= 12:
        return failure_store.scrub_text(str(value), max_chars=max_chars)
    if isinstance(value, dict):
        cleaned: dict[str, Any] = {}
        for k, v in value.items():
            clean_key = failure_store.scrub_text(str(k), max_chars=200)
            cleaned[clean_key] = _scrub_value(v, max_chars=max_chars, _depth=_depth + 1)
        return cleaned
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item, max_chars=max_chars, _depth=_depth + 1) for item in value]
    if isinstance(value, set):
        return [_scrub_value(item, max_chars=max_chars, _depth=_depth + 1) for item in sorted(value, key=str)]
    return failure_store.scrub_text(str(value), max_chars=max_chars)


def _scrub_details(details: dict[str, Any] | None) -> dict[str, Any]:
    if details is None:
        return {}
    scrubbed = _scrub_value(details)
    return scrubbed if isinstance(scrubbed, dict) else {"value": scrubbed}


def _sanitize_attention_items(items: list[dict[str, Any]] | None) -> list[dict[str, Any]]:
    if not items or not isinstance(items, list):
        return []
    out: list[dict[str, Any]] = []
    for raw in items:
        if isinstance(raw, dict):
            scrubbed = _scrub_value(raw)
            if not isinstance(scrubbed, dict):
                continue
            sev = str(scrubbed.get("severity") or "warning").strip().lower()
            if sev not in _VALID_SEVERITIES:
                sev = "warning"
            item = dict(scrubbed)
            item["severity"] = sev
            item["title"] = failure_store.scrub_text(str(raw.get("title") or ""), max_chars=160) or "需要关注的自动化告警"
            item["summary"] = failure_store.scrub_text(str(raw.get("summary") or ""), max_chars=400)
            item["next_cmd"] = failure_store.scrub_text(str(raw.get("next_cmd") or ""), max_chars=300)
            out.append(item)
        elif isinstance(raw, str) and raw.strip():
            out.append({
                "severity": "warning",
                "title": failure_store.scrub_text(raw, max_chars=160),
                "summary": "",
                "next_cmd": "",
            })
    return out


def _parse_iso_utc(raw: Any) -> dt.datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        parsed = dt.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def _empty_health(ts: str | None = None) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": ts,
        "components": {},
    }


def _next_component_health(
    prev: dict[str, Any],
    *,
    ts: str,
    status: str,
    run_id: str,
    calls_used: int,
    calls_saved: int,
    reason: str,
    error: str | None,
    fingerprint: str | None,
    attention_items: list[dict[str, Any]] | None,
) -> dict[str, Any]:
    """Pure state transition for a single component in `automation_health.json`."""
    prev_errors = _nonneg_int(prev.get("consecutive_errors"))
    if status == "error":
        consecutive_errors = prev_errors + 1
    elif status in _COMPLETED_RUN_STATUSES:
        consecutive_errors = 0
    else:
        consecutive_errors = prev_errors

    prev_no_adapter = _nonneg_int(prev.get("consecutive_no_adapter_skips"))
    if status == "skipped_no_adapter":
        consecutive_no_adapter_skips = prev_no_adapter + 1
    elif status in _COMPLETED_RUN_STATUSES:
        consecutive_no_adapter_skips = 0
    else:
        consecutive_no_adapter_skips = prev_no_adapter

    last_verified_green_at = ts if status == "ok_green" else prev.get("last_verified_green_at")

    if attention_items is not None:
        next_attention = _sanitize_attention_items(attention_items)
    elif status == "ok_green":
        next_attention = []
    else:
        next_attention = _sanitize_attention_items(prev.get("attention_items"))

    if error is not None:
        clean_error = failure_store.scrub_text(str(error), max_chars=failure_store.MAX_EVIDENCE_CHARS) or None
    elif status in _COMPLETED_RUN_STATUSES:
        clean_error = None
    else:
        clean_error = prev.get("last_error")
    clean_fingerprint = (
        failure_store.scrub_text(str(fingerprint), max_chars=120) or None
        if fingerprint is not None
        else prev.get("last_fingerprint")
    )

    return {
        "last_run_at": ts,
        "last_run_id": failure_store.scrub_text(str(run_id or ""), max_chars=120),
        "last_status": status,
        "last_reason": failure_store.scrub_text(reason, max_chars=failure_store.MAX_EVIDENCE_CHARS),
        "last_error": clean_error,
        "last_fingerprint": clean_fingerprint,
        "last_verified_green_at": last_verified_green_at,
        "consecutive_errors": consecutive_errors,
        "consecutive_no_adapter_skips": consecutive_no_adapter_skips,
        "total_runs": _nonneg_int(prev.get("total_runs")) + 1,
        "total_calls_used": _nonneg_int(prev.get("total_calls_used")) + _nonneg_int(calls_used),
        "total_calls_saved": _nonneg_int(prev.get("total_calls_saved")) + _nonneg_int(calls_saved),
        "attention_items": next_attention,
    }


def _collect_active_attention_entries(health: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect explicit attention items plus anti-silent-failure guard items without mutating `health`."""
    components = health.get("components")
    if not isinstance(components, dict):
        return []

    collected: list[dict[str, Any]] = []
    for comp_name in sorted(components):
        comp = components.get(comp_name)
        if not isinstance(comp, dict):
            continue
        clean_comp = failure_store.scrub_text(str(comp_name), max_chars=120)
        quoted_comp = shlex.quote(clean_comp)
        last_status = str(comp.get("last_status") or "")
        last_run_at = failure_store.scrub_text(str(comp.get("last_run_at") or ""), max_chars=64)
        last_run_id = failure_store.scrub_text(str(comp.get("last_run_id") or ""), max_chars=120)
        last_reason = failure_store.scrub_text(str(comp.get("last_reason") or ""), max_chars=300)
        last_error = failure_store.scrub_text(str(comp.get("last_error") or ""), max_chars=300)

        explicit_items = _sanitize_attention_items(comp.get("attention_items"))
        for item in explicit_items:
            collected.append({
                "component": clean_comp,
                "severity": item["severity"],
                "title": item["title"],
                "summary": item["summary"],
                "next_cmd": item["next_cmd"],
                "last_run_at": last_run_at,
                "last_run_id": last_run_id,
            })

        existing_severities = {item["severity"] for item in explicit_items}
        if (last_status == "error" or _nonneg_int(comp.get("consecutive_errors")) > 0) and "error" not in existing_severities:
            err_detail = last_error or last_reason or "上次运行发生错误，请查看系统日志定位原因。"
            collected.append({
                "component": clean_comp,
                "severity": "error",
                "title": f"{clean_comp} 最近一次运行报错",
                "summary": err_detail,
                "next_cmd": f"python3 skills/unhobble-audit/scripts/evolve_harness.py logs --component {quoted_comp} --status error",
                "last_run_at": last_run_at,
                "last_run_id": last_run_id,
            })
        elif (
            (last_status == "skipped_no_adapter" or _nonneg_int(comp.get("consecutive_no_adapter_skips")) > 0)
            and not existing_severities.intersection({"warning", "action", "error"})
        ):
            skip_count = max(1, _nonneg_int(comp.get("consecutive_no_adapter_skips")))
            reason_detail = last_reason or "未配置 UNHOBBLE_ADAPTER，LLM 影响复测被跳过（静态基线不代表行为验证通过）。"
            collected.append({
                "component": clean_comp,
                "severity": "warning",
                "title": f"{clean_comp} 因缺少适配器跳过验证（连续 {skip_count} 次）",
                "summary": reason_detail,
                "next_cmd": "export UNHOBBLE_ADAPTER='<adapter-cmd>' && python3 skills/unhobble-audit/scripts/evolve_harness.py auto-check --force",
                "last_run_at": last_run_at,
                "last_run_id": last_run_id,
            })
        elif last_status == "regression_detected" and "regression" not in existing_severities:
            reg_detail = last_reason or "检测到规则或能力退步，请复核最新自动检查报告。"
            collected.append({
                "component": clean_comp,
                "severity": "regression",
                "title": f"{clean_comp} 检测到退步",
                "summary": reg_detail,
                "next_cmd": f"python3 skills/unhobble-audit/scripts/evolve_harness.py logs --component {quoted_comp}",
                "last_run_at": last_run_at,
                "last_run_id": last_run_id,
            })
        elif last_status == "action_needed" and not explicit_items:
            act_detail = last_reason or "自动化巡检发现需要人工确认或跟进的候选项。"
            collected.append({
                "component": clean_comp,
                "severity": "action",
                "title": f"{clean_comp} 有待确认动作",
                "summary": act_detail,
                "next_cmd": "python3 skills/unhobble-audit/scripts/evolve_harness.py health",
                "last_run_at": last_run_at,
                "last_run_id": last_run_id,
            })

    collected.sort(key=lambda it: (_SEVERITY_ORDER.get(it["severity"], 9), it["component"], it["title"]))
    return collected


def _render_attention_markdown(items: list[dict[str, Any]], updated_at: str) -> str:
    counts: dict[str, int] = {}
    for item in items:
        sev = item["severity"]
        counts[sev] = counts.get(sev, 0) + 1
    count_parts = [
        f"{SEVERITY_LABELS.get(sev, sev)} `{counts[sev]}`"
        for sev in _VALID_SEVERITIES
        if counts.get(sev)
    ]

    lines: list[str] = [
        "# 需要关注的自动化告警",
        "",
        f"- 更新时间：`{updated_at}`｜当前告警：`{len(items)}` 项（{' · '.join(count_parts)}）",
        f"- 详细事件日志：`{LOG_FILENAME}`｜健康状态文件：`{HEALTH_FILENAME}`",
        "",
    ]
    for idx, item in enumerate(items, start=1):
        sev = item["severity"]
        sev_label = SEVERITY_LABELS.get(sev, sev)
        lines.append(f"## {idx}. [{sev_label} · {sev}] `{item['component']}` — {item['title']}")
        lines.append("")
        summary_line = item["summary"].replace("\n", " ").strip() if item["summary"] else "请查看系统日志了解详情。"
        lines.append(f"- **摘要**：{summary_line}")
        meta_parts: list[str] = []
        if item.get("last_run_at"):
            meta_parts.append(f"时间 `{item['last_run_at']}`")
        if item.get("last_run_id"):
            meta_parts.append(f"运行 `{item['last_run_id']}`")
        if meta_parts:
            lines.append(f"- **来源**：{'｜'.join(meta_parts)}")
        if item.get("next_cmd"):
            lines.append(f"- **下一步命令**：`{item['next_cmd']}`")
        lines.append("")

    lines.extend([
        "---",
        f"查看完整事件记录：`{LOG_FILENAME}`（历史轮转：`{ROTATED_LOG_FILENAME}`）。当相关组件完成一次有效的 `ok_green` 验证后，本文件会自动清除。",
        "",
    ])
    return "\n".join(lines)


def _compute_metrics_7d(logs_7d: list[dict[str, Any]]) -> dict[str, Any]:
    by_status: dict[str, int] = {}
    calls_used = 0
    calls_saved = 0
    durations: list[int] = []
    for entry in logs_7d:
        st = str(entry.get("status") or "unknown")
        by_status[st] = by_status.get(st, 0) + 1
        calls_used += _nonneg_int(entry.get("calls_used"))
        calls_saved += _nonneg_int(entry.get("calls_saved"))
        dur = entry.get("duration_ms")
        if isinstance(dur, (int, float)) and not isinstance(dur, bool) and math.isfinite(float(dur)):
            durations.append(max(0, int(dur)))
    return {
        "runs": len(logs_7d),
        "errors": by_status.get("error", 0),
        "regressions": by_status.get("regression_detected", 0),
        "calls_used": calls_used,
        "calls_saved": calls_saved,
        "avg_duration_ms": round(sum(durations) / len(durations), 1) if durations else None,
        "by_status": by_status,
    }


def _classify_health_state(
    components: dict[str, Any],
    *,
    stale_days: int,
    now_utc: dt.datetime,
) -> tuple[str, str | None, bool, bool]:
    """Return `(health_state, latest_green_iso, stale_warning, silent_skip_warning)`."""
    if not components:
        return "never_run", None, False, False

    green_times: list[tuple[dt.datetime, str]] = []
    for comp in components.values():
        raw_green = comp.get("last_verified_green_at")
        parsed_green = _parse_iso_utc(raw_green)
        if parsed_green is not None:
            green_times.append((parsed_green, str(raw_green)))

    latest_green_dt: dt.datetime | None = None
    latest_green_iso: str | None = None
    if green_times:
        latest_green_dt, latest_green_iso = max(green_times, key=lambda pair: pair[0])

    has_attention = any(
        comp.get("last_status") in ("regression_detected", "action_needed")
        or bool(comp.get("attention_items"))
        for comp in components.values()
    )
    has_degraded = any(
        comp.get("last_status") == "error"
        or _nonneg_int(comp.get("consecutive_errors")) > 0
        or _nonneg_int(comp.get("consecutive_no_adapter_skips")) >= 2
        or comp.get("last_status") == "skipped_no_adapter"
        for comp in components.values()
    )
    is_stale = latest_green_dt is None or (now_utc - latest_green_dt) > dt.timedelta(days=stale_days)

    if has_attention:
        state = "attention_needed"
    elif has_degraded:
        state = "degraded"
    elif is_stale:
        state = "stale"
    else:
        state = "healthy"

    has_no_adapter_skip = any(
        comp.get("last_status") == "skipped_no_adapter"
        or _nonneg_int(comp.get("consecutive_no_adapter_skips")) > 0
        for comp in components.values()
    )
    has_unverified_skip = is_stale and any(
        str(comp.get("last_status") or "").startswith("skipped_")
        for comp in components.values()
    )
    return state, latest_green_iso, is_stale, (has_no_adapter_skip or has_unverified_skip)


# --- Side-Effectful Storage & Query Functions ---


def _load_health_unlocked(state_dir: Path) -> dict[str, Any]:
    path = state_dir / HEALTH_FILENAME
    if path.is_symlink() or not path.is_file():
        return _empty_health()
    try:
        raw = path.read_text(encoding="utf-8")
        data = json.loads(raw)
    except (OSError, ValueError):
        return _empty_health()
    if not isinstance(data, dict) or not isinstance(data.get("components"), dict):
        return _empty_health()
    components = {
        str(k): v
        for k, v in data["components"].items()
        if isinstance(v, dict)
    }
    return {
        "schema_version": _nonneg_int(data.get("schema_version")) or SCHEMA_VERSION,
        "updated_at": data.get("updated_at"),
        "components": components,
    }


def log_event(
    state_dir: Path,
    *,
    event: str,
    component: str,
    status: str,
    run_id: str | None = None,
    duration_ms: int | None = None,
    calls_used: int = 0,
    calls_saved: int = 0,
    reason: str = "",
    details: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Append one scrubbed JSONL event entry to `system.log.jsonl`, rotating at `MAX_LOG_BYTES`."""
    _validate_status(status)
    base_dir = Path(state_dir)

    clean_duration: int | None
    if duration_ms is None or isinstance(duration_ms, bool):
        clean_duration = None
    else:
        clean_duration = max(0, int(duration_ms))

    entry: dict[str, Any] = {
        "ts": failure_store.now_iso(),
        "run_id": failure_store.scrub_text(str(run_id), max_chars=120) if run_id is not None else None,
        "event": failure_store.scrub_text(str(event or ""), max_chars=120),
        "component": failure_store.scrub_text(str(component or ""), max_chars=120),
        "status": status,
        "duration_ms": clean_duration,
        "calls_used": _nonneg_int(calls_used),
        "calls_saved": _nonneg_int(calls_saved),
        "reason": failure_store.scrub_text(reason, max_chars=failure_store.MAX_EVIDENCE_CHARS),
        "details": _scrub_details(details),
    }

    line = json.dumps(entry, ensure_ascii=False, separators=(",", ":")) + "\n"
    with failure_store.state_lock(base_dir):
        log_path = failure_store.assert_allowed_write_path(base_dir / LOG_FILENAME, base_dir)
        rotated_path = failure_store.assert_allowed_write_path(base_dir / ROTATED_LOG_FILENAME, base_dir)
        if log_path.exists() and log_path.stat().st_size >= MAX_LOG_BYTES:
            os.replace(log_path, rotated_path)
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(line)
            fh.flush()
            os.fsync(fh.fileno())
    return entry


def record_health(
    state_dir: Path,
    *,
    component: str,
    status: str,
    run_id: str,
    calls_used: int = 0,
    calls_saved: int = 0,
    reason: str = "",
    error: str | None = None,
    fingerprint: str | None = None,
    attention_items: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Update per-component health in `automation_health.json` and sync `ATTENTION.md`.

    Invariants:
    - `last_verified_green_at` updates ONLY when `status == "ok_green"`.
    - `consecutive_errors` increments on `"error"`, resets to 0 on completed non-error runs
      (`"ok_green"`, `"action_needed"`, `"regression_detected"`), and stays unchanged on skips.
    - `consecutive_no_adapter_skips` increments on `"skipped_no_adapter"`, resets to 0 on
      (`"ok_green"`, `"regression_detected"`, `"action_needed"`), and stays unchanged otherwise.
    - `attention_items` clears to `[]` when `status == "ok_green"` and `attention_items is None`.
    """
    _validate_status(status)
    base_dir = Path(state_dir)
    clean_component = failure_store.scrub_text(str(component or ""), max_chars=120)
    if not clean_component:
        raise ValueError("component must be a non-empty string")

    with failure_store.state_lock(base_dir):
        ts = failure_store.now_iso()
        health = _load_health_unlocked(base_dir)
        prev = health["components"].get(clean_component)
        if not isinstance(prev, dict):
            prev = {}

        health["components"][clean_component] = _next_component_health(
            prev,
            ts=ts,
            status=status,
            run_id=run_id,
            calls_used=calls_used,
            calls_saved=calls_saved,
            reason=reason,
            error=error,
            fingerprint=fingerprint,
            attention_items=attention_items,
        )
        health["schema_version"] = SCHEMA_VERSION
        health["updated_at"] = ts

        failure_store.atomic_write_json(base_dir / HEALTH_FILENAME, health, state_dir=base_dir)
        sync_attention_md(base_dir, health)
        return health


def sync_attention_md(state_dir: Path, health: dict[str, Any]) -> Path | None:
    """Keep `ATTENTION.md` strictly synchronized with active attention & anti-silent-failure items."""
    base_dir = Path(state_dir)
    attention_path = failure_store.assert_allowed_write_path(base_dir / ATTENTION_FILENAME, base_dir)
    health_dict = health if isinstance(health, dict) else {}
    items = _collect_active_attention_entries(health_dict)

    if not items:
        if attention_path.exists():
            attention_path.unlink()
        return None

    updated_at = failure_store.scrub_text(str(health_dict.get("updated_at") or failure_store.now_iso()), max_chars=64)
    content = _render_attention_markdown(items, updated_at)
    failure_store.atomic_write_text(attention_path, content, state_dir=base_dir)
    return attention_path


def _read_matching_log_file(
    path: Path,
    *,
    component: str | None,
    status: str | None,
    event: str | None,
    cutoff_utc: dt.datetime | None,
) -> list[dict[str, Any]]:
    if path.is_symlink() or not path.is_file():
        return []
    matches: list[dict[str, Any]] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for raw_line in fh:
                line = raw_line.strip()
                if not line:
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(entry, dict):
                    continue
                if component is not None and entry.get("component") != component:
                    continue
                if status is not None and entry.get("status") != status:
                    continue
                if event is not None and entry.get("event") != event:
                    continue
                if cutoff_utc is not None:
                    ts_dt = _parse_iso_utc(entry.get("ts"))
                    if ts_dt is None or ts_dt < cutoff_utc:
                        continue
                matches.append(entry)
    except OSError:
        return []
    return matches


def read_logs(
    state_dir: Path,
    *,
    limit: int = 50,
    component: str | None = None,
    status: str | None = None,
    event: str | None = None,
    since_hours: float | None = None,
) -> list[dict[str, Any]]:
    """Read recent matching entries across rotated + active logs in chronological order (oldest -> newest)."""
    if limit <= 0:
        return []
    base_dir = Path(state_dir)
    cutoff_utc: dt.datetime | None = None
    if since_hours is not None:
        cutoff_utc = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=float(since_hours))

    active_matches = _read_matching_log_file(
        base_dir / LOG_FILENAME,
        component=component,
        status=status,
        event=event,
        cutoff_utc=cutoff_utc,
    )
    if len(active_matches) >= limit:
        return active_matches[-limit:]

    remaining = limit - len(active_matches)
    rotated_matches = _read_matching_log_file(
        base_dir / ROTATED_LOG_FILENAME,
        component=component,
        status=status,
        event=event,
        cutoff_utc=cutoff_utc,
    )
    return (rotated_matches[-remaining:] if remaining > 0 else []) + active_matches


def summarize_health(state_dir: Path, *, stale_days: int = 14) -> dict[str, Any]:
    """Summarize automation health state, anti-silent-failure warnings, and 7-day log metrics."""
    base_dir = Path(state_dir)
    health = _load_health_unlocked(base_dir)
    components: dict[str, Any] = dict(health.get("components") or {})
    logs_7d = read_logs(base_dir, limit=5000, since_hours=168)

    metrics_7d = _compute_metrics_7d(logs_7d)
    health_state, latest_green_iso, stale_warning, silent_skip_warning = _classify_health_state(
        components,
        stale_days=stale_days,
        now_utc=dt.datetime.now(dt.timezone.utc),
    )

    attention_file = base_dir / ATTENTION_FILENAME
    attention_md_exists = attention_file.is_file() and not attention_file.is_symlink()
    attention_md_path = str(attention_file) if attention_md_exists else None

    return {
        "health_state": health_state,
        "updated_at": health.get("updated_at"),
        "stale_days": stale_days,
        "last_verified_green_at": latest_green_iso,
        "stale_warning": stale_warning,
        "silent_skip_warning": silent_skip_warning,
        "attention_md_exists": attention_md_exists,
        "attention_md_path": attention_md_path,
        "metrics_7d": metrics_7d,
        "components": components,
    }


# --- Pure Markdown Formatters ---


def _md_cell(text: Any, max_chars: int = 80) -> str:
    raw = str(text or "").replace("\r", " ").replace("\n", " ").replace("|", "\\|").strip()
    if max_chars > 0 and len(raw) > max_chars:
        raw = raw[: max_chars - 1].rstrip() + "…"
    return raw or "-"


def format_logs_markdown(entries: list[dict[str, Any]]) -> str:
    """Render concise Chinese Markdown table for system log entries."""
    lines = ["## 自动化系统日志", ""]
    if not entries:
        lines.append("- 暂无匹配的日志记录。")
        return "\n".join(lines).rstrip() + "\n"

    total_used = sum(_nonneg_int(e.get("calls_used")) for e in entries)
    total_saved = sum(_nonneg_int(e.get("calls_saved")) for e in entries)
    lines.extend([
        f"- 共 `{len(entries)}` 条记录（时间正序，最新在底部）｜累计调用 `{total_used}` 次｜累计节省 `{total_saved}` 次",
        "",
        "| 时间 | 组件 | 事件 | 状态 | 耗时 | 调用/节省 | 说明 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ])
    for entry in entries:
        ts = _md_cell(str(entry.get("ts") or "")[:19].replace("T", " "), max_chars=24)
        comp = f"`{_md_cell(entry.get('component'), max_chars=32)}`"
        evt = f"`{_md_cell(entry.get('event'), max_chars=36)}`"
        raw_status = str(entry.get("status") or "-")
        status_text = f"{STATUS_LABELS.get(raw_status, raw_status)} (`{raw_status}`)"
        dur = entry.get("duration_ms")
        dur_text = f"{int(dur)}ms" if isinstance(dur, (int, float)) and not isinstance(dur, bool) else "-"
        calls_text = f"{_nonneg_int(entry.get('calls_used'))}/{_nonneg_int(entry.get('calls_saved'))}"
        reason_text = _md_cell(entry.get("reason"), max_chars=72)
        lines.append(f"| {ts} | {comp} | {evt} | {status_text} | {dur_text} | {calls_text} | {reason_text} |")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def format_health_markdown(summary: dict[str, Any]) -> str:
    """Render concise Chinese Markdown overview for `summarize_health` output."""
    state = str(summary.get("health_state") or "never_run")
    state_label = HEALTH_STATE_LABELS.get(state, state)
    metrics = summary.get("metrics_7d") or {}
    components = summary.get("components") or {}

    avg_dur = metrics.get("avg_duration_ms")
    avg_str = f"{avg_dur}ms" if isinstance(avg_dur, (int, float)) and not isinstance(avg_dur, bool) else "-"

    lines = [
        "## 自动化运行健康概览",
        "",
        f"- 整体状态：**{state_label}**（`{state}`）｜最近有效绿灯：`{summary.get('last_verified_green_at') or '无'}`",
        (
            f"- 近 7 天统计：记录 `{metrics.get('runs', 0)}` 条｜错误 `{metrics.get('errors', 0)}`｜"
            f"退步 `{metrics.get('regressions', 0)}`｜模型调用 `{metrics.get('calls_used', 0)}` 次｜"
            f"节省调用 `{metrics.get('calls_saved', 0)}` 次｜平均耗时 `{avg_str}`"
        ),
    ]

    by_status = metrics.get("by_status") or {}
    if by_status:
        status_parts = [
            f"{STATUS_LABELS.get(st, st)} `{cnt}`"
            for st, cnt in sorted(by_status.items())
        ]
        lines.append(f"- 近 7 天状态分布：{' · '.join(status_parts)}")

    if summary.get("stale_warning"):
        stale_days = summary.get("stale_days", 14)
        lines.append(f"- 过期告警：超过 `{stale_days}` 天未记录有效 `ok_green` 验证（或从未通过），请勿将跳过运行视作健康。")
    if summary.get("silent_skip_warning"):
        lines.append("- 静默跳过告警：存在缺失适配器跳过或长期未验证跳过，请检查 `UNHOBBLE_ADAPTER` 配置与暂停标记。")
    if summary.get("attention_md_exists"):
        lines.append(f"- 告警文件：已生成 `{ATTENTION_FILENAME}`，存在待处理告警。")

    lines.append("")

    if not components:
        lines.append("- 当前尚未记录任何自动化组件运行状态。")
        return "\n".join(lines).rstrip() + "\n"

    lines.extend([
        "| 组件 | 最近状态 | 最近运行 | 最近有效绿灯 | 连续错误 / 缺适配器 | 累计运行 / 调用 / 节省 |",
        "| --- | --- | --- | --- | --- | --- |",
    ])
    attention_bullets: list[str] = []
    for comp_name in sorted(components):
        comp = components[comp_name]
        if not isinstance(comp, dict):
            continue
        raw_st = str(comp.get("last_status") or "-")
        st_text = f"{STATUS_LABELS.get(raw_st, raw_st)} (`{raw_st}`)"
        last_run = _md_cell(str(comp.get("last_run_at") or "")[:19].replace("T", " "), max_chars=24)
        last_green = _md_cell(str(comp.get("last_verified_green_at") or "")[:19].replace("T", " "), max_chars=24)
        err_skips = f"{_nonneg_int(comp.get('consecutive_errors'))} / {_nonneg_int(comp.get('consecutive_no_adapter_skips'))}"
        totals = (
            f"{_nonneg_int(comp.get('total_runs'))} / "
            f"{_nonneg_int(comp.get('total_calls_used'))} / "
            f"{_nonneg_int(comp.get('total_calls_saved'))}"
        )
        lines.append(f"| `{_md_cell(comp_name, max_chars=32)}` | {st_text} | {last_run} | {last_green} | {err_skips} | {totals} |")

        if comp.get("last_error"):
            attention_bullets.append(f"- [`{comp_name}` · 错误] {_md_cell(comp['last_error'], max_chars=160)}")
        for item in comp.get("attention_items") or []:
            if isinstance(item, dict):
                sev = SEVERITY_LABELS.get(str(item.get("severity") or ""), str(item.get("severity") or "告警"))
                title = _md_cell(item.get("title"), max_chars=100)
                detail = _md_cell(item.get("summary"), max_chars=140)
                extra = f"：{detail}" if detail != "-" else ""
                attention_bullets.append(f"- [`{comp_name}` · {sev}] {title}{extra}")

    lines.append("")
    if attention_bullets:
        lines.append("### 当前待关注项")
        lines.extend(attention_bullets)
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"
