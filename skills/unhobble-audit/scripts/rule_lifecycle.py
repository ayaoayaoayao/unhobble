#!/usr/bin/env python3
"""Rule attention budget, permanent-boundary vs temporary-crutch TTL lifecycle, and layer migration."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any

import failure_store
import retest_runner

DEFAULT_CLAUSE_BUDGET = 12
DEFAULT_CRUTCH_REVIEW_DAYS = 90
VALID_LAYERS = ("permanent_boundary", "model_crutch", "skill", "hook")


def load_lifecycle_config(home: Path) -> dict[str, Any]:
    """Load optional rule_lifecycle.json from the workspace without touching user files."""
    custom_cfg = getattr(failure_store.profile, "lifecycle_config_path", None)
    cfg_path = Path(custom_cfg(home)) if callable(custom_cfg) else (home / "rule_lifecycle.json")
    if not cfg_path.is_file():
        return {
            "clause_budget": DEFAULT_CLAUSE_BUDGET,
            "review_after_days": DEFAULT_CRUTCH_REVIEW_DAYS,
            "rules": {},
        }
    raw = json.loads(cfg_path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ValueError("Invalid rule_lifecycle.json: root must be an object")
    budget = raw.get("clause_budget", DEFAULT_CLAUSE_BUDGET)
    review_days = raw.get("review_after_days", DEFAULT_CRUTCH_REVIEW_DAYS)
    rules = raw.get("rules", {})
    if isinstance(budget, bool) or not isinstance(budget, int) or budget < 1:
        raise ValueError("Invalid rule_lifecycle.json: clause_budget must be a positive integer")
    if isinstance(review_days, bool) or not isinstance(review_days, int) or review_days < 1:
        raise ValueError("Invalid rule_lifecycle.json: review_after_days must be a positive integer")
    if not isinstance(rules, dict):
        raise ValueError("Invalid rule_lifecycle.json: rules must be an object")
    return {
        "clause_budget": budget,
        "review_after_days": review_days,
        "rules": rules,
    }


def _load_ablation_records(state_dir: Path | None) -> dict[tuple[str, str], list[dict[str, Any]]]:
    records: dict[tuple[str, str], list[dict[str, Any]]] = {}
    if state_dir is None or not state_dir.is_dir():
        return records
    for fname in ("latest_auto_ablations.json", "latest_ablations.json"):
        path = state_dir / fname
        if not path.is_file():
            continue
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            continue
        if not isinstance(data, list):
            continue
        for item in data:
            if not isinstance(item, dict):
                continue
            ag = str(item.get("agent") or "").strip().lower()
            cid = str(item.get("eval_case") or "").strip()
            if ag and cid:
                records.setdefault((ag, cid), []).append(item)
    return records


def _find_matching_ablation(
    ab_map: dict[tuple[str, str], list[dict[str, Any]]],
    agent: str,
    eval_case: str,
    current_model: str | None,
) -> dict[str, Any] | None:
    items = ab_map.get((agent, eval_case)) or []
    if not items:
        return None
    if current_model:
        curr_norm = retest_runner.normalize_model_key(current_model)
        for item in items:
            if retest_runner.normalize_model_key(item.get("model")) == curr_norm:
                return item
    return None


def _is_expired(reviewed_at: Any, ttl_days: int, today: dt.date) -> bool:
    if not reviewed_at:
        return False
    try:
        reviewed_date = dt.date.fromisoformat(str(reviewed_at).strip()[:10])
    except ValueError:
        return False
    return (today - reviewed_date).days >= ttl_days


def _extract_bullets(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for idx, line in enumerate((text or "").splitlines(), start=1):
        if line.lstrip().startswith("- "):
            out.append((idx, line.strip()))
    return out


def _classify_rule(
    spec: dict[str, Any],
    meta: dict[str, Any],
    ablation: dict[str, Any] | None,
    default_review_days: int,
    today: dt.date,
) -> dict[str, Any]:
    layer = meta.get("layer_override") or (
        "permanent_boundary" if spec.get("personal_boundary") else "model_crutch"
    )
    if layer not in VALID_LAYERS:
        raise ValueError(f"Invalid layer_override '{layer}' for rule {spec['id']}")

    ttl_raw = meta.get("review_after_days", default_review_days)
    ttl_days = int(ttl_raw) if (isinstance(ttl_raw, int) and not isinstance(ttl_raw, bool) and ttl_raw > 0) else default_review_days
    expired = _is_expired(meta.get("reviewed_at"), ttl_days, today)
    ab_cls = (ablation or {}).get("classification")
    contrast_failed = bool(meta.get("contrast_failed") or (ablation or {}).get("contrast_failed"))

    if layer == "permanent_boundary":
        lifecycle_status = "permanent"
        advice = "保留在全局永久边界层"
    elif layer in ("skill", "hook"):
        lifecycle_status = f"migrated_{layer}"
        advice = f"已规划下沉至 {layer} 层（避免占用全局注意力预算）"
    elif ab_cls == "native_covered_candidate":
        lifecycle_status = "sunset_ready"
        advice = "原生已覆盖：建议下架并联动验证低 effort/降档模型"
    elif ab_cls == "prose_insufficient":
        lifecycle_status = "pending_proof"
        advice = "文字叮嘱收益低：建议下沉为确定性 Hook/脚本检查并删除文字条款"
    elif contrast_failed or ab_cls == "restricting_model":
        lifecycle_status = "pending_proof"
        advice = "存在过度触发/限制风险：建议从全局规则下沉为按需 Skill 或局部条件规则"
    elif ab_cls == "still_necessary" and not expired:
        lifecycle_status = "active_verified"
        advice = "已自证必要：续期保留至下次模型大版本"
    else:
        lifecycle_status = "pending_proof"
        advice = "待自证续期：下次复测未证明拿掉会退化则列为下架候选"

    return {
        "rule_id": spec["id"],
        "eval_case": spec["eval_case"],
        "label": spec["label"],
        "source": spec.get("source") or "main",
        "layer": layer,
        "lifecycle_status": lifecycle_status,
        "ablation_classification": ab_cls,
        "expired": bool(expired and layer == "model_crutch"),
        "review_after_days": ttl_days if layer == "model_crutch" else None,
        "reviewed_at": meta.get("reviewed_at"),
        "reviewed_model": meta.get("reviewed_model"),
        "introduced_model": meta.get("introduced_model"),
        "contrast_failed": contrast_failed,
        "migration_advice": advice,
    }


def inspect_rule_budget(
    home: Path,
    env_info: dict[str, dict[str, Any]] | None = None,
    state_dir: Path | None = None,
    budget_limit: int | None = None,
    today: dt.date | None = None,
) -> dict[str, Any]:
    """Audit rule attention budgets, permanent vs crutch TTL statuses, and migration hints."""
    cfg = load_lifecycle_config(home)
    effective_budget = cfg["clause_budget"] if budget_limit is None else int(budget_limit)
    default_review_days = cfg["review_after_days"]
    today_date = today or dt.date.today()

    if env_info is None:
        try:
            env_info = retest_runner.collect_agent_environment(home)
        except FileNotFoundError:
            env_info = {}
    env_map = env_info or {}
    ab_map = _load_ablation_records(state_dir)

    per_agent: dict[str, Any] = {}
    total_permanent = 0
    total_crutches = 0
    active_verified_count = 0
    pending_proof_count = 0
    sunset_ready_count = 0
    unmapped_count = 0
    over_budget_agents: list[str] = []

    for ag in failure_store.enabled_agents(home):
        curr_model = (env_map.get(ag) or {}).get("effective_model")
        curr_effort = (env_map.get(ag) or {}).get("effort")
        main_text = retest_runner.load_agent_rule_text(home, ag)
        main_bullets = _extract_bullets(main_text)
        main_bytes = len(main_text.encode("utf-8"))

        supp_sources: set[str] = set()
        matched_main_lines: set[int] = set()
        rules_out: list[dict[str, Any]] = []

        for spec in retest_runner.RULE_EVAL_CATALOG:
            if ag not in spec["agent_anchors"]:
                continue
            source = spec.get("source")
            if source:
                supp_sources.add(source)
            else:
                match = retest_runner.match_and_ablate_rule(main_text, spec["eval_case"], ag)
                if match.get("ok") and isinstance(match.get("line_number"), int):
                    matched_main_lines.add(match["line_number"])

            meta = cfg["rules"].get(spec["id"]) or cfg["rules"].get(spec["eval_case"]) or {}
            if not isinstance(meta, dict):
                raise ValueError(f"Invalid rule metadata for {spec['id']} in rule_lifecycle.json")
            ab = _find_matching_ablation(ab_map, ag, spec["eval_case"], curr_model)
            item = _classify_rule(spec, meta, ab, default_review_days, today_date)
            rules_out.append(item)

            if item["layer"] == "permanent_boundary":
                total_permanent += 1
            elif item["layer"] == "model_crutch":
                total_crutches += 1
                if item["lifecycle_status"] == "active_verified":
                    active_verified_count += 1
                elif item["lifecycle_status"] == "sunset_ready":
                    sunset_ready_count += 1
                else:
                    pending_proof_count += 1

        supp_bytes = 0
        supp_clauses = 0
        for src in sorted(supp_sources):
            stxt = retest_runner.load_agent_rule_text(home, ag, src)
            supp_bytes += len(stxt.encode("utf-8"))
            supp_clauses += len(_extract_bullets(stxt))

        unmapped = [
            {"line": ln, "text": txt[:140]}
            for ln, txt in main_bullets
            if ln not in matched_main_lines
        ]
        unmapped_count += len(unmapped)
        over_budget = len(main_bullets) > effective_budget
        if over_budget:
            over_budget_agents.append(ag)

        per_agent[ag] = {
            "model": curr_model,
            "effort": curr_effort,
            "main_clause_count": len(main_bullets),
            "main_bytes": main_bytes,
            "supplemental_clause_count": supp_clauses,
            "supplemental_bytes": supp_bytes,
            "budget_limit": effective_budget,
            "over_budget": over_budget,
            "unmapped_clauses": unmapped,
            "rules": rules_out,
        }

    sunset_actions: list[str] = []
    budget_actions: list[str] = []
    migrate_actions: list[str] = []
    unmapped_actions: list[str] = []
    for ag, info in per_agent.items():
        label = failure_store.AGENT_LABELS.get(ag, ag)
        if info["over_budget"]:
            budget_actions.append(
                f"[{label}] 主规则 {info['main_clause_count']} 条超过预算上限 {effective_budget} 条：先移出过期拐杖或下沉到 Skill/Hook"
            )
        for rule in info["rules"]:
            if rule["lifecycle_status"] == "sunset_ready":
                sunset_actions.append(f"[{label}] `{rule['rule_id']}`：{rule['migration_advice']}")
            elif rule["contrast_failed"] or rule["ablation_classification"] in ("prose_insufficient", "restricting_model"):
                migrate_actions.append(f"[{label}] `{rule['rule_id']}`：{rule['migration_advice']}")
        for um in info["unmapped_clauses"]:
            unmapped_actions.append(f"[{label}] 未映射条款 L{um['line']}：`{um['text']}`（无评测覆盖）")
    next_actions = sunset_actions + budget_actions + migrate_actions + unmapped_actions

    return {
        "budget_limit": effective_budget,
        "review_after_days": default_review_days,
        "per_agent": per_agent,
        "totals": {
            "total_permanent": total_permanent,
            "total_crutches": total_crutches,
            "active_verified_count": active_verified_count,
            "pending_proof_count": pending_proof_count,
            "sunset_ready_count": sunset_ready_count,
            "unmapped_count": unmapped_count,
            "over_budget_agents": over_budget_agents,
        },
        "next_actions": next_actions,
    }


def format_lifecycle_markdown(summary: dict[str, Any]) -> str:
    """Render concise plain-Chinese Markdown for rule budgets, TTL lifecycle, and migration advice."""
    totals = summary["totals"]
    lines = [
        "## 规则注意力预算与生命周期（永久边界 vs 临时拐杖）",
        "",
        f"- 全局条款预算上限：`{summary['budget_limit']}` 条｜拐杖默认复审周期：`{summary['review_after_days']}` 天",
        (
            f"- 汇总：永久边界 `{totals['total_permanent']}` 项｜临时拐杖 `{totals['total_crutches']}` 项"
            f"（已自证续期 `{totals['active_verified_count']}`，待自证 `{totals['pending_proof_count']}`，"
            f"待下架 `{totals['sunset_ready_count']}`）｜未映射条款 `{totals['unmapped_count']}` 条"
        ),
        "",
        "| 端 | 模型 / 档位 | 主规则条数 / 字节 | 附加文件 | 预算状态 | 未映射 |",
        "| --- | --- | --- | --- | --- | --- |",
    ]
    for ag, info in summary["per_agent"].items():
        label = failure_store.AGENT_LABELS.get(ag, ag)
        model_desc = f"`{info.get('model') or '-'}` / `{info.get('effort') or '-'}`"
        budget_flag = "超预算" if info["over_budget"] else "正常"
        lines.append(
            f"| {label} | {model_desc} | {info['main_clause_count']} / {info['main_bytes']}B "
            f"| {info['supplemental_clause_count']} / {info['supplemental_bytes']}B "
            f"| {budget_flag} | {len(info['unmapped_clauses'])} |"
        )
    lines.append("")

    next_actions = summary.get("next_actions") or []
    if next_actions:
        lines.append("### 高回报优先动作")
        for act in next_actions:
            lines.append(f"- {act}")
        lines.append("")

    pending_lines: list[str] = []
    for ag, info in summary["per_agent"].items():
        label = failure_store.AGENT_LABELS.get(ag, ag)
        for rule in info["rules"]:
            if rule["lifecycle_status"] == "pending_proof" and not (
                rule["contrast_failed"] or rule["ablation_classification"] in ("prose_insufficient", "restricting_model")
            ):
                exp = "（已到期）" if rule["expired"] else ""
                pending_lines.append(
                    f"- [{label}] `{rule['rule_id']}`（{rule['lifecycle_status']}{exp}）：{rule['migration_advice']}"
                )
    if pending_lines:
        lines.append("### 待自证续期的临时拐杖")
        lines.extend(pending_lines)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
