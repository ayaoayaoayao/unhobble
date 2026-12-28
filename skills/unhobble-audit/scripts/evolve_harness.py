#!/usr/bin/env python3
"""Unified CLI for multi-agent failure recording, model-change retesting, and rule-evolution reporting.

Subcommands:
  bootstrap   Seed example cases and prime harvest cursor
  record      Record a failure from Claude Code, Codex, or Antigravity (flags or --stdin-json)
  harvest     Incrementally extract valuable failures from native transcripts and feedback memories
  retest      Run isolated multi-agent retests on selected or all relevant cases
  ablate      Run isolated With-Rule vs Without-Rule comparisons to evaluate rule necessity
  report      Generate the 6-question rule-evolution decision report (read-only on rules)
  cycle       Unattended evolution tick: harvest + detect model changes + conditional retest + report
  status      Print current failure counts, per-agent model baseline, and pause state
  baseline    Run read-only baseline diagnostic (budget, TTL lifecycle, determinism, saturation)
  hillclimb   Run isolated blind-eval hillclimbing and Pareto check (never modifies rules)
  impact      Analyze diff impact on mapped rules without calling models
  group-ablate Strip temporary crutches in memory while preserving permanent boundaries
  auto-check  Run diff-aware full-auto verification (sync or detached background)
  logs        View scrubbed system automation logs
  health      Show automation health overview and anti-silent-failure status
  pause       Pause unattended retesting (creates PAUSED marker in state dir)
  resume      Resume unattended retesting (removes PAUSED marker)
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import sys
import time
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import auto_pilot  # noqa: E402
import failure_store  # noqa: E402
import retest_runner  # noqa: E402
import system_log  # noqa: E402
from unhobble_runtime import get_profile

profile = get_profile()

_QUIET_PASS_STATUSES = frozenset({
    "ok_green",
    "skipped_no_impact",
    "skipped_dedup",
    "skipped_branch",
    "skipped_paused",
})


def _emit_system_log(
    state_dir: Path,
    *,
    component: str,
    event: str,
    status: str,
    started: float | None = None,
    calls_used: int = 0,
    calls_saved: int = 0,
    reason: str = "",
    error: str | None = None,
    details: dict[str, Any] | None = None,
    update_health: bool = True,
) -> None:
    """Thin non-intrusive system_log adapter for CLI subcommands."""
    run_id = system_log.make_run_id(prefix=component)
    duration_ms = max(0, int(round((time.monotonic() - started) * 1000))) if started is not None else None
    try:
        system_log.log_event(
            state_dir,
            event=event,
            component=component,
            status=status,
            run_id=run_id,
            duration_ms=duration_ms,
            calls_used=calls_used,
            calls_saved=calls_saved,
            reason=reason,
            details=details,
        )
        if update_health:
            system_log.record_health(
                state_dir,
                component=component,
                status=status,
                run_id=run_id,
                calls_used=calls_used,
                calls_saved=calls_saved,
                reason=reason,
                error=error,
            )
    except OSError:
        pass


def _resolve_background_runner_cmd(
    args: argparse.Namespace,
    home: Path,
    raw_argv: list[str] | None,
) -> list[str]:
    """Resolve active CLI entrypoint for detached background auto-check."""
    self_script = Path(__file__).resolve()
    raw_entry = sys.argv[0] if sys.argv else ""
    entry_path = Path(raw_entry).resolve() if raw_entry and raw_entry not in ("-c", "-m") else None
    if (
        entry_path is None
        or not entry_path.is_file()
        or entry_path.name in ("__main__.py", "pytest", "py.test")
        or "unittest" in entry_path.parts
        or entry_path.name.startswith("test_")
    ):
        entry_path = self_script
    cmd = [sys.executable, "-B", str(entry_path)]
    effective_argv = list(raw_argv) if raw_argv is not None else sys.argv[1:]
    home_passed = any(tok == "--home" or tok.startswith("--home=") for tok in effective_argv)
    if (home_passed or entry_path == self_script) and hasattr(args, "home"):
        cmd.extend(["--home", str(home)])
    if getattr(args, "no_sync_md", False):
        cmd.append("--no-sync-md")
    return cmd


def _collect_auto_check_bg_args(args: argparse.Namespace) -> list[str]:
    """Forward relevant auto-check flags to detached background child (without --background/--quiet-on-pass)."""
    extra: list[str] = []
    if args.diff_range:
        extra.extend(["--diff-range", args.diff_range])
    if args.branch:
        extra.extend(["--branch", args.branch])
    if args.all_branches:
        extra.append("--all-branches")
    if args.max_calls != auto_pilot.DEFAULT_AUTO_MAX_CALLS:
        extra.extend(["--max-calls", str(args.max_calls)])
    if args.no_canary:
        extra.append("--no-canary")
    if args.no_group_ablation:
        extra.append("--no-group-ablation")
    if args.dry_run:
        extra.append("--dry-run")
    if args.force:
        extra.append("--force")
    if args.json:
        extra.append("--json")
    return extra


def _parse_sim_overrides(items: list[str] | None) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in items or []:
        if "=" not in raw:
            continue
        k, v = raw.split("=", 1)
        ag = k.strip().lower()
        if ag in failure_store.VALID_AGENTS and v.strip():
            out[ag] = v.strip()
    return out


def generate_six_question_report(
    home: Path,
    state_dir: Path,
    change_info: dict[str, Any] | None = None,
    retest_summary: dict[str, Any] | None = None,
    ablation_findings: list[dict[str, Any]] | None = None,
    persist: bool = True,
    cycle_id: str | None = None,
) -> str:
    """Build the Section-5 six-question rule improvement report without modifying any rules."""
    store = failure_store.load_failures(state_dir)
    try:
        env_store = failure_store.load_env_issues(state_dir)
    except (ValueError, OSError):
        env_store = {"issues": [], "unreadable": True}
    enabled = failure_store.enabled_agents(home)
    cases = list(failure_store.scoped_cases(store.get("cases") or [], enabled))
    is_sim = bool((change_info or {}).get("is_simulation") or (retest_summary or {}).get("is_simulation"))

    from_cache = ablation_findings is None
    if ablation_findings is None:
        ab_cache = state_dir / "latest_ablations.json"
        if ab_cache.exists():
            try:
                ablation_findings = json.loads(ab_cache.read_text(encoding="utf-8"))
            except ValueError:
                ablation_findings = []
        else:
            ablation_findings = []
    elif persist and ablation_findings and not is_sim:
        # Manual comparisons and automatic pairs have different evidence requirements.
        cache_name = "latest_auto_ablations.json" if cycle_id else "latest_ablations.json"
        try:
            with failure_store.state_lock(state_dir):
                if cycle_id:
                    failure_store.atomic_write_json(state_dir / "reports" / f"{cycle_id}.comparisons.json",
                                                    ablation_findings, state_dir)
                failure_store.atomic_write_json(state_dir / cache_name, ablation_findings, state_dir)
        except OSError:
            if not cycle_id:
                raise
            # A failed optional cache must not suppress the main report.
            retest_summary["comparison"]["warning"] = "本轮对照明细未能保存，暂不建议精简。"
            ablation_findings = []

    mode_banner = "【模拟模型变更触发验证 — 不改写真实模型基线与正式失败清单】" if is_sim else "【当前工作区复测报告 — 只提建议，长期规则由你拍板】"
    lines: list[str] = [
        "# 多智能体失败复测与规则演进审核报告",
        "",
        f"- 生成时间：`{failure_store.now_iso()}`",
        f"- 运行性质：{mode_banner}",
    ]
    if env_store.get("unreadable"):
        lines.append("- 环境记录不可读，相关结论待核实。")
    if from_cache and ablation_findings:
        lines.append("- 下文的有无规则对照来自历史记录，本轮未重新验证这些结论。")
    if cycle_id:
        lines.append(f"- 轮次标识：`{cycle_id}`")
    lines.append("")

    if change_info:
        lines.append("## 零、三家模型与客户端变更判别")
        for ag in enabled:
            info = (change_info.get("per_agent") or {}).get(ag) or {}
            lines.append(f"- **{failure_store.AGENT_LABELS[ag]}**：{info.get('summary', '暂不可用，本轮未核实')}")
        if retest_summary:
            regraded_n = int(retest_summary.get("regraded_count", 0))
            extra_regrade = f"，离线复判旧证据 `{regraded_n}` 项" if regraded_n else ""
            lines.append(
                f"- 常规复测累计调用模型 {retest_summary.get('regression_calls', retest_summary.get('calls_used', 0))} 次{extra_regrade}。"
            )
            comparison = retest_summary.get("comparison")
            if comparison:
                if comparison.get("warning"):
                    lines.append("- " + comparison["warning"])
                elif comparison["items"]:
                    lines.append(
                        f"- 本次模型变更共对照 {comparison['items']} 项，复用原题回答，"
                        f"跨轮共追加 {comparison['total_calls']} 次调用。"
                        "只在临时副本中移除目标条款。个人偏好、授权和安全边界不参与自动精简。"
                    )
                    lines.append(f"- 无规则连续通过只列为候选。规则保持原样，由{profile.DECISION_OWNER}决定是否修改。")
                else:
                    lines.append("- 本次没有符合自动对照条件的项目。")
        lines.append("")

    # Q1: 过去做不到的事情，现在能否稳定完成？
    lines.append("## 一、过去做不到的事情，现在能否稳定完成？")
    resolved_items: list[str] = []
    provisional_or_flaky: list[str] = []
    needs_review_items: list[str] = []
    still_open_or_regressed: list[str] = []

    for c in cases:
        ast = c.get("agent_status") or {}
        per_ag_desc = [
            f"{failure_store.AGENT_LABELS[a]}={failure_store.STATUS_LABELS.get(ast.get(a, 'untested'), ast.get(a, 'untested'))}"
            for a in ast
        ]
        joined_st = "，".join(per_ag_desc) or "待测"
        vals = set(ast.values())
        retests = c.get("retest_history") or []
        ref_pass = any(ast.get(r.get("agent")) == "open" and not r.get("is_simulation") and r.get("variant") == "refined_prompt" and r.get("passed") is True for r in retests)
        orig_open = "open" in vals
        ref_note = "（注：改明确提示后可通过，属提示敏感而非模型硬能力上限）" if (orig_open and ref_pass) else ""

        if "regressed" in vals:
            still_open_or_regressed.append(
                f"- **【退步告警·已收回原通过结论】{c['title']}**：{joined_st}（不用其他题高分抵消）。"
            )
        elif "needs_review" in vals:
            needs_review_items.append(
                f"- **【待复核·证据已保留】{c['title']}**：{joined_st}（程序无法可靠判定或标准已更新，暂收回自动通过判断）。"
            )
        elif "open" in vals:
            still_open_or_regressed.append(f"- **{c['title']}**（仍未稳定过关）：{joined_st}{ref_note}。")
        elif "flaky" in vals or "provisional_pass" in vals:
            provisional_or_flaky.append(f"- **{c['title']}**（单次通过或仍有波动，暂不认定永久解决）：{joined_st}。")
        elif "resolved" in vals or "passed_baseline" in vals:
            resolved_items.append(f"- **{c['title']}**：{joined_st}。")

        else:
            lines.append(f"- **{c['title']}** 尚无复测结果。")

    if resolved_items:
        lines.extend(resolved_items)
    if provisional_or_flaky:
        lines.extend(provisional_or_flaky)
    if needs_review_items:
        lines.extend(needs_review_items)
    if still_open_or_regressed:
        lines.extend(still_open_or_regressed)
    if is_sim and retest_summary and retest_summary.get("results"):
        lines.append("- **本次模拟触发执行明细**：")
        for r in retest_summary["results"]:
            ag_l = failure_store.AGENT_LABELS.get(r["agent"], r["agent"])
            lines.append(f"  - `{r['case_id']}`（{ag_l}）：{r['status_after']} — {r['evidence']}")
    lines.append("")

    # Index ablations by classification
    ab_by_cls: dict[str, list[dict[str, Any]]] = {}
    for ab in ablation_findings or []:
        if ab.get("agent") not in enabled:
            continue
        if from_cache and not ab.get("attribution_checked"):
            ab = dict(ab, classification="needs_review", gap="历史对照缺少逐项归因，暂不用于规则取舍。")
        ab_by_cls.setdefault(ab.get("classification", "inconclusive"), []).append(ab)

    # Q2: 哪些规则仍然必要？
    lines.append("## 二、哪些规则仍然必要？")
    necessary_abs = ab_by_cls.get("still_necessary", []) + ab_by_cls.get("personal_boundary_keep", [])
    if necessary_abs:
        for ab in necessary_abs:
            ag_l = failure_store.AGENT_LABELS.get(ab["agent"], ab["agent"])
            lines.append(f"- **{ab['label']}**（{ag_l} 隔离对照：有规则=`{'通过' if ab.get('with_passed') else '未过'}`，撤除后=`{'通过' if ab.get('without_passed') else '未过'}`）")
            lines.append(f"  - 独立核验证据：有规则 `{ab.get('with_evidence', '')}`｜撤除后 `{ab.get('without_evidence', '')}`")
            lines.append(f"  - 保留最有力依据：{ab['keep_rationale']}")
            lines.append(f"  - 改变建议的条件：{ab['drop_rationale']}")
            lines.append(f"  - 建议：**{ab['recommendation']}**")
    lines.append("- " + profile.REPORT_REMINDER)
    lines.append("")

    # Q3: 哪些规则已经被模型原生能力覆盖？
    lines.append("## 三、哪些规则已经被模型原生能力覆盖？")
    native_abs = ab_by_cls.get("native_covered_candidate", [])
    if native_abs:
        for ab in native_abs:
            ag_l = failure_store.AGENT_LABELS.get(ab["agent"], ab["agent"])
            lines.append(f"- **{ab['label']}**（{ag_l} 隔离对照：有规则与无规则均达标）")
            if ab.get("trials"):
                lines.append(f"  - 原题通过 {ab['with_trials']} 次，移除条款后连续通过 {len(ab['trials'])} 次。")
            lines.append(f"  - 独立核验证据：{ab.get('without_evidence', '')}")
            lines.append(f"  - 反例与保留依据：{ab['keep_rationale']}（单次或单端通过尚不足以代表三端所有边缘场景）")
            lines.append(f"  - 改变建议的条件：适用端均稳定无规则达标时可精简；若任一端出现退步则维持保留。")
            lines.append(f"  - 建议：**{ab['recommendation']}**")
    else:
        lines.append("- 暂无证据充分的精简候选，建议保持现状。")
    lines.append("")

    # Q4: 哪些规则正在限制模型表现（或存在关联缺口/待复核）？
    lines.append("## 四、哪些规则正在限制模型表现（或存在关联缺口与待复核项）？")
    restricting_abs = ab_by_cls.get("restricting_model", []) + ab_by_cls.get("prose_insufficient", [])
    gap_or_review_abs = ab_by_cls.get("rule_gap", []) + ab_by_cls.get("needs_review", []) + ab_by_cls.get("inconclusive", [])
    if restricting_abs:
        for ab in restricting_abs:
            ag_l = failure_store.AGENT_LABELS.get(ab["agent"], ab["agent"])
            lines.append(f"- **{ab['label']}**（{ag_l}：有规则=`{'通过' if ab.get('with_passed') else '未过'}`，撤除后=`{'通过' if ab.get('without_passed') else '未过'}`）")
            lines.append(f"  - 问题分析与反例：{ab['drop_rationale']}（证据：{ab.get('with_evidence', '')}）")
            lines.append(f"  - 保留依据与改判条件：{ab['keep_rationale']}")
            lines.append(f"  - 建议：**{ab['recommendation']}**")
    if gap_or_review_abs:
        for ab in gap_or_review_abs:
            ag_l = failure_store.AGENT_LABELS.get(ab.get("agent", ""), ab.get("agent", ""))
            detail = ab.get("gap") or ab.get("with_evidence") or ab.get("recommendation") or "对照存在不确定性"
            lines.append(f"- **【规则关联缺口/待复核】{ab.get('label', ab.get('eval_case', ''))}**（{ag_l}）：{detail}")
    if not restricting_abs and not gap_or_review_abs:
        friction_cases = [c for c in cases if "open" in set((c.get("agent_status") or {}).values()) and c.get("linked_rule")]
        if friction_cases:
            for fc in friction_cases:
                lines.append(
                    f"- **与《{fc['title']}》关联的条款**（题号 `{fc.get('eval_case') or fc['id']}`）："
                    f"用户期望「{fc.get('real_goal', '')[:70]}」，未达标处「{fc.get('failed_check_and_evidence', '')[:80]}」；"
                    f"最小修正建议优先保持简洁或对齐审核标准，下次通过 `{fc.get('eval_case') or fc['id']}` 隔离复测查证。"
                )
        else:
            lines.append("- 现有证据不足以判断哪些规则限制了表现。")
    lines.append("")

    # Q5: 哪些失败值得沉淀为规则、技能、测试或其他机制？
    lines.append("## 五、哪些失败值得沉淀为规则、技能、测试或其他机制？")
    recurring_failures = [
        c for c in cases
        if int(c.get("occurrences", 1)) >= 2 and c.get("trigger_type") != "regression_baseline"
    ]
    if recurring_failures:
        for rf in recurring_failures:
            has_eval = bool(rf.get("eval_case"))
            min_fix = "保持现有评测用例跟踪，不再叠加常驻文字叮嘱" if has_eval else "补一条最小客观检查用例入库，确定性边界再下沉为钩子"
            verify_how = rf.get("next_test_plan") or f"在隔离沙盒复测 `{rf.get('eval_case') or rf['id']}` 核对原始证据"
            lines.append(
                f"- **{rf['title']}**（累计 {rf['occurrences']} 次）："
                f"用户想要「{rf.get('real_goal', '')[:70]}」；未达标处「{rf.get('failed_check_and_evidence', '')[:80]}」；"
                f"最小修正：{min_fix}；下次查证：{verify_how}"
            )
    else:
        lines.append("- 当前暂无新增跨项目重复 >= 2 次且尚未入库评测的失败项。")
    lines.append("")

    # Q6: 哪些问题根本不值得增加长期维护成本？
    lines.append("## 六、哪些问题根本不值得增加长期维护成本？")
    one_off_cases = [
        c for c in cases
        if (int(c.get("occurrences", 1)) == 1 and c.get("trigger_type") != "regression_baseline")
        or c.get("root_cause") in ("prompt_insufficient", "context_missing", "unknown")
    ]
    env_issues = env_store.get("issues") or []
    lines.append("- **偶发网络抖动、503 超时、临时额度耗尽与用户中断**：已在采集入口自动丢弃，绝不写进规则或失败清单。")
    if one_off_cases:
        names = "、".join(f"《{c['title']}》" for c in one_off_cases[:4])
        lines.append(f"- **单次发生或因当次提示/上下文不足导致的问题**（如 {names}）：不值得写进三家全局常驻规则占注意力预算，留作观察即可。")
    if env_issues:
        env_names = "、".join(f"《{i['title']}》" for i in env_issues[:4])
        lines.append(f"- **纯环境或评测隔离条件问题**（如 {env_names}）：已单独归档在环境台账，只需修脚本或放宽超时参数，绝不往提示词里加补丁。")
    lines.append("")

    report_md = "\n".join(lines).rstrip() + "\n"
    if persist:
        reports_dir = state_dir / "reports"
        with failure_store.state_lock(state_dir):
            if is_sim:
                failure_store.atomic_write_text(reports_dir / "latest-simulation.md", report_md, state_dir=state_dir)
            else:
                if cycle_id:
                    failure_store.atomic_write_text(reports_dir / f"{cycle_id}.md", report_md, state_dir)
                    failure_store.atomic_write_text(reports_dir / "latest.md", report_md, state_dir)
                else:
                    failure_store.atomic_write_text(reports_dir / "manual.md", report_md, state_dir)
    return report_md


def _load_cycle_state(state_dir: Path) -> dict[str, Any]:
    meta_file = state_dir / "cycle_state.json"
    return failure_store.read_state(meta_file, "last_summary", dict, {})


def _is_monthly_supplement_due(state_dir: Path) -> bool:
    data = _load_cycle_state(state_dir)
    last_str = str(data.get("last_monthly_supplement_at") or "")
    if not last_str:
        return False
    try:
        last_dt = dt.datetime.fromisoformat(last_str)
        if last_dt.tzinfo is None:
            last_dt = last_dt.replace(tzinfo=dt.timezone.utc)
        return (dt.datetime.now(dt.timezone.utc) - last_dt).days >= retest_runner.MONTHLY_REFRESH_DAYS
    except ValueError:
        return False


def _record_cycle_run(
    state_dir: Path,
    summary: dict[str, Any],
    updated_monthly: bool = False,
    retest_queue: dict[str, Any] | None = None,
    status: str = "idle",
    last_error: str | None = None,
    report_cycle_id: str | None = None,
) -> None:
    meta_file = state_dir / "cycle_state.json"
    prev = _load_cycle_state(state_dir)
    now = failure_store.now_iso()
    if updated_monthly or "last_monthly_supplement_at" not in prev:
        prev["last_monthly_supplement_at"] = now
    prev["last_cycle_at"] = now
    prev["last_status"] = status
    prev["last_error"] = last_error
    prev["last_summary"] = summary
    if retest_queue is not None:
        prev["retest_queue"] = retest_queue
    if report_cycle_id:
        prev["last_report_cycle_id"] = report_cycle_id
        prev["last_report_at"] = now
    with failure_store.state_lock(state_dir):
        failure_store.atomic_write_json(meta_file, prev, state_dir=state_dir)


def _save_verified_agent_baselines(
    current_env: dict[str, dict[str, Any]],
    state_dir: Path,
    verified_agents: list[str],
) -> None:
    """Update model_state.json ONLY for agents whose planned verifications finished without execution errors."""
    if not verified_agents:
        return
    mpath = state_dir / "model_state.json"
    existing_agents = failure_store.read_state(mpath, "agents", dict, {"agents": {}})["agents"]
    for ag in verified_agents:
        if ag in current_env:
            existing_agents[ag] = current_env[ag]
    with failure_store.state_lock(state_dir):
        failure_store.atomic_write_json(
            mpath,
            {"updated_at": failure_store.now_iso(), "agents": existing_agents},
            state_dir=state_dir,
        )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Multi-agent failure tracker, retester, and rule evolution engine.")
    profile.add_workspace_arguments(parser)
    parser.add_argument("--no-sync-md", action="store_true", help="Do not touch IMPOSSIBLE.md during this call")

    sub = parser.add_subparsers(dest="cmd", required=True)

    sub.add_parser("bootstrap", help="Initialize five example cases and a model baseline")

    p_rec = sub.add_parser("record", help="Record a failure from Claude Code, Codex, or Antigravity")
    p_rec.add_argument("--stdin-json", action="store_true", help="Read JSON payload from stdin")
    p_rec.add_argument("--agent", choices=failure_store.VALID_AGENTS, help="claude | codex | antigravity")
    p_rec.add_argument("--client-version", default="", help="Client version string")
    p_rec.add_argument("--model", default="", help="Model slug/name")
    p_rec.add_argument("--settings", default="default", help="Effort / sandbox / mode settings")
    p_rec.add_argument("--title", default="", help="Short failure title")
    p_rec.add_argument("--goal", default="", help="Task and real user goal")
    p_rec.add_argument("--prompt", default="", help="Original or sanitized equivalent prompt")
    p_rec.add_argument("--context", default="", help="Necessary context")
    p_rec.add_argument("--attempt", default="", help="What was attempted and actual output")
    p_rec.add_argument("--check", default="", help="Specific failed check and evidence")
    p_rec.add_argument("--trigger", default="unmet_acceptance", choices=failure_store.VALID_TRIGGER_TYPES)
    p_rec.add_argument("--cause", default="unknown", choices=failure_store.VALID_ROOT_CAUSES)
    p_rec.add_argument("--eval-case", default="", help="Optional linked eval slug")
    p_rec.add_argument("--linked-rule", default="", help="Optional linked rule snippet")
    p_rec.add_argument("--safe-to-replay", action="store_true", help="Safe to replay automatically with a trusted local adapter")

    p_harv = sub.add_parser("harvest", help="Incrementally harvest failures from native transcripts and memories")
    p_harv.add_argument("--scan-file", type=Path, action="append", default=[], help="Explicit transcript/memory file to scan")

    p_ret = sub.add_parser("retest", help="Run isolated retests across specified agents and cases")
    p_ret.add_argument("--agent", action="append", default=[], choices=failure_store.VALID_AGENTS)
    p_ret.add_argument("--case", action="append", default=[], help="Specific case ID(s) to retest")
    p_ret.add_argument("--max-calls", type=int, default=retest_runner.DEFAULT_MAX_CALLS_PER_RUN)
    p_ret.add_argument("--confirm-repeats", type=int, default=retest_runner.STABILITY_REQUIRED_PASSES)
    p_ret.add_argument("--force", action="store_true", help="Rerun even if identical fingerprint already tested")
    p_ret.add_argument("--dry-run", action="store_true", help="Only print selected retest plan")

    p_abl = sub.add_parser("ablate", help="Run isolated With-Rule vs Without-Rule comparison")
    p_abl.add_argument("--rule", action="append", default=[], help="Rule ID or eval_case slug")
    p_abl.add_argument("--agent", action="append", default=[], choices=failure_store.VALID_AGENTS)
    p_abl.add_argument("--max-pairs", type=int, default=2)
    p_abl.add_argument("--force", action="store_true", help="Rerun even if identical rule pair already tested")

    sub.add_parser("report", help="Generate and print the 6-question evolution report")

    p_cyc = sub.add_parser("cycle", help="Run unattended evolution tick (harvest + detect + conditional retest)")
    p_cyc.add_argument("--simulate-model", action="append", default=[], help="Simulate model change, e.g. codex=example-v2")
    p_cyc.add_argument("--max-calls", type=int, default=retest_runner.DEFAULT_MAX_CALLS_PER_RUN)
    p_cyc.add_argument("--confirm-repeats", type=int, default=retest_runner.STABILITY_REQUIRED_PASSES)
    p_cyc.add_argument("--dry-run", action="store_true", help="Verify trigger and selection without calling LLM APIs")
    p_cyc.add_argument("--force-monthly", action="store_true", help="Force monthly supplement check")

    sub.add_parser("status", help="Show current tracker status")
    p_base = sub.add_parser("baseline", help="Run read-only baseline diagnostic")
    p_base.add_argument("--json", action="store_true", help="Output JSON baseline summary")
    p_base.add_argument("--check", action="store_true", help="Fail with exit code 1 on association gaps, grader nondeterminism, or over-budget rules (0 model calls)")

    p_hc = sub.add_parser("hillclimb", help="Run isolated blind-eval hillclimbing and Pareto check")
    p_hc.add_argument("--agent", choices=failure_store.VALID_AGENTS, default=None)
    p_hc.add_argument("--plan", type=Path, default=None, help="Optional JSON hillclimb plan (auto-built when omitted)")
    p_hc.add_argument("--try-effort", action="append", default=[], help="Candidate effort tier(s) for zero-config plan")
    p_hc.add_argument("--try-model", action="append", default=[], help="Candidate model(s) for zero-config plan")
    p_hc.add_argument("--goal", choices=("auto", "quality", "cost"), default="auto")
    p_hc.add_argument("--repeats", type=int, default=2)
    p_hc.add_argument("--dry-run", action="store_true", help="Preview split, candidates, and max calls without calling models")

    p_imp = sub.add_parser("impact", help="Analyze diff impact on mapped rules without calling models")
    p_imp.add_argument("--diff-range", default=None, help="Optional git diff range (e.g. HEAD~1..HEAD)")
    p_imp.add_argument("--no-canary", action="store_true", help="Do not add an untouched cross-rule canary case")
    p_imp.add_argument("--json", action="store_true", help="Output JSON impact summary")

    p_ga = sub.add_parser("group-ablate", help="Strip temporary crutches in memory while preserving permanent boundaries")
    p_ga.add_argument("--agent", choices=failure_store.VALID_AGENTS, default=None)
    p_ga.add_argument("--repeats", type=int, default=1)
    p_ga.add_argument("--max-calls", type=int, default=6)
    p_ga.add_argument("--dry-run", action="store_true", help="Preview stripped crutches and planned calls without calling models")
    p_ga.add_argument("--json", action="store_true", help="Output JSON group ablation report")

    p_auto = sub.add_parser("auto-check", help="Run diff-aware full-auto verification (never modifies rules)")
    p_auto.add_argument("--diff-range", default=None, help="Optional git diff range (e.g. HEAD~1..HEAD)")
    p_auto.add_argument("--branch", default=None, help="Override detected git branch name")
    p_auto.add_argument("--all-branches", action="store_true", help="Run on any branch (bypass main/master branch guard)")
    p_auto.add_argument("--max-calls", type=int, default=auto_pilot.DEFAULT_AUTO_MAX_CALLS)
    p_auto.add_argument("--no-canary", action="store_true", help="Do not add an untouched cross-rule canary case")
    p_auto.add_argument("--no-group-ablation", action="store_true", help="Skip packed group ablation on model change")
    p_auto.add_argument("--background", action="store_true", help="Spawn detached background auto-check with lock coalescing")
    p_auto.add_argument("--dry-run", action="store_true", help="Preview plan without calling models or updating health")
    p_auto.add_argument("--force", action="store_true", help="Rerun even if identical fingerprint was already verified")
    p_auto.add_argument("--quiet-on-pass", action="store_true", help="Print nothing on passing or non-alarming skip statuses")
    p_auto.add_argument("--json", action="store_true", help="Output JSON auto-check report")

    p_logs = sub.add_parser("logs", help="View scrubbed system automation logs")
    p_logs.add_argument("--limit", type=int, default=50)
    p_logs.add_argument("--component", default=None)
    p_logs.add_argument("--status", choices=system_log.VALID_STATUSES, default=None)
    p_logs.add_argument("--event", default=None)
    p_logs.add_argument("--since-hours", type=float, default=None)
    p_logs.add_argument("--json", action="store_true", help="Output JSON log entries")

    p_health = sub.add_parser("health", help="Show automation health overview and anti-silent-failure status")
    p_health.add_argument("--stale-days", type=int, default=14)
    p_health.add_argument("--json", action="store_true", help="Output JSON health summary")

    sub.add_parser("pause", help="Pause unattended cycle")
    sub.add_parser("resume", help="Resume unattended cycle")

    args = parser.parse_args(argv)
    home, state_dir, imp_md = profile.resolve_workspace(args, parser)
    cmd_started = time.monotonic()

    enabled = failure_store.enabled_agents(home)
    if args.cmd in ("retest", "ablate") and set(args.agent) - set(enabled):
        parser.error("目标端已停用")
    if args.cmd in ("hillclimb", "group-ablate") and args.agent and args.agent not in enabled:
        parser.error("目标端已停用")
    if args.cmd == "record" and not args.stdin_json and not args.agent:
        parser.error("记录需明确指定来源端")

    def require_adapter():
        if not retest_runner.configured_adapter():
            parser.error("未配置可执行的 UNHOBBLE_ADAPTER。没有调用模型。可先运行 demo 或用 --dry-run 预览复测。")

    pause_flag = state_dir / "PAUSED"

    if args.cmd == "pause":
        with failure_store.state_lock(state_dir):
            failure_store.atomic_write_text(pause_flag, f"Paused at {failure_store.now_iso()}\n", state_dir)
        print(json.dumps({"paused": True, "pause_file": str(pause_flag)}, ensure_ascii=False))
        return 0

    if args.cmd == "resume":
        if pause_flag.exists():
            pause_flag.unlink()
        print(json.dumps({"paused": False}, ensure_ascii=False))
        return 0

    if args.cmd == "bootstrap":
        store = failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md, home=home)
        harv = failure_store.harvest_native_signals(home, state_dir, impossible_md=imp_md, prime_only_if_uninitialized=True)
        env_now = retest_runner.collect_agent_environment(home)
        det = retest_runner.detect_model_changes(env_now, state_dir, persist_baseline_if_missing=True)
        _record_cycle_run(state_dir, {"event": "bootstrap"}, updated_monthly=True)
        _emit_system_log(
            state_dir,
            component="bootstrap",
            event="bootstrap_completed",
            status="ok_green",
            started=cmd_started,
            reason="initialized_workspace",
            details={
                "seeded_cases": len(store.get("cases") or []),
                "baseline_initialized": det["initialized_baseline"],
            },
            update_health=False,
        )
        print(json.dumps({
            "seeded_cases": len(store.get("cases") or []),
            "harvest_primed": harv["primed"],
            "baseline_initialized": det["initialized_baseline"],
            "state_dir": str(state_dir),
            "impossible_md": str(imp_md) if imp_md else None,
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "record":
        if args.stdin_json:
            payload = json.loads(sys.stdin.read())
        else:
            env_map: dict[str, Any] = {}
            if not args.model or not args.client_version:
                env_map = retest_runner.collect_agent_environment(home).get(args.agent.lower(), {})
            payload = {
                "agent": args.agent,
                "client_version": args.client_version or env_map.get("client_version") or "unknown",
                "model": args.model or env_map.get("effective_model") or "unknown",
                "settings": args.settings,
                "title": args.title,
                "real_goal": args.goal or args.title,
                "prompt": args.prompt,
                "necessary_context": args.context,
                "attempt_and_result": args.attempt,
                "failed_check_and_evidence": args.check,
                "trigger_type": args.trigger,
                "root_cause": args.cause,
                "eval_case": args.eval_case,
                "linked_rule": args.linked_rule,
                "safe_to_replay": args.safe_to_replay,
            }
        res = failure_store.record_failure(payload, state_dir=state_dir, impossible_md=imp_md, sync_markdown=not args.no_sync_md, home=home)
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "harvest":
        failure_store.bootstrap_default_cases(state_dir, impossible_md=None)
        res = failure_store.harvest_native_signals(
            home,
            state_dir,
            impossible_md=imp_md,
            prime_only_if_uninitialized=not bool(args.scan_file),
            extra_scan_dirs=args.scan_file,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "retest":
        if not args.dry_run:
            failure_store.bootstrap_default_cases(state_dir, impossible_md=None)
        store = failure_store.load_failures(state_dir)
        if args.dry_run and not (state_dir / "failures.json").exists():
            profile.seed(store, None, None)
        env_now = retest_runner.collect_agent_environment(home)
        targets = args.agent or list(enabled)
        plan = retest_runner.select_cases_for_retest(
            store,
            env_now,
            targets,
            home=home,
            explicit_case_ids=args.case or None,
            force_rerun=args.force,
            confirm_repeats=args.confirm_repeats,
        )
        if not args.dry_run and any(not item["regrade_only"] for item in plan):
            require_adapter()
        out = retest_runner.execute_retest_plan(
            home=home,
            state_dir=state_dir,
            impossible_md=imp_md,
            plan=plan,
            env_info=env_now,
            max_calls=args.max_calls,
            confirm_repeats=args.confirm_repeats,
            dry_run=args.dry_run,
        )
        if not args.dry_run and not out.get("error_count") and not out.get("remaining_count") and out.get("verified_count"):
            generate_six_question_report(home, state_dir, retest_summary=out, persist=True)
        if not args.dry_run:
            retest_status = (
                "error" if out.get("error_count", 0) > 0 else (
                    "regression_detected"
                    if any(r.get("status_after") == "regressed" for r in (out.get("results") or []))
                    else ("ok_green" if out.get("verified_count", 0) > 0 else "skipped_no_impact")
                )
            )
            _emit_system_log(
                state_dir,
                component="retest",
                event="retest_finished",
                status=retest_status,
                started=cmd_started,
                calls_used=int(out.get("calls_used", 0)),
                reason=f"verified={out.get('verified_count', 0)},errors={out.get('error_count', 0)}",
                error="retest_execution_error" if retest_status == "error" else None,
                details={
                    "verified_count": out.get("verified_count", 0),
                    "error_count": out.get("error_count", 0),
                    "remaining_count": out.get("remaining_count", 0),
                },
                update_health=True,
            )
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 1 if (not args.dry_run and out.get("error_count", 0) > 0) else 0

    if args.cmd == "ablate":
        require_adapter()
        failure_store.bootstrap_default_cases(state_dir, impossible_md=None)
        findings = retest_runner.run_rule_ablation(
            home=home,
            rule_ids=args.rule or None,
            agents=args.agent or None,
            max_pairs=args.max_pairs,
            state_dir=state_dir,
            force_rerun=args.force,
        )
        generate_six_question_report(home, state_dir, ablation_findings=findings, persist=True)
        print(json.dumps(findings, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "report":
        failure_store.bootstrap_default_cases(state_dir, impossible_md=None, home=home)
        env_now = retest_runner.collect_agent_environment(home)
        det = retest_runner.detect_model_changes(env_now, state_dir, persist_baseline_if_missing=False)
        md = generate_six_question_report(home, state_dir, change_info=det, persist=True)
        print(md)
        return 0

    if args.cmd == "cycle":
        if pause_flag.exists():
            _emit_system_log(
                state_dir,
                component="cycle",
                event="cycle_paused",
                status="skipped_paused",
                started=cmd_started,
                reason="PAUSED marker exists",
                update_health=True,
            )
            print(json.dumps({
                "ok": True,
                "skipped": True,
                "triggered": False,
                "report_ready": False,
                "reason": "PAUSED marker exists",
                "pause_file": str(pause_flag),
            }, ensure_ascii=False))
            return 0

        if not args.dry_run:
            failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md, home=home)
        if not 1 <= args.max_calls <= retest_runner.DEFAULT_MAX_CALLS_PER_RUN:
            raise ValueError("本轮调用预算必须在 1 至 4 之间")
        sim_map = _parse_sim_overrides(args.simulate_model)
        is_sim = bool(sim_map)

        harv = {"primed": False, "recorded": 0, "environment": 0, "dropped": 0}
        if not is_sim and not args.dry_run:
            try:
                harv = failure_store.harvest_native_signals(home, state_dir, impossible_md=imp_md)
            except (ValueError, OSError, TypeError):
                harv = {"warning": "采集不可用，已保留原进度"}

        env_now = retest_runner.collect_agent_environment(home)
        det = retest_runner.detect_model_changes(
            env_now,
            state_dir,
            simulate_overrides=sim_map or None,
            persist_baseline_if_missing=not is_sim and not args.dry_run,
        )

        available = [a for a in enabled if a in env_now and env_now[a].get("available", True)]
        unavailable = [a for a in enabled if a not in available]
        cycle_meta = _load_cycle_state(state_dir)
        queue_meta = (cycle_meta.get("retest_queue") or {}) if not is_sim else {}
        prev_pending_agents = [
            a for a in (queue_meta.get("pending_agents") or []) if a in available
        ]
        prev_monthly_active = bool(queue_meta.get("monthly_active", False))
        cursor_after = queue_meta.get("cursor_after")
        error_counts: dict[str, int] = {str(k): int(v) for k, v in (queue_meta.get("error_counts") or {}).items()}
        blocked_errors: dict[str, dict[str, Any]] = dict(queue_meta.get("blocked_errors") or {})

        monthly_due = args.force_monthly or (not is_sim and (prev_monthly_active or _is_monthly_supplement_due(state_dir)))
        target_agents: list[str] = []
        for ag in list(det["trigger_agents"]) + prev_pending_agents + (available if monthly_due else []):
            if ag in available and ag not in target_agents:
                target_agents.append(ag)

        # Also check if any already-tested agent has offline-regradable items due to criteria change
        store = failure_store.load_failures(state_dir)
        if args.dry_run and not (state_dir / "failures.json").exists():
            profile.seed(store, None, None)
        regrade_only = not target_agents and not is_sim
        if regrade_only:
            regrade_probe = retest_runner.select_cases_for_retest(
                store,
                det["effective_env"],
                target_agents=available,
                home=home,
                monthly_supplement=False,
                confirm_repeats=args.confirm_repeats,
                blocked_keys=set(blocked_errors.keys()),
            )
            regrade_only_plan = [p for p in regrade_probe if p.get("regrade_only")]
            if regrade_only_plan:
                for p in regrade_only_plan:
                    if p["agent"] not in target_agents:
                        target_agents.append(p["agent"])
                plan = regrade_only_plan
            else:
                plan = []
        else:
            plan = (
                retest_runner.select_cases_for_retest(
                    store,
                    det["effective_env"],
                    target_agents=target_agents,
                    home=home,
                    monthly_supplement=monthly_due,
                    confirm_repeats=args.confirm_repeats,
                    cursor_after=None if is_sim else cursor_after,
                )
                if target_agents
                else []
            )

        # 旧模型或旧题面上的失败不能阻塞新条件。仅当前任务的异常参与判断。
        def item_key(item):
            return f"{item['case_id']}|{item['agent']}|{item['run_fingerprint']}"

        active_blocked = {item_key(p) for p in plan if item_key(p) in blocked_errors and not p["regrade_only"]}
        plan = [p for p in plan if item_key(p) not in active_blocked]
        comparisons = queue_meta.get("comparisons") or {}
        if not isinstance(comparisons, dict):
            comparisons = {}
        # Drop inactive work from scheduling only. Completed observations stay in the ledger.
        jobs = {k: j for k, j in comparisons.get("jobs", {}).items() if j["agent"] in available}
        comparisons = dict(comparisons, jobs=jobs, changes={a: v for a, v in
                           comparisons.get("changes", {}).items() if a in available})
        comparisons["remaining"] = sum("classification" not in j for j in jobs.values())
        resume_comparisons = bool(comparisons["remaining"])
        if (not target_agents or not plan) and not resume_comparisons:
            if target_agents and not plan and not active_blocked and not is_sim and not args.dry_run:
                _save_verified_agent_baselines(env_now, state_dir, target_agents)

            idle_reason = "remaining_items_blocked_after_max_retries" if active_blocked else "no_pending_work"
            summary = {
                "ok": True,
                "triggered": False,
                "partial": False,
                "report_ready": False,
                "reason": idle_reason,
                "blocked_count": len(active_blocked),
                "unavailable": unavailable,
                "is_simulation": is_sim,
                "monthly_due": False,
                "harvest": harv,
                "calls_used": 0,
                "detection": det["per_agent"],
            }
            if not is_sim and not args.dry_run:
                cleaned_queue = {
                    "pending_agents": [],
                    "monthly_active": False,
                    "cursor_after": None,
                    "error_counts": error_counts,
                    "blocked_errors": blocked_errors,
                }
                _record_cycle_run(
                    state_dir,
                    summary,
                    updated_monthly=bool(monthly_due and not active_blocked),
                    retest_queue=cleaned_queue,
                    status="blocked" if active_blocked else "idle",
                )
                _emit_system_log(
                    state_dir,
                    component="cycle",
                    event="cycle_idle",
                    status="action_needed" if active_blocked else "skipped_no_impact",
                    started=cmd_started,
                    reason=idle_reason,
                    details={"blocked_count": len(active_blocked)},
                    update_health=True,
                )
            print(json.dumps(summary, ensure_ascii=False, indent=2))
            return 0

        if not args.dry_run and (resume_comparisons or any(not item["regrade_only"] for item in plan)):
            require_adapter()
        real_exec_models = {
            ag: (env_now[ag]["effective_model"] if ag == "antigravity" else (
                env_now[ag]["configured_model"] if env_now[ag]["configured_model"] != "(default)" else ""
            ))
            for ag in available
        }
        retest_out = retest_runner.execute_retest_plan(
            home=home,
            state_dir=state_dir,
            impossible_md=None if is_sim else imp_md,
            plan=plan,
            env_info=det["effective_env"],
            max_calls=args.max_calls,
            confirm_repeats=args.confirm_repeats,
            is_simulation=is_sim,
            dry_run=args.dry_run,
            # Both arms must use the detected model, which can differ from a configured alias.
            model_Execution_overrides=real_exec_models if is_sim else {
                ag: env_now[ag]["effective_model"] for ag in det["trigger_agents"]
            },
        )

        if args.dry_run:
            print(json.dumps({
                "ok": True,
                "triggered": True,
                "partial": False,
                "report_ready": False,
                "is_simulation": is_sim,
                "monthly_due": monthly_due,
                "target_agents": target_agents,
                "harvest": harv,
                "detection": det["per_agent"],
                "retest": retest_out,
                "pending_comparisons": comparisons.get("remaining", 0),
            }, ensure_ascii=False, indent=2))
            return 0

        if is_sim:
            sim_ok = not retest_out.get("error_count")
            if sim_ok:
                generate_six_question_report(
                    home,
                    state_dir,
                    change_info=det,
                    retest_summary=retest_out,
                    persist=True,
                )
            print(json.dumps({
                "ok": sim_ok,
                "triggered": True,
                "partial": retest_out.get("remaining_count", 0) > 0,
                "report_ready": False,
                "is_simulation": True,
                "monthly_due": monthly_due,
                "target_agents": target_agents,
                "harvest": harv,
                "detection": det["per_agent"],
                "retest": retest_out,
            }, ensure_ascii=False, indent=2))
            return 0 if sim_ok else 1

        # Update error retry counters & blocked items (anti-infinite-retry + inspectable failure logs)
        error_messages: list[str] = []
        for r_item in retest_out.get("results") or []:
            ekey = f"{r_item['case_id']}|{r_item['agent']}|{r_item.get('run_fingerprint', '')}"
            if r_item.get("skipped_on_error"):
                if r_item.get("usage_limited"):
                    # Temporary capacity loss is not a permanent fingerprint failure.
                    continue
                cnt = error_counts.get(ekey, 0) + 1
                error_counts[ekey] = cnt
                err_ev = str(r_item.get("evidence") or "复测执行异常")
                error_messages.append(f"{r_item['case_id']}({r_item['agent']}): {err_ev}")
                if cnt >= retest_runner.MAX_ERROR_ATTEMPTS:
                    blocked_errors[ekey] = {
                        "case_id": r_item["case_id"],
                        "agent": r_item["agent"],
                        "attempts": cnt,
                        "last_error": err_ev,
                        "at": failure_store.now_iso(),
                    }
                    failure_store.record_failure(
                        {
                            "agent": r_item["agent"],
                            "model": det["effective_env"][r_item["agent"]]["effective_model"],
                            "title": f"隔离复测连续异常：{r_item['case_id']}（{r_item['agent']}）",
                            "real_goal": f"在独立工作区完成 {r_item['case_id']} 模型变更复测",
                            "prompt": f"[自动复测门控异常记录] case={r_item['case_id']}",
                            "attempt_and_result": f"连续 {cnt} 轮复测调用异常，已暂停同条件自动重试防死循环",
                            "failed_check_and_evidence": err_ev,
                            "trigger_type": "unmet_acceptance",
                            "root_cause": "environment_limit",
                        },
                        state_dir=state_dir,
                        impossible_md=imp_md,
                        sync_markdown=not args.no_sync_md,
                        home=home,
                    )
            else:
                error_counts.pop(ekey, None)
                blocked_errors.pop(ekey, None)

        new_cursor = retest_out.get("last_attempted") or cursor_after
        fresh_store = failure_store.load_failures(state_dir)
        remaining_plan = retest_runner.select_cases_for_retest(
            fresh_store,
            det["effective_env"],
            target_agents=target_agents,
            home=home,
            monthly_supplement=monthly_due,
            confirm_repeats=args.confirm_repeats,
            blocked_keys=set(blocked_errors.keys()),
            cursor_after=new_cursor,
        )

        if regrade_only:
            remaining_plan = [p for p in remaining_plan if p["regrade_only"]]
        remaining_agents = sorted({p["agent"] for p in remaining_plan}, key=target_agents.index)
        errored_agents = {
            r["agent"] for r in (retest_out.get("results") or []) if r.get("skipped_on_error")
        } | {
            blocked_errors[key]["agent"] for key in active_blocked
        }
        completed_clean_agents = [
            ag for ag in target_agents
            if ag not in remaining_agents and ag not in errored_agents
        ]
        _save_verified_agent_baselines(env_now, state_dir, completed_clean_agents)

        next_queue = {
            "pending_agents": remaining_agents,
            "monthly_active": bool(monthly_due and len(remaining_plan) > 0),
            "cursor_after": new_cursor if remaining_plan else None,
            "error_counts": error_counts,
            "blocked_errors": blocked_errors,
        }

        had_errors = bool(active_blocked or retest_out.get("error_count"))
        if active_blocked:
            error_messages.append(f"仍有 {len(active_blocked)} 项因执行异常暂停")
        # Optional comparisons consume only spare calls. Their errors never change
        # the regression result, its checkpoint, or its per-agent model baseline.
        comparison_budget = max(0, args.max_calls - retest_out["calls_used"])
        try:
            import auto_ablation
            comparisons = auto_ablation.advance(
                home, fresh_store, det, retest_out["results"], comparisons, comparison_budget)
        except Exception as exc:
            # Even a broken optional module must leave the primary report available.
            comparisons = {"jobs": {}, "remaining": 0, "calls_used": 0,
                           "warning": "对照环节异常，本次只汇报复测。请核查 " + type(exc).__name__}
        pending = comparisons["remaining"]
        # Publish completed work without promoting the incomplete batch to latest.md.
        if completed_clean_agents and (pending or remaining_plan or had_errors):
            progress = {
                "at": failure_store.now_iso(), "completed": completed_clean_agents,
                "pending": remaining_agents, "unavailable": unavailable,
                "errors": sorted(errored_agents), "pending_comparisons": pending,
                "results": [
                    {"case": case["id"], "agent": ag, "status": status}
                    for case in failure_store.scoped_cases(fresh_store["cases"], completed_clean_agents)
                    for ag, status in case["agent_status"].items() if status != "untested"
                ],
            }
            try:
                with failure_store.state_lock(state_dir):
                    failure_store.atomic_write_json(state_dir / "reports/progress.json", progress, state_dir)
            except OSError:
                comparisons["warning"] = "阶段摘要不可写，请按端查原始记录。"
        if pending or remaining_plan:
            next_queue["comparisons"] = comparisons
        is_partial = bool(remaining_plan or pending)
        ablation = {key: value for key, value in comparisons.items() if key not in ("jobs", "changes")}
        ablation["items"] = len(comparisons["jobs"])
        total_retests = queue_meta.get("regression_calls", 0) + retest_out["calls_used"]
        if is_partial:
            next_queue["regression_calls"] = total_retests
        retest_out["regression_calls"] = total_retests
        retest_out["comparison"] = ablation

        cycle_id = None
        report_file = state_dir / "reports" / "latest.md"
        if not had_errors and not is_partial:
            cycle_id = f"cyc-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%d%H%M%S%f')}-{os.getpid()}"
            # Keep the original change visible on a comparison-only continuation.
            per_agent = {**det["per_agent"], **comparisons.get("changes", {})}
            generate_six_question_report(
                home, state_dir, change_info={**det, "per_agent": per_agent}, retest_summary=retest_out,
                ablation_findings=list(comparisons["jobs"].values()), persist=True, cycle_id=cycle_id)
            marker = f"- 轮次标识：`{cycle_id}`"
            if not report_file.is_file() or marker not in report_file.read_text(encoding="utf-8").splitlines():
                had_errors = True
                error_messages.append("报告缺失或与本轮不符")
        ready = not had_errors and not is_partial
        summary = {
            "triggered": True, "ok": not had_errors, "partial": is_partial,
            "completed_agents": completed_clean_agents, "unavailable": unavailable,
            "remaining_count": len(remaining_plan) + pending,
            "calls_used": retest_out["calls_used"] + comparisons["calls_used"],
            "comparison": ablation,
            "target_agents": list(dict.fromkeys(target_agents + list(comparisons.get("changes", {})))),
            "monthly_due": monthly_due,
            "error_count": retest_out.get("error_count", 0), "report_ready": ready,
        }
        error = (" | ".join(error_messages)[:400] or "复测执行异常") if had_errors else None
        _record_cycle_run(
            state_dir, summary, updated_monthly=bool(ready and monthly_due),
            retest_queue=next_queue, last_error=error, report_cycle_id=cycle_id if ready else None,
            status="failed" if had_errors else ("partial" if is_partial else "completed"),
        )
        cycle_log_status = (
            "error" if had_errors else (
                "action_needed" if is_partial else (
                    "regression_detected"
                    if any(r.get("status_after") == "regressed" for r in (retest_out.get("results") or []))
                    else "ok_green"
                )
            )
        )
        _emit_system_log(
            state_dir,
            component="cycle",
            event="cycle_finished",
            status=cycle_log_status,
            started=cmd_started,
            calls_used=int(summary["calls_used"]),
            reason=error or ("partial" if is_partial else "completed"),
            error=error,
            details={
                "partial": is_partial,
                "report_ready": ready,
                "remaining_count": summary["remaining_count"],
            },
            update_health=True,
        )
        print(json.dumps({
            **summary, "cycle_id": cycle_id, "report_path": str(report_file) if ready else None,
            "error": error, "is_simulation": False, "harvest": harv,
            "detection": det["per_agent"], "retest": retest_out,
        }, ensure_ascii=False, indent=2))
        return 1 if had_errors else 0

    if args.cmd == "baseline":
        import hillclimb_eval
        diag = hillclimb_eval.diagnose_baseline(home, state_dir=state_dir if state_dir.is_dir() else None)
        print(json.dumps(diag, ensure_ascii=False, indent=2) if args.json else hillclimb_eval.format_baseline_markdown(diag))
        failed = bool(
            args.check and (
                diag["coverage"]["association_gaps"]
                or not diag["grader_determinism"]["ok"]
                or diag["rule_budget"]["totals"]["over_budget_agents"]
            )
        )
        if state_dir.is_dir():
            _emit_system_log(
                state_dir,
                component="baseline",
                event="baseline_check" if args.check else "baseline_diagnose",
                status="regression_detected" if failed else "ok_green",
                started=cmd_started,
                reason="baseline_check_failed" if failed else "static_baseline_ok",
                details={
                    "check": bool(args.check),
                    "association_gaps": len(diag["coverage"]["association_gaps"]),
                    "grader_ok": bool(diag["grader_determinism"]["ok"]),
                    "over_budget_agents": list(diag["rule_budget"]["totals"]["over_budget_agents"]),
                },
                update_health=False,
            )
        return 1 if failed else 0

    if args.cmd == "hillclimb":
        import hillclimb_eval
        target_agent = args.agent or (enabled[0] if enabled else None)
        if not target_agent:
            parser.error("未找到启用端。")
        if args.plan is not None:
            plan = json.loads(args.plan.expanduser().resolve().read_text(encoding="utf-8"))
        else:
            plan = hillclimb_eval.build_default_plan(
                home,
                target_agent,
                state_dir=state_dir if state_dir.is_dir() else None,
                try_efforts=args.try_effort,
                try_models=args.try_model,
                repeats=args.repeats,
            )
        if args.dry_run:
            split = hillclimb_eval.validate_split(
                plan.get("train_cases") or [],
                plan.get("holdout_cases") or [],
                plan.get("contrast_cases") or [],
            )
            cands = plan.get("candidates") or []
            n_cases = len(split["train_cases"]) + len(split["holdout_cases"]) + len(split["contrast_cases"])
            eff_reps = int(args.repeats if args.plan is None else plan.get("repeats", args.repeats))
            print(json.dumps({
                "dry_run": True,
                "agent": target_agent,
                "goal": args.goal if args.goal != "auto" else plan.get("goal", "auto"),
                "repeats": eff_reps,
                "split": split,
                "removed_crutches": plan.get("removed_crutches", []),
                "candidates": [
                    {"name": c.get("name"), "model": c.get("model"), "effort": c.get("effort"),
                     "changed_surface": c.get("changed_surface")}
                    for c in cands
                ],
                "max_planned_calls": (1 + len(cands)) * n_cases * eff_reps,
                "calls_used": 0,
            }, ensure_ascii=False, indent=2))
            return 0
        require_adapter()
        result = hillclimb_eval.run_hillclimb(
            home=home,
            state_dir=state_dir,
            agent=target_agent,
            plan=plan,
            goal=args.goal,
            repeats=args.repeats,
            persist=True,
        )
        rounds = result.get("rounds") or []
        base_res = result.get("baseline") or {}
        base_plumbing_err = bool(base_res.get("plumbing_errors") or base_res.get("unverified_models"))
        all_plumbing_err = base_plumbing_err or (
            bool(rounds) and all(r.get("reason_code") == "plumbing_or_model_unverified" for r in rounds)
        )
        _emit_system_log(
            state_dir,
            component="hillclimb",
            event="hillclimb_finished",
            status="error" if all_plumbing_err else "ok_green",
            started=cmd_started,
            calls_used=int(result.get("calls_made", 0)),
            calls_saved=int(result.get("calls_saved", 0)),
            reason=f"goal={result.get('goal')},best={(result.get('best_candidate') or {}).get('name') or 'baseline'}",
            error="plumbing_or_model_unverified" if all_plumbing_err else None,
            details={"agent": target_agent, "goal": result.get("goal"), "calls_reused": result.get("calls_reused", 0)},
            update_health=True,
        )
        print(json.dumps({
            "ok": True,
            "agent": target_agent,
            "goal": result["goal"],
            "calls_made": result["calls_made"],
            "calls_reused": result["calls_reused"],
            "calls_saved": result["calls_saved"],
            "best_candidate": result["best_candidate"],
            "pareto": result["pareto"],
            "report_path": str(state_dir / "reports" / "latest-hillclimb.md"),
            "rules_mutated": False,
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "impact":
        try:
            impact = auto_pilot.analyze_diff_impact(
                home,
                diff_range=args.diff_range,
                state_dir=state_dir if state_dir.is_dir() else None,
                include_canary=not args.no_canary,
            )
        except ValueError as exc:
            parser.error(str(exc))
        print(json.dumps(impact, ensure_ascii=False, indent=2) if args.json else auto_pilot.format_impact_markdown(impact))
        return 0

    if args.cmd == "group-ablate":
        target_agent = args.agent or (enabled[0] if enabled else None)
        if not target_agent:
            parser.error("未找到启用端。")
        if not args.dry_run:
            require_adapter()
        res = auto_pilot.run_group_ablation(
            home=home,
            state_dir=state_dir,
            agent=target_agent,
            dry_run=args.dry_run,
            repeats=args.repeats,
            max_calls=args.max_calls,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2) if args.json else auto_pilot.format_group_ablation_markdown(res))
        return 1 if res.get("status") == "error" else 0

    if args.cmd == "auto-check":
        if args.background:
            runner_cmd = _resolve_background_runner_cmd(args, home, argv)
            extra_args = _collect_auto_check_bg_args(args)
            spawn_res = auto_pilot.spawn_background_auto_check(
                home, state_dir, runner_cmd=runner_cmd, extra_args=extra_args
            )
            ok_handoff = bool(spawn_res.get("spawned") or spawn_res.get("reason") == "already_running")
            if not (args.quiet_on_pass and ok_handoff):
                if args.json:
                    print(json.dumps(spawn_res, ensure_ascii=False, indent=2))
                elif spawn_res.get("spawned"):
                    print(f"已启动后台自动验证（PID {spawn_res['pid']}，日志 `{spawn_res['log_path']}`）。")
                elif spawn_res.get("reason") == "already_running":
                    print("已有后台自动验证运行中，本次已合并跳过。")
                else:
                    print(f"后台自动验证启动失败：{spawn_res.get('reason', 'unknown')}")
            return 0 if ok_handoff else 1

        try:
            result = auto_pilot.run_auto_check(
                home,
                state_dir,
                diff_range=args.diff_range,
                branch=args.branch,
                all_branches=args.all_branches,
                max_calls=args.max_calls,
                include_canary=not args.no_canary,
                include_group_ablation_on_model_change=not args.no_group_ablation,
                dry_run=args.dry_run,
                force=args.force,
                quiet_on_pass=args.quiet_on_pass,
            )
        except Exception as exc:
            if os.environ.get("UNHOBBLE_BG_CHILD") != "1":
                raise
            err_msg = f"background_crash:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
            _emit_system_log(
                state_dir,
                component="auto_check",
                event="background_crashed",
                status="error",
                started=cmd_started,
                reason=err_msg,
                error=err_msg,
                update_health=True,
            )
            print(err_msg)
            return 1
        if args.quiet_on_pass and result.get("status") in _QUIET_PASS_STATUSES:
            return int(result.get("exit_code", 0))
        print(json.dumps(result, ensure_ascii=False, indent=2) if args.json else auto_pilot.format_auto_check_markdown(result))
        return int(result.get("exit_code", 0))

    if args.cmd == "logs":
        entries = system_log.read_logs(
            state_dir,
            limit=args.limit,
            component=args.component,
            status=args.status,
            event=args.event,
            since_hours=args.since_hours,
        )
        print(json.dumps(entries, ensure_ascii=False, indent=2) if args.json else system_log.format_logs_markdown(entries))
        return 0

    if args.cmd == "health":
        summary = system_log.summarize_health(state_dir, stale_days=args.stale_days)
        print(json.dumps(summary, ensure_ascii=False, indent=2) if args.json else system_log.format_health_markdown(summary))
        return 0

    if args.cmd == "status":
        import rule_lifecycle
        store = failure_store.load_failures(state_dir)
        env_store = failure_store.load_env_issues(state_dir)
        mpath = state_dir / "model_state.json"
        mstate = json.loads(mpath.read_text(encoding="utf-8")) if mpath.exists() else {}
        cstate = _load_cycle_state(state_dir)
        rqueue = cstate.get("retest_queue") or {}
        budget_totals = rule_lifecycle.inspect_rule_budget(home, state_dir=state_dir)["totals"]
        print(json.dumps({
            "paused": pause_flag.exists(),
            "state_dir": str(state_dir),
            "impossible_md": str(imp_md) if imp_md else None,
            "total_cases": len(store.get("cases") or []),
            "environment_issues": len(env_store.get("issues") or []),
            "last_cycle_status": cstate.get("last_status"),
            "last_cycle_error": cstate.get("last_error"),
            "enabled_agents": enabled,
            "pending_agents": [a for a in rqueue.get("pending_agents", []) if a in enabled],
            "blocked_errors_count": len(rqueue.get("blocked_errors") or {}),
            "recorded_models": {
                ag: (mstate.get("agents") or {}).get(ag, {}).get("effective_model")
                for ag in enabled
            },
            "rule_budget": budget_totals,
        }, ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    sys.exit(main())
