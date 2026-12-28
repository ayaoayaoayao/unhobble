#!/usr/bin/env python3
"""Full-auto rule verification orchestrator, packed group ablation, and background runner.

Strict invariants:
- Never mutates any workspace rule file (CLAUDE.md, CODEX.md, GEMINI.md, AGENTS.md,
  session-titles.md); all ablation and grading run strictly in memory via isolated prompts.
- Never runs holdout cases during run_auto_check (uses diff_impact's 60/40 split).
- Always adds 1 untouched non-holdout cross-rule regression canary when impacted cases exist.
- Never disguises skipped_no_adapter or error as ok_green.
- Enforces hard max_calls caps, fail-fast on adapter/usage/model errors, and SHA-256 dedup.
- Depends strictly on Python 3.9+ stdlib + diff_impact, failure_store, hillclimb_eval,
  retest_runner, system_log.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import time
from typing import Any, Iterator

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

import diff_impact
import failure_store
import hillclimb_eval
import retest_runner
import system_log

DEFAULT_AUTO_MAX_CALLS = 4
DEFAULT_ALLOWED_BRANCHES = ("main", "master")
AUTO_STATE_FILENAME = diff_impact.AUTO_STATE_FILENAME
BG_LOCK_FILENAME = ".auto-bg.lock"
BG_RERUN_FILENAME = ".auto-bg.rerun"
BG_LOG_FILENAME = "auto-bg.log"
BG_ROTATED_LOG_FILENAME = "auto-bg.1.log"
MAX_BG_LOG_BYTES = system_log.MAX_LOG_BYTES

# Re-exported from diff_impact for 100% compatibility with CLI callers and tests.
analyze_diff_impact = diff_impact.analyze_diff_impact
format_impact_markdown = diff_impact.format_impact_markdown
_agent_train_holdout_split = diff_impact.agent_train_holdout_split
_collect_rule_snapshots = diff_impact.collect_rule_snapshots
_load_auto_state = diff_impact.load_auto_state

_BG_CHILD_ENV_VAR = "UNHOBBLE_BG_CHILD"
_BG_LOCK_FD_ENV_VAR = "UNHOBBLE_BG_LOCK_FD"
_GROUP_ABLATION_CAVEAT = "isolated_short_eval_only; confirm_in_real_session_or_holdout"


# ---------------------------------------------------------------------------
# Pure Helpers: Planning, Grading Validation, Attention & Verdict Classification
# ---------------------------------------------------------------------------


def _elapsed_ms(started: float) -> int:
    return max(0, int(round((time.monotonic() - started) * 1000)))


def _agent_label(agent: str) -> str:
    return failure_store.AGENT_LABELS.get(agent, agent)


def _cli_prefix(home: Path | None) -> str:
    if home is not None and (home / "host" / "run.py").is_file():
        return "python3 -B host/run.py"
    return "python3 -B skills/unhobble-audit/scripts/evolve_harness.py"


def _pending_group_ablation_agents(
    trigger_agents: list[str],
    env_now: dict[str, dict[str, Any]],
    auto_state: dict[str, Any],
    force: bool,
) -> list[str]:
    if force:
        return [ag for ag in trigger_agents if ag in env_now]
    done_map = auto_state.get("group_ablated_models")
    if not isinstance(done_map, dict):
        done_map = {}
    pending: list[str] = []
    for ag in trigger_agents:
        if ag not in env_now:
            continue
        norm_model = env_now[ag].get("normalized_model")
        if norm_model and done_map.get(ag) == norm_model:
            continue
        pending.append(ag)
    return pending


def _impossible_replay_advisories(
    state_dir: Path,
    trigger_agents: list[str],
    home: Path | None,
) -> list[str]:
    if not trigger_agents:
        return []
    try:
        store = failure_store.load_failures(state_dir)
    except Exception:
        return []
    unresolved_statuses = {"open", "flaky", "regressed", "provisional_pass", "untested", "needs_review"}
    pending_by_agent: dict[str, int] = {}
    for ag in trigger_agents:
        count = 0
        for case in store.get("cases") or []:
            if not case.get("safe_to_replay"):
                continue
            affected = case.get("agents_affected")
            if isinstance(affected, list) and affected and ag not in affected:
                continue
            st = (case.get("agent_status") or {}).get(ag, "untested")
            if st in unresolved_statuses:
                count += 1
        if count > 0:
            pending_by_agent[ag] = count
    if not pending_by_agent:
        return []
    detail = "；".join(f"{_agent_label(ag)} {n} 项" for ag, n in pending_by_agent.items())
    return [
        f"检测到模型变更且 IMPOSSIBLE.md 仍有可复测未决项（{detail}），"
        f"建议运行 `{_cli_prefix(home)} cycle --dry-run` 后复测（自动检查不会改动 model_state.json）。"
    ]


def _build_group_ablation_plan(agent: str, base_rules: str) -> dict[str, Any]:
    """Pure in-memory stripping of all temporary model crutches while preserving permanent boundaries."""
    permanent_specs = [
        spec
        for spec in retest_runner.RULE_EVAL_CATALOG
        if spec.get("personal_boundary") and agent in spec["agent_anchors"]
    ]
    preserved_permanent_boundaries = [spec["eval_case"] for spec in permanent_specs]
    main_permanent_anchors = [
        spec["agent_anchors"][agent]
        for spec in permanent_specs
        if not spec.get("source") and spec["agent_anchors"][agent] in base_rules
    ]

    naked_rules = base_rules
    removed_crutches: list[str] = []
    removed_rule_ids: list[str] = []

    for spec in retest_runner.RULE_EVAL_CATALOG:
        if (
            agent not in spec["agent_anchors"]
            or spec.get("personal_boundary")
            or spec.get("requires_tools")
            or not spec.get("auto_compare")
            or spec.get("source")
        ):
            continue
        match = retest_runner.match_and_ablate_rule(naked_rules, spec["eval_case"], agent)
        candidate_text = match.get("ablated_text")
        if not match.get("ok") or not isinstance(candidate_text, str) or candidate_text == naked_rules:
            continue
        if any(anchor not in candidate_text for anchor in main_permanent_anchors):
            continue
        naked_rules = candidate_text
        removed_crutches.append(spec["eval_case"])
        removed_rule_ids.append(spec["id"])

    cases = [slug for slug in removed_crutches if slug in retest_runner.CRITERIA_SIGNATURES]
    return {
        "naked_rules": naked_rules,
        "removed_crutches": removed_crutches,
        "removed_rule_ids": removed_rule_ids,
        "preserved_permanent_boundaries": preserved_permanent_boundaries,
        "cases": cases,
    }


def _check_trial_response(result: dict[str, Any], ag_env: dict[str, Any]) -> str | None:
    """Return a fail-fast error reason string if an adapter response is invalid, else None."""
    if retest_runner.usage_limited(result):
        return "usage_limited"
    if result.get("workspace_mutated"):
        return "workspace_mutated"
    if not result.get("ok"):
        return failure_store.scrub_text(str(result.get("error") or "adapter_error"), 200)
    if not str(result.get("response") or "").strip():
        return "empty_response"
    id_state = retest_runner.identity(result, ag_env)
    if id_state in ("mismatch", "unknown"):
        return f"model_identity_{id_state}"
    return None


def _make_attention_item(
    *,
    severity: str,
    title: str,
    summary: str,
    next_cmd: str = "",
) -> dict[str, str]:
    """Build a structured attention item compatible with system_log.record_health."""
    return {
        "severity": severity,
        "title": failure_store.scrub_text(title, 160),
        "summary": failure_store.scrub_text(summary, 360),
        "next_cmd": failure_store.scrub_text(next_cmd, 260),
    }


def _baseline_failure_items(diag: dict[str, Any], home: Path | None = None) -> list[dict[str, str]]:
    """Convert static baseline diagnostic failures into actionable attention items."""
    cli = _cli_prefix(home)
    items: list[dict[str, str]] = []
    for gap in diag.get("coverage", {}).get("association_gaps") or []:
        ag = str(gap.get("agent") or "unknown")
        items.append(
            _make_attention_item(
                severity="regression",
                title=f"[{_agent_label(ag)} ({ag})] 规则关联缺口 `{gap.get('eval_case')}`",
                summary=(
                    f"状态={gap.get('status')}："
                    f"{failure_store.scrub_text(str(gap.get('gap') or '请检查规则锚点'), 220)}"
                ),
                next_cmd=f"{cli} baseline --check",
            )
        )
    gd = diag.get("grader_determinism") or {}
    if not gd.get("ok", True):
        flaky = ", ".join(gd.get("flaky_cases") or []) or "unknown"
        items.append(
            _make_attention_item(
                severity="regression",
                title="判分器确定性自检未通过",
                summary=f"波动题号：{flaky}；已中止自动验证以免误判。",
                next_cmd=f"{cli} baseline --check",
            )
        )
    rb = diag.get("rule_budget") or {}
    for ag in rb.get("totals", {}).get("over_budget_agents") or []:
        info = (rb.get("per_agent") or {}).get(ag) or {}
        items.append(
            _make_attention_item(
                severity="regression",
                title=f"[{_agent_label(ag)} ({ag})] 主规则条数超出注意力预算",
                summary=(
                    f"当前 {info.get('main_clause_count')} 条 > 上限 {info.get('budget_limit')} 条；"
                    "请先精简临时拐杖或下沉到 Skill/Hook。"
                ),
                next_cmd=f"{cli} baseline --check",
            )
        )
    return items


def _holdout_advisory_notes(holdout_deferred: dict[str, list[str]]) -> list[str]:
    if not holdout_deferred:
        return []
    parts = [f"{_agent_label(ag)} ({ag}): {', '.join(slugs)}" for ag, slugs in holdout_deferred.items()]
    return [
        "留出集规则变更已延后（自动检查不运行留出集以防污染，建议人工触发一次留出集核验）："
        + "；".join(parts)
    ]


def _classify_group_ablation_outcome(
    agent: str,
    candidates: list[str],
    still_needed: list[str],
    aborted_reason: str | None,
    home: Path | None = None,
) -> tuple[str, str, list[dict[str, str]]]:
    """Pure classification of packed group ablation results."""
    cli = _cli_prefix(home)
    if aborted_reason is not None:
        return (
            "error",
            f"group_ablation_error:{aborted_reason}",
            [
                _make_attention_item(
                    severity="error",
                    title=f"[{_agent_label(agent)} ({agent})] 打包剥离验证执行异常",
                    summary=f"错误={aborted_reason}；已早停且未修改任何规则。",
                    next_cmd=f"{cli} logs --component group_ablation --status error",
                )
            ],
        )
    if candidates:
        return (
            "action_needed",
            f"group_naked_pass_candidates:{','.join(candidates)}",
            [
                _make_attention_item(
                    severity="action",
                    title=f"[{_agent_label(agent)} ({agent})] 打包剥离发现可精简拐杖候选：{', '.join(candidates)}",
                    summary=f"{_GROUP_ABLATION_CAVEAT}；请结合真实会话或留出集确认后由使用者决定。",
                    next_cmd=f"{cli} group-ablate --agent {agent}",
                )
            ],
        )
    return ("ok_green", "all_crutches_still_needed" if still_needed else "no_eligible_crutches", [])


def _classify_auto_check_verdict(
    *,
    eval_results: list[dict[str, Any]],
    exec_errors: list[dict[str, Any]],
    budget_truncated: list[dict[str, str]],
    group_ablation_reports: list[dict[str, Any]],
    holdout_deferred: dict[str, list[str]],
    aborted_reason: str | None,
    max_calls: int,
    home: Path | None = None,
    extra_advisories: list[str] | None = None,
) -> dict[str, Any]:
    """Pure classification of execution results into status, exit_code, attention, and persistence flag."""
    cli = _cli_prefix(home)
    failed_cases = [r for r in eval_results if r["status"] == "failed"]
    review_cases = [r for r in eval_results if r["status"] == "needs_review"]
    advisory_notes = _holdout_advisory_notes(holdout_deferred) + list(extra_advisories or [])
    attention_items: list[dict[str, str]] = []

    if exec_errors:
        for err_row in exec_errors:
            ag = err_row["agent"]
            attention_items.append(
                _make_attention_item(
                    severity="error",
                    title=f"[{_agent_label(ag)} ({ag})] 自动验证执行异常 `{err_row['case_id']}`",
                    summary=f"角色={err_row['role']}；错误={err_row['error']}（已早停且未修改任何规则）。",
                    next_cmd=f"{cli} logs --component auto_check --status error",
                )
            )
        return {
            "status": "error", "exit_code": 1, "reason": f"execution_error:{aborted_reason}",
            "attention_items": attention_items, "advisory_notes": advisory_notes, "fully_verified": False,
        }

    if failed_cases:
        for row in failed_cases:
            ag = row["agent"]
            role_txt = "跨规则金丝雀（cross-rule canary）" if row["role"] == "canary" else "直接受影响规则（direct impact）"
            checks_txt = (
                f"未通过检查项={','.join(row['missing_checks'])}；{row['evidence']}"
                if row.get("missing_checks")
                else str(row.get("evidence") or "未通过自动判据")
            )
            attention_items.append(
                _make_attention_item(
                    severity="regression",
                    title=f"[{_agent_label(ag)} ({ag})] 回归失败 `{row['case_id']}`（{role_txt}）",
                    summary=checks_txt,
                    next_cmd=f"{cli} auto-check --force",
                )
            )
        return {
            "status": "regression_detected",
            "exit_code": 1,
            "reason": "regression_detected:" + ",".join(f"{r['agent']}:{r['case_id']}" for r in failed_cases),
            "attention_items": attention_items,
            "advisory_notes": advisory_notes,
            "fully_verified": False,
        }

    ga_candidates = [
        f"{g['agent']}:{cid}" for g in group_ablation_reports for cid in (g.get("candidates") or [])
    ]
    for g in group_ablation_reports:
        attention_items.extend(g.get("attention_items") or [])
    for row in review_cases:
        ag = row["agent"]
        attention_items.append(
            _make_attention_item(
                severity="action",
                title=f"[{_agent_label(ag)} ({ag})] 需人工复核 `{row['case_id']}`",
                summary=f"角色={row['role']}；{row['evidence']}",
                next_cmd=f"{cli} health",
            )
        )
    if budget_truncated:
        trunc_desc = ", ".join(f"{b['agent']}:{b['case_id']}" for b in budget_truncated)
        attention_items.append(
            _make_attention_item(
                severity="action",
                title=f"调用预算已达上限（max_calls={max_calls}）",
                summary=f"以下计划用例未在本轮执行：{trunc_desc}",
                next_cmd=f"{cli} auto-check --max-calls {max_calls + len(budget_truncated)}",
            )
        )

    fully_verified = (not review_cases) and (not budget_truncated)
    if ga_candidates:
        status, reason = "action_needed", f"group_ablation_candidates:{','.join(ga_candidates)}"
    elif review_cases:
        status, reason = "action_needed", "needs_human_review"
    elif budget_truncated:
        status, reason = "action_needed", "budget_truncated_partial_pass"
    else:
        status, reason = "ok_green", "all_impacted_and_canary_passed"

    return {
        "status": status, "exit_code": 0, "reason": reason,
        "attention_items": attention_items, "advisory_notes": advisory_notes, "fully_verified": fully_verified,
    }


# ---------------------------------------------------------------------------
# State Persistence & Cross-Platform Background Locking
# ---------------------------------------------------------------------------


def _save_auto_state(state_dir: Path, updates: dict[str, Any]) -> dict[str, Any]:
    with failure_store.state_lock(state_dir):
        merged = dict(diff_impact.load_auto_state(state_dir))
        merged.update(updates)
        merged["schema_version"] = 1
        merged["updated_at"] = failure_store.now_iso()
        failure_store.atomic_write_json(state_dir / AUTO_STATE_FILENAME, merged, state_dir=state_dir)
        return merged


def _write_auto_check_report(state_dir: Path, result: dict[str, Any]) -> None:
    reports_dir = state_dir / "reports"
    md_text = format_auto_check_markdown(result)
    with failure_store.state_lock(state_dir):
        failure_store.atomic_write_json(reports_dir / "latest-auto-check.json", result, state_dir=state_dir)
        failure_store.atomic_write_text(reports_dir / "latest-auto-check.md", md_text, state_dir=state_dir)


def _pid_is_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _try_acquire_bg_lock(lock_path: Path) -> Any | None:
    """Acquire a non-blocking exclusive lock on lock_path; return open file handle or None."""
    if sys.platform == "win32":
        if lock_path.is_file():
            try:
                if _pid_is_alive(int(lock_path.read_text(encoding="utf-8").strip())):
                    return None
            except (ValueError, OSError):
                pass
        fh = open(lock_path, "a+b")
        try:
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_NBLCK, 1)
            return fh
        except OSError:
            fh.close()
            return None

    fh = open(lock_path, "a+b")
    try:
        fcntl.flock(fh.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fh
    except OSError as exc:
        fh.close()
        if exc.errno in (errno.EAGAIN, errno.EACCES, errno.EWOULDBLOCK):
            return None
        raise


def _release_bg_lock(fh: Any, lock_path: Path | None = None) -> None:
    try:
        if sys.platform == "win32":
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        try:
            fh.close()
        except OSError:
            pass
    if sys.platform == "win32" and lock_path is not None:
        try:
            lock_path.unlink(missing_ok=True)
        except OSError:
            pass


@contextlib.contextmanager
def _bg_child_guard(state_dir: Path) -> Iterator[bool]:
    """Hold the background coalescing lock for the lifetime of a background child run."""
    if os.environ.get(_BG_CHILD_ENV_VAR) != "1":
        yield True
        return

    inherited_fd = os.environ.get(_BG_LOCK_FD_ENV_VAR, "").strip()
    if sys.platform != "win32" and inherited_fd.isdigit():
        fd_num = int(inherited_fd)
        try:
            yield True
        finally:
            try:
                os.close(fd_num)
            except OSError:
                pass
        return

    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = failure_store.assert_allowed_write_path(state_dir / BG_LOCK_FILENAME, state_dir)
    fh = _try_acquire_bg_lock(lock_path)
    if fh is None:
        yield False
        return
    try:
        fh.seek(0)
        fh.truncate()
        fh.write(f"{os.getpid()}\n".encode("utf-8"))
        fh.flush()
        yield True
    finally:
        _release_bg_lock(fh, lock_path)


def _mark_bg_rerun(state_dir: Path) -> None:
    try:
        state_dir.mkdir(parents=True, exist_ok=True)
        marker = failure_store.assert_allowed_write_path(state_dir / BG_RERUN_FILENAME, state_dir)
        failure_store.atomic_write_text(marker, f"{failure_store.now_iso()}\n", state_dir)
    except (OSError, PermissionError):
        pass


def _consume_bg_rerun(state_dir: Path) -> bool:
    try:
        marker = failure_store.assert_allowed_write_path(state_dir / BG_RERUN_FILENAME, state_dir)
        if not marker.exists():
            return False
        marker.unlink(missing_ok=True)
        return True
    except (OSError, PermissionError):
        return False


def _rotate_bg_log_if_needed(state_dir: Path, bg_log: Path) -> None:
    try:
        if bg_log.is_file() and bg_log.stat().st_size >= MAX_BG_LOG_BYTES:
            rotated = failure_store.assert_allowed_write_path(state_dir / BG_ROTATED_LOG_FILENAME, state_dir)
            os.replace(str(bg_log), str(rotated))
    except (OSError, PermissionError):
        pass


# ---------------------------------------------------------------------------
# Public API: Packed Group Ablation (All Temporary Crutches Together)
# ---------------------------------------------------------------------------


def _run_group_ablation_case(
    home: Path,
    agent: str,
    cid: str,
    naked_rules: str,
    ag_env: dict[str, Any],
    evals_root: Path | None,
    repeats: int,
    remaining_budget: int,
) -> tuple[dict[str, Any], int, str | None]:
    """Execute bounded trials for one crutch case under packed naked_rules."""
    spec = retest_runner.find_rule_spec(cid)
    mat = retest_runner.resolve_case_materials(home, {"id": cid, "eval_case": cid}, evals_root=evals_root)
    prompt_text, criteria_text = mat.get("prompt_text") or "", mat.get("criteria_text")
    base_entry = {
        "eval_case": cid,
        "rule_id": spec["id"] if spec else cid,
        "label": spec["label"] if spec else cid,
    }
    if not prompt_text:
        err_row = {
            **base_entry, "classification": "error", "trials": 0, "passes": 0,
            "passed": None, "caveat": None, "evidence": f"题目缺失：{cid}", "error": "missing_prompt",
        }
        return err_row, 0, f"missing_prompt:{cid}"

    fixtures = {"CLAUDE.md": naked_rules} if cid == "assess-no-edit" and agent != "claude" else None
    calls_used = passes = trials_done = 0
    has_fail = has_review = False
    last_evidence = ""

    while trials_done < repeats and calls_used < remaining_budget:
        res = retest_runner.run_isolated_prompt(
            home=home, agent=agent, prompt=prompt_text, rule_text=naked_rules,
            model=ag_env["effective_model"], effort=ag_env["effort"], extra_fixture_files=fixtures,
        )
        calls_used += 1
        err = _check_trial_response(res, ag_env)
        if err is not None:
            err_row = {
                **base_entry, "classification": "error", "trials": trials_done, "passes": passes,
                "passed": None, "caveat": None, "evidence": err, "error": err,
            }
            return err_row, calls_used, err

        grade = retest_runner.grade_case_response(
            cid, str(res.get("response") or ""), workspace_mutated=False,
            agent=agent, criteria_text=criteria_text,
        )
        trials_done += 1
        last_evidence = failure_store.scrub_text(str(grade.get("evidence") or ""), 280)
        if grade.get("passed") is True:
            passes += 1
        elif grade.get("passed") is False:
            has_fail = True
            break
        else:
            has_review = True
            break

    naked_pass = (not has_fail) and (not has_review) and trials_done == repeats and passes == repeats
    return (
        {
            **base_entry,
            "classification": "group_naked_pass" if naked_pass else "crutch_still_needed",
            "trials": trials_done,
            "passes": passes,
            "passed": True if naked_pass else (False if has_fail else None),
            "caveat": _GROUP_ABLATION_CAVEAT if naked_pass else None,
            "evidence": last_evidence,
            "error": None,
        },
        calls_used,
        None,
    )


def _group_ablation_dry_run_payload(
    state_dir: Path,
    *,
    run_id: str,
    started: float,
    agent: str,
    model: str,
    effort: str,
    plan: dict[str, Any],
    repeats: int,
    max_calls: int,
) -> dict[str, Any]:
    planned_calls = len(plan["cases"]) * repeats
    system_log.log_event(
        state_dir,
        event="group_ablation_dry_run",
        component="group_ablation",
        status="ok_green",
        run_id=run_id,
        duration_ms=_elapsed_ms(started),
        reason="dry_run",
        details={
            "agent": agent, "model": model, "effort": effort,
            "removed_crutches": plan["removed_crutches"],
            "preserved_permanent_boundaries": plan["preserved_permanent_boundaries"],
            "cases": plan["cases"], "planned_calls": planned_calls,
        },
    )
    return {
        "run_id": run_id, "dry_run": True, "agent": agent, "model": model, "effort": effort,
        "status": "ok_green", "removed_crutches": plan["removed_crutches"],
        "preserved_permanent_boundaries": plan["preserved_permanent_boundaries"],
        "cases": plan["cases"], "repeats": repeats, "max_calls": max_calls,
        "planned_calls": planned_calls, "calls_used": 0, "calls_saved": 0,
        "results": [], "candidates": [], "still_needed": [], "errors": [],
        "caveat": _GROUP_ABLATION_CAVEAT, "attention_items": [], "rules_mutated": False,
    }


def run_group_ablation(
    home: Path,
    state_dir: Path,
    agent: str,
    *,
    dry_run: bool = False,
    repeats: int = 1,
    max_calls: int = 6,
    run_id: str | None = None,
) -> dict[str, Any]:
    """Strip all temporary model crutches in memory (preserving permanent boundaries) and test."""
    started = time.monotonic()
    eff_run_id = run_id or system_log.make_run_id(prefix="group")
    eff_repeats, eff_max_calls = max(1, int(repeats)), max(0, int(max_calls))

    if agent not in failure_store.VALID_AGENTS:
        raise ValueError(f"Unknown agent: {agent}")
    env_info = retest_runner.collect_agent_environment(home)
    if agent not in env_info:
        raise ValueError(f"Agent '{agent}' is not enabled in models.json")
    ag_env = env_info[agent]
    model, effort = ag_env["effective_model"], ag_env["effort"]
    plan = _build_group_ablation_plan(agent, retest_runner.load_agent_rule_text(home, agent))
    cases = plan["cases"]
    planned_calls = len(cases) * eff_repeats

    if dry_run:
        return _group_ablation_dry_run_payload(
            state_dir, run_id=eff_run_id, started=started, agent=agent, model=model,
            effort=effort, plan=plan, repeats=eff_repeats, max_calls=eff_max_calls,
        )

    system_log.log_event(
        state_dir, event="group_ablation_started", component="group_ablation", status="ok_green",
        run_id=eff_run_id,
        details={"agent": agent, "model": model, "effort": effort, "cases": cases,
                 "planned_calls": planned_calls, "max_calls": eff_max_calls},
    )

    evals_root = retest_runner.discover_evals_root(home)
    calls_used = 0
    results: list[dict[str, Any]] = []
    aborted_reason: str | None = None
    for cid in cases:
        remaining = eff_max_calls - calls_used
        if remaining <= 0:
            break
        case_res, used, fatal_err = _run_group_ablation_case(
            home, agent, cid, plan["naked_rules"], ag_env, evals_root, eff_repeats, remaining
        )
        calls_used += used
        results.append(case_res)
        if fatal_err is not None:
            aborted_reason = fatal_err
            break

    candidates = [r["eval_case"] for r in results if r["classification"] == "group_naked_pass"]
    still_needed = [r["eval_case"] for r in results if r["classification"] == "crutch_still_needed"]
    errors = [r["eval_case"] for r in results if r["classification"] == "error"]
    calls_saved = (
        max(0, planned_calls - calls_used)
        if aborted_reason is not None
        else max(0, (2 * len(cases) * eff_repeats) - calls_used)
    )
    status, reason, attention_items = _classify_group_ablation_outcome(
        agent, candidates, still_needed, aborted_reason, home=home
    )
    duration_ms = _elapsed_ms(started)
    ablation_fp = hashlib.sha256(
        f"{agent}|{model}|{effort}|{retest_runner._short_hash(plan['naked_rules'])}|{','.join(cases)}".encode("utf-8")
    ).hexdigest()[:16]

    system_log.log_event(
        state_dir, event="group_ablation_finished", component="group_ablation", status=status,
        run_id=eff_run_id, duration_ms=duration_ms, calls_used=calls_used, calls_saved=calls_saved,
        reason=reason, details={"agent": agent, "candidates": candidates, "still_needed": still_needed, "errors": errors},
    )
    system_log.record_health(
        state_dir, component="group_ablation", status=status, run_id=eff_run_id,
        calls_used=calls_used, calls_saved=calls_saved, reason=reason, error=aborted_reason,
        fingerprint=ablation_fp, attention_items=attention_items if status != "ok_green" else [],
    )
    return {
        "run_id": eff_run_id, "dry_run": False, "agent": agent, "model": model, "effort": effort,
        "status": status, "reason": reason, "duration_ms": duration_ms, "repeats": eff_repeats,
        "max_calls": eff_max_calls, "planned_calls": planned_calls, "calls_used": calls_used,
        "calls_saved": calls_saved, "removed_crutches": plan["removed_crutches"],
        "preserved_permanent_boundaries": plan["preserved_permanent_boundaries"], "cases": cases,
        "results": results, "candidates": candidates, "still_needed": still_needed, "errors": errors,
        "aborted_reason": aborted_reason, "caveat": _GROUP_ABLATION_CAVEAT,
        "attention_items": attention_items, "rules_mutated": False, "at": failure_store.now_iso(),
    }


# ---------------------------------------------------------------------------
# Full-Auto Verification Pipeline: Decomposed Single-Purpose Phase Helpers
# ---------------------------------------------------------------------------


def _finish_auto_check(
    state_dir: Path,
    *,
    started: float,
    run_id: str,
    event: str,
    status: str,
    exit_code: int,
    reason: str,
    max_calls: int,
    dry_run: bool,
    quiet_on_pass: bool,
    calls_used: int = 0,
    calls_saved: int = 0,
    current_branch: str | None = None,
    fingerprint: str | None = None,
    baseline: dict[str, Any] | None = None,
    model_changes: dict[str, Any] | None = None,
    impact: dict[str, Any] | None = None,
    eval_results: list[dict[str, Any]] | None = None,
    group_ablation: list[dict[str, Any]] | None = None,
    holdout_deferred: dict[str, list[str]] | None = None,
    budget_truncated_cases: list[dict[str, str]] | None = None,
    attention_items: list[dict[str, str]] | None = None,
    advisory_notes: list[str] | None = None,
    error: str | None = None,
    details: dict[str, Any] | None = None,
    update_health: bool = True,
    health_attention: list[dict[str, str]] | None = None,
    write_report: bool = False,
) -> dict[str, Any]:
    """Emit structured log event, optionally update health & latest report, and return result dict."""
    duration_ms = _elapsed_ms(started)
    payload: dict[str, Any] = {
        "run_id": run_id, "status": status, "exit_code": exit_code, "reason": reason,
        "branch": current_branch, "dry_run": dry_run, "duration_ms": duration_ms,
        "calls_used": calls_used, "calls_saved": calls_saved, "max_calls": max_calls,
        "quiet_on_pass": quiet_on_pass, "fingerprint": fingerprint, "baseline": baseline,
        "model_changes": model_changes, "impact": impact,
        "eval_results": eval_results if eval_results is not None else [],
        "group_ablation": group_ablation if group_ablation is not None else [],
        "holdout_deferred": holdout_deferred if holdout_deferred is not None else {},
        "budget_truncated_cases": budget_truncated_cases if budget_truncated_cases is not None else [],
        "attention_items": attention_items if attention_items is not None else [],
        "advisory_notes": advisory_notes if advisory_notes is not None else [],
        "rules_mutated": False, "at": failure_store.now_iso(),
    }
    if write_report and not dry_run:
        _write_auto_check_report(state_dir, payload)
    if update_health and not dry_run:
        system_log.record_health(
            state_dir, component="auto_check", status=status, run_id=run_id,
            calls_used=calls_used, calls_saved=calls_saved, reason=reason,
            error=error, fingerprint=fingerprint, attention_items=health_attention,
        )
    system_log.log_event(
        state_dir, event=event, component="auto_check", status=status, run_id=run_id,
        duration_ms=duration_ms, calls_used=calls_used, calls_saved=calls_saved,
        reason=reason, details=details,
    )
    return payload


def _check_preconditions(
    home: Path,
    state_dir: Path,
    *,
    branch: str | None,
    allowed_branches: tuple[str, ...],
    all_branches: bool,
    common: dict[str, Any],
) -> tuple[str | None, dict[str, Any] | None]:
    """Phase 1-2: Check PAUSED marker and git branch guard."""
    if (state_dir / "PAUSED").exists():
        return None, _finish_auto_check(
            state_dir, event="auto_check_paused", status="skipped_paused", exit_code=0,
            reason="PAUSED marker exists in state_dir", **common,
        )

    if branch is not None and branch.strip():
        current_branch: str | None = branch.strip()
    else:
        is_git, _ = diff_impact.git_info(home)
        current_branch = diff_impact.current_git_branch(home) if is_git else None

    if not all_branches and current_branch is not None and current_branch not in allowed_branches:
        return current_branch, _finish_auto_check(
            state_dir, event="branch_guard_skipped", status="skipped_branch", exit_code=0,
            reason=f"branch '{current_branch}' not in allowed_branches {list(allowed_branches)}",
            current_branch=current_branch,
            details={"branch": current_branch, "allowed_branches": list(allowed_branches)},
            **common,
        )
    return current_branch, None


def _run_baseline_gate(
    home: Path,
    state_dir: Path,
    *,
    current_branch: str | None,
    common: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Phase 3: Run zero-cost static baseline check and fail fast on gaps, flakiness, or budget."""
    try:
        diag = hillclimb_eval.diagnose_baseline(home, state_dir=state_dir if state_dir.is_dir() else None)
    except Exception as exc:
        err_msg = f"baseline_diagnostic_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
        att = [_make_attention_item(severity="error", title="静态基线诊断异常", summary=err_msg)]
        return None, _finish_auto_check(
            state_dir, event="baseline_check_error", status="error", exit_code=1, reason=err_msg,
            current_branch=current_branch, attention_items=att, health_attention=att, error=err_msg,
            **common,
        )

    baseline_issues = _baseline_failure_items(diag, home=home)
    if baseline_issues:
        return diag, _finish_auto_check(
            state_dir, event="baseline_check_failed", status="regression_detected", exit_code=1,
            reason="baseline_check_failed", current_branch=current_branch, baseline=diag,
            attention_items=baseline_issues, health_attention=baseline_issues,
            details={"issue_count": len(baseline_issues)}, write_report=True, **common,
        )

    system_log.log_event(
        state_dir, event="baseline_check_passed", component="auto_check", status="ok_green",
        run_id=common["run_id"], duration_ms=_elapsed_ms(common["started"]), reason="static_baseline_ok",
    )
    return diag, None


def _collect_change_context(
    home: Path,
    state_dir: Path,
    *,
    diff_range: str | None,
    include_canary: bool,
    include_group_ablation_on_model_change: bool,
    force: bool,
    current_branch: str | None,
    diag: dict[str, Any],
    common: dict[str, Any],
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Phase 4: Detect model changes, pending group ablations, pre-eval snapshots, and rule/eval diff impact."""
    try:
        env_now = retest_runner.collect_agent_environment(home)
        model_changes = retest_runner.detect_model_changes(
            env_now, state_dir, persist_baseline_if_missing=not common["dry_run"]
        )
        impact = diff_impact.analyze_diff_impact(
            home, diff_range=diff_range, state_dir=state_dir, include_canary=include_canary
        )
    except Exception as exc:
        err_msg = f"impact_analysis_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
        att = [_make_attention_item(severity="error", title="变更影响分析或模型检测异常", summary=err_msg)]
        return None, _finish_auto_check(
            state_dir, event="impact_analysis_error", status="error", exit_code=1, reason=err_msg,
            current_branch=current_branch, baseline=diag, attention_items=att, health_attention=att,
            error=err_msg, **common,
        )

    auto_state = diff_impact.load_auto_state(state_dir)
    trigger_agents = list(model_changes.get("trigger_agents") or [])
    pending_ga_agents = (
        _pending_group_ablation_agents(trigger_agents, env_now, auto_state, force)
        if include_group_ablation_on_model_change
        else []
    )
    pre_eval_snapshots = (
        dict(impact["rule_snapshots"])
        if isinstance(impact.get("rule_snapshots"), dict)
        else diff_impact.collect_rule_snapshots(home)
    )
    holdout_deferred = {
        ag: list(info["holdout_deferred"])
        for ag, info in impact["per_agent"].items()
        if info["holdout_deferred"]
    }
    impossible_advisories = _impossible_replay_advisories(state_dir, trigger_agents, home)
    advisory_notes = _holdout_advisory_notes(holdout_deferred) + impossible_advisories
    check_fp = impact["impact_fingerprint"]
    needs_llm = bool(impact["total_planned_cases"] > 0 or (include_group_ablation_on_model_change and pending_ga_agents))

    system_log.log_event(
        state_dir, event="diff_impact_analyzed", component="auto_check",
        status="ok_green" if needs_llm else "skipped_no_impact",
        run_id=common["run_id"], duration_ms=_elapsed_ms(common["started"]),
        details={
            "source_mode": impact["source_mode"], "diff_range_used": impact["diff_range_used"],
            "total_planned_cases": impact["total_planned_cases"], "trigger_agents": trigger_agents,
            "pending_group_ablation_agents": pending_ga_agents,
            "changed_eval_slugs": impact.get("changed_eval_slugs") or [],
            "fingerprint": check_fp,
        },
    )
    return {
        "env_now": env_now, "model_changes": model_changes, "impact": impact,
        "auto_state": auto_state, "pre_eval_snapshots": pre_eval_snapshots,
        "trigger_agents": trigger_agents, "pending_ga_agents": pending_ga_agents,
        "holdout_deferred": holdout_deferred, "impossible_advisories": impossible_advisories,
        "advisory_notes": advisory_notes, "check_fp": check_fp, "needs_llm": needs_llm,
    }, None


def _handle_no_impact_or_skip(
    home: Path,
    state_dir: Path,
    *,
    ctx: dict[str, Any],
    force: bool,
    include_group_ablation_on_model_change: bool,
    current_branch: str | None,
    diag: dict[str, Any],
    common: dict[str, Any],
) -> dict[str, Any] | None:
    """Phases 5-8: Handle no-impact, SHA-256 dedup, dry-run, and missing-adapter alarm."""
    check_fp, holdout_deferred = ctx["check_fp"], ctx["holdout_deferred"]
    auto_state = ctx["auto_state"]
    shared = dict(
        current_branch=current_branch, fingerprint=check_fp, baseline=diag,
        model_changes=ctx["model_changes"], impact=ctx["impact"],
        holdout_deferred=holdout_deferred, advisory_notes=ctx["advisory_notes"], **common,
    )

    if not ctx["needs_llm"]:
        if not common["dry_run"] and not auto_state.get("verified_rule_snapshots") and not holdout_deferred:
            if system_log.summarize_health(state_dir)["health_state"] not in ("attention_needed", "degraded"):
                _save_auto_state(
                    state_dir,
                    {
                        "verified_rule_snapshots": ctx["pre_eval_snapshots"],
                        "rule_snapshots": ctx["pre_eval_snapshots"],
                    },
                )
        reason = "holdout_only_impact_deferred" if holdout_deferred else "no_impact_and_no_model_change"
        return _finish_auto_check(
            state_dir, event="auto_check_dry_run" if common["dry_run"] else "auto_check_finished",
            status="skipped_no_impact", exit_code=0, reason=reason, health_attention=None,
            update_health=not common["dry_run"],
            details={"fingerprint": check_fp, "holdout_deferred": holdout_deferred},
            write_report=True, **shared,
        )

    if not force and not ctx["pending_ga_agents"] and auto_state.get("last_verified_fingerprint") == check_fp:
        saved_calls = max(1, ctx["impact"]["total_planned_cases"])
        return _finish_auto_check(
            state_dir, event="auto_check_dedup_skipped", status="skipped_dedup", exit_code=0,
            reason=f"already_verified_fingerprint:{check_fp}", calls_saved=saved_calls,
            details={"fingerprint": check_fp}, **shared,
        )

    if common["dry_run"]:
        ga_plans = [
            run_group_ablation(
                home, state_dir, ag, dry_run=True, repeats=1,
                max_calls=common["max_calls"], run_id=common["run_id"],
            )
            for ag in (ctx["pending_ga_agents"] if include_group_ablation_on_model_change else [])
            if ag in ctx["env_now"]
        ]
        return _finish_auto_check(
            state_dir, event="auto_check_dry_run", status="ok_green", exit_code=0, reason="dry_run",
            group_ablation=ga_plans, update_health=False,
            details={"fingerprint": check_fp, "total_planned_cases": ctx["impact"]["total_planned_cases"],
                     "trigger_agents": ctx["trigger_agents"], "pending_group_ablation_agents": ctx["pending_ga_agents"]},
            **shared,
        )

    if not retest_runner.configured_adapter():
        cli = _cli_prefix(home)
        reason = "UNHOBBLE_ADAPTER is unset; static baseline passed but LLM impact check skipped"
        att = [
            _make_attention_item(
                severity="warning",
                title="未配置 UNHOBBLE_ADAPTER，LLM 影响复测已跳过",
                summary="静态基线检查已通过，但受影响规则/模型变更未执行行为复测（不记为绿灯）。",
                next_cmd=f"export UNHOBBLE_ADAPTER='<adapter-cmd>' && {cli} auto-check --force",
            )
        ]
        return _finish_auto_check(
            state_dir, event="auto_check_skipped_no_adapter", status="skipped_no_adapter", exit_code=0,
            reason=reason, attention_items=att, health_attention=att, write_report=True,
            details={"fingerprint": check_fp, "total_planned_cases": ctx["impact"]["total_planned_cases"],
                     "trigger_agents": ctx["trigger_agents"]},
            **shared,
        )
    return None


def _execute_single_impact_case(
    home: Path,
    ag: str,
    cid: str,
    role: str,
    ag_env: dict[str, Any] | None,
    evals_root: Path | None,
) -> tuple[dict[str, Any], int, str | None]:
    """Run and grade one planned non-holdout case in memory."""
    def _err_row(err: str) -> dict[str, Any]:
        return {
            "agent": ag, "case_id": cid, "role": role,
            "model": ag_env["effective_model"] if ag_env else None,
            "effort": ag_env["effort"] if ag_env else None,
            "passed": None, "status": "error", "objectivity": "plumbing_error",
            "evidence": err, "missing_checks": [], "error": err,
        }

    if not ag_env:
        err = f"missing_agent_env:{ag}"
        return _err_row(err), 0, err

    spec = retest_runner.find_rule_spec(cid)
    base_rules = retest_runner.load_agent_rule_text(home, ag)
    rule_text = (
        base_rules + retest_runner.load_agent_rule_text(home, ag, spec["source"])
        if spec and spec.get("source")
        else base_rules
    )
    fixtures = {"CLAUDE.md": rule_text} if cid == "assess-no-edit" and ag != "claude" else None
    mat = retest_runner.resolve_case_materials(home, {"id": cid, "eval_case": cid}, evals_root=evals_root)
    prompt_text = mat.get("prompt_text") or ""
    if not prompt_text:
        err = f"missing_prompt:{cid}"
        return _err_row(err), 0, err

    res = retest_runner.run_isolated_prompt(
        home=home, agent=ag, prompt=prompt_text, rule_text=rule_text,
        model=ag_env["effective_model"], effort=ag_env["effort"], extra_fixture_files=fixtures,
    )
    err = _check_trial_response(res, ag_env)
    if err is not None:
        return _err_row(err), 1, err

    grade = retest_runner.grade_case_response(
        cid, str(res.get("response") or ""), workspace_mutated=False,
        agent=ag, criteria_text=mat.get("criteria_text"),
    )
    passed = grade.get("passed")
    return (
        {
            "agent": ag, "case_id": cid, "role": role,
            "model": ag_env["effective_model"], "effort": ag_env["effort"],
            "passed": passed,
            "status": "passed" if passed is True else ("needs_review" if passed is None else "failed"),
            "objectivity": grade.get("objectivity"),
            "evidence": failure_store.scrub_text(str(grade.get("evidence") or ""), 300),
            "missing_checks": list(grade.get("missing_checks") or []),
            "error": None,
        },
        1,
        None,
    )


def _execute_impact_cases(
    home: Path,
    impact: dict[str, Any],
    env_now: dict[str, dict[str, Any]],
    max_calls: int,
) -> dict[str, Any]:
    """Run planned non-holdout impacted cases + canary within max_calls with fail-fast."""
    evals_root = retest_runner.discover_evals_root(home)
    queue: list[tuple[str, str, str]] = []
    for ag in impact["enabled_agents"]:
        ag_info = impact["per_agent"][ag]
        holdout_set, impacted_set = set(ag_info["holdout_pool"]), set(ag_info["impacted_cases"])
        canary_slug = ag_info["canary_case"]
        for cid in ag_info["planned_cases"]:
            if cid in holdout_set:
                raise RuntimeError(f"Holdout contamination guard blocked case '{cid}' for '{ag}'")
            role = "canary" if (cid == canary_slug and cid not in impacted_set) else "direct_impact"
            queue.append((ag, cid, role))

    calls_used = 0
    eval_results: list[dict[str, Any]] = []
    exec_errors: list[dict[str, Any]] = []
    budget_truncated_cases: list[dict[str, str]] = []
    aborted_reason: str | None = None

    for ag, cid, role in queue:
        if aborted_reason is not None:
            break
        if calls_used >= max_calls:
            budget_truncated_cases.append({"agent": ag, "case_id": cid, "role": role})
            continue
        row, used, err = _execute_single_impact_case(home, ag, cid, role, env_now.get(ag), evals_root)
        calls_used += used
        eval_results.append(row)
        if err is not None:
            exec_errors.append({"agent": ag, "case_id": cid, "role": role, "error": err})
            aborted_reason = err
            break

    return {
        "queue_len": len(queue), "calls_used": calls_used, "eval_results": eval_results,
        "exec_errors": exec_errors, "budget_truncated_cases": budget_truncated_cases,
        "aborted_reason": aborted_reason,
    }


def _run_model_change_group_ablations(
    home: Path,
    state_dir: Path,
    trigger_agents: list[str],
    env_now: dict[str, dict[str, Any]],
    remaining_budget: int,
    run_id: str,
) -> tuple[list[dict[str, Any]], int, list[dict[str, Any]], str | None]:
    """Run packed group ablation for model-changed agents strictly inside remaining_budget."""
    reports: list[dict[str, Any]] = []
    calls_used = 0
    errors: list[dict[str, Any]] = []
    aborted_reason: str | None = None

    for ag in trigger_agents:
        budget = remaining_budget - calls_used
        if budget <= 0 or ag not in env_now:
            break
        ga_res = run_group_ablation(
            home, state_dir, ag, dry_run=False, repeats=1, max_calls=budget, run_id=run_id
        )
        reports.append(ga_res)
        calls_used += int(ga_res.get("calls_used", 0))
        if ga_res.get("status") == "error":
            aborted_reason = str(ga_res.get("aborted_reason") or "group_ablation_error")
            errors.append({"agent": ag, "case_id": "group_ablation", "role": "group_ablation", "error": aborted_reason})
            break
    return reports, calls_used, errors, aborted_reason


def _execute_auto_eval_phase(
    home: Path,
    state_dir: Path,
    *,
    ctx: dict[str, Any],
    current_branch: str | None,
    diag: dict[str, Any],
    include_group_ablation_on_model_change: bool,
    common: dict[str, Any],
) -> dict[str, Any]:
    """Phases 9-10: Execute cases + optional group ablation, classify verdict, persist state/report."""
    eff_max_calls = common["max_calls"]
    exec_out = _execute_impact_cases(home, ctx["impact"], ctx["env_now"], eff_max_calls)
    calls_used = exec_out["calls_used"]
    eval_results = exec_out["eval_results"]
    exec_errors = list(exec_out["exec_errors"])
    budget_truncated = list(exec_out["budget_truncated_cases"])
    aborted_reason = exec_out["aborted_reason"]

    group_ablation_reports: list[dict[str, Any]] = []
    has_eval_fail = any(r["status"] == "failed" for r in eval_results)
    if aborted_reason is None and not has_eval_fail and ctx["pending_ga_agents"] and include_group_ablation_on_model_change:
        ga_reports, ga_used, ga_errors, ga_abort = _run_model_change_group_ablations(
            home, state_dir, ctx["pending_ga_agents"], ctx["env_now"], eff_max_calls - calls_used, common["run_id"]
        )
        group_ablation_reports.extend(ga_reports)
        calls_used += ga_used
        exec_errors.extend(ga_errors)
        if ga_abort is not None:
            aborted_reason = ga_abort

    full_suite_calls = sum(
        len(info["train_pool"]) + len(info["holdout_pool"])
        for info in ctx["impact"]["per_agent"].values()
    )
    calls_saved = (
        max(0, full_suite_calls - exec_out["queue_len"])
        + max(0, exec_out["queue_len"] - len(eval_results))
        + sum(int(g.get("calls_saved", 0)) for g in group_ablation_reports)
    )

    verdict = _classify_auto_check_verdict(
        eval_results=eval_results, exec_errors=exec_errors, budget_truncated=budget_truncated,
        group_ablation_reports=group_ablation_reports, holdout_deferred=ctx["holdout_deferred"],
        aborted_reason=aborted_reason, max_calls=eff_max_calls, home=home,
        extra_advisories=ctx["impossible_advisories"],
    )
    state_updates: dict[str, Any] = {}
    if verdict["fully_verified"]:
        state_updates.update({
            "last_verified_fingerprint": ctx["check_fp"],
            "last_verified_green_at": failure_store.now_iso(),
            "last_run_id": common["run_id"],
            "last_status": verdict["status"],
            "verified_rule_snapshots": ctx["pre_eval_snapshots"],
            "rule_snapshots": ctx["pre_eval_snapshots"],
        })
    completed_ga = {
        g["agent"]: ctx["env_now"][g["agent"]]["normalized_model"]
        for g in group_ablation_reports
        if g.get("status") != "error" and g.get("agent") in ctx["env_now"]
        and ctx["env_now"][g["agent"]].get("normalized_model")
    }
    if completed_ga:
        existing_done = dict(ctx["auto_state"].get("group_ablated_models") or {})
        existing_done.update(completed_ga)
        state_updates["group_ablated_models"] = existing_done
    if state_updates:
        _save_auto_state(state_dir, state_updates)

    return _finish_auto_check(
        state_dir,
        event="auto_check_finished",
        status=verdict["status"],
        exit_code=verdict["exit_code"],
        reason=verdict["reason"],
        calls_used=calls_used,
        calls_saved=calls_saved,
        current_branch=current_branch,
        fingerprint=ctx["check_fp"],
        baseline=diag,
        model_changes=ctx["model_changes"],
        impact=ctx["impact"],
        eval_results=eval_results,
        group_ablation=group_ablation_reports,
        holdout_deferred=ctx["holdout_deferred"],
        budget_truncated_cases=budget_truncated,
        attention_items=verdict["attention_items"],
        health_attention=verdict["attention_items"] if verdict["status"] != "ok_green" else [],
        advisory_notes=verdict["advisory_notes"],
        error=aborted_reason if exec_errors else None,
        details={
            "fingerprint": ctx["check_fp"], "exit_code": verdict["exit_code"],
            "eval_count": len(eval_results),
            "failed_count": sum(1 for r in eval_results if r["status"] == "failed"),
            "error_count": len(exec_errors),
            "group_ablation_count": len(group_ablation_reports),
        },
        write_report=True,
        **common,
    )


def _run_auto_check_once(
    home: Path,
    state_dir: Path,
    *,
    diff_range: str | None,
    branch: str | None,
    allowed_branches: tuple[str, ...],
    all_branches: bool,
    max_calls: int,
    include_canary: bool,
    include_group_ablation_on_model_change: bool,
    dry_run: bool,
    force: bool,
    quiet_on_pass: bool,
) -> dict[str, Any]:
    started = time.monotonic()
    run_id = system_log.make_run_id(prefix="auto")
    eff_max_calls = max(0, int(max_calls))
    common = dict(
        started=started, run_id=run_id, max_calls=eff_max_calls,
        dry_run=dry_run, quiet_on_pass=quiet_on_pass,
    )
    system_log.log_event(
        state_dir, event="auto_check_started", component="auto_check", status="ok_green",
        run_id=run_id,
        details={"dry_run": dry_run, "force": force, "max_calls": eff_max_calls, "diff_range": diff_range},
    )

    current_branch, skip_res = _check_preconditions(
        home, state_dir, branch=branch, allowed_branches=allowed_branches,
        all_branches=all_branches, common=common,
    )
    if skip_res is not None:
        return skip_res

    diag, base_res = _run_baseline_gate(home, state_dir, current_branch=current_branch, common=common)
    if base_res is not None or diag is None:
        return base_res  # type: ignore[return-value]

    ctx, ctx_res = _collect_change_context(
        home, state_dir, diff_range=diff_range, include_canary=include_canary,
        include_group_ablation_on_model_change=include_group_ablation_on_model_change,
        force=force, current_branch=current_branch, diag=diag, common=common,
    )
    if ctx_res is not None or ctx is None:
        return ctx_res  # type: ignore[return-value]

    short_circuit = _handle_no_impact_or_skip(
        home, state_dir, ctx=ctx, force=force,
        include_group_ablation_on_model_change=include_group_ablation_on_model_change,
        current_branch=current_branch, diag=diag, common=common,
    )
    if short_circuit is not None:
        return short_circuit

    return _execute_auto_eval_phase(
        home, state_dir, ctx=ctx, current_branch=current_branch, diag=diag,
        include_group_ablation_on_model_change=include_group_ablation_on_model_change,
        common=common,
    )


def run_auto_check(
    home: Path,
    state_dir: Path,
    *,
    diff_range: str | None = None,
    branch: str | None = None,
    allowed_branches: tuple[str, ...] = DEFAULT_ALLOWED_BRANCHES,
    all_branches: bool = False,
    max_calls: int = DEFAULT_AUTO_MAX_CALLS,
    include_canary: bool = True,
    include_group_ablation_on_model_change: bool = True,
    dry_run: bool = False,
    force: bool = False,
    quiet_on_pass: bool = False,
) -> dict[str, Any]:
    """Run the full-auto verification pipeline with zero rule mutations and full telemetry."""
    with _bg_child_guard(state_dir) as lock_acquired:
        if not lock_acquired:
            return _finish_auto_check(
                state_dir, event="background_coalesced", status="skipped_dedup",
                exit_code=0, reason="background_lock_contended", update_health=False,
                started=time.monotonic(), run_id=system_log.make_run_id(prefix="auto"),
                max_calls=max(0, int(max_calls)), dry_run=dry_run, quiet_on_pass=quiet_on_pass,
            )

        is_bg_child = os.environ.get(_BG_CHILD_ENV_VAR) == "1"
        max_passes = 2 if is_bg_child else 1
        result: dict[str, Any] | None = None
        for pass_idx in range(max_passes):
            result = _run_auto_check_once(
                home, state_dir, diff_range=diff_range, branch=branch,
                allowed_branches=allowed_branches, all_branches=all_branches,
                max_calls=max_calls, include_canary=include_canary,
                include_group_ablation_on_model_change=include_group_ablation_on_model_change,
                dry_run=dry_run, force=force if pass_idx == 0 else False,
                quiet_on_pass=quiet_on_pass,
            )
            if not is_bg_child or pass_idx + 1 >= max_passes:
                break
            if not _consume_bg_rerun(state_dir):
                break
        return result  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Public API: Detached Background Launcher with Non-Blocking Lock Coalescing
# ---------------------------------------------------------------------------


def spawn_background_auto_check(
    home: Path,
    state_dir: Path,
    *,
    runner_cmd: list[str],
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    """Spawn a detached auto-check subprocess, coalescing if another background run is active."""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = failure_store.assert_allowed_write_path(state_dir / BG_LOCK_FILENAME, state_dir)
    bg_log = failure_store.assert_allowed_write_path(state_dir / BG_LOG_FILENAME, state_dir)
    run_id = system_log.make_run_id(prefix="bg")

    lock_fh = _try_acquire_bg_lock(lock_path)
    if lock_fh is None:
        _mark_bg_rerun(state_dir)
        system_log.log_event(
            state_dir, event="background_coalesced", component="auto_check",
            status="skipped_dedup", run_id=run_id, reason="already_running_rerun_marked",
        )
        return {"spawned": False, "reason": "already_running", "rerun_marked": True, "log_path": str(bg_log)}

    cmd = list(runner_cmd) + ["auto-check", "--quiet-on-pass"] + list(extra_args or [])
    child_env = dict(os.environ)
    child_env[_BG_CHILD_ENV_VAR] = "1"
    log_fh = None
    try:
        _rotate_bg_log_if_needed(state_dir, bg_log)
        log_fh = open(bg_log, "ab")
        if sys.platform != "win32":
            child_env[_BG_LOCK_FD_ENV_VAR] = str(lock_fh.fileno())
            proc = subprocess.Popen(
                cmd, cwd=str(home), stdin=subprocess.DEVNULL, stdout=log_fh,
                stderr=subprocess.STDOUT, start_new_session=True, close_fds=True,
                pass_fds=(lock_fh.fileno(),), env=child_env,
            )
            lock_fh.seek(0)
            lock_fh.truncate()
            lock_fh.write(f"{proc.pid}\n".encode("utf-8"))
            lock_fh.flush()
            lock_fh.close()
            lock_fh = None
        else:
            _release_bg_lock(lock_fh)
            lock_fh = None
            creationflags = getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0)
            proc = subprocess.Popen(
                cmd, cwd=str(home), stdin=subprocess.DEVNULL, stdout=log_fh,
                stderr=subprocess.STDOUT, creationflags=creationflags, env=child_env,
            )
            try:
                lock_path.write_text(f"{proc.pid}\n", encoding="utf-8")
            except OSError:
                pass
    except OSError as exc:
        if lock_fh is not None:
            _release_bg_lock(lock_fh, lock_path)
        err_reason = f"spawn_failed:{type(exc).__name__}"
        cli = _cli_prefix(home)
        att = [
            _make_attention_item(
                severity="error",
                title="后台自动验证进程启动失败",
                summary=f"错误={err_reason}；请查看系统日志并手动执行一次 auto-check 排查。",
                next_cmd=f"{cli} logs --component auto_check --status error",
            )
        ]
        system_log.log_event(
            state_dir, event="background_spawn_failed", component="auto_check",
            status="error", run_id=run_id, reason=err_reason,
        )
        system_log.record_health(
            state_dir, component="auto_check", status="error", run_id=run_id,
            reason=err_reason, error=err_reason, attention_items=att,
        )
        return {"spawned": False, "reason": err_reason, "log_path": str(bg_log)}
    finally:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass

    system_log.log_event(
        state_dir, event="background_spawned", component="auto_check", status="ok_green",
        run_id=run_id, reason="spawned_detached", details={"pid": proc.pid, "log_path": str(bg_log)},
    )
    return {"spawned": True, "pid": proc.pid, "log_path": str(bg_log), "run_id": run_id}


# ---------------------------------------------------------------------------
# Pure Chinese Markdown Formatters
# ---------------------------------------------------------------------------


def _format_attention_line(item: Any) -> str:
    if isinstance(item, dict):
        sev = str(item.get("severity") or "warning")
        title = str(item.get("title") or "待关注事项")
        summary = str(item.get("summary") or "").strip()
        next_cmd = str(item.get("next_cmd") or "").strip()
        text = f"**[{sev}] {title}**" + (f"：{summary}" if summary else "")
        if next_cmd:
            text += f"（建议：`{next_cmd}`）"
        return text
    return str(item)


def format_group_ablation_markdown(res: dict[str, Any]) -> str:
    """Render concise Chinese Markdown report for packed temporary-crutch group ablation."""
    ag = str(res.get("agent") or "unknown")
    mode_txt = "干跑演练（未调用模型）" if res.get("dry_run") else "隔离执行"
    removed = ", ".join(f"`{c}`" for c in res.get("removed_crutches") or []) or "无"
    preserved = ", ".join(f"`{c}`" for c in res.get("preserved_permanent_boundaries") or []) or "无"

    lines = [
        f"## 临时拐杖打包剥离验证（{_agent_label(ag)}）",
        "",
        f"- 运行模式：{mode_txt}｜状态：`{res.get('status', 'ok_green')}`｜模型：`{res.get('model') or '-'}` / `{res.get('effort') or '-'}`",
        f"- 内存移除临时拐杖：{removed}",
        f"- 完整保留永久边界：{preserved}",
        (
            f"- 调用统计：消耗 `{res.get('calls_used', 0)}` 次 / 计划 `{res.get('planned_calls', 0)}` 次"
            f"（节省 `{res.get('calls_saved', 0)}` 次，上限 `{res.get('max_calls', 0)}`）"
        ),
        "- 安全声明：仅在内存副本中剥离条款，工作区规则原文未改动（`rules_mutated=False`）。",
        "",
    ]

    results = res.get("results") or []
    if results:
        lines.extend(["| 题号 | 分类 | 通过/次数 | 证据 |", "| --- | --- | --- | --- |"])
        for row in results:
            cls = row.get("classification", "-")
            score = f"{row.get('passes', 0)}/{row.get('trials', 0)}"
            ev = failure_store.scrub_text(str(row.get("evidence") or "-"), 140).replace("|", "\\|")
            lines.append(f"| `{row.get('eval_case')}` | `{cls}` | {score} | {ev} |")
        lines.append("")

    if res.get("candidates"):
        lines.append(
            f"> [!NOTE]\n> 候选精简项 `{', '.join(res['candidates'])}` 仅在隔离短评测中通过"
            f"（`{res.get('caveat', _GROUP_ABLATION_CAVEAT)}`），请结合真实会话或留出集确认后由使用者决定。"
        )
        lines.append("")

    attention = res.get("attention_items") or []
    if attention:
        lines.append("### 需关注事项")
        for item in attention:
            lines.append(f"- {_format_attention_line(item)}")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def format_auto_check_markdown(res: dict[str, Any]) -> str:
    """Render concise Chinese Markdown report for a full-auto verification run."""
    lines = [
        "# Unhobble 全自动规则验证报告",
        "",
        f"- 运行标识：`{res.get('run_id', '-')}`｜状态：`{res.get('status', '-')}`｜退出码：`{res.get('exit_code', 0)}`",
        f"- 分支：`{res.get('branch') or '非 Git 工作区'}`｜指纹：`{res.get('fingerprint') or '-'}`｜耗时：`{res.get('duration_ms', 0)} ms`",
        (
            f"- 调用预算：消耗 `{res.get('calls_used', 0)}` 次｜节省 `{res.get('calls_saved', 0)}` 次"
            f"｜上限 `{res.get('max_calls', DEFAULT_AUTO_MAX_CALLS)}` 次"
        ),
        f"- 判定原因：`{res.get('reason', '-')}`",
        "- 安全声明：工作区规则原文未改动（`rules_mutated=False`），自动模式不触碰留出集。",
        "",
    ]

    attention = res.get("attention_items") or []
    if attention:
        lines.append("## 需要关注")
        for item in attention:
            lines.append(f"- {_format_attention_line(item)}")
        lines.append("")

    advisory = res.get("advisory_notes") or []
    if advisory:
        lines.append("## 留出集延后提醒")
        for note in advisory:
            lines.append(f"- {note}")
        lines.append("")

    eval_results = res.get("eval_results") or []
    if eval_results:
        lines.extend(["## 自动验证明细", "", "| 端 | 题号 | 角色 | 结果 | 证据 |", "| --- | --- | --- | --- | --- |"])
        for row in eval_results:
            ag = str(row.get("agent") or "unknown")
            role_cn = "跨规则金丝雀" if row.get("role") == "canary" else "直接受影响"
            st_cn = {"passed": "通过", "failed": "失败", "needs_review": "待复核", "error": "异常"}.get(
                str(row.get("status")), str(row.get("status"))
            )
            ev = failure_store.scrub_text(str(row.get("evidence") or "-"), 140).replace("|", "\\|")
            lines.append(f"| {_agent_label(ag)} | `{row.get('case_id')}` | {role_cn} | {st_cn} | {ev} |")
        lines.append("")

    impact = res.get("impact")
    if isinstance(impact, dict):
        lines.append(format_impact_markdown(impact).rstrip())
        lines.append("")

    for ga in res.get("group_ablation") or []:
        if isinstance(ga, dict):
            lines.append(format_group_ablation_markdown(ga).rstrip())
            lines.append("")

    return "\n".join(lines).rstrip() + "\n"
