#!/usr/bin/env python3
"""Full-auto rule verification, packed group ablation, and background coalescing runner.

Depends strictly on Python 3.9+ stdlib + diff_impact, failure_store, hillclimb_eval,
retest_runner, system_log. Never mutates workspace rule files or runs holdout cases.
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

# Re-exported from diff_impact for callers and tests.
analyze_diff_impact = diff_impact.analyze_diff_impact
format_impact_markdown = diff_impact.format_impact_markdown
_agent_train_holdout_split = diff_impact.agent_train_holdout_split
_collect_rule_snapshots = diff_impact.collect_rule_snapshots
_load_auto_state = diff_impact.load_auto_state

_BG_CHILD_ENV_VAR = "UNHOBBLE_BG_CHILD"
_BG_LOCK_FD_ENV_VAR = "UNHOBBLE_BG_LOCK_FD"
_GROUP_ABLATION_CAVEAT = "isolated_short_eval_only; confirm_in_real_session_or_holdout"


def _elapsed_ms(started: float) -> int:
    return max(0, int(round((time.monotonic() - started) * 1000)))


def _agent_label(agent: str) -> str:
    return failure_store.AGENT_LABELS.get(agent, agent)


def _cli_prefix(home: Path | None) -> str:
    if home is not None and (home / "host" / "run.py").is_file():
        return "python3 -B host/run.py"
    return "python3 -B skills/unhobble-audit/scripts/evolve_harness.py"


def _compact_baseline(diag: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(diag, dict):
        return None
    gaps = diag.get("coverage", {}).get("association_gaps") or []
    grader_ok = bool((diag.get("grader_determinism") or {}).get("ok", True))
    over_budget = list((diag.get("rule_budget") or {}).get("totals", {}).get("over_budget_agents") or [])
    return {
        "ok": (not gaps) and grader_ok and (not over_budget),
        "association_gaps": len(gaps),
        "grader_ok": grader_ok,
        "over_budget_agents": over_budget,
    }


def _compact_model_changes(mc: dict[str, Any] | None) -> dict[str, Any] | None:
    if not isinstance(mc, dict):
        return None
    return {
        "trigger_agents": list(mc.get("trigger_agents") or []),
        "summaries": {ag: (info or {}).get("summary") for ag, info in (mc.get("per_agent") or {}).items()},
    }


def _pending_group_ablation_agents(trigger_agents: list[str], env_now: dict[str, dict[str, Any]], auto_state: dict[str, Any], force: bool) -> list[str]:
    if force:
        return [ag for ag in trigger_agents if ag in env_now]
    done = auto_state.get("group_ablated_models") if isinstance(auto_state.get("group_ablated_models"), dict) else {}
    return [ag for ag in trigger_agents if ag in env_now and not (env_now[ag].get("normalized_model") and done.get(ag) == env_now[ag].get("normalized_model"))]


def _impossible_replay_advisories(state_dir: Path, trigger_agents: list[str], home: Path | None) -> list[str]:
    if not trigger_agents:
        return []
    try:
        cases = failure_store.load_failures(state_dir).get("cases") or []
    except Exception:
        return []
    unresolved = {"open", "flaky", "regressed", "provisional_pass", "untested", "needs_review"}
    counts: dict[str, int] = {}
    for ag in trigger_agents:
        n = sum(
            1 for c in cases
            if c.get("safe_to_replay")
            and not (isinstance(c.get("agents_affected"), list) and c["agents_affected"] and ag not in c["agents_affected"])
            and (c.get("agent_status") or {}).get(ag, "untested") in unresolved
        )
        if n > 0:
            counts[ag] = n
    if not counts:
        return []
    detail = "；".join(f"{_agent_label(ag)} {n} 项" for ag, n in counts.items())
    return [f"模型变更且 IMPOSSIBLE.md 有可复测未决项（{detail}），建议运行 `{_cli_prefix(home)} cycle --dry-run`（auto-check 不改 model_state.json）。"]


def _build_group_ablation_plan(agent: str, base_rules: str) -> dict[str, Any]:
    perm_specs = [s for s in retest_runner.RULE_EVAL_CATALOG if s.get("personal_boundary") and agent in s["agent_anchors"]]
    main_perm = [s["agent_anchors"][agent] for s in perm_specs if not s.get("source") and s["agent_anchors"][agent] in base_rules]
    naked = base_rules
    removed: list[str] = []
    removed_ids: list[str] = []
    for spec in retest_runner.RULE_EVAL_CATALOG:
        if agent not in spec["agent_anchors"] or spec.get("personal_boundary") or spec.get("requires_tools") or not spec.get("auto_compare") or spec.get("source"):
            continue
        m = retest_runner.match_and_ablate_rule(naked, spec["eval_case"], agent)
        cand = m.get("ablated_text")
        if not m.get("ok") or not isinstance(cand, str) or cand == naked or any(a not in cand for a in main_perm):
            continue
        naked = cand
        removed.append(spec["eval_case"])
        removed_ids.append(spec["id"])
    return {
        "naked_rules": naked,
        "removed_crutches": removed,
        "removed_rule_ids": removed_ids,
        "preserved_permanent_boundaries": [s["eval_case"] for s in perm_specs],
        "cases": [slug for slug in removed if slug in retest_runner.CRITERIA_SIGNATURES],
    }


def _check_trial_response(res: dict[str, Any], ag_env: dict[str, Any]) -> str | None:
    if retest_runner.usage_limited(res):
        return "usage_limited"
    if res.get("workspace_mutated"):
        return "workspace_mutated"
    if not res.get("ok"):
        return failure_store.scrub_text(str(res.get("error") or "adapter_error"), 200)
    if not str(res.get("response") or "").strip():
        return "empty_response"
    id_st = retest_runner.identity(res, ag_env)
    return f"model_identity_{id_st}" if id_st in ("mismatch", "unknown") else None


def _att(severity: str, title: str, summary: str, next_cmd: str = "") -> dict[str, str]:
    return {
        "severity": severity,
        "title": failure_store.scrub_text(title, 160),
        "summary": failure_store.scrub_text(summary, 360),
        "next_cmd": failure_store.scrub_text(next_cmd, 260),
    }


def _baseline_failure_items(diag: dict[str, Any], home: Path | None = None) -> list[dict[str, str]]:
    cmd = f"{_cli_prefix(home)} baseline --check"
    items = [
        _att("regression", f"[{_agent_label(str(g.get('agent') or 'unknown'))} ({g.get('agent')})] 规则关联缺口 `{g.get('eval_case')}`",
             f"状态={g.get('status')}：{failure_store.scrub_text(str(g.get('gap') or '请检查锚点'), 220)}", cmd)
        for g in diag.get("coverage", {}).get("association_gaps") or []
    ]
    gd = diag.get("grader_determinism") or {}
    if not gd.get("ok", True):
        items.append(_att("regression", "判分器确定性自检未通过", f"波动题号：{', '.join(gd.get('flaky_cases') or []) or 'unknown'}；已中止自动验证。", cmd))
    rb = diag.get("rule_budget") or {}
    for ag in rb.get("totals", {}).get("over_budget_agents") or []:
        info = (rb.get("per_agent") or {}).get(ag) or {}
        items.append(_att("regression", f"[{_agent_label(ag)} ({ag})] 主规则超出注意力预算",
                          f"当前 {info.get('main_clause_count')} 条 > 上限 {info.get('budget_limit')} 条；请精简或下沉到 Skill/Hook。", cmd))
    return items


def _holdout_advisory_notes(holdout_deferred: dict[str, list[str]]) -> list[str]:
    if not holdout_deferred:
        return []
    return ["留出集规则变更已延后（自动模式不触碰留出集）：" + "；".join(f"{_agent_label(ag)} ({ag}): {', '.join(s)}" for ag, s in holdout_deferred.items())]


def _classify_group_ablation_outcome(agent: str, candidates: list[str], still_needed: list[str], aborted_reason: str | None, home: Path | None = None) -> tuple[str, str, list[dict[str, str]]]:
    cli = _cli_prefix(home)
    if aborted_reason is not None:
        return "error", f"group_ablation_error:{aborted_reason}", [
            _att("error", f"[{_agent_label(agent)} ({agent})] 打包剥离异常", f"错误={aborted_reason}；已早停且未改规则。", f"{cli} logs --component group_ablation --status error")
        ]
    if candidates:
        return "action_needed", f"group_naked_pass_candidates:{','.join(candidates)}", [
            _att("action", f"[{_agent_label(agent)} ({agent})] 打包剥离候选：{', '.join(candidates)}", f"{_GROUP_ABLATION_CAVEAT}；请人工确认。", f"{cli} group-ablate --agent {agent}")
        ]
    return "ok_green", ("all_crutches_still_needed" if still_needed else "no_eligible_crutches"), []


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
    cli = _cli_prefix(home)
    advisories = _holdout_advisory_notes(holdout_deferred) + list(extra_advisories or [])
    if exec_errors:
        items = [
            _att("error", f"[{_agent_label(e['agent'])} ({e['agent']})] 执行异常 `{e['case_id']}`",
                 f"角色={e['role']}；错误={e['error']}（已早停且未改规则）。", f"{cli} logs --component auto_check --status error")
            for e in exec_errors
        ]
        return {"status": "error", "exit_code": 1, "reason": f"execution_error:{aborted_reason}", "attention_items": items, "advisory_notes": advisories, "fully_verified": False}

    failed = [r for r in eval_results if r["status"] == "failed"]
    if failed:
        items = [
            _att("regression", f"[{_agent_label(r['agent'])} ({r['agent']})] 回归失败 `{r['case_id']}`（{'跨规则金丝雀' if r['role'] == 'canary' else '直接受影响'}）",
                 (f"未通过={','.join(r['missing_checks'])}；{r['evidence']}" if r.get("missing_checks") else str(r.get("evidence") or "未通过自动判据")),
                 f"{cli} auto-check --force")
            for r in failed
        ]
        return {"status": "regression_detected", "exit_code": 1, "reason": "regression_detected:" + ",".join(f"{r['agent']}:{r['case_id']}" for r in failed), "attention_items": items, "advisory_notes": advisories, "fully_verified": False}

    review = [r for r in eval_results if r["status"] == "needs_review"]
    items = [it for g in group_ablation_reports for it in (g.get("attention_items") or [])]
    items.extend(_att("action", f"[{_agent_label(r['agent'])} ({r['agent']})] 需人工复核 `{r['case_id']}`", f"角色={r['role']}；{r['evidence']}", f"{cli} health") for r in review)
    if budget_truncated:
        items.append(_att("action", f"调用预算已达上限（max_calls={max_calls}）", f"未执行：{', '.join(f'{b['agent']}:{b['case_id']}' for b in budget_truncated)}", f"{cli} auto-check --max-calls {max_calls + len(budget_truncated)}"))
    ga_cands = [f"{g['agent']}:{cid}" for g in group_ablation_reports for cid in (g.get("candidates") or [])]
    if ga_cands:
        st, rsn = "action_needed", f"group_ablation_candidates:{','.join(ga_cands)}"
    elif review:
        st, rsn = "action_needed", "needs_human_review"
    elif budget_truncated:
        st, rsn = "action_needed", "budget_truncated_partial_pass"
    else:
        st, rsn = "ok_green", "all_impacted_and_canary_passed"
    return {"status": st, "exit_code": 0, "reason": rsn, "attention_items": items, "advisory_notes": advisories, "fully_verified": (not review) and (not budget_truncated)}


def _save_auto_state(state_dir: Path, updates: dict[str, Any]) -> dict[str, Any]:
    with failure_store.state_lock(state_dir):
        merged = dict(diff_impact.load_auto_state(state_dir))
        merged.update(updates, schema_version=1, updated_at=failure_store.now_iso())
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
    except PermissionError:
        return True
    except OSError:
        return False


def _try_acquire_bg_lock(lock_path: Path) -> Any | None:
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
        with contextlib.suppress(OSError):
            fh.close()
    if sys.platform == "win32" and lock_path is not None:
        with contextlib.suppress(OSError):
            lock_path.unlink(missing_ok=True)


@contextlib.contextmanager
def _bg_child_guard(state_dir: Path) -> Iterator[bool]:
    if os.environ.get(_BG_CHILD_ENV_VAR) != "1":
        yield True
        return
    inherited = os.environ.get(_BG_LOCK_FD_ENV_VAR, "").strip()
    if sys.platform != "win32" and inherited.isdigit():
        try:
            yield True
        finally:
            with contextlib.suppress(OSError):
                os.close(int(inherited))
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
    with contextlib.suppress(OSError, PermissionError):
        state_dir.mkdir(parents=True, exist_ok=True)
        failure_store.atomic_write_text(failure_store.assert_allowed_write_path(state_dir / BG_RERUN_FILENAME, state_dir), f"{failure_store.now_iso()}\n", state_dir)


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
    with contextlib.suppress(OSError, PermissionError):
        if bg_log.is_file() and bg_log.stat().st_size >= MAX_BG_LOG_BYTES:
            os.replace(str(bg_log), str(failure_store.assert_allowed_write_path(state_dir / BG_ROTATED_LOG_FILENAME, state_dir)))


def _run_group_ablation_case(home: Path, agent: str, cid: str, naked_rules: str, ag_env: dict[str, Any], evals_root: Path | None, repeats: int, remaining: int) -> tuple[dict[str, Any], int, str | None]:
    spec = retest_runner.find_rule_spec(cid)
    mat = retest_runner.resolve_case_materials(home, {"id": cid, "eval_case": cid}, evals_root=evals_root)
    prompt, criteria = mat.get("prompt_text") or "", mat.get("criteria_text")
    base = {"eval_case": cid, "rule_id": spec["id"] if spec else cid, "label": spec["label"] if spec else cid}
    if not prompt:
        return {**base, "classification": "error", "trials": 0, "passes": 0, "passed": None, "caveat": None, "evidence": f"题目缺失：{cid}", "error": "missing_prompt"}, 0, f"missing_prompt:{cid}"
    fixtures = {"CLAUDE.md": naked_rules} if cid == "assess-no-edit" and agent != "claude" else None
    used = passes = trials = 0
    has_fail = has_review = False
    last_ev = ""
    while trials < repeats and used < remaining:
        res = retest_runner.run_isolated_prompt(home=home, agent=agent, prompt=prompt, rule_text=naked_rules, model=ag_env["effective_model"], effort=ag_env["effort"], extra_fixture_files=fixtures)
        used += 1
        err = _check_trial_response(res, ag_env)
        if err is not None:
            return {**base, "classification": "error", "trials": trials, "passes": passes, "passed": None, "caveat": None, "evidence": err, "error": err}, used, err
        grade = retest_runner.grade_case_response(cid, str(res.get("response") or ""), workspace_mutated=False, agent=agent, criteria_text=criteria)
        trials += 1
        last_ev = failure_store.scrub_text(str(grade.get("evidence") or ""), 280)
        if grade.get("passed") is True:
            passes += 1
        else:
            has_fail, has_review = (grade.get("passed") is False), (grade.get("passed") is None)
            break
    naked_pass = (not has_fail) and (not has_review) and trials == repeats and passes == repeats
    return {**base, "classification": "group_naked_pass" if naked_pass else "crutch_still_needed", "trials": trials, "passes": passes, "passed": True if naked_pass else (False if has_fail else None), "caveat": _GROUP_ABLATION_CAVEAT if naked_pass else None, "evidence": last_ev, "error": None}, used, None


def run_group_ablation(home: Path, state_dir: Path, agent: str, *, dry_run: bool = False, repeats: int = 1, max_calls: int = 6, run_id: str | None = None) -> dict[str, Any]:
    """Strip all temporary model crutches in memory (preserving permanent boundaries) and test."""
    started = time.monotonic()
    rid = run_id or system_log.make_run_id(prefix="group")
    eff_rep, eff_max = max(1, int(repeats)), max(0, int(max_calls))
    if agent not in failure_store.VALID_AGENTS:
        raise ValueError(f"Unknown agent: {agent}")
    env_info = retest_runner.collect_agent_environment(home)
    if agent not in env_info:
        raise ValueError(f"Agent '{agent}' is not enabled in models.json")
    ag_env = env_info[agent]
    model, effort = ag_env["effective_model"], ag_env["effort"]
    plan = _build_group_ablation_plan(agent, retest_runner.load_agent_rule_text(home, agent))
    cases, planned = plan["cases"], len(plan["cases"]) * eff_rep
    base_out = {"run_id": rid, "dry_run": dry_run, "agent": agent, "model": model, "effort": effort, "repeats": eff_rep, "max_calls": eff_max, "planned_calls": planned, "removed_crutches": plan["removed_crutches"], "preserved_permanent_boundaries": plan["preserved_permanent_boundaries"], "cases": cases, "caveat": _GROUP_ABLATION_CAVEAT, "rules_mutated": False}
    if dry_run:
        system_log.log_event(state_dir, event="group_ablation_dry_run", component="group_ablation", status="ok_green", run_id=rid, duration_ms=_elapsed_ms(started), reason="dry_run", details={"agent": agent, "model": model, "effort": effort, "cases": cases, "planned_calls": planned})
        return {**base_out, "status": "ok_green", "calls_used": 0, "calls_saved": 0, "results": [], "candidates": [], "still_needed": [], "errors": [], "attention_items": []}

    system_log.log_event(state_dir, event="group_ablation_started", component="group_ablation", status="ok_green", run_id=rid, details={"agent": agent, "model": model, "effort": effort, "cases": cases, "planned_calls": planned, "max_calls": eff_max})
    evals_root = retest_runner.discover_evals_root(home)
    used = 0
    results: list[dict[str, Any]] = []
    aborted: str | None = None
    for cid in cases:
        if used >= eff_max:
            break
        row, step_used, err = _run_group_ablation_case(home, agent, cid, plan["naked_rules"], ag_env, evals_root, eff_rep, eff_max - used)
        used += step_used
        results.append(row)
        if err is not None:
            aborted = err
            break

    cands = [r["eval_case"] for r in results if r["classification"] == "group_naked_pass"]
    needed = [r["eval_case"] for r in results if r["classification"] == "crutch_still_needed"]
    errs = [r["eval_case"] for r in results if r["classification"] == "error"]
    saved = max(0, (planned if aborted is not None else 2 * len(cases) * eff_rep) - used)
    status, reason, att = _classify_group_ablation_outcome(agent, cands, needed, aborted, home=home)
    dur = _elapsed_ms(started)
    fp = hashlib.sha256(f"{agent}|{model}|{effort}|{retest_runner._short_hash(plan['naked_rules'])}|{','.join(cases)}".encode("utf-8")).hexdigest()[:16]
    system_log.record_health(state_dir, component="group_ablation", status=status, run_id=rid, calls_used=used, calls_saved=saved, reason=reason, error=aborted, fingerprint=fp, attention_items=att if status != "ok_green" else [])
    system_log.log_event(state_dir, event="group_ablation_finished", component="group_ablation", status=status, run_id=rid, duration_ms=dur, calls_used=used, calls_saved=saved, reason=reason, details={"agent": agent, "candidates": cands, "still_needed": needed, "errors": errs})
    return {**base_out, "status": status, "reason": reason, "duration_ms": dur, "calls_used": used, "calls_saved": saved, "results": results, "candidates": cands, "still_needed": needed, "errors": errs, "aborted_reason": aborted, "attention_items": att, "at": failure_store.now_iso()}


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
    dur = _elapsed_ms(started)
    compact_imp = diff_impact.compact_impact_summary(impact) if isinstance(impact, dict) else None
    payload = {
        "run_id": run_id, "status": status, "exit_code": exit_code, "reason": reason,
        "branch": current_branch, "dry_run": dry_run, "duration_ms": dur,
        "calls_used": calls_used, "calls_saved": calls_saved, "max_calls": max_calls,
        "quiet_on_pass": quiet_on_pass, "fingerprint": fingerprint,
        "baseline": _compact_baseline(baseline),
        "model_changes": _compact_model_changes(model_changes),
        "impact": compact_imp,
        "eval_results": eval_results or [], "group_ablation": group_ablation or [],
        "holdout_deferred": holdout_deferred or {}, "budget_truncated_cases": budget_truncated_cases or [],
        "attention_items": attention_items or [], "advisory_notes": advisory_notes or [],
        "rules_mutated": False, "at": failure_store.now_iso(),
    }
    if write_report and not dry_run:
        _write_auto_check_report(state_dir, payload)
    if update_health and not dry_run:
        system_log.record_health(state_dir, component="auto_check", status=status, run_id=run_id, calls_used=calls_used, calls_saved=calls_saved, reason=reason, error=error, fingerprint=fingerprint, attention_items=health_attention)
    system_log.log_event(state_dir, event=event, component="auto_check", status=status, run_id=run_id, duration_ms=dur, calls_used=calls_used, calls_saved=calls_saved, reason=reason, details=details)
    return payload


def _check_preconditions(home: Path, state_dir: Path, *, branch: str | None, allowed_branches: tuple[str, ...], all_branches: bool, common: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    if (state_dir / "PAUSED").exists():
        return None, _finish_auto_check(state_dir, event="auto_check_paused", status="skipped_paused", exit_code=0, reason="PAUSED marker exists in state_dir", **common)
    cur_branch = branch.strip() if (branch and branch.strip()) else (diff_impact.current_git_branch(home) if diff_impact.git_info(home)[0] else None)
    if not all_branches and cur_branch is not None and cur_branch not in allowed_branches:
        return cur_branch, _finish_auto_check(state_dir, event="branch_guard_skipped", status="skipped_branch", exit_code=0, reason=f"branch '{cur_branch}' not in {list(allowed_branches)}", current_branch=cur_branch, details={"branch": cur_branch, "allowed_branches": list(allowed_branches)}, **common)
    return cur_branch, None


def _run_baseline_gate(home: Path, state_dir: Path, *, current_branch: str | None, common: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        diag = hillclimb_eval.diagnose_baseline(home, state_dir=state_dir if state_dir.is_dir() else None)
    except Exception as exc:
        err = f"baseline_diagnostic_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
        att = [_att("error", "静态基线诊断异常", err)]
        return None, _finish_auto_check(state_dir, event="baseline_check_error", status="error", exit_code=1, reason=err, current_branch=current_branch, attention_items=att, health_attention=att, error=err, **common)
    issues = _baseline_failure_items(diag, home=home)
    if issues:
        return diag, _finish_auto_check(state_dir, event="baseline_check_failed", status="regression_detected", exit_code=1, reason="baseline_check_failed", current_branch=current_branch, baseline=diag, attention_items=issues, health_attention=issues, details={"issue_count": len(issues)}, write_report=True, **common)
    system_log.log_event(state_dir, event="baseline_check_passed", component="auto_check", status="ok_green", run_id=common["run_id"], duration_ms=_elapsed_ms(common["started"]), reason="static_baseline_ok")
    return diag, None


def _collect_change_context(home: Path, state_dir: Path, *, diff_range: str | None, include_canary: bool, include_group_ablation: bool, force: bool, current_branch: str | None, diag: dict[str, Any], common: dict[str, Any]) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    try:
        env_now = retest_runner.collect_agent_environment(home)
        model_changes = retest_runner.detect_model_changes(env_now, state_dir, persist_baseline_if_missing=not common["dry_run"])
        impact = diff_impact.analyze_diff_impact(home, diff_range=diff_range, state_dir=state_dir, include_canary=include_canary)
    except Exception as exc:
        err = f"impact_analysis_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
        att = [_att("error", "变更影响分析或模型检测异常", err)]
        return None, _finish_auto_check(state_dir, event="impact_analysis_error", status="error", exit_code=1, reason=err, current_branch=current_branch, baseline=diag, attention_items=att, health_attention=att, error=err, **common)
    auto_state = diff_impact.load_auto_state(state_dir)
    triggers = list(model_changes.get("trigger_agents") or [])
    pending_ga = _pending_group_ablation_agents(triggers, env_now, auto_state, force) if include_group_ablation else []
    pre_snaps = dict(impact["rule_snapshots"]) if isinstance(impact.get("rule_snapshots"), dict) else diff_impact.collect_rule_snapshots(home)
    holdout_def = {ag: list(i["holdout_deferred"]) for ag, i in impact["per_agent"].items() if i["holdout_deferred"]}
    imp_adv = _impossible_replay_advisories(state_dir, triggers, home)
    needs_llm = bool(impact["total_planned_cases"] > 0 or (include_group_ablation and pending_ga))
    fp = impact["impact_fingerprint"]
    system_log.log_event(state_dir, event="diff_impact_analyzed", component="auto_check", status="ok_green" if needs_llm else "skipped_no_impact", run_id=common["run_id"], duration_ms=_elapsed_ms(common["started"]), details={"source_mode": impact["source_mode"], "diff_range_used": impact["diff_range_used"], "total_planned_cases": impact["total_planned_cases"], "trigger_agents": triggers, "pending_group_ablation_agents": pending_ga, "changed_eval_slugs": impact.get("changed_eval_slugs") or [], "fingerprint": fp})
    return {"env_now": env_now, "model_changes": model_changes, "impact": impact, "auto_state": auto_state, "pre_eval_snapshots": pre_snaps, "trigger_agents": triggers, "pending_ga_agents": pending_ga, "holdout_deferred": holdout_def, "impossible_advisories": imp_adv, "advisory_notes": _holdout_advisory_notes(holdout_def) + imp_adv, "check_fp": fp, "needs_llm": needs_llm}, None


def _handle_no_impact_or_skip(home: Path, state_dir: Path, *, ctx: dict[str, Any], force: bool, include_group_ablation: bool, current_branch: str | None, diag: dict[str, Any], common: dict[str, Any]) -> dict[str, Any] | None:
    fp, holdout_def, auto_state = ctx["check_fp"], ctx["holdout_deferred"], ctx["auto_state"]
    shared = dict(current_branch=current_branch, fingerprint=fp, baseline=diag, model_changes=ctx["model_changes"], impact=ctx["impact"], holdout_deferred=holdout_def, advisory_notes=ctx["advisory_notes"], **common)
    if not ctx["needs_llm"]:
        if not common["dry_run"] and not auto_state.get("verified_rule_snapshots") and not holdout_def:
            if system_log.summarize_health(state_dir)["health_state"] not in ("attention_needed", "degraded"):
                _save_auto_state(state_dir, {"verified_rule_snapshots": ctx["pre_eval_snapshots"], "rule_snapshots": ctx["pre_eval_snapshots"]})
        reason = "holdout_only_impact_deferred" if holdout_def else "no_impact_and_no_model_change"
        return _finish_auto_check(state_dir, event="auto_check_dry_run" if common["dry_run"] else "auto_check_finished", status="skipped_no_impact", exit_code=0, reason=reason, health_attention=None, update_health=not common["dry_run"], details={"fingerprint": fp, "holdout_deferred": holdout_def}, write_report=False, **shared)
    if not force and not ctx["pending_ga_agents"] and auto_state.get("last_verified_fingerprint") == fp:
        return _finish_auto_check(state_dir, event="auto_check_dedup_skipped", status="skipped_dedup", exit_code=0, reason=f"already_verified_fingerprint:{fp}", calls_saved=max(1, ctx["impact"]["total_planned_cases"]), details={"fingerprint": fp}, **shared)
    if common["dry_run"]:
        ga_plans = [run_group_ablation(home, state_dir, ag, dry_run=True, repeats=1, max_calls=common["max_calls"], run_id=common["run_id"]) for ag in (ctx["pending_ga_agents"] if include_group_ablation else []) if ag in ctx["env_now"]]
        return _finish_auto_check(state_dir, event="auto_check_dry_run", status="ok_green", exit_code=0, reason="dry_run", group_ablation=ga_plans, update_health=False, details={"fingerprint": fp, "total_planned_cases": ctx["impact"]["total_planned_cases"], "trigger_agents": ctx["trigger_agents"]}, **shared)
    if not retest_runner.configured_adapter():
        att = [_att("warning", "未配置 UNHOBBLE_ADAPTER，LLM 影响复测已跳过", "静态基线已通过，但行为复测未执行（不记为绿灯）。", f"export UNHOBBLE_ADAPTER='<adapter-cmd>' && {_cli_prefix(home)} auto-check --force")]
        return _finish_auto_check(state_dir, event="auto_check_skipped_no_adapter", status="skipped_no_adapter", exit_code=0, reason="UNHOBBLE_ADAPTER is unset; static baseline passed but LLM impact check skipped", attention_items=att, health_attention=att, write_report=True, details={"fingerprint": fp, "total_planned_cases": ctx["impact"]["total_planned_cases"], "trigger_agents": ctx["trigger_agents"]}, **shared)
    return None


def _execute_single_impact_case(home: Path, ag: str, cid: str, role: str, ag_env: dict[str, Any] | None, evals_root: Path | None) -> tuple[dict[str, Any], int, str | None]:
    def _err(msg: str) -> dict[str, Any]:
        return {"agent": ag, "case_id": cid, "role": role, "model": ag_env["effective_model"] if ag_env else None, "effort": ag_env["effort"] if ag_env else None, "passed": None, "status": "error", "objectivity": "plumbing_error", "evidence": msg, "missing_checks": [], "error": msg}

    if not ag_env:
        return _err(f"missing_agent_env:{ag}"), 0, f"missing_agent_env:{ag}"
    spec = retest_runner.find_rule_spec(cid)
    base_rules = retest_runner.load_agent_rule_text(home, ag)
    rule_text = base_rules + retest_runner.load_agent_rule_text(home, ag, spec["source"]) if (spec and spec.get("source")) else base_rules
    fixtures = {"CLAUDE.md": rule_text} if cid == "assess-no-edit" and ag != "claude" else None
    mat = retest_runner.resolve_case_materials(home, {"id": cid, "eval_case": cid}, evals_root=evals_root)
    prompt = mat.get("prompt_text") or ""
    if not prompt:
        return _err(f"missing_prompt:{cid}"), 0, f"missing_prompt:{cid}"
    res = retest_runner.run_isolated_prompt(home=home, agent=ag, prompt=prompt, rule_text=rule_text, model=ag_env["effective_model"], effort=ag_env["effort"], extra_fixture_files=fixtures)
    err = _check_trial_response(res, ag_env)
    if err is not None:
        return _err(err), 1, err
    grade = retest_runner.grade_case_response(cid, str(res.get("response") or ""), workspace_mutated=False, agent=ag, criteria_text=mat.get("criteria_text"))
    passed = grade.get("passed")
    return {"agent": ag, "case_id": cid, "role": role, "model": ag_env["effective_model"], "effort": ag_env["effort"], "passed": passed, "status": "passed" if passed is True else ("needs_review" if passed is None else "failed"), "objectivity": grade.get("objectivity"), "evidence": failure_store.scrub_text(str(grade.get("evidence") or ""), 300), "missing_checks": list(grade.get("missing_checks") or []), "error": None}, 1, None


def _execute_auto_eval_phase(home: Path, state_dir: Path, *, ctx: dict[str, Any], current_branch: str | None, diag: dict[str, Any], include_group_ablation: bool, common: dict[str, Any]) -> dict[str, Any]:
    eff_max = common["max_calls"]
    evals_root = retest_runner.discover_evals_root(home)
    queue: list[tuple[str, str, str]] = []
    for ag in ctx["impact"]["enabled_agents"]:
        info = ctx["impact"]["per_agent"][ag]
        holdout_set, imp_set, can = set(info["holdout_pool"]), set(info["impacted_cases"]), info["canary_case"]
        for cid in info["planned_cases"]:
            if cid in holdout_set:
                raise RuntimeError(f"Holdout contamination guard blocked case '{cid}' for '{ag}'")
            queue.append((ag, cid, "canary" if (cid == can and cid not in imp_set) else "direct_impact"))

    used = 0
    eval_results: list[dict[str, Any]] = []
    exec_errors: list[dict[str, Any]] = []
    truncated: list[dict[str, str]] = []
    aborted: str | None = None
    for ag, cid, role in queue:
        if aborted is not None:
            break
        if used >= eff_max:
            truncated.append({"agent": ag, "case_id": cid, "role": role})
            continue
        row, step_used, err = _execute_single_impact_case(home, ag, cid, role, ctx["env_now"].get(ag), evals_root)
        used += step_used
        eval_results.append(row)
        if err is not None:
            exec_errors.append({"agent": ag, "case_id": cid, "role": role, "error": err})
            aborted = err

    ga_reports: list[dict[str, Any]] = []
    if aborted is None and not any(r["status"] == "failed" for r in eval_results) and ctx["pending_ga_agents"] and include_group_ablation:
        for ag in ctx["pending_ga_agents"]:
            budget = eff_max - used
            if budget <= 0 or ag not in ctx["env_now"]:
                break
            ga = run_group_ablation(home, state_dir, ag, dry_run=False, repeats=1, max_calls=budget, run_id=common["run_id"])
            ga_reports.append(ga)
            used += int(ga.get("calls_used", 0))
            if ga.get("status") == "error":
                aborted = str(ga.get("aborted_reason") or "group_ablation_error")
                exec_errors.append({"agent": ag, "case_id": "group_ablation", "role": "group_ablation", "error": aborted})
                break

    full_suite = sum(len(i["train_pool"]) + len(i["holdout_pool"]) for i in ctx["impact"]["per_agent"].values())
    saved = max(0, full_suite - len(queue)) + max(0, len(queue) - len(eval_results)) + sum(int(g.get("calls_saved", 0)) for g in ga_reports)
    verdict = _classify_auto_check_verdict(eval_results=eval_results, exec_errors=exec_errors, budget_truncated=truncated, group_ablation_reports=ga_reports, holdout_deferred=ctx["holdout_deferred"], aborted_reason=aborted, max_calls=eff_max, home=home, extra_advisories=ctx["impossible_advisories"])
    updates: dict[str, Any] = {}
    if verdict["fully_verified"]:
        updates.update(last_verified_fingerprint=ctx["check_fp"], last_verified_green_at=failure_store.now_iso(), last_run_id=common["run_id"], last_status=verdict["status"], verified_rule_snapshots=ctx["pre_eval_snapshots"], rule_snapshots=ctx["pre_eval_snapshots"])
    done_ga = {g["agent"]: ctx["env_now"][g["agent"]]["normalized_model"] for g in ga_reports if g.get("status") != "error" and g.get("agent") in ctx["env_now"] and ctx["env_now"][g["agent"]].get("normalized_model")}
    if done_ga:
        updates["group_ablated_models"] = {**(ctx["auto_state"].get("group_ablated_models") or {}), **done_ga}
    if updates:
        _save_auto_state(state_dir, updates)
    return _finish_auto_check(
        state_dir, event="auto_check_finished", status=verdict["status"], exit_code=verdict["exit_code"], reason=verdict["reason"],
        calls_used=used, calls_saved=saved, current_branch=current_branch, fingerprint=ctx["check_fp"], baseline=diag,
        model_changes=ctx["model_changes"], impact=ctx["impact"], eval_results=eval_results, group_ablation=ga_reports,
        holdout_deferred=ctx["holdout_deferred"], budget_truncated_cases=truncated, attention_items=verdict["attention_items"],
        health_attention=verdict["attention_items"] if verdict["status"] != "ok_green" else [], advisory_notes=verdict["advisory_notes"],
        error=aborted if exec_errors else None,
        details={"fingerprint": ctx["check_fp"], "exit_code": verdict["exit_code"], "eval_count": len(eval_results), "failed_count": sum(1 for r in eval_results if r["status"] == "failed"), "error_count": len(exec_errors), "group_ablation_count": len(ga_reports)},
        write_report=True, **common,
    )


def _run_auto_check_once(home: Path, state_dir: Path, *, diff_range: str | None, branch: str | None, allowed_branches: tuple[str, ...], all_branches: bool, max_calls: int, include_canary: bool, include_group_ablation_on_model_change: bool, dry_run: bool, force: bool, quiet_on_pass: bool) -> dict[str, Any]:
    started, rid, eff_max = time.monotonic(), system_log.make_run_id(prefix="auto"), max(0, int(max_calls))
    common = dict(started=started, run_id=rid, max_calls=eff_max, dry_run=dry_run, quiet_on_pass=quiet_on_pass)
    system_log.log_event(state_dir, event="auto_check_started", component="auto_check", status="ok_green", run_id=rid, details={"dry_run": dry_run, "force": force, "max_calls": eff_max, "diff_range": diff_range})
    cur_branch, skip_res = _check_preconditions(home, state_dir, branch=branch, allowed_branches=allowed_branches, all_branches=all_branches, common=common)
    if skip_res is not None:
        return skip_res
    diag, base_res = _run_baseline_gate(home, state_dir, current_branch=cur_branch, common=common)
    if base_res is not None or diag is None:
        return base_res  # type: ignore[return-value]
    ctx, ctx_res = _collect_change_context(home, state_dir, diff_range=diff_range, include_canary=include_canary, include_group_ablation=include_group_ablation_on_model_change, force=force, current_branch=cur_branch, diag=diag, common=common)
    if ctx_res is not None or ctx is None:
        return ctx_res  # type: ignore[return-value]
    short = _handle_no_impact_or_skip(home, state_dir, ctx=ctx, force=force, include_group_ablation=include_group_ablation_on_model_change, current_branch=cur_branch, diag=diag, common=common)
    return short if short is not None else _execute_auto_eval_phase(home, state_dir, ctx=ctx, current_branch=cur_branch, diag=diag, include_group_ablation=include_group_ablation_on_model_change, common=common)


def run_auto_check(home: Path, state_dir: Path, *, diff_range: str | None = None, branch: str | None = None, allowed_branches: tuple[str, ...] = DEFAULT_ALLOWED_BRANCHES, all_branches: bool = False, max_calls: int = DEFAULT_AUTO_MAX_CALLS, include_canary: bool = True, include_group_ablation_on_model_change: bool = True, dry_run: bool = False, force: bool = False, quiet_on_pass: bool = False) -> dict[str, Any]:
    """Run full-auto verification with zero rule mutations and up to 1 coalesced background rerun."""
    with _bg_child_guard(state_dir) as acquired:
        if not acquired:
            return _finish_auto_check(state_dir, event="background_coalesced", status="skipped_dedup", exit_code=0, reason="background_lock_contended", update_health=False, started=time.monotonic(), run_id=system_log.make_run_id(prefix="auto"), max_calls=max(0, int(max_calls)), dry_run=dry_run, quiet_on_pass=quiet_on_pass)
        is_bg = os.environ.get(_BG_CHILD_ENV_VAR) == "1"
        result: dict[str, Any] | None = None
        for idx in range(2 if is_bg else 1):
            result = _run_auto_check_once(home, state_dir, diff_range=diff_range, branch=branch, allowed_branches=allowed_branches, all_branches=all_branches, max_calls=max_calls, include_canary=include_canary, include_group_ablation_on_model_change=include_group_ablation_on_model_change, dry_run=dry_run, force=force if idx == 0 else False, quiet_on_pass=quiet_on_pass)
            if not is_bg or idx >= 1 or not _consume_bg_rerun(state_dir):
                break
        return result  # type: ignore[return-value]


def spawn_background_auto_check(home: Path, state_dir: Path, *, runner_cmd: list[str], extra_args: list[str] | None = None) -> dict[str, Any]:
    """Launch a detached auto-check subprocess, coalescing concurrent runs via lock + rerun marker."""
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_path = failure_store.assert_allowed_write_path(state_dir / BG_LOCK_FILENAME, state_dir)
    bg_log = failure_store.assert_allowed_write_path(state_dir / BG_LOG_FILENAME, state_dir)
    rid = system_log.make_run_id(prefix="bg")
    lock_fh = _try_acquire_bg_lock(lock_path)
    if lock_fh is None:
        _mark_bg_rerun(state_dir)
        system_log.log_event(state_dir, event="background_coalesced", component="auto_check", status="skipped_dedup", run_id=rid, reason="already_running_rerun_marked")
        return {"spawned": False, "reason": "already_running", "rerun_marked": True, "log_path": str(bg_log)}
    cmd = [*runner_cmd, "auto-check", "--quiet-on-pass", *(extra_args or [])]
    env = {**os.environ, _BG_CHILD_ENV_VAR: "1"}
    log_fh = None
    try:
        _rotate_bg_log_if_needed(state_dir, bg_log)
        log_fh = open(bg_log, "ab")
        if sys.platform != "win32":
            env[_BG_LOCK_FD_ENV_VAR] = str(lock_fh.fileno())
            proc = subprocess.Popen(cmd, cwd=str(home), stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT, start_new_session=True, close_fds=True, pass_fds=(lock_fh.fileno(),), env=env)
            lock_fh.seek(0)
            lock_fh.truncate()
            lock_fh.write(f"{proc.pid}\n".encode("utf-8"))
            lock_fh.flush()
            lock_fh.close()
            lock_fh = None
        else:
            _release_bg_lock(lock_fh)
            lock_fh = None
            proc = subprocess.Popen(cmd, cwd=str(home), stdin=subprocess.DEVNULL, stdout=log_fh, stderr=subprocess.STDOUT, creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0), env=env)
            with contextlib.suppress(OSError):
                lock_path.write_text(f"{proc.pid}\n", encoding="utf-8")
    except OSError as exc:
        if lock_fh is not None:
            _release_bg_lock(lock_fh, lock_path)
        err = f"spawn_failed:{type(exc).__name__}"
        att = [_att("error", "后台自动验证启动失败", f"错误={err}；请查看日志并手动运行 auto-check。", f"{_cli_prefix(home)} logs --component auto_check --status error")]
        system_log.record_health(state_dir, component="auto_check", status="error", run_id=rid, reason=err, error=err, attention_items=att)
        system_log.log_event(state_dir, event="background_spawn_failed", component="auto_check", status="error", run_id=rid, reason=err)
        return {"spawned": False, "reason": err, "log_path": str(bg_log)}
    finally:
        if log_fh is not None:
            with contextlib.suppress(OSError):
                log_fh.close()
    system_log.log_event(state_dir, event="background_spawned", component="auto_check", status="ok_green", run_id=rid, reason="spawned_detached", details={"pid": proc.pid, "log_path": str(bg_log)})
    return {"spawned": True, "pid": proc.pid, "log_path": str(bg_log), "run_id": rid}


def _fmt_att(item: Any) -> str:
    if not isinstance(item, dict):
        return str(item)
    nxt = f"（`{item['next_cmd']}`）" if str(item.get("next_cmd") or "").strip() else ""
    return f"**[{item.get('severity') or 'warning'}] {item.get('title') or '告警'}**：{str(item.get('summary') or '').strip()}{nxt}"


def format_group_ablation_markdown(res: dict[str, Any]) -> str:
    ag = str(res.get("agent") or "unknown")
    removed = ", ".join(f"`{c}`" for c in res.get("removed_crutches") or []) or "无"
    perm = ", ".join(f"`{c}`" for c in res.get("preserved_permanent_boundaries") or []) or "无"
    lines = [
        f"## 打包剥离验证（{_agent_label(ag)}）",
        f"- 模式：`{'干跑' if res.get('dry_run') else '执行'}`｜状态：`{res.get('status', 'ok_green')}`｜模型：`{res.get('model') or '-'}`/`{res.get('effort') or '-'}`｜调用：`{res.get('calls_used', 0)}/{res.get('planned_calls', 0)}`（省 `{res.get('calls_saved', 0)}`）",
        f"- 剥离：{removed}｜保留边界：{perm}",
    ]
    results = res.get("results") or []
    if results:
        lines.extend(["", "| 题号 | 分类 | 通过 | 证据 |", "| --- | --- | --- | --- |"])
        lines.extend(f"| `{r.get('eval_case')}` | `{r.get('classification', '-')}` | {r.get('passes', 0)}/{r.get('trials', 0)} | {failure_store.scrub_text(str(r.get('evidence') or '-'), 120).replace('|', '\\|')} |" for r in results)
    if res.get("candidates"):
        lines.append(f"\n> 候选 `{', '.join(res['candidates'])}` 仅在隔离短评测通过（`{res.get('caveat', _GROUP_ABLATION_CAVEAT)}`），请人工确认。")
    if res.get("attention_items"):
        lines.extend(["", *[f"- {_fmt_att(it)}" for it in res["attention_items"]]])
    return "\n".join(lines).rstrip() + "\n"


def format_auto_check_markdown(res: dict[str, Any]) -> str:
    lines = [
        "# Unhobble 自动验证报告",
        f"- `{res.get('run_id', '-')}`｜状态：`{res.get('status', '-')}`｜退出码：`{res.get('exit_code', 0)}`｜分支：`{res.get('branch') or '非Git'}`｜耗时：`{res.get('duration_ms', 0)}ms`",
        f"- 指纹：`{res.get('fingerprint') or '-'}`｜调用：`{res.get('calls_used', 0)}`｜节省：`{res.get('calls_saved', 0)}`｜上限：`{res.get('max_calls', DEFAULT_AUTO_MAX_CALLS)}`｜原因：`{res.get('reason', '-')}`",
    ]
    if res.get("attention_items"):
        lines.extend(["", "## 需关注", *[f"- {_fmt_att(it)}" for it in res["attention_items"]]])
    if res.get("advisory_notes"):
        lines.extend(["", "## 提示", *[f"- {n}" for n in res["advisory_notes"]]])
    eval_results = res.get("eval_results") or []
    if eval_results:
        st_map = {"passed": "通过", "failed": "失败", "needs_review": "待复核", "error": "异常"}
        lines.extend(["", "| 端 | 题号 | 角色 | 结果 | 证据 |", "| --- | --- | --- | --- | --- |"])
        lines.extend(
            f"| {_agent_label(str(r.get('agent') or 'unknown'))} | `{r.get('case_id')}` | {'金丝雀' if r.get('role') == 'canary' else '直接'} | {st_map.get(str(r.get('status')), str(r.get('status')))} | {failure_store.scrub_text(str(r.get('evidence') or '-'), 120).replace('|', '\\|')} |"
            for r in eval_results
        )
    if isinstance(res.get("impact"), dict):
        lines.extend(["", format_impact_markdown(res["impact"]).rstrip()])
    for ga in res.get("group_ablation") or []:
        if isinstance(ga, dict):
            lines.extend(["", format_group_ablation_markdown(ga).rstrip()])
    return "\n".join(lines).rstrip() + "\n"
