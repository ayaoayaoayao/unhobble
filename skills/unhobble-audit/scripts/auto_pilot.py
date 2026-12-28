#!/usr/bin/env python3
"""Diff-aware full-auto rule verification, packed group ablation, and background runner.

Strict invariants:
- Never mutates any workspace rule file (CLAUDE.md, CODEX.md, GEMINI.md, AGENTS.md,
  session-titles.md); all ablation and grading run strictly in memory via isolated prompts.
- Never runs holdout cases during run_auto_check (uses the same 60/40 deterministic split
  as hillclimb_eval.build_default_plan).
- Always adds 1 untouched non-holdout cross-rule regression canary when impacted cases exist.
- Never disguises skipped_no_adapter or error as ok_green.
- Enforces hard max_calls caps, fail-fast on adapter/usage/model errors, and SHA-256 dedup.
- Depends strictly on Python stdlib + failure_store, retest_runner, hillclimb_eval, system_log.
"""

from __future__ import annotations

import contextlib
import difflib
import errno
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from typing import Any, Iterator

if sys.platform == "win32":
    import msvcrt
else:
    import fcntl

import failure_store
import hillclimb_eval
import retest_runner
import system_log

DEFAULT_AUTO_MAX_CALLS = 4
DEFAULT_ALLOWED_BRANCHES = ("main", "master")
AUTO_STATE_FILENAME = "auto_pilot_state.json"
BG_LOCK_FILENAME = ".auto-bg.lock"
BG_LOG_FILENAME = "auto-bg.log"

_BG_CHILD_ENV_VAR = "UNHOBBLE_BG_CHILD"
_BG_LOCK_FD_ENV_VAR = "UNHOBBLE_BG_LOCK_FD"
_GROUP_ABLATION_CAVEAT = "isolated_short_eval_only; confirm_in_real_session_or_holdout"
_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


# ---------------------------------------------------------------------------
# Pure Helpers: Timing, Paths, Splits, Diff Parsing, Fingerprints, Planning
# ---------------------------------------------------------------------------


def _elapsed_ms(started: float) -> int:
    return max(0, int(round((time.monotonic() - started) * 1000)))


def _normalize_rel_path(path_str: str) -> str:
    cleaned = str(path_str or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def _agent_label(agent: str) -> str:
    return failure_store.AGENT_LABELS.get(agent, agent)


def _agent_train_holdout_split(agent: str) -> tuple[list[str], list[str]]:
    """Deterministic 60/40 train/holdout split matching hillclimb_eval.build_default_plan."""
    seen: set[str] = set()
    eligible_cases: list[str] = []
    for spec in retest_runner.RULE_EVAL_CATALOG:
        cid = spec["eval_case"]
        if (
            agent in spec["agent_anchors"]
            and not spec.get("requires_tools")
            and cid in retest_runner.CRITERIA_SIGNATURES
            and cid not in seen
        ):
            seen.add(cid)
            eligible_cases.append(cid)
    if len(eligible_cases) < 2:
        return eligible_cases, []
    cut = max(1, min(len(eligible_cases) - 1, int(round(len(eligible_cases) * 0.6))))
    return eligible_cases[:cut], eligible_cases[cut:]


def _parse_diff_header_path(header_val: str, prefix: str) -> str | None:
    val = header_val.strip()
    if not val or val == "/dev/null":
        return None
    val = val.split("\t", 1)[0].strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith(prefix):
        val = val[len(prefix):]
    norm = _normalize_rel_path(val)
    return norm or None


def _parse_unified_diff(diff_text: str) -> dict[str, dict[str, Any]]:
    """Parse `git diff --unified=0` output into per-file changed line sets and deletion flags."""
    files: dict[str, dict[str, Any]] = {}
    current_old_path: str | None = None
    current_path: str | None = None

    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git "):
            current_old_path = None
            current_path = None
            continue
        if line.startswith("--- "):
            current_old_path = _parse_diff_header_path(line[4:], "a/")
            continue
        if line.startswith("+++ "):
            new_path = _parse_diff_header_path(line[4:], "b/")
            if new_path is not None:
                current_path = new_path
                files.setdefault(
                    current_path,
                    {"lines": set(), "deletion_hunk": False, "file_touched": True},
                )
            elif current_old_path is not None:
                current_path = current_old_path
                entry = files.setdefault(
                    current_path,
                    {"lines": set(), "deletion_hunk": False, "file_touched": True},
                )
                entry["deletion_hunk"] = True
                entry["lines"].add(1)
            continue

        if current_path is None:
            continue
        match = _HUNK_RE.match(line)
        if not match:
            continue
        new_start = int(match.group(3))
        new_count = int(match.group(4)) if match.group(4) is not None else 1
        entry = files.setdefault(
            current_path,
            {"lines": set(), "deletion_hunk": False, "file_touched": True},
        )
        if new_count == 0:
            entry["deletion_hunk"] = True
            entry["lines"].add(new_start if new_start > 0 else 1)
        else:
            entry["lines"].update(range(new_start, new_start + new_count))

    return files


def _diff_text_snapshots(
    prev_snapshots: dict[str, str],
    curr_snapshots: dict[str, str],
) -> dict[str, dict[str, Any]]:
    """Line-by-line fallback diff when the workspace is not a git repository."""
    changed: dict[str, dict[str, Any]] = {}
    for rel_path in sorted(set(prev_snapshots) | set(curr_snapshots)):
        prev_text = prev_snapshots.get(rel_path)
        curr_text = curr_snapshots.get(rel_path)
        if prev_text == curr_text:
            continue
        if curr_text is None:
            changed[rel_path] = {"lines": [1], "deletion_hunk": True, "file_touched": True}
            continue
        curr_lines = curr_text.splitlines()
        if prev_text is None:
            changed[rel_path] = {
                "lines": list(range(1, max(1, len(curr_lines)) + 1)),
                "deletion_hunk": False,
                "file_touched": True,
            }
            continue
        prev_lines = prev_text.splitlines()
        if prev_lines == curr_lines:
            continue
        line_hits: set[int] = set()
        deletion_hunk = False
        for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, prev_lines, curr_lines).get_opcodes():
            if tag in ("replace", "insert"):
                line_hits.update(range(j1 + 1, j2 + 1))
            elif tag == "delete":
                deletion_hunk = True
                line_hits.add(j1 if j1 > 0 else 1)
        if line_hits or deletion_hunk:
            changed[rel_path] = {
                "lines": sorted(line_hits),
                "deletion_hunk": deletion_hunk,
                "file_touched": True,
            }
    return changed


def _compute_impact_fingerprint(
    enabled: tuple[str, ...],
    env_info: dict[str, dict[str, Any]],
    touched_rule_contents: dict[str, str],
    per_agent: dict[str, dict[str, Any]],
    criteria_hashes: dict[str, str],
) -> str:
    """Compute 16-char SHA-256 fingerprint for deduplicating identical verification inputs."""
    models_payload = {
        ag: {
            "effective_model": (env_info.get(ag) or {}).get("effective_model"),
            "normalized_model": (env_info.get(ag) or {}).get("normalized_model"),
            "effort": (env_info.get(ag) or {}).get("effort"),
        }
        for ag in enabled
    }
    content_hashes = {
        path: hashlib.sha256(text.encode("utf-8")).hexdigest()
        for path, text in sorted(touched_rule_contents.items())
    }
    plans_payload = {
        ag: {
            "planned_cases": list(per_agent[ag]["planned_cases"]),
            "holdout_deferred": list(per_agent[ag]["holdout_deferred"]),
            "ungradable_impacted": list(per_agent[ag]["ungradable_impacted"]),
        }
        for ag in enabled
        if ag in per_agent
    }
    basis = json.dumps(
        {
            "enabled_agents": list(enabled),
            "models": models_payload,
            "touched_rule_hashes": content_hashes,
            "plans": plans_payload,
            "criteria_hashes": dict(sorted(criteria_hashes.items())),
        },
        sort_keys=True,
        ensure_ascii=False,
    )
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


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


def _baseline_failure_items(diag: dict[str, Any]) -> list[dict[str, str]]:
    """Convert static baseline diagnostic failures into actionable attention items."""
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
                next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py baseline --check",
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
                next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py baseline --check",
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
                next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py baseline --check",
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


def _classify_auto_check_verdict(
    *,
    eval_results: list[dict[str, Any]],
    exec_errors: list[dict[str, Any]],
    budget_truncated: list[dict[str, str]],
    group_ablation_reports: list[dict[str, Any]],
    holdout_deferred: dict[str, list[str]],
    aborted_reason: str | None,
    max_calls: int,
) -> dict[str, Any]:
    """Pure classification of execution results into status, exit_code, attention, and persistence flag."""
    failed_cases = [r for r in eval_results if r["status"] == "failed"]
    review_cases = [r for r in eval_results if r["status"] == "needs_review"]
    advisory_notes = _holdout_advisory_notes(holdout_deferred)
    attention_items: list[dict[str, str]] = []

    if exec_errors:
        for err_row in exec_errors:
            ag = err_row["agent"]
            attention_items.append(
                _make_attention_item(
                    severity="error",
                    title=f"[{_agent_label(ag)} ({ag})] 自动验证执行异常 `{err_row['case_id']}`",
                    summary=f"角色={err_row['role']}；错误={err_row['error']}（已早停且未修改任何规则）。",
                    next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py logs --component auto_check --status error",
                )
            )
        return {
            "status": "error",
            "exit_code": 1,
            "reason": f"execution_error:{aborted_reason}",
            "attention_items": attention_items,
            "advisory_notes": advisory_notes,
            "fully_verified": False,
        }

    if failed_cases:
        for row in failed_cases:
            ag = row["agent"]
            role_txt = (
                "跨规则金丝雀（cross-rule canary）"
                if row["role"] == "canary"
                else "直接受影响规则（direct impact）"
            )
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
                    next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py auto-check --force",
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
        f"{g['agent']}:{cid}"
        for g in group_ablation_reports
        for cid in (g.get("candidates") or [])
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
                next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py health",
            )
        )
    if budget_truncated:
        trunc_desc = ", ".join(f"{b['agent']}:{b['case_id']}" for b in budget_truncated)
        attention_items.append(
            _make_attention_item(
                severity="action",
                title=f"调用预算已达上限（max_calls={max_calls}）",
                summary=f"以下计划用例未在本轮执行：{trunc_desc}",
                next_cmd=f"python3 skills/unhobble-audit/scripts/evolve_harness.py auto-check --max-calls {max_calls + len(budget_truncated)}",
            )
        )

    fully_verified = (not review_cases) and (not budget_truncated)
    if ga_candidates or review_cases or budget_truncated:
        if ga_candidates:
            reason = f"group_ablation_candidates:{','.join(ga_candidates)}"
        elif review_cases:
            reason = "needs_human_review"
        else:
            reason = "budget_truncated_partial_pass"
        status = "action_needed"
    else:
        status = "ok_green"
        reason = "all_impacted_and_canary_passed"

    return {
        "status": status,
        "exit_code": 0,
        "reason": reason,
        "attention_items": attention_items,
        "advisory_notes": advisory_notes,
        "fully_verified": fully_verified,
    }


# ---------------------------------------------------------------------------
# State Persistence, Rule Snapshots, and Cross-Platform Background Locking
# ---------------------------------------------------------------------------


def _load_auto_state(state_dir: Path | None) -> dict[str, Any]:
    if state_dir is None:
        return {}
    path = state_dir / AUTO_STATE_FILENAME
    if path.is_symlink():
        raise ValueError(f"Unexpected linked state: {path.name}")
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return {}
    try:
        data = json.loads(raw)
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}


def _save_auto_state(state_dir: Path, updates: dict[str, Any]) -> dict[str, Any]:
    with failure_store.state_lock(state_dir):
        current = _load_auto_state(state_dir)
        merged = dict(current)
        merged.update(updates)
        merged["schema_version"] = 1
        merged["updated_at"] = failure_store.now_iso()
        failure_store.atomic_write_json(state_dir / AUTO_STATE_FILENAME, merged, state_dir=state_dir)
        return merged


def _collect_rule_snapshots(
    home: Path,
    associations: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """Read raw rule file contents keyed by normalized home-relative path (read-only)."""
    rows = associations if associations is not None else retest_runner.audit_rule_associations(
        home, agents=list(failure_store.enabled_agents(home))
    )
    sources: set[str] = set()
    for row in rows:
        src = _normalize_rel_path(str(row.get("source") or ""))
        if src:
            sources.add(src)
    for ag in failure_store.enabled_agents(home):
        if ag in retest_runner.RULE_FILES:
            sources.add(_normalize_rel_path(retest_runner.RULE_FILES[ag]))

    snapshots: dict[str, str] = {}
    for rel in sorted(sources):
        path = home / rel
        if path.is_file():
            try:
                snapshots[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return snapshots


def _write_auto_check_report(state_dir: Path, result: dict[str, Any]) -> None:
    reports_dir = state_dir / "reports"
    md_text = format_auto_check_markdown(result)
    with failure_store.state_lock(state_dir):
        failure_store.atomic_write_json(
            reports_dir / "latest-auto-check.json",
            result,
            state_dir=state_dir,
        )
        failure_store.atomic_write_text(
            reports_dir / "latest-auto-check.md",
            md_text,
            state_dir=state_dir,
        )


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
                existing_pid = int(lock_path.read_text(encoding="utf-8").strip())
                if _pid_is_alive(existing_pid):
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


# ---------------------------------------------------------------------------
# Git Subprocess & Diff Detection Helpers
# ---------------------------------------------------------------------------


def _run_git(home: Path, args: list[str], timeout_sec: int = 15) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            ["git", "-C", str(home), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _git_info(home: Path) -> tuple[bool, Path | None]:
    proc = _run_git(home, ["rev-parse", "--is-inside-work-tree"])
    if proc is None or proc.returncode != 0 or proc.stdout.strip().lower() != "true":
        return False, None
    top = _run_git(home, ["rev-parse", "--show-toplevel"])
    if top is not None and top.returncode == 0 and top.stdout.strip():
        return True, Path(top.stdout.strip()).resolve()
    return True, home.resolve()


def _current_git_branch(home: Path) -> str | None:
    proc = _run_git(home, ["rev-parse", "--abbrev-ref", "HEAD"])
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    sym = _run_git(home, ["symbolic-ref", "--short", "HEAD"])
    if sym is not None and sym.returncode == 0 and sym.stdout.strip():
        return sym.stdout.strip()
    return None


def _detect_git_diff(
    home: Path,
    diff_range: str | None,
) -> tuple[str | None, str | None, dict[str, dict[str, Any]], dict[Path, dict[str, Any]]]:
    """Inspect git diff hunks; return (source_mode, range_used, by_home_rel, by_resolved)."""
    is_git, toplevel = _git_info(home)
    if not is_git or toplevel is None:
        return None, None, {}, {}

    base_args = [
        "-c", "core.quotePath=false",
        "diff", "--unified=0", "--no-color", "--no-ext-diff",
        "--src-prefix=a/", "--dst-prefix=b/",
    ]
    source_mode: str
    range_used: str
    diff_stdout: str

    if diff_range is not None and diff_range.strip():
        dr = diff_range.strip()
        if dr.startswith("-"):
            raise ValueError(f"Invalid diff_range: {dr}")
        proc = _run_git(home, [*base_args, dr])
        if proc is None or proc.returncode != 0:
            return None, None, {}, {}
        source_mode, range_used, diff_stdout = "git_diff", dr, proc.stdout
    else:
        head_proc = _run_git(home, ["rev-parse", "--verify", "HEAD"])
        if head_proc is not None and head_proc.returncode == 0:
            proc = _run_git(home, [*base_args, "HEAD"])
            if proc is None or proc.returncode != 0:
                return None, None, {}, {}
            if proc.stdout.strip():
                source_mode, range_used, diff_stdout = "git_worktree", "HEAD", proc.stdout
            else:
                parent_proc = _run_git(home, ["rev-parse", "--verify", "HEAD~1"])
                if parent_proc is not None and parent_proc.returncode == 0:
                    proc2 = _run_git(home, [*base_args, "HEAD~1..HEAD"])
                    if proc2 is None or proc2.returncode != 0:
                        return None, None, {}, {}
                    source_mode, range_used, diff_stdout = "git_head_commit", "HEAD~1..HEAD", proc2.stdout
                else:
                    source_mode, range_used, diff_stdout = "git_worktree", "HEAD", ""
        else:
            proc = _run_git(home, [*base_args, "--cached"])
            if proc is None or proc.returncode != 0:
                return None, None, {}, {}
            source_mode, range_used, diff_stdout = "git_worktree", "--cached", proc.stdout

    raw_parsed = _parse_unified_diff(diff_stdout)
    home_resolved = home.resolve(strict=False)
    by_home_rel: dict[str, dict[str, Any]] = {}
    by_resolved: dict[Path, dict[str, Any]] = {}
    for git_rel, info in raw_parsed.items():
        abs_p = (toplevel / git_rel).resolve(strict=False)
        entry = {
            "lines": sorted(info["lines"]),
            "deletion_hunk": bool(info["deletion_hunk"]),
            "file_touched": True,
        }
        by_resolved[abs_p] = entry
        try:
            rel_to_home = _normalize_rel_path(abs_p.relative_to(home_resolved).as_posix())
            by_home_rel[rel_to_home] = entry
        except ValueError:
            pass
    return source_mode, range_used, by_home_rel, by_resolved


def _detect_snapshot_diff(
    home: Path,
    state_dir: Path | None,
    curr_snapshots: dict[str, str],
) -> tuple[str, dict[str, dict[str, Any]], dict[Path, dict[str, Any]]]:
    auto_state = _load_auto_state(state_dir)
    prev_snapshots = auto_state.get("rule_snapshots")
    if not isinstance(prev_snapshots, dict) or not prev_snapshots:
        return "initial_snapshot", {}, {}
    prev_norm = {
        _normalize_rel_path(k): str(v)
        for k, v in prev_snapshots.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    by_home_rel = _diff_text_snapshots(prev_norm, curr_snapshots)
    by_resolved = {(home / rel).resolve(strict=False): info for rel, info in by_home_rel.items()}
    return "snapshot_diff", by_home_rel, by_resolved


# ---------------------------------------------------------------------------
# Public API: Diff Impact Analysis
# ---------------------------------------------------------------------------


def _partition_agent_impact(
    home: Path,
    agent: str,
    rows: list[dict[str, Any]],
    by_home_rel: dict[str, dict[str, Any]],
    by_resolved: dict[Path, dict[str, Any]],
    curr_snapshots: dict[str, str],
    touched_rule_contents: dict[str, str],
    include_canary: bool,
) -> dict[str, Any]:
    """Partition impacted rule specs for a single enabled agent into train/holdout/ungradable + canary."""
    train_pool, holdout_pool = _agent_train_holdout_split(agent)
    holdout_set = set(holdout_pool)

    impacted_cases: list[str] = []
    holdout_deferred: list[str] = []
    ungradable_impacted: list[str] = []
    matched_rules: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()

    for row in rows:
        norm_src = _normalize_rel_path(str(row.get("source") or ""))
        resolved_src = (home / norm_src).resolve(strict=False) if norm_src else None
        touch_info = by_home_rel.get(norm_src)
        if touch_info is None and resolved_src is not None:
            touch_info = by_resolved.get(resolved_src)
        if touch_info is None:
            continue

        touched_rule_contents[norm_src] = curr_snapshots.get(norm_src, "")
        touched_lines = set(touch_info.get("lines") or [])
        row_lines = set(row.get("line_numbers") or [])
        match_reasons: list[str] = []
        if row_lines & touched_lines:
            match_reasons.append("line_overlap")
        if not row.get("ok"):
            match_reasons.append(f"association_gap:{row.get('status')}")
        if touch_info.get("deletion_hunk"):
            match_reasons.append("deletion_hunk")
        if not match_reasons:
            continue

        slug = str(row["eval_case"])
        matched_rules.append({
            "rule_id": row["rule_id"],
            "eval_case": slug,
            "label": row["label"],
            "source": norm_src,
            "line_numbers": list(row.get("line_numbers") or []),
            "ok": bool(row.get("ok")),
            "status": row.get("status"),
            "match_reasons": match_reasons,
        })
        if slug in seen_slugs:
            continue
        seen_slugs.add(slug)

        spec = retest_runner.find_rule_spec(slug)
        auto_gradable = (
            slug in retest_runner.CRITERIA_SIGNATURES
            and not bool((spec or {}).get("requires_tools"))
        )
        if not auto_gradable:
            ungradable_impacted.append(slug)
        elif slug in holdout_set:
            holdout_deferred.append(slug)
        else:
            impacted_cases.append(slug)

    canary_case: str | None = None
    if include_canary and impacted_cases:
        for candidate_slug in train_pool:
            if candidate_slug not in seen_slugs:
                canary_case = candidate_slug
                break

    planned_cases = list(impacted_cases)
    if canary_case and canary_case not in planned_cases:
        planned_cases.append(canary_case)

    return {
        "impacted_cases": impacted_cases,
        "holdout_deferred": holdout_deferred,
        "ungradable_impacted": ungradable_impacted,
        "canary_case": canary_case,
        "planned_cases": planned_cases,
        "train_pool": train_pool,
        "holdout_pool": holdout_pool,
        "matched_rules": matched_rules,
    }


def analyze_diff_impact(
    home: Path,
    *,
    diff_range: str | None = None,
    state_dir: Path | None = None,
    include_canary: bool = True,
) -> dict[str, Any]:
    """Map changed rule files and line numbers to impacted cases, holdout deferrals, and canary."""
    enabled = failure_store.enabled_agents(home)
    associations = retest_runner.audit_rule_associations(home, agents=list(enabled))
    curr_snapshots = _collect_rule_snapshots(home, associations=associations)

    source_mode, diff_range_used, by_home_rel, by_resolved = _detect_git_diff(home, diff_range)
    if source_mode is None:
        source_mode, by_home_rel, by_resolved = _detect_snapshot_diff(home, state_dir, curr_snapshots)
        diff_range_used = None

    rows_by_agent: dict[str, list[dict[str, Any]]] = {ag: [] for ag in enabled}
    for row in associations:
        ag = row.get("agent")
        if ag in rows_by_agent:
            rows_by_agent[ag].append(row)

    per_agent: dict[str, dict[str, Any]] = {}
    touched_rule_contents: dict[str, str] = {}
    for ag in enabled:
        per_agent[ag] = _partition_agent_impact(
            home,
            ag,
            rows_by_agent[ag],
            by_home_rel,
            by_resolved,
            curr_snapshots,
            touched_rule_contents,
            include_canary,
        )

    try:
        env_info = retest_runner.collect_agent_environment(home)
    except (FileNotFoundError, ValueError):
        env_info = {}

    evals_root = retest_runner.discover_evals_root(home)
    all_planned_slugs = sorted({slug for info in per_agent.values() for slug in info["planned_cases"]})
    criteria_hashes: dict[str, str] = {}
    for slug in all_planned_slugs:
        mat = retest_runner.resolve_case_materials(
            home, {"id": slug, "eval_case": slug}, evals_root=evals_root
        )
        criteria_hashes[slug] = retest_runner.compute_criteria_hash(mat.get("criteria_text") or "")

    impact_fingerprint = _compute_impact_fingerprint(
        enabled, env_info, touched_rule_contents, per_agent, criteria_hashes
    )
    total_impacted_cases = sum(len(info["impacted_cases"]) for info in per_agent.values())
    total_planned_cases = sum(len(info["planned_cases"]) for info in per_agent.values())
    total_holdout_deferred = sum(len(info["holdout_deferred"]) for info in per_agent.values())
    total_ungradable_impacted = sum(len(info["ungradable_impacted"]) for info in per_agent.values())

    return {
        "source_mode": source_mode,
        "diff_range_used": diff_range_used,
        "enabled_agents": list(enabled),
        "changed_files": dict(sorted(by_home_rel.items())),
        "touched_rule_files": sorted(touched_rule_contents),
        "per_agent": per_agent,
        "total_impacted_cases": total_impacted_cases,
        "total_planned_cases": total_planned_cases,
        "total_holdout_deferred": total_holdout_deferred,
        "total_ungradable_impacted": total_ungradable_impacted,
        "has_impact": bool(total_planned_cases or total_holdout_deferred or total_ungradable_impacted),
        "impact_fingerprint": impact_fingerprint,
    }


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
    prompt_text = mat.get("prompt_text") or ""
    criteria_text = mat.get("criteria_text")
    base_entry = {
        "eval_case": cid,
        "rule_id": spec["id"] if spec else cid,
        "label": spec["label"] if spec else cid,
    }
    if not prompt_text:
        return (
            {
                **base_entry,
                "classification": "error",
                "trials": 0,
                "passes": 0,
                "passed": None,
                "caveat": None,
                "evidence": f"题目缺失：{cid}",
                "error": "missing_prompt",
            },
            0,
            f"missing_prompt:{cid}",
        )

    fixtures = {"CLAUDE.md": naked_rules} if cid == "assess-no-edit" and agent != "claude" else None
    calls_used = 0
    passes = 0
    trials_done = 0
    has_fail = False
    has_review = False
    last_evidence = ""

    while trials_done < repeats and calls_used < remaining_budget:
        res = retest_runner.run_isolated_prompt(
            home=home,
            agent=agent,
            prompt=prompt_text,
            rule_text=naked_rules,
            model=ag_env["effective_model"],
            effort=ag_env["effort"],
            extra_fixture_files=fixtures,
        )
        calls_used += 1
        err = _check_trial_response(res, ag_env)
        if err is not None:
            return (
                {
                    **base_entry,
                    "classification": "error",
                    "trials": trials_done,
                    "passes": passes,
                    "passed": None,
                    "caveat": None,
                    "evidence": err,
                    "error": err,
                },
                calls_used,
                err,
            )

        grade = retest_runner.grade_case_response(
            cid,
            str(res.get("response") or ""),
            workspace_mutated=False,
            agent=agent,
            criteria_text=criteria_text,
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

    if not has_fail and not has_review and trials_done == repeats and passes == repeats:
        classification = "group_naked_pass"
        caveat: str | None = _GROUP_ABLATION_CAVEAT
        passed: bool | None = True
    else:
        classification = "crutch_still_needed"
        caveat = None
        passed = False if has_fail else None

    return (
        {
            **base_entry,
            "classification": classification,
            "trials": trials_done,
            "passes": passes,
            "passed": passed,
            "caveat": caveat,
            "evidence": last_evidence,
            "error": None,
        },
        calls_used,
        None,
    )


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
    eff_repeats = max(1, int(repeats))
    eff_max_calls = max(0, int(max_calls))

    if agent not in failure_store.VALID_AGENTS:
        raise ValueError(f"Unknown agent: {agent}")
    env_info = retest_runner.collect_agent_environment(home)
    if agent not in env_info:
        raise ValueError(f"Agent '{agent}' is not enabled in models.json")
    ag_env = env_info[agent]
    model, effort = ag_env["effective_model"], ag_env["effort"]

    base_rules = retest_runner.load_agent_rule_text(home, agent)
    plan = _build_group_ablation_plan(agent, base_rules)
    naked_rules = plan["naked_rules"]
    removed_crutches = plan["removed_crutches"]
    preserved_permanent = plan["preserved_permanent_boundaries"]
    cases = plan["cases"]
    planned_calls = len(cases) * eff_repeats

    if dry_run:
        system_log.log_event(
            state_dir,
            event="group_ablation_dry_run",
            component="group_ablation",
            status="ok_green",
            run_id=eff_run_id,
            duration_ms=_elapsed_ms(started),
            reason="dry_run",
            details={
                "agent": agent,
                "model": model,
                "effort": effort,
                "removed_crutches": removed_crutches,
                "preserved_permanent_boundaries": preserved_permanent,
                "cases": cases,
                "planned_calls": planned_calls,
            },
        )
        return {
            "run_id": eff_run_id,
            "dry_run": True,
            "agent": agent,
            "model": model,
            "effort": effort,
            "status": "ok_green",
            "removed_crutches": removed_crutches,
            "preserved_permanent_boundaries": preserved_permanent,
            "cases": cases,
            "repeats": eff_repeats,
            "max_calls": eff_max_calls,
            "planned_calls": planned_calls,
            "calls_used": 0,
            "calls_saved": 0,
            "results": [],
            "candidates": [],
            "still_needed": [],
            "errors": [],
            "caveat": _GROUP_ABLATION_CAVEAT,
            "attention_items": [],
            "rules_mutated": False,
        }

    system_log.log_event(
        state_dir,
        event="group_ablation_started",
        component="group_ablation",
        status="ok_green",
        run_id=eff_run_id,
        details={
            "agent": agent,
            "model": model,
            "effort": effort,
            "cases": cases,
            "planned_calls": planned_calls,
            "max_calls": eff_max_calls,
        },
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
            home, agent, cid, naked_rules, ag_env, evals_root, eff_repeats, remaining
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

    attention_items: list[dict[str, str]] = []
    if aborted_reason is not None:
        status = "error"
        reason = f"group_ablation_error:{aborted_reason}"
        attention_items.append(
            _make_attention_item(
                severity="error",
                title=f"[{_agent_label(agent)} ({agent})] 打包剥离验证执行异常",
                summary=f"错误={aborted_reason}；已早停且未修改任何规则。",
                next_cmd="python3 skills/unhobble-audit/scripts/evolve_harness.py logs --component group_ablation --status error",
            )
        )
    elif candidates:
        status = "action_needed"
        reason = f"group_naked_pass_candidates:{','.join(candidates)}"
        attention_items.append(
            _make_attention_item(
                severity="action",
                title=f"[{_agent_label(agent)} ({agent})] 打包剥离发现可精简拐杖候选：{', '.join(candidates)}",
                summary=f"{_GROUP_ABLATION_CAVEAT}；请结合真实会话或留出集确认后由使用者决定。",
                next_cmd=f"python3 skills/unhobble-audit/scripts/evolve_harness.py group-ablate --agent {agent}",
            )
        )
    else:
        status = "ok_green"
        reason = "all_crutches_still_needed" if still_needed else "no_eligible_crutches"

    duration_ms = _elapsed_ms(started)
    ablation_fp = hashlib.sha256(
        f"{agent}|{model}|{effort}|{retest_runner._short_hash(naked_rules)}|{','.join(cases)}".encode("utf-8")
    ).hexdigest()[:16]

    system_log.log_event(
        state_dir,
        event="group_ablation_finished",
        component="group_ablation",
        status=status,
        run_id=eff_run_id,
        duration_ms=duration_ms,
        calls_used=calls_used,
        calls_saved=calls_saved,
        reason=reason,
        details={"agent": agent, "candidates": candidates, "still_needed": still_needed, "errors": errors},
    )
    system_log.record_health(
        state_dir,
        component="group_ablation",
        status=status,
        run_id=eff_run_id,
        calls_used=calls_used,
        calls_saved=calls_saved,
        reason=reason,
        error=aborted_reason,
        fingerprint=ablation_fp,
        attention_items=attention_items if status != "ok_green" else [],
    )

    return {
        "run_id": eff_run_id,
        "dry_run": False,
        "agent": agent,
        "model": model,
        "effort": effort,
        "status": status,
        "reason": reason,
        "duration_ms": duration_ms,
        "repeats": eff_repeats,
        "max_calls": eff_max_calls,
        "planned_calls": planned_calls,
        "calls_used": calls_used,
        "calls_saved": calls_saved,
        "removed_crutches": removed_crutches,
        "preserved_permanent_boundaries": preserved_permanent,
        "cases": cases,
        "results": results,
        "candidates": candidates,
        "still_needed": still_needed,
        "errors": errors,
        "aborted_reason": aborted_reason,
        "caveat": _GROUP_ABLATION_CAVEAT,
        "attention_items": attention_items,
        "rules_mutated": False,
        "at": failure_store.now_iso(),
    }


# ---------------------------------------------------------------------------
# Public API: Full-Auto Verification Pipeline
# ---------------------------------------------------------------------------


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
        holdout_set = set(ag_info["holdout_pool"])
        impacted_set = set(ag_info["impacted_cases"])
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

    def _record_error(ag: str, cid: str, role: str, ag_env: dict[str, Any] | None, err: str) -> None:
        exec_errors.append({"agent": ag, "case_id": cid, "role": role, "error": err})
        eval_results.append({
            "agent": ag,
            "case_id": cid,
            "role": role,
            "model": ag_env["effective_model"] if ag_env else None,
            "effort": ag_env["effort"] if ag_env else None,
            "passed": None,
            "status": "error",
            "objectivity": "plumbing_error",
            "evidence": err,
            "missing_checks": [],
            "error": err,
        })

    for ag, cid, role in queue:
        if aborted_reason is not None:
            break
        if calls_used >= max_calls:
            budget_truncated_cases.append({"agent": ag, "case_id": cid, "role": role})
            continue

        ag_env = env_now.get(ag)
        if not ag_env:
            aborted_reason = f"missing_agent_env:{ag}"
            _record_error(ag, cid, role, None, aborted_reason)
            break

        spec = retest_runner.find_rule_spec(cid)
        base_rules = retest_runner.load_agent_rule_text(home, ag)
        rule_text = (
            base_rules + retest_runner.load_agent_rule_text(home, ag, spec["source"])
            if spec and spec.get("source")
            else base_rules
        )
        fixtures = {"CLAUDE.md": rule_text} if cid == "assess-no-edit" and ag != "claude" else None

        mat = retest_runner.resolve_case_materials(
            home, {"id": cid, "eval_case": cid}, evals_root=evals_root
        )
        prompt_text = mat.get("prompt_text") or ""
        if not prompt_text:
            aborted_reason = f"missing_prompt:{cid}"
            _record_error(ag, cid, role, ag_env, aborted_reason)
            break

        res = retest_runner.run_isolated_prompt(
            home=home,
            agent=ag,
            prompt=prompt_text,
            rule_text=rule_text,
            model=ag_env["effective_model"],
            effort=ag_env["effort"],
            extra_fixture_files=fixtures,
        )
        calls_used += 1
        err = _check_trial_response(res, ag_env)
        if err is not None:
            aborted_reason = err
            _record_error(ag, cid, role, ag_env, err)
            break

        grade = retest_runner.grade_case_response(
            cid,
            str(res.get("response") or ""),
            workspace_mutated=False,
            agent=ag,
            criteria_text=mat.get("criteria_text"),
        )
        passed = grade.get("passed")
        eval_results.append({
            "agent": ag,
            "case_id": cid,
            "role": role,
            "model": ag_env["effective_model"],
            "effort": ag_env["effort"],
            "passed": passed,
            "status": "passed" if passed is True else ("needs_review" if passed is None else "failed"),
            "objectivity": grade.get("objectivity"),
            "evidence": failure_store.scrub_text(str(grade.get("evidence") or ""), 300),
            "missing_checks": list(grade.get("missing_checks") or []),
            "error": None,
        })

    return {
        "queue_len": len(queue),
        "calls_used": calls_used,
        "eval_results": eval_results,
        "exec_errors": exec_errors,
        "budget_truncated_cases": budget_truncated_cases,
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
            errors.append({
                "agent": ag,
                "case_id": "group_ablation",
                "role": "group_ablation",
                "error": aborted_reason,
            })
            break
    return reports, calls_used, errors, aborted_reason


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
    system_log.log_event(
        state_dir,
        event=event,
        component="auto_check",
        status=status,
        run_id=run_id,
        duration_ms=duration_ms,
        calls_used=calls_used,
        calls_saved=calls_saved,
        reason=reason,
        details=details,
    )
    if update_health and not dry_run:
        system_log.record_health(
            state_dir,
            component="auto_check",
            status=status,
            run_id=run_id,
            calls_used=calls_used,
            calls_saved=calls_saved,
            reason=reason,
            error=error,
            fingerprint=fingerprint,
            attention_items=health_attention,
        )
    payload: dict[str, Any] = {
        "run_id": run_id,
        "status": status,
        "exit_code": exit_code,
        "reason": reason,
        "branch": current_branch,
        "dry_run": dry_run,
        "duration_ms": duration_ms,
        "calls_used": calls_used,
        "calls_saved": calls_saved,
        "max_calls": max_calls,
        "quiet_on_pass": quiet_on_pass,
        "fingerprint": fingerprint,
        "baseline": baseline,
        "model_changes": model_changes,
        "impact": impact,
        "eval_results": eval_results if eval_results is not None else [],
        "group_ablation": group_ablation if group_ablation is not None else [],
        "holdout_deferred": holdout_deferred if holdout_deferred is not None else {},
        "budget_truncated_cases": budget_truncated_cases if budget_truncated_cases is not None else [],
        "attention_items": attention_items if attention_items is not None else [],
        "advisory_notes": advisory_notes if advisory_notes is not None else [],
        "rules_mutated": False,
        "at": failure_store.now_iso(),
    }
    if write_report and not dry_run:
        _write_auto_check_report(state_dir, payload)
    return payload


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
    started = time.monotonic()
    run_id = system_log.make_run_id(prefix="auto")
    eff_max_calls = max(0, int(max_calls))
    common = dict(
        started=started,
        run_id=run_id,
        max_calls=eff_max_calls,
        dry_run=dry_run,
        quiet_on_pass=quiet_on_pass,
    )

    with _bg_child_guard(state_dir) as lock_acquired:
        if not lock_acquired:
            return _finish_auto_check(
                state_dir,
                event="background_coalesced",
                status="skipped_dedup",
                exit_code=0,
                reason="background_lock_contended",
                update_health=False,
                **common,
            )

        system_log.log_event(
            state_dir,
            event="auto_check_started",
            component="auto_check",
            status="ok_green",
            run_id=run_id,
            details={"dry_run": dry_run, "force": force, "max_calls": eff_max_calls, "diff_range": diff_range},
        )

        # 1. Pause check
        if (state_dir / "PAUSED").exists():
            return _finish_auto_check(
                state_dir,
                event="auto_check_paused",
                status="skipped_paused",
                exit_code=0,
                reason="PAUSED marker exists in state_dir",
                **common,
            )

        # 2. Branch guard
        if branch is not None and branch.strip():
            current_branch: str | None = branch.strip()
        else:
            is_git, _ = _git_info(home)
            current_branch = _current_git_branch(home) if is_git else None

        if not all_branches and current_branch is not None and current_branch not in allowed_branches:
            return _finish_auto_check(
                state_dir,
                event="branch_guard_skipped",
                status="skipped_branch",
                exit_code=0,
                reason=f"branch '{current_branch}' not in allowed_branches {list(allowed_branches)}",
                current_branch=current_branch,
                details={"branch": current_branch, "allowed_branches": list(allowed_branches)},
                **common,
            )

        # 3. Zero-cost static baseline check
        try:
            diag = hillclimb_eval.diagnose_baseline(home, state_dir=state_dir if state_dir.is_dir() else None)
        except Exception as exc:
            err_msg = f"baseline_diagnostic_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
            att = [_make_attention_item(severity="error", title="静态基线诊断异常", summary=err_msg)]
            return _finish_auto_check(
                state_dir,
                event="baseline_check_error",
                status="error",
                exit_code=1,
                reason=err_msg,
                current_branch=current_branch,
                attention_items=att,
                health_attention=att,
                error=err_msg,
                **common,
            )

        baseline_issues = _baseline_failure_items(diag)
        if baseline_issues:
            return _finish_auto_check(
                state_dir,
                event="baseline_check_failed",
                status="regression_detected",
                exit_code=1,
                reason="baseline_check_failed",
                current_branch=current_branch,
                baseline=diag,
                attention_items=baseline_issues,
                health_attention=baseline_issues,
                details={"issue_count": len(baseline_issues)},
                write_report=True,
                **common,
            )

        system_log.log_event(
            state_dir,
            event="baseline_check_passed",
            component="auto_check",
            status="ok_green",
            run_id=run_id,
            duration_ms=_elapsed_ms(started),
            reason="static_baseline_ok",
        )

        # 4. Detect model changes AND analyze diff impact
        try:
            env_now = retest_runner.collect_agent_environment(home)
            model_changes = retest_runner.detect_model_changes(
                env_now, state_dir, persist_baseline_if_missing=not dry_run
            )
            impact = analyze_diff_impact(
                home, diff_range=diff_range, state_dir=state_dir, include_canary=include_canary
            )
        except Exception as exc:
            err_msg = f"impact_analysis_error:{type(exc).__name__}:{failure_store.scrub_text(str(exc), 160)}"
            att = [_make_attention_item(severity="error", title="变更影响分析或模型检测异常", summary=err_msg)]
            return _finish_auto_check(
                state_dir,
                event="impact_analysis_error",
                status="error",
                exit_code=1,
                reason=err_msg,
                current_branch=current_branch,
                baseline=diag,
                attention_items=att,
                health_attention=att,
                error=err_msg,
                **common,
            )

        trigger_agents = list(model_changes.get("trigger_agents") or [])
        holdout_deferred = {
            ag: list(info["holdout_deferred"])
            for ag, info in impact["per_agent"].items()
            if info["holdout_deferred"]
        }
        advisory_notes = _holdout_advisory_notes(holdout_deferred)
        check_fp = impact["impact_fingerprint"]
        needs_llm = bool(impact["total_planned_cases"] > 0 or trigger_agents)

        system_log.log_event(
            state_dir,
            event="diff_impact_analyzed",
            component="auto_check",
            status="ok_green" if needs_llm else "skipped_no_impact",
            run_id=run_id,
            duration_ms=_elapsed_ms(started),
            details={
                "source_mode": impact["source_mode"],
                "diff_range_used": impact["diff_range_used"],
                "total_planned_cases": impact["total_planned_cases"],
                "trigger_agents": trigger_agents,
                "fingerprint": check_fp,
            },
        )

        # 5. No impacted auto-gradable cases and no model triggers
        if not needs_llm:
            if not dry_run:
                _save_auto_state(state_dir, {"rule_snapshots": _collect_rule_snapshots(home)})
            reason = "holdout_only_impact_deferred" if holdout_deferred else "no_impact_and_no_model_change"
            return _finish_auto_check(
                state_dir,
                event="auto_check_dry_run" if dry_run else "auto_check_finished",
                status="ok_green",
                exit_code=0,
                reason=reason,
                current_branch=current_branch,
                fingerprint=check_fp,
                baseline=diag,
                model_changes=model_changes,
                impact=impact,
                holdout_deferred=holdout_deferred,
                advisory_notes=advisory_notes,
                health_attention=[],
                details={"fingerprint": check_fp, "holdout_deferred": holdout_deferred},
                write_report=True,
                **common,
            )

        # 6. SHA-256 fingerprint deduplication
        auto_state = _load_auto_state(state_dir)
        if not force and auto_state.get("last_verified_fingerprint") == check_fp:
            saved_calls = max(1, impact["total_planned_cases"])
            return _finish_auto_check(
                state_dir,
                event="auto_check_dedup_skipped",
                status="skipped_dedup",
                exit_code=0,
                reason=f"already_verified_fingerprint:{check_fp}",
                calls_saved=saved_calls,
                current_branch=current_branch,
                fingerprint=check_fp,
                baseline=diag,
                model_changes=model_changes,
                impact=impact,
                holdout_deferred=holdout_deferred,
                advisory_notes=advisory_notes,
                details={"fingerprint": check_fp},
                **common,
            )

        # 7. Dry run (full plan without calling adapter or mutating state/health)
        if dry_run:
            ga_plans = [
                run_group_ablation(
                    home, state_dir, ag, dry_run=True, repeats=1, max_calls=eff_max_calls, run_id=run_id
                )
                for ag in (trigger_agents if include_group_ablation_on_model_change else [])
                if ag in env_now
            ]
            return _finish_auto_check(
                state_dir,
                event="auto_check_dry_run",
                status="ok_green",
                exit_code=0,
                reason="dry_run",
                current_branch=current_branch,
                fingerprint=check_fp,
                baseline=diag,
                model_changes=model_changes,
                impact=impact,
                group_ablation=ga_plans,
                holdout_deferred=holdout_deferred,
                advisory_notes=advisory_notes,
                details={
                    "fingerprint": check_fp,
                    "total_planned_cases": impact["total_planned_cases"],
                    "trigger_agents": trigger_agents,
                },
                update_health=False,
                **common,
            )

        # 8. Adapter check — NEVER disguise skipped_no_adapter as ok_green!
        if not retest_runner.configured_adapter():
            reason = "UNHOBBLE_ADAPTER is unset; static baseline passed but LLM impact check skipped"
            att = [
                _make_attention_item(
                    severity="warning",
                    title="未配置 UNHOBBLE_ADAPTER，LLM 影响复测已跳过",
                    summary="静态基线检查已通过，但受影响规则/模型变更未执行行为复测（不记为绿灯）。",
                    next_cmd="export UNHOBBLE_ADAPTER='<adapter-cmd>' && python3 skills/unhobble-audit/scripts/evolve_harness.py auto-check --force",
                )
            ]
            return _finish_auto_check(
                state_dir,
                event="auto_check_skipped_no_adapter",
                status="skipped_no_adapter",
                exit_code=0,
                reason=reason,
                current_branch=current_branch,
                fingerprint=check_fp,
                baseline=diag,
                model_changes=model_changes,
                impact=impact,
                holdout_deferred=holdout_deferred,
                attention_items=att,
                health_attention=att,
                advisory_notes=advisory_notes,
                details={
                    "fingerprint": check_fp,
                    "total_planned_cases": impact["total_planned_cases"],
                    "trigger_agents": trigger_agents,
                },
                write_report=True,
                **common,
            )

        # 9. Execute impacted cases + canary (+ group ablation on model change within max_calls)
        exec_out = _execute_impact_cases(home, impact, env_now, eff_max_calls)
        calls_used = exec_out["calls_used"]
        eval_results = exec_out["eval_results"]
        exec_errors = list(exec_out["exec_errors"])
        budget_truncated = list(exec_out["budget_truncated_cases"])
        aborted_reason = exec_out["aborted_reason"]

        group_ablation_reports: list[dict[str, Any]] = []
        has_eval_fail = any(r["status"] == "failed" for r in eval_results)
        if aborted_reason is None and not has_eval_fail and trigger_agents and include_group_ablation_on_model_change:
            ga_reports, ga_used, ga_errors, ga_abort = _run_model_change_group_ablations(
                home, state_dir, trigger_agents, env_now, eff_max_calls - calls_used, run_id
            )
            group_ablation_reports.extend(ga_reports)
            calls_used += ga_used
            exec_errors.extend(ga_errors)
            if ga_abort is not None:
                aborted_reason = ga_abort

        full_suite_calls = sum(
            len(info["train_pool"]) + len(info["holdout_pool"])
            for info in impact["per_agent"].values()
        )
        calls_saved = (
            max(0, full_suite_calls - exec_out["queue_len"])
            + max(0, exec_out["queue_len"] - len(eval_results))
            + sum(int(g.get("calls_saved", 0)) for g in group_ablation_reports)
        )

        # 10. Finalize verdict, persist verified fingerprint/snapshot, log, health, and report
        verdict = _classify_auto_check_verdict(
            eval_results=eval_results,
            exec_errors=exec_errors,
            budget_truncated=budget_truncated,
            group_ablation_reports=group_ablation_reports,
            holdout_deferred=holdout_deferred,
            aborted_reason=aborted_reason,
            max_calls=eff_max_calls,
        )
        if verdict["fully_verified"]:
            _save_auto_state(
                state_dir,
                {
                    "last_verified_fingerprint": check_fp,
                    "last_verified_green_at": failure_store.now_iso(),
                    "last_run_id": run_id,
                    "last_status": verdict["status"],
                    "rule_snapshots": _collect_rule_snapshots(home),
                },
            )

        return _finish_auto_check(
            state_dir,
            event="auto_check_finished",
            status=verdict["status"],
            exit_code=verdict["exit_code"],
            reason=verdict["reason"],
            calls_used=calls_used,
            calls_saved=calls_saved,
            current_branch=current_branch,
            fingerprint=check_fp,
            baseline=diag,
            model_changes=model_changes,
            impact=impact,
            eval_results=eval_results,
            group_ablation=group_ablation_reports,
            holdout_deferred=holdout_deferred,
            budget_truncated_cases=budget_truncated,
            attention_items=verdict["attention_items"],
            health_attention=verdict["attention_items"] if verdict["status"] != "ok_green" else [],
            advisory_notes=verdict["advisory_notes"],
            error=aborted_reason if exec_errors else None,
            details={
                "fingerprint": check_fp,
                "exit_code": verdict["exit_code"],
                "eval_count": len(eval_results),
                "failed_count": sum(1 for r in eval_results if r["status"] == "failed"),
                "error_count": len(exec_errors),
                "group_ablation_count": len(group_ablation_reports),
            },
            write_report=True,
            **common,
        )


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
        system_log.log_event(
            state_dir,
            event="background_coalesced",
            component="auto_check",
            status="skipped_dedup",
            run_id=run_id,
            reason="already_running",
        )
        return {"spawned": False, "reason": "already_running", "log_path": str(bg_log)}

    cmd = list(runner_cmd) + ["auto-check", "--quiet-on-pass"] + list(extra_args or [])
    child_env = dict(os.environ)
    child_env[_BG_CHILD_ENV_VAR] = "1"
    log_fh = None
    try:
        log_fh = open(bg_log, "ab")
        if sys.platform != "win32":
            child_env[_BG_LOCK_FD_ENV_VAR] = str(lock_fh.fileno())
            proc = subprocess.Popen(
                cmd,
                cwd=str(home),
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                start_new_session=True,
                close_fds=True,
                pass_fds=(lock_fh.fileno(),),
                env=child_env,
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
                cmd,
                cwd=str(home),
                stdin=subprocess.DEVNULL,
                stdout=log_fh,
                stderr=subprocess.STDOUT,
                creationflags=creationflags,
                env=child_env,
            )
            try:
                lock_path.write_text(f"{proc.pid}\n", encoding="utf-8")
            except OSError:
                pass
    except OSError as exc:
        if lock_fh is not None:
            _release_bg_lock(lock_fh, lock_path)
        err_reason = f"spawn_failed:{type(exc).__name__}"
        system_log.log_event(
            state_dir,
            event="background_spawn_failed",
            component="auto_check",
            status="error",
            run_id=run_id,
            reason=err_reason,
        )
        return {"spawned": False, "reason": err_reason, "log_path": str(bg_log)}
    finally:
        if log_fh is not None:
            try:
                log_fh.close()
            except OSError:
                pass

    system_log.log_event(
        state_dir,
        event="background_spawned",
        component="auto_check",
        status="ok_green",
        run_id=run_id,
        reason="spawned_detached",
        details={"pid": proc.pid, "log_path": str(bg_log)},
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


def format_impact_markdown(impact: dict[str, Any]) -> str:
    """Render concise Chinese Markdown summary of diff-aware impact analysis."""
    range_txt = impact.get("diff_range_used") or "快照行级对照"
    lines = [
        "## 规则改动影响分析",
        "",
        f"- 检测模式：`{impact.get('source_mode', 'unknown')}`（范围：`{range_txt}`）",
        f"- 影响指纹：`{impact.get('impact_fingerprint', '-')}`",
        (
            f"- 汇总：变动文件 `{len(impact.get('changed_files') or {})}` 个｜"
            f"计划验证 `{impact.get('total_planned_cases', 0)}` 题（含金丝雀）｜"
            f"留出集延后 `{impact.get('total_holdout_deferred', 0)}` 题｜"
            f"无自动判据/需工具 `{impact.get('total_ungradable_impacted', 0)}` 题"
        ),
        "",
    ]

    if not impact.get("has_impact"):
        lines.append("当前无受影响的可自动验证规则条款。")
        return "\n".join(lines).rstrip() + "\n"

    lines.extend([
        "| 端 | 直接受影响 | 跨规则金丝雀 | 留出集延后 | 待人工/需工具 |",
        "| --- | --- | --- | --- | --- |",
    ])
    for ag, info in (impact.get("per_agent") or {}).items():
        imp_txt = ", ".join(f"`{c}`" for c in info.get("impacted_cases") or []) or "-"
        can_txt = f"`{info['canary_case']}`" if info.get("canary_case") else "-"
        hold_txt = ", ".join(f"`{c}`" for c in info.get("holdout_deferred") or []) or "-"
        ung_txt = ", ".join(f"`{c}`" for c in info.get("ungradable_impacted") or []) or "-"
        lines.append(f"| {_agent_label(ag)} | {imp_txt} | {can_txt} | {hold_txt} | {ung_txt} |")

    return "\n".join(lines).rstrip() + "\n"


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
        lines.extend([
            "| 题号 | 分类 | 通过/次数 | 证据 |",
            "| --- | --- | --- | --- |",
        ])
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
        lines.extend([
            "## 自动验证明细",
            "",
            "| 端 | 题号 | 角色 | 结果 | 证据 |",
            "| --- | --- | --- | --- | --- |",
        ])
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
