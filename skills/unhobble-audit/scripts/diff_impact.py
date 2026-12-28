#!/usr/bin/env python3
"""Read-only diff detection, rule-line impact mapping, holdout split, and fingerprinting.

Depends strictly on Python 3.9+ stdlib + `failure_store` + `retest_runner`.
Never mutates workspace files or state files.
"""

from __future__ import annotations

import difflib
import hashlib
import json
from pathlib import Path
import re
import subprocess
from typing import Any

import failure_store
import retest_runner

AUTO_STATE_FILENAME = "auto_pilot_state.json"

_HUNK_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")


# ---------------------------------------------------------------------------
# Pure Helpers: Paths, Splits, Unified Diff & Snapshot Diff Parsing, Hashing
# ---------------------------------------------------------------------------


def normalize_rel_path(path_str: str) -> str:
    cleaned = str(path_str or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def agent_train_holdout_split(agent: str) -> tuple[list[str], list[str]]:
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


def parse_diff_header_path(header_val: str, prefix: str) -> str | None:
    val = header_val.strip()
    if not val or val == "/dev/null":
        return None
    val = val.split("\t", 1)[0].strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith(prefix):
        val = val[len(prefix):]
    norm = normalize_rel_path(val)
    return norm or None


def parse_unified_diff(diff_text: str) -> dict[str, dict[str, Any]]:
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
            current_old_path = parse_diff_header_path(line[4:], "a/")
            continue
        if line.startswith("+++ "):
            new_path = parse_diff_header_path(line[4:], "b/")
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


def diff_text_snapshots(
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


def compute_impact_fingerprint(
    enabled: tuple[str, ...],
    env_info: dict[str, dict[str, Any]],
    touched_rule_contents: dict[str, str],
    per_agent: dict[str, dict[str, Any]],
    criteria_hashes: dict[str, str],
    prompt_hashes: dict[str, str] | None = None,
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
    basis_obj: dict[str, Any] = {
        "enabled_agents": list(enabled),
        "models": models_payload,
        "touched_rule_hashes": content_hashes,
        "plans": plans_payload,
        "criteria_hashes": dict(sorted(criteria_hashes.items())),
    }
    if prompt_hashes:
        basis_obj["prompt_hashes"] = dict(sorted(prompt_hashes.items()))
    basis = json.dumps(basis_obj, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def _merge_changed_maps(
    primary: dict[Any, dict[str, Any]],
    extra: dict[Any, dict[str, Any]],
) -> tuple[dict[Any, dict[str, Any]], bool]:
    """Union two changed-file maps (lines unioned, flags ORed). Returns (merged, added_new_info)."""
    merged: dict[Any, dict[str, Any]] = {
        k: {
            "lines": sorted(set(v.get("lines") or [])),
            "deletion_hunk": bool(v.get("deletion_hunk")),
            "file_touched": bool(v.get("file_touched", True)),
        }
        for k, v in primary.items()
    }
    added_new = False
    for k, info in extra.items():
        new_lines = set(info.get("lines") or [])
        new_del = bool(info.get("deletion_hunk"))
        if k not in merged:
            merged[k] = {
                "lines": sorted(new_lines),
                "deletion_hunk": new_del,
                "file_touched": bool(info.get("file_touched", True)),
            }
            added_new = True
            continue
        cur = merged[k]
        cur_lines = set(cur["lines"])
        if not new_lines.issubset(cur_lines) or (new_del and not cur["deletion_hunk"]):
            added_new = True
        cur["lines"] = sorted(cur_lines | new_lines)
        cur["deletion_hunk"] = cur["deletion_hunk"] or new_del
        cur["file_touched"] = cur["file_touched"] or bool(info.get("file_touched", True))
    return merged, added_new


def _extract_changed_eval_slugs(
    home: Path,
    evals_root: Path | None,
    by_home_rel: dict[str, dict[str, Any]],
    by_resolved: dict[Path, dict[str, Any]],
) -> set[str]:
    """Return eval slugs whose prompt.md or graders/criteria.md was touched."""
    if evals_root is None:
        return set()
    evals_resolved = evals_root.resolve(strict=False)
    candidates: list[Path] = list(by_resolved.keys())
    for rel in by_home_rel:
        candidates.append((home / rel).resolve(strict=False))

    slugs: set[str] = set()
    for path in candidates:
        try:
            sub = path.relative_to(evals_resolved).parts
        except ValueError:
            continue
        if len(sub) == 2 and sub[1] == "prompt.md":
            slugs.add(sub[0])
        elif len(sub) == 3 and sub[1] == "graders" and sub[2] == "criteria.md":
            slugs.add(sub[0])
    return slugs


def _partition_agent_impact(
    home: Path,
    agent: str,
    rows: list[dict[str, Any]],
    by_home_rel: dict[str, dict[str, Any]],
    by_resolved: dict[Path, dict[str, Any]],
    curr_snapshots: dict[str, str],
    touched_rule_contents: dict[str, str],
    include_canary: bool,
    changed_eval_slugs: set[str] | None = None,
) -> dict[str, Any]:
    """Partition impacted rule specs for one agent into train/holdout/ungradable + canary."""
    train_pool, holdout_pool = agent_train_holdout_split(agent)
    holdout_set = set(holdout_pool)
    eval_slugs = changed_eval_slugs or set()

    impacted_cases: list[str] = []
    holdout_deferred: list[str] = []
    ungradable_impacted: list[str] = []
    matched_rules: list[dict[str, Any]] = []
    seen_slugs: set[str] = set()

    for row in rows:
        norm_src = normalize_rel_path(str(row.get("source") or ""))
        resolved_src = (home / norm_src).resolve(strict=False) if norm_src else None
        touch_info = by_home_rel.get(norm_src)
        if touch_info is None and resolved_src is not None:
            touch_info = by_resolved.get(resolved_src)
        slug = str(row["eval_case"])
        eval_changed = slug in eval_slugs
        if touch_info is None and not eval_changed:
            continue

        match_reasons: list[str] = []
        if touch_info is not None:
            touched_rule_contents[norm_src] = curr_snapshots.get(norm_src, "")
            touched_lines = set(touch_info.get("lines") or [])
            row_lines = set(row.get("line_numbers") or [])
            if row_lines & touched_lines:
                match_reasons.append("line_overlap")
            if not row.get("ok"):
                match_reasons.append(f"association_gap:{row.get('status')}")
            if touch_info.get("deletion_hunk"):
                match_reasons.append("deletion_hunk")
        if eval_changed:
            if norm_src:
                touched_rule_contents.setdefault(norm_src, curr_snapshots.get(norm_src, ""))
            match_reasons.append("eval_material_changed")
        if not match_reasons:
            continue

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


# ---------------------------------------------------------------------------
# Read-Only Filesystem & Git Inspection Helpers
# ---------------------------------------------------------------------------


def load_auto_state(state_dir: Path | None) -> dict[str, Any]:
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


def collect_rule_snapshots(
    home: Path,
    associations: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """Read raw rule file contents keyed by normalized home-relative path (read-only)."""
    rows = (
        associations
        if associations is not None
        else retest_runner.audit_rule_associations(home, agents=list(failure_store.enabled_agents(home)))
    )
    sources: set[str] = set()
    for row in rows:
        src = normalize_rel_path(str(row.get("source") or ""))
        if src:
            sources.add(src)
    for ag in failure_store.enabled_agents(home):
        if ag in retest_runner.RULE_FILES:
            sources.add(normalize_rel_path(retest_runner.RULE_FILES[ag]))

    snapshots: dict[str, str] = {}
    for rel in sorted(sources):
        path = home / rel
        if path.is_file():
            try:
                snapshots[rel] = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return snapshots


def run_git(home: Path, args: list[str], timeout_sec: int = 15) -> subprocess.CompletedProcess[str] | None:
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


def git_info(home: Path) -> tuple[bool, Path | None]:
    proc = run_git(home, ["rev-parse", "--is-inside-work-tree"])
    if proc is None or proc.returncode != 0 or proc.stdout.strip().lower() != "true":
        return False, None
    top = run_git(home, ["rev-parse", "--show-toplevel"])
    if top is not None and top.returncode == 0 and top.stdout.strip():
        return True, Path(top.stdout.strip()).resolve()
    return True, home.resolve()


def current_git_branch(home: Path) -> str | None:
    proc = run_git(home, ["rev-parse", "--abbrev-ref", "HEAD"])
    if proc is not None and proc.returncode == 0 and proc.stdout.strip():
        return proc.stdout.strip()
    sym = run_git(home, ["symbolic-ref", "--short", "HEAD"])
    if sym is not None and sym.returncode == 0 and sym.stdout.strip():
        return sym.stdout.strip()
    return None


def _select_git_diff_stdout(home: Path, diff_range: str | None) -> tuple[str | None, str | None, str]:
    base_args = [
        "-c", "core.quotePath=false",
        "diff", "--unified=0", "--no-color", "--no-ext-diff",
        "--src-prefix=a/", "--dst-prefix=b/",
    ]
    if diff_range is not None and diff_range.strip():
        dr = diff_range.strip()
        if dr.startswith("-"):
            raise ValueError(f"Invalid diff_range: {dr}")
        proc = run_git(home, [*base_args, dr])
        if proc is None or proc.returncode != 0:
            return None, None, ""
        return "git_diff", dr, proc.stdout

    head_proc = run_git(home, ["rev-parse", "--verify", "HEAD"])
    if head_proc is not None and head_proc.returncode == 0:
        proc = run_git(home, [*base_args, "HEAD"])
        if proc is None or proc.returncode != 0:
            return None, None, ""
        if proc.stdout.strip():
            return "git_worktree", "HEAD", proc.stdout
        parent_proc = run_git(home, ["rev-parse", "--verify", "HEAD~1"])
        if parent_proc is not None and parent_proc.returncode == 0:
            proc2 = run_git(home, [*base_args, "HEAD~1..HEAD"])
            if proc2 is None or proc2.returncode != 0:
                return None, None, ""
            return "git_head_commit", "HEAD~1..HEAD", proc2.stdout
        return "git_worktree", "HEAD", ""

    proc = run_git(home, [*base_args, "--cached"])
    if proc is None or proc.returncode != 0:
        return None, None, ""
    return "git_worktree", "--cached", proc.stdout


def _detect_git_diff(
    home: Path,
    diff_range: str | None,
) -> tuple[str | None, str | None, dict[str, dict[str, Any]], dict[Path, dict[str, Any]]]:
    is_git, toplevel = git_info(home)
    if not is_git or toplevel is None:
        return None, None, {}, {}

    source_mode, range_used, diff_stdout = _select_git_diff_stdout(home, diff_range)
    if source_mode is None:
        return None, None, {}, {}

    raw_parsed = parse_unified_diff(diff_stdout)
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
            rel_to_home = normalize_rel_path(abs_p.relative_to(home_resolved).as_posix())
            by_home_rel[rel_to_home] = entry
        except ValueError:
            pass
    return source_mode, range_used, by_home_rel, by_resolved


def _detect_snapshot_diff(
    home: Path,
    state_dir: Path | None,
    curr_snapshots: dict[str, str],
) -> tuple[str, dict[str, dict[str, Any]], dict[Path, dict[str, Any]]]:
    auto_state = load_auto_state(state_dir)
    prev_snapshots = auto_state.get("verified_rule_snapshots")
    if not isinstance(prev_snapshots, dict) or not prev_snapshots:
        prev_snapshots = auto_state.get("rule_snapshots")
    if not isinstance(prev_snapshots, dict) or not prev_snapshots:
        return "initial_snapshot", {}, {}
    prev_norm = {
        normalize_rel_path(k): str(v)
        for k, v in prev_snapshots.items()
        if isinstance(k, str) and isinstance(v, str)
    }
    by_home_rel = diff_text_snapshots(prev_norm, curr_snapshots)
    by_resolved = {(home / rel).resolve(strict=False): info for rel, info in by_home_rel.items()}
    return "snapshot_diff", by_home_rel, by_resolved


# ---------------------------------------------------------------------------
# Public API: Diff Impact Analysis & Markdown Formatter
# ---------------------------------------------------------------------------


def analyze_diff_impact(
    home: Path,
    *,
    diff_range: str | None = None,
    state_dir: Path | None = None,
    include_canary: bool = True,
) -> dict[str, Any]:
    """Map changed rule files, eval materials, and line numbers to impacted cases, holdout deferrals, and canary."""
    enabled = failure_store.enabled_agents(home)
    associations = retest_runner.audit_rule_associations(home, agents=list(enabled))
    curr_snapshots = collect_rule_snapshots(home, associations=associations)

    source_mode, diff_range_used, by_home_rel, by_resolved = _detect_git_diff(home, diff_range)
    if source_mode is None:
        source_mode, by_home_rel, by_resolved = _detect_snapshot_diff(home, state_dir, curr_snapshots)
        diff_range_used = None
    elif diff_range is None:
        auto_state = load_auto_state(state_dir)
        verified_snaps = auto_state.get("verified_rule_snapshots")
        if isinstance(verified_snaps, dict) and verified_snaps:
            verified_norm = {
                normalize_rel_path(k): str(v)
                for k, v in verified_snaps.items()
                if isinstance(k, str) and isinstance(v, str)
            }
            snap_rel = diff_text_snapshots(verified_norm, curr_snapshots)
            if snap_rel:
                snap_res = {(home / rel).resolve(strict=False): info for rel, info in snap_rel.items()}
                by_home_rel, added_rel = _merge_changed_maps(by_home_rel, snap_rel)
                by_resolved, added_res = _merge_changed_maps(by_resolved, snap_res)
                if added_rel or added_res:
                    source_mode = "git_plus_verified_snapshot"

    evals_root = retest_runner.discover_evals_root(home)
    changed_eval_slugs = _extract_changed_eval_slugs(home, evals_root, by_home_rel, by_resolved)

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
            changed_eval_slugs=changed_eval_slugs,
        )

    try:
        env_info = retest_runner.collect_agent_environment(home)
    except (FileNotFoundError, ValueError):
        env_info = {}

    all_planned_slugs = sorted({slug for info in per_agent.values() for slug in info["planned_cases"]})
    criteria_hashes: dict[str, str] = {}
    prompt_hashes: dict[str, str] = {}
    for slug in all_planned_slugs:
        mat = retest_runner.resolve_case_materials(
            home, {"id": slug, "eval_case": slug}, evals_root=evals_root
        )
        criteria_hashes[slug] = retest_runner.compute_criteria_hash(mat.get("criteria_text") or "")
        prompt_hashes[slug] = retest_runner._short_hash(mat.get("prompt_text") or "")

    impact_fingerprint = compute_impact_fingerprint(
        enabled, env_info, touched_rule_contents, per_agent, criteria_hashes, prompt_hashes=prompt_hashes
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
        "changed_eval_slugs": sorted(changed_eval_slugs),
        "rule_snapshots": curr_snapshots,
        "per_agent": per_agent,
        "total_impacted_cases": total_impacted_cases,
        "total_planned_cases": total_planned_cases,
        "total_holdout_deferred": total_holdout_deferred,
        "total_ungradable_impacted": total_ungradable_impacted,
        "has_impact": bool(total_planned_cases or total_holdout_deferred or total_ungradable_impacted),
        "impact_fingerprint": impact_fingerprint,
    }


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
        ag_label = failure_store.AGENT_LABELS.get(ag, ag)
        imp_txt = ", ".join(f"`{c}`" for c in info.get("impacted_cases") or []) or "-"
        can_txt = f"`{info['canary_case']}`" if info.get("canary_case") else "-"
        hold_txt = ", ".join(f"`{c}`" for c in info.get("holdout_deferred") or []) or "-"
        ung_txt = ", ".join(f"`{c}`" for c in info.get("ungradable_impacted") or []) or "-"
        lines.append(f"| {ag_label} | {imp_txt} | {can_txt} | {hold_txt} | {ung_txt} |")

    return "\n".join(lines).rstrip() + "\n"
