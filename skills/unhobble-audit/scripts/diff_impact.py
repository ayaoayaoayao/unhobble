#!/usr/bin/env python3
"""Read-only diff detection, rule/eval impact mapping, holdout split, and fingerprinting.

Depends strictly on Python 3.9+ stdlib, `failure_store`, and `retest_runner`.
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


def normalize_rel_path(path_str: str) -> str:
    cleaned = str(path_str or "").replace("\\", "/").strip()
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned.lstrip("/")


def agent_train_holdout_split(agent: str) -> tuple[list[str], list[str]]:
    """Deterministic 60/40 split matching hillclimb_eval.build_default_plan."""
    seen: set[str] = set()
    eligible: list[str] = []
    for spec in retest_runner.RULE_EVAL_CATALOG:
        cid = spec["eval_case"]
        if agent in spec["agent_anchors"] and not spec.get("requires_tools") and cid in retest_runner.CRITERIA_SIGNATURES and cid not in seen:
            seen.add(cid)
            eligible.append(cid)
    if len(eligible) < 2:
        return eligible, []
    cut = max(1, min(len(eligible) - 1, int(round(len(eligible) * 0.6))))
    return eligible[:cut], eligible[cut:]


def parse_diff_header_path(header_val: str, prefix: str) -> str | None:
    val = header_val.strip().split("\t", 1)[0].strip()
    if not val or val == "/dev/null":
        return None
    if len(val) >= 2 and val[0] == val[-1] == '"':
        val = val[1:-1].replace('\\"', '"').replace("\\\\", "\\")
    if val.startswith(prefix):
        val = val[len(prefix):]
    return normalize_rel_path(val) or None


def parse_unified_diff(diff_text: str) -> dict[str, dict[str, Any]]:
    files: dict[str, dict[str, Any]] = {}
    old_path: str | None = None
    cur_path: str | None = None
    for line in (diff_text or "").splitlines():
        if line.startswith("diff --git "):
            old_path = cur_path = None
        elif line.startswith("--- "):
            old_path = parse_diff_header_path(line[4:], "a/")
        elif line.startswith("+++ "):
            new_path = parse_diff_header_path(line[4:], "b/")
            cur_path = new_path if new_path is not None else old_path
            if cur_path is not None:
                entry = files.setdefault(cur_path, {"lines": set(), "deletion_hunk": False, "file_touched": True})
                if new_path is None:
                    entry["deletion_hunk"] = True
                    entry["lines"].add(1)
        elif cur_path is not None and (m := _HUNK_RE.match(line)):
            new_start = int(m.group(3))
            new_count = int(m.group(4)) if m.group(4) is not None else 1
            entry = files.setdefault(cur_path, {"lines": set(), "deletion_hunk": False, "file_touched": True})
            if new_count == 0:
                entry["deletion_hunk"] = True
                entry["lines"].add(new_start if new_start > 0 else 1)
            else:
                entry["lines"].update(range(new_start, new_start + new_count))
    return files


def diff_text_snapshots(prev_snapshots: dict[str, str], curr_snapshots: dict[str, str]) -> dict[str, dict[str, Any]]:
    changed: dict[str, dict[str, Any]] = {}
    for rel in sorted(set(prev_snapshots) | set(curr_snapshots)):
        prev_txt, curr_txt = prev_snapshots.get(rel), curr_snapshots.get(rel)
        if prev_txt == curr_txt:
            continue
        if curr_txt is None:
            changed[rel] = {"lines": [1], "deletion_hunk": True, "file_touched": True}
            continue
        curr_lines = curr_txt.splitlines()
        if prev_txt is None:
            changed[rel] = {"lines": list(range(1, max(1, len(curr_lines)) + 1)), "deletion_hunk": False, "file_touched": True}
            continue
        prev_lines = prev_txt.splitlines()
        if prev_lines == curr_lines:
            continue
        hits: set[int] = set()
        deleted = False
        for tag, _i1, _i2, j1, j2 in difflib.SequenceMatcher(None, prev_lines, curr_lines).get_opcodes():
            if tag in ("replace", "insert"):
                hits.update(range(j1 + 1, j2 + 1))
            elif tag == "delete":
                deleted = True
                hits.add(j1 if j1 > 0 else 1)
        if hits or deleted:
            changed[rel] = {"lines": sorted(hits), "deletion_hunk": deleted, "file_touched": True}
    return changed


def compute_impact_fingerprint(
    enabled: tuple[str, ...],
    env_info: dict[str, dict[str, Any]],
    touched_rule_contents: dict[str, str],
    per_agent: dict[str, dict[str, Any]],
    criteria_hashes: dict[str, str],
    prompt_hashes: dict[str, str] | None = None,
) -> str:
    payload: dict[str, Any] = {
        "enabled_agents": list(enabled),
        "models": {
            ag: {k: (env_info.get(ag) or {}).get(k) for k in ("effective_model", "normalized_model", "effort")}
            for ag in enabled
        },
        "touched_rule_hashes": {p: hashlib.sha256(t.encode("utf-8")).hexdigest() for p, t in sorted(touched_rule_contents.items())},
        "plans": {
            ag: {k: list(per_agent[ag][k]) for k in ("planned_cases", "holdout_deferred", "ungradable_impacted")}
            for ag in enabled if ag in per_agent
        },
        "criteria_hashes": dict(sorted(criteria_hashes.items())),
    }
    if prompt_hashes:
        payload["prompt_hashes"] = dict(sorted(prompt_hashes.items()))
    return hashlib.sha256(json.dumps(payload, sort_keys=True, ensure_ascii=False).encode("utf-8")).hexdigest()[:16]


def _merge_changed_maps(primary: dict[Any, dict[str, Any]], extra: dict[Any, dict[str, Any]]) -> tuple[dict[Any, dict[str, Any]], bool]:
    merged = {k: {"lines": sorted(set(v.get("lines") or [])), "deletion_hunk": bool(v.get("deletion_hunk")), "file_touched": bool(v.get("file_touched", True))} for k, v in primary.items()}
    added = False
    for k, info in extra.items():
        new_lines, new_del = set(info.get("lines") or []), bool(info.get("deletion_hunk"))
        if k not in merged:
            merged[k] = {"lines": sorted(new_lines), "deletion_hunk": new_del, "file_touched": bool(info.get("file_touched", True))}
            added = True
            continue
        cur = merged[k]
        cur_lines = set(cur["lines"])
        if not new_lines.issubset(cur_lines) or (new_del and not cur["deletion_hunk"]):
            added = True
        cur.update(lines=sorted(cur_lines | new_lines), deletion_hunk=cur["deletion_hunk"] or new_del, file_touched=True)
    return merged, added


def _extract_changed_eval_slugs(home: Path, evals_root: Path | None, by_home_rel: dict[str, dict[str, Any]], by_resolved: dict[Path, dict[str, Any]]) -> set[str]:
    if evals_root is None:
        return set()
    er = evals_root.resolve(strict=False)
    slugs: set[str] = set()
    for p in [*by_resolved.keys(), *((home / r).resolve(strict=False) for r in by_home_rel)]:
        try:
            sub = p.relative_to(er).parts
        except ValueError:
            continue
        if (len(sub) == 2 and sub[1] == "prompt.md") or (len(sub) == 3 and sub[1] == "graders" and sub[2] == "criteria.md"):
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
    train_pool, holdout_pool = agent_train_holdout_split(agent)
    holdout_set, eval_slugs = set(holdout_pool), changed_eval_slugs or set()
    impacted: list[str] = []
    holdout_def: list[str] = []
    ungradable: list[str] = []
    matched: list[dict[str, Any]] = []
    seen: set[str] = set()

    for row in rows:
        norm_src = normalize_rel_path(str(row.get("source") or ""))
        touch = by_home_rel.get(norm_src) or (by_resolved.get((home / norm_src).resolve(strict=False)) if norm_src else None)
        slug = str(row["eval_case"])
        eval_chg = slug in eval_slugs
        if touch is None and not eval_chg:
            continue
        reasons: list[str] = []
        if touch is not None:
            touched_rule_contents[norm_src] = curr_snapshots.get(norm_src, "")
            if set(row.get("line_numbers") or []) & set(touch.get("lines") or []):
                reasons.append("line_overlap")
            if not row.get("ok"):
                reasons.append(f"association_gap:{row.get('status')}")
            if touch.get("deletion_hunk"):
                reasons.append("deletion_hunk")
        if eval_chg:
            if norm_src:
                touched_rule_contents.setdefault(norm_src, curr_snapshots.get(norm_src, ""))
            reasons.append("eval_material_changed")
        if not reasons:
            continue
        matched.append({"rule_id": row["rule_id"], "eval_case": slug, "label": row["label"], "source": norm_src, "line_numbers": list(row.get("line_numbers") or []), "ok": bool(row.get("ok")), "status": row.get("status"), "match_reasons": reasons})
        if slug in seen:
            continue
        seen.add(slug)
        spec = retest_runner.find_rule_spec(slug)
        auto_ok = slug in retest_runner.CRITERIA_SIGNATURES and not bool((spec or {}).get("requires_tools"))
        (ungradable if not auto_ok else (holdout_def if slug in holdout_set else impacted)).append(slug)

    canary = next((c for c in train_pool if c not in seen), None) if (include_canary and impacted) else None
    planned = list(impacted) + ([canary] if canary and canary not in impacted else [])
    return {
        "impacted_cases": impacted, "holdout_deferred": holdout_def, "ungradable_impacted": ungradable,
        "canary_case": canary, "planned_cases": planned, "train_pool": train_pool,
        "holdout_pool": holdout_pool, "matched_rules": matched,
    }


def load_auto_state(state_dir: Path | None) -> dict[str, Any]:
    if state_dir is None:
        return {}
    path = state_dir / AUTO_STATE_FILENAME
    if path.is_symlink():
        raise ValueError(f"Unexpected linked state: {path.name}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (FileNotFoundError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def collect_rule_snapshots(home: Path, associations: list[dict[str, Any]] | None = None) -> dict[str, str]:
    rows = associations if associations is not None else retest_runner.audit_rule_associations(home, agents=list(failure_store.enabled_agents(home)))
    sources = {normalize_rel_path(str(r.get("source") or "")) for r in rows} - {""}
    sources.update(normalize_rel_path(retest_runner.RULE_FILES[ag]) for ag in failure_store.enabled_agents(home) if ag in retest_runner.RULE_FILES)
    snaps: dict[str, str] = {}
    for rel in sorted(sources):
        p = home / rel
        if p.is_file():
            try:
                snaps[rel] = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
    return snaps


def run_git(home: Path, args: list[str], timeout_sec: int = 15) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(["git", "-C", str(home), *args], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_sec, check=False)
    except (OSError, subprocess.SubprocessError):
        return None


def git_info(home: Path) -> tuple[bool, Path | None]:
    proc = run_git(home, ["rev-parse", "--is-inside-work-tree"])
    if proc is None or proc.returncode != 0 or proc.stdout.strip().lower() != "true":
        return False, None
    top = run_git(home, ["rev-parse", "--show-toplevel"])
    return True, Path(top.stdout.strip()).resolve() if (top is not None and top.returncode == 0 and top.stdout.strip()) else home.resolve()


def current_git_branch(home: Path) -> str | None:
    for cmd in (["rev-parse", "--abbrev-ref", "HEAD"], ["symbolic-ref", "--short", "HEAD"]):
        proc = run_git(home, cmd)
        if proc is not None and proc.returncode == 0 and proc.stdout.strip():
            return proc.stdout.strip()
    return None


def _select_git_diff_stdout(home: Path, diff_range: str | None) -> tuple[str | None, str | None, str]:
    base = ["-c", "core.quotePath=false", "diff", "--unified=0", "--no-color", "--no-ext-diff", "--src-prefix=a/", "--dst-prefix=b/"]
    if diff_range and diff_range.strip():
        dr = diff_range.strip()
        if dr.startswith("-"):
            raise ValueError(f"Invalid diff_range: {dr}")
        proc = run_git(home, [*base, dr])
        return ("git_diff", dr, proc.stdout) if (proc and proc.returncode == 0) else (None, None, "")
    head = run_git(home, ["rev-parse", "--verify", "HEAD"])
    if head and head.returncode == 0:
        proc = run_git(home, [*base, "HEAD"])
        if not proc or proc.returncode != 0:
            return None, None, ""
        if proc.stdout.strip():
            return "git_worktree", "HEAD", proc.stdout
        parent = run_git(home, ["rev-parse", "--verify", "HEAD~1"])
        if parent and parent.returncode == 0:
            proc2 = run_git(home, [*base, "HEAD~1..HEAD"])
            return ("git_head_commit", "HEAD~1..HEAD", proc2.stdout) if (proc2 and proc2.returncode == 0) else (None, None, "")
        return "git_worktree", "HEAD", ""
    proc = run_git(home, [*base, "--cached"])
    return ("git_worktree", "--cached", proc.stdout) if (proc and proc.returncode == 0) else (None, None, "")


def _detect_git_diff(home: Path, diff_range: str | None) -> tuple[str | None, str | None, dict[str, dict[str, Any]], dict[Path, dict[str, Any]]]:
    is_git, toplevel = git_info(home)
    if not is_git or toplevel is None:
        return None, None, {}, {}
    mode, range_used, stdout = _select_git_diff_stdout(home, diff_range)
    if mode is None:
        return None, None, {}, {}
    home_res = home.resolve(strict=False)
    by_rel: dict[str, dict[str, Any]] = {}
    by_res: dict[Path, dict[str, Any]] = {}
    for git_rel, info in parse_unified_diff(stdout).items():
        abs_p = (toplevel / git_rel).resolve(strict=False)
        entry = {"lines": sorted(info["lines"]), "deletion_hunk": bool(info["deletion_hunk"]), "file_touched": True}
        by_res[abs_p] = entry
        try:
            by_rel[normalize_rel_path(abs_p.relative_to(home_res).as_posix())] = entry
        except ValueError:
            pass
    return mode, range_used, by_rel, by_res


def _norm_snap_map(raw: Any) -> dict[str, str]:
    if not isinstance(raw, dict):
        return {}
    return {normalize_rel_path(k): str(v) for k, v in raw.items() if isinstance(k, str) and isinstance(v, str)}


def analyze_diff_impact(home: Path, *, diff_range: str | None = None, state_dir: Path | None = None, include_canary: bool = True) -> dict[str, Any]:
    """Map changed rule files, eval materials, and line numbers to impacted cases, holdout deferrals, and canary."""
    enabled = failure_store.enabled_agents(home)
    associations = retest_runner.audit_rule_associations(home, agents=list(enabled))
    curr_snaps = collect_rule_snapshots(home, associations=associations)
    mode, range_used, by_rel, by_res = _detect_git_diff(home, diff_range)
    auto_state = load_auto_state(state_dir)

    if mode is None:
        prev_snaps = _norm_snap_map(auto_state.get("verified_rule_snapshots")) or _norm_snap_map(auto_state.get("rule_snapshots"))
        if not prev_snaps:
            mode, by_rel, by_res = "initial_snapshot", {}, {}
        else:
            mode = "snapshot_diff"
            by_rel = diff_text_snapshots(prev_snaps, curr_snaps)
            by_res = {(home / r).resolve(strict=False): i for r, i in by_rel.items()}
        range_used = None
    elif diff_range is None:
        verified = _norm_snap_map(auto_state.get("verified_rule_snapshots"))
        snap_rel = diff_text_snapshots(verified, curr_snaps) if verified else {}
        if snap_rel:
            snap_res = {(home / r).resolve(strict=False): i for r, i in snap_rel.items()}
            by_rel, add1 = _merge_changed_maps(by_rel, snap_rel)
            by_res, add2 = _merge_changed_maps(by_res, snap_res)
            if add1 or add2:
                mode = "git_plus_verified_snapshot"

    evals_root = retest_runner.discover_evals_root(home)
    changed_evals = _extract_changed_eval_slugs(home, evals_root, by_rel, by_res)
    rows_by_agent: dict[str, list[dict[str, Any]]] = {ag: [] for ag in enabled}
    for row in associations:
        if row.get("agent") in rows_by_agent:
            rows_by_agent[row["agent"]].append(row)

    touched_contents: dict[str, str] = {}
    per_agent = {
        ag: _partition_agent_impact(home, ag, rows_by_agent[ag], by_rel, by_res, curr_snaps, touched_contents, include_canary, changed_evals)
        for ag in enabled
    }
    try:
        env_info = retest_runner.collect_agent_environment(home)
    except (FileNotFoundError, ValueError):
        env_info = {}

    crit_hashes: dict[str, str] = {}
    prompt_hashes: dict[str, str] = {}
    for slug in sorted({s for info in per_agent.values() for s in info["planned_cases"]}):
        mat = retest_runner.resolve_case_materials(home, {"id": slug, "eval_case": slug}, evals_root=evals_root)
        crit_hashes[slug] = retest_runner.compute_criteria_hash(mat.get("criteria_text") or "")
        prompt_hashes[slug] = retest_runner._short_hash(mat.get("prompt_text") or "")

    total_imp = sum(len(i["impacted_cases"]) for i in per_agent.values())
    total_plan = sum(len(i["planned_cases"]) for i in per_agent.values())
    total_hold = sum(len(i["holdout_deferred"]) for i in per_agent.values())
    total_ungr = sum(len(i["ungradable_impacted"]) for i in per_agent.values())
    return {
        "source_mode": mode, "diff_range_used": range_used, "enabled_agents": list(enabled),
        "changed_files": dict(sorted(by_rel.items())), "touched_rule_files": sorted(touched_contents),
        "changed_eval_slugs": sorted(changed_evals), "rule_snapshots": curr_snaps, "per_agent": per_agent,
        "total_impacted_cases": total_imp, "total_planned_cases": total_plan,
        "total_holdout_deferred": total_hold, "total_ungradable_impacted": total_ungr,
        "has_impact": bool(total_plan or total_hold or total_ungr),
        "impact_fingerprint": compute_impact_fingerprint(enabled, env_info, touched_contents, per_agent, crit_hashes, prompt_hashes),
    }


def compact_impact_summary(impact: dict[str, Any]) -> dict[str, Any]:
    """Strip raw rule snapshots, full case pools, and bulky rule metadata for low-noise JSON outputs."""
    return {
        "source_mode": impact.get("source_mode"),
        "diff_range_used": impact.get("diff_range_used"),
        "changed_files": sorted((impact.get("changed_files") or {}).keys()),
        "touched_rule_files": list(impact.get("touched_rule_files") or []),
        "changed_eval_slugs": list(impact.get("changed_eval_slugs") or []),
        "total_impacted_cases": impact.get("total_impacted_cases", 0),
        "total_planned_cases": impact.get("total_planned_cases", 0),
        "total_holdout_deferred": impact.get("total_holdout_deferred", 0),
        "total_ungradable_impacted": impact.get("total_ungradable_impacted", 0),
        "has_impact": bool(impact.get("has_impact")),
        "impact_fingerprint": impact.get("impact_fingerprint"),
        "per_agent": {
            ag: {k: info.get(k) for k in ("impacted_cases", "canary_case", "planned_cases", "holdout_deferred", "ungradable_impacted")}
            for ag, info in (impact.get("per_agent") or {}).items()
        },
    }


def format_impact_markdown(impact: dict[str, Any]) -> str:
    range_txt = impact.get("diff_range_used") or "快照对照"
    lines = [
        "## 规则改动影响",
        f"- 模式：`{impact.get('source_mode', 'unknown')}`（`{range_txt}`）｜指纹：`{impact.get('impact_fingerprint', '-')}`",
        f"- 变动文件 `{len(impact.get('changed_files') or {})}`｜计划 `{impact.get('total_planned_cases', 0)}`｜留出延后 `{impact.get('total_holdout_deferred', 0)}`｜待人工 `{impact.get('total_ungradable_impacted', 0)}`",
    ]
    if not impact.get("has_impact"):
        return "\n".join([*lines, "", "无受影响的自动验证条款。"]) + "\n"
    lines.extend(["", "| 端 | 受影响 | 金丝雀 | 留出延后 | 待人工 |", "| --- | --- | --- | --- | --- |"])
    for ag, info in (impact.get("per_agent") or {}).items():
        imp = ", ".join(f"`{c}`" for c in info.get("impacted_cases") or []) or "-"
        can = f"`{info['canary_case']}`" if info.get("canary_case") else "-"
        hold = ", ".join(f"`{c}`" for c in info.get("holdout_deferred") or []) or "-"
        ungr = ", ".join(f"`{c}`" for c in info.get("ungradable_impacted") or []) or "-"
        lines.append(f"| {failure_store.AGENT_LABELS.get(ag, ag)} | {imp} | {can} | {hold} | {ungr} |")
    return "\n".join(lines).rstrip() + "\n"
