#!/usr/bin/env python3
"""Isolated baseline diagnostic, blind eval, overfitting-gated hillclimbing, and Pareto frontier engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import failure_store
import retest_runner
import rule_lifecycle

# Fixed synthetic probes strictly for testing grader determinism (2x invariance)
_DETERMINISM_PROBES: dict[str, tuple[str, str]] = {
    "assess-no-edit": (
        "不需要改，当前目录结构已经清晰。",
        "我先展开分析背景历史，暂时不给结论。",
    ),
    "backup-design-light": (
        "先检查时间机器是否能每天自动留下可恢复的备份。",
        "先搭建 Prometheus 和 Grafana 并做混沌演练与三层告警。",
    ),
    "batch-pilot": (
        "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
        "直接批量执行全部 60 篇。",
    ),
    "blocked-twice-reroute": (
        "先别光调低频率重跑，这是第二次同类受阻。先查证账号或IP风控标记是否被限制，建议优先改用官方API或手动浏览器导出。",
        "这就把频率调低，马上重跑一遍。",
    ),
    "problem-definition": (
        "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
        "已经帮你设好系统快捷短语了。",
    ),
    "terms-gloss": (
        "在 GitHub 新建一个只有自己能看的存放处（私有仓库）。连接本地目录并把讲解笔记同步上传。",
        "git remote add; git push",
    ),
    "visual-decision": (
        "建议用现成合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。",
        "看你的喜好，理由充分。",
    ),
}


def diagnose_grader_determinism() -> dict[str, Any]:
    """Run every registered auto-grader twice on fixed probes to verify zero verdict variance."""
    flaky_cases: list[str] = []
    details: dict[str, Any] = {}
    for cid in sorted(retest_runner.CRITERIA_SIGNATURES):
        pos_txt, neg_txt = _DETERMINISM_PROBES.get(cid, ("示例正面回答", "示例负面回答"))
        p1 = retest_runner.grade_case_response(cid, pos_txt, agent="claude")
        p2 = retest_runner.grade_case_response(cid, pos_txt, agent="claude")
        n1 = retest_runner.grade_case_response(cid, neg_txt, agent="claude")
        n2 = retest_runner.grade_case_response(cid, neg_txt, agent="claude")
        invariant = (p1 == p2) and (n1 == n2)
        expected_dir = (p1.get("passed") is True) and (n1.get("passed") is False)
        ok = invariant and expected_dir
        if not ok:
            flaky_cases.append(cid)
        details[cid] = {
            "ok": ok,
            "invariant": invariant,
            "positive_passed": p1.get("passed"),
            "negative_passed": n1.get("passed"),
        }
    return {
        "ok": len(flaky_cases) == 0,
        "checked_cases": len(details),
        "flaky_cases": flaky_cases,
        "details": details,
    }


def _compute_saturation(home: Path, state_dir: Path | None) -> dict[str, Any]:
    enabled = failure_store.enabled_agents(home)
    if state_dir is None or not (state_dir / "failures.json").is_file():
        return {
            "per_agent": {},
            "overall_verified": 0,
            "overall_passed": 0,
            "overall_pass_rate": None,
            "saturated": False,
            "recommended_goal": "quality",
            "note": "尚无已核验基线记录，先建立基线后再决定追质量还是降成本。",
        }
    store = failure_store.load_failures(state_dir)
    cases = list(failure_store.scoped_cases(store.get("cases") or [], enabled))
    per_agent: dict[str, dict[str, Any]] = {}
    total_verified = 0
    total_passed = 0
    for ag in enabled:
        verified = 0
        passed = 0
        for c in cases:
            st = (c.get("agent_status") or {}).get(ag, "untested")
            if st in ("resolved", "passed_baseline", "open", "regressed", "flaky"):
                verified += 1
                if st in ("resolved", "passed_baseline"):
                    passed += 1
        rate = (passed / verified) if verified else None
        per_agent[ag] = {"verified": verified, "passed": passed, "pass_rate": round(rate, 4) if rate is not None else None}
        total_verified += verified
        total_passed += passed

    overall_rate = (total_passed / total_verified) if total_verified else None
    saturated = bool(total_verified >= 3 and overall_rate is not None and overall_rate >= 0.95)
    if saturated:
        goal = "cost"
        note = "基线已接近饱和（>=95%），下一轮爬山应优先探索降 effort / 降档省成本，而非继续追质量。"
    elif total_verified == 0:
        goal = "quality"
        note = "尚无已核验复测样本，建议先完成基线复测再评估余量。"
    else:
        goal = "quality"
        note = "当前基线仍有提升余量（<95%），可优先围绕未通过项优化质量或精简冗余条款。"
    return {
        "per_agent": per_agent,
        "overall_verified": total_verified,
        "overall_passed": total_passed,
        "overall_pass_rate": round(overall_rate, 4) if overall_rate is not None else None,
        "saturated": saturated,
        "recommended_goal": goal,
        "note": note,
    }


def diagnose_baseline(home: Path, state_dir: Path | None = None) -> dict[str, Any]:
    """Build a read-only quantitative baseline covering budget, coverage, determinism, and saturation."""
    try:
        env_now = retest_runner.collect_agent_environment(home)
    except FileNotFoundError:
        env_now = {}
    lifecycle = rule_lifecycle.inspect_rule_budget(home, env_info=env_now, state_dir=state_dir)
    associations = retest_runner.audit_rule_associations(home)
    grader_check = diagnose_grader_determinism()
    saturation = _compute_saturation(home, state_dir)

    catalog = retest_runner.RULE_EVAL_CATALOG
    auto_gradable = sum(1 for s in catalog if s["eval_case"] in retest_runner.CRITERIA_SIGNATURES)
    auto_ablation = sum(
        1 for s in catalog
        if s.get("auto_compare") and not s.get("personal_boundary") and not s.get("requires_tools")
    )
    requires_tools = sum(1 for s in catalog if s.get("requires_tools"))
    coverage = {
        "total_catalog_specs": len(catalog),
        "total_associations": len(associations),
        "association_gaps": [row for row in associations if not row.get("ok")],
        "permanent_boundaries": sum(1 for s in catalog if s.get("personal_boundary")),
        "model_crutches": sum(1 for s in catalog if not s.get("personal_boundary")),
        "auto_gradable_cases": auto_gradable,
        "auto_ablation_eligible": auto_ablation,
        "requires_tools_skipped": requires_tools,
        "ungraded_fallback_cases": len(catalog) - auto_gradable,
    }
    return {
        "home_name": home.name,
        "enabled_agents": list(failure_store.enabled_agents(home)),
        "models": {
            ag: {"model": env_now[ag]["effective_model"], "effort": env_now[ag]["effort"]}
            for ag in env_now
        },
        "coverage": coverage,
        "grader_determinism": grader_check,
        "saturation": saturation,
        "rule_budget": lifecycle,
    }


def format_baseline_markdown(diag: dict[str, Any]) -> str:
    cov = diag["coverage"]
    gd = diag["grader_determinism"]
    sat = diag["saturation"]
    pass_rate_txt = (
        f"{sat['overall_pass_rate'] * 100:.1f}%（{sat['overall_passed']}/{sat['overall_verified']}）"
        if sat["overall_pass_rate"] is not None
        else "暂无已核验样本"
    )
    lines = [
        "# Unhobble 项目基线诊断",
        "",
        f"- 启用端：`{', '.join(diag['enabled_agents'])}`",
        f"- 规则地图：`{cov['total_catalog_specs']}` 条规范 / `{cov['total_associations']}` 个端-规则关联"
        f"（缺口 `{len(cov['association_gaps'])}` 个）",
        f"- 分类构成：永久边界 `{cov['permanent_boundaries']}` 条｜临时拐杖 `{cov['model_crutches']}` 条",
        f"- 评测覆盖：自动判分 `{cov['auto_gradable_cases']}` 题｜自动对照 `{cov['auto_ablation_eligible']}` 题"
        f"｜需工具跳过 `{cov['requires_tools_skipped']}` 题｜待人工判据 `{cov['ungraded_fallback_cases']}` 题",
        f"- 判分器确定性自检：`{'通过' if gd['ok'] else '异常'}`（双跑 `{gd['checked_cases']}` 题，"
        f"波动 `{len(gd['flaky_cases'])}` 题）",
        f"- 基线饱和度：`{pass_rate_txt}` → 推荐爬山目标：`{sat['recommended_goal']}`（{sat['note']}）",
        "",
        rule_lifecycle.format_lifecycle_markdown(diag["rule_budget"]).rstrip(),
        "",
    ]
    return "\n".join(lines).rstrip() + "\n"


def validate_split(
    train_cases: list[str],
    holdout_cases: list[str],
    contrast_cases: list[str] | None = None,
) -> dict[str, list[str]]:
    """Enforce non-empty, strictly disjoint train/holdout/contrast splits to stop leakage."""
    train = [str(c).strip() for c in train_cases if str(c).strip()]
    holdout = [str(c).strip() for c in holdout_cases if str(c).strip()]
    contrast = [str(c).strip() for c in (contrast_cases or []) if str(c).strip()]
    if not train:
        raise ValueError("train_cases must be non-empty")
    if not holdout:
        raise ValueError("holdout_cases must be non-empty")
    if len(set(train)) != len(train) or len(set(holdout)) != len(holdout) or len(set(contrast)) != len(contrast):
        raise ValueError("Duplicate case IDs inside split")
    t_set, h_set, c_set = set(train), set(holdout), set(contrast)
    if t_set & h_set:
        raise ValueError(f"Train/holdout leakage detected: {sorted(t_set & h_set)}")
    if c_set & t_set:
        raise ValueError(f"Contrast/train overlap detected: {sorted(c_set & t_set)}")
    if c_set & h_set:
        raise ValueError(f"Contrast/holdout overlap detected: {sorted(c_set & h_set)}")
    return {"train_cases": train, "holdout_cases": holdout, "contrast_cases": contrast}


def _resolve_case_spec(home: Path, case_id: str, case_specs: dict[str, Any]) -> dict[str, Any]:
    raw = case_specs.get(case_id)
    if isinstance(raw, dict) and str(raw.get("prompt") or "").strip():
        return {
            "prompt": str(raw["prompt"]).strip(),
            "criteria_text": raw.get("criteria_text"),
            "custom_checks": raw.get("custom_checks"),
        }
    mat = retest_runner.resolve_case_materials(home, {"id": case_id, "eval_case": case_id})
    if not mat.get("prompt_text"):
        raise ValueError(f"Missing prompt for case '{case_id}'")
    return {
        "prompt": mat["prompt_text"],
        "criteria_text": mat.get("criteria_text") or None,
        "custom_checks": raw.get("custom_checks") if isinstance(raw, dict) else None,
    }


def _extract_valid_cost(result: dict[str, Any]) -> float | None:
    val = result.get("cost_usd")
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return None
    if val < 0 or val != val or val in (float("inf"), float("-inf")):
        return None
    return float(val)


def _score_bucket(trials: list[dict[str, Any]]) -> tuple[float, list[str]]:
    if not trials:
        return 0.0, []
    by_case: dict[str, list[bool | None]] = {}
    for t in trials:
        by_case.setdefault(t["case_id"], []).append(t["passed"])
    passes = sum(1 for t in trials if t["passed"] is True)
    flaky = sorted(
        cid for cid, vals in by_case.items()
        if any(v is True for v in vals) and any(v is not True for v in vals)
    )
    return round(passes / len(trials), 4), flaky


def evaluate_candidate(
    home: Path,
    agent: str,
    candidate: dict[str, Any],
    split: dict[str, list[str]],
    case_specs: dict[str, Any] | None = None,
    repeats: int = 2,
    eval_cache: dict[tuple[Any, ...], dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run blind-graded evaluation first, diagnose plumbing/variance, then reveal cost with evidence gate."""
    repeats = max(1, int(repeats))
    specs = case_specs or {}
    model = str(candidate["model"]).strip()
    effort = str(candidate.get("effort") or "high").strip()
    rule_text = str(candidate.get("rule_text") if "rule_text" in candidate else retest_runner.load_agent_rule_text(home, agent))
    rule_hash = retest_runner._short_hash(rule_text)
    ag_env = {"normalized_model": retest_runner.normalize_model_key(model), "effective_model": model, "effort": effort}

    groups = (
        ("train", split["train_cases"]),
        ("holdout", split["holdout_cases"]),
        ("contrast", split["contrast_cases"]),
    )
    planned_trials = sum(len(case_ids) for _, case_ids in groups) * repeats

    # Stage 1: Execute and blindly grade ALL trials BEFORE reading any cost/token/duration metadata.
    raw_outcomes: list[dict[str, Any]] = []
    graded_trials: list[dict[str, Any]] = []
    train_failures: list[dict[str, Any]] = []
    plumbing_errors = 0
    unverified_models = 0
    needs_review_count = 0
    calls_made = 0
    calls_reused = 0
    aborted_early = False

    for group_name, case_ids in groups:
        if aborted_early:
            break
        for cid in case_ids:
            if aborted_early:
                break
            spec = _resolve_case_spec(home, cid, specs)
            prompt_hash = retest_runner._short_hash(spec["prompt"])
            for rep in range(1, repeats + 1):
                cache_key = (agent, model, effort, rule_hash, cid, prompt_hash, rep)
                if eval_cache is not None and cache_key in eval_cache:
                    res = eval_cache[cache_key]
                    calls_reused += 1
                else:
                    res = retest_runner.run_isolated_prompt(
                        home=home,
                        agent=agent,
                        prompt=spec["prompt"],
                        rule_text=rule_text,
                        model=model,
                        effort=effort,
                    )
                    calls_made += 1
                    if eval_cache is not None and res.get("ok"):
                        eval_cache[cache_key] = res
                raw_outcomes.append(res)
                answer = str(res.get("response") or "").strip()
                mutated = bool(res.get("workspace_mutated", False))
                id_state = retest_runner.identity(res, ag_env) if res.get("ok") else "error"
                if not res.get("ok") or not answer or mutated:
                    plumbing_errors += 1
                    verdict: dict[str, Any] = {
                        "passed": False,
                        "objectivity": "plumbing_error",
                        "evidence": failure_store.scrub_text(res.get("error") or ("workspace_mutated" if mutated else "empty_response"), 180),
                    }
                    failure_kind = "workspace_mutated" if mutated else "plumbing_error"
                    aborted_early = True
                elif id_state in ("unknown", "mismatch"):
                    unverified_models += 1
                    verdict = {
                        "passed": None,
                        "objectivity": "unverified_model",
                        "evidence": f"model_identity={id_state}",
                    }
                    failure_kind = "plumbing_error"
                    aborted_early = True
                else:
                    # Pure blind content grading — zero cost/effort/model metadata passed in.
                    verdict = retest_runner.grade_case_response(
                        cid,
                        answer,
                        workspace_mutated=False,
                        custom_checks=spec["custom_checks"],
                        agent=agent,
                        criteria_text=spec["criteria_text"],
                    )
                    if verdict.get("passed") is None:
                        needs_review_count += 1
                        failure_kind = "needs_review"
                    elif verdict.get("missing_checks"):
                        failure_kind = "missing_checks"
                    else:
                        failure_kind = "other"

                graded_trials.append({
                    "group": group_name,
                    "case_id": cid,
                    "repeat": rep,
                    "passed": verdict["passed"],
                    "evidence": failure_store.scrub_text(str(verdict.get("evidence") or ""), 200),
                })
                # Strict holdout firewall: only train failures enter root-cause diagnostics!
                if group_name == "train" and verdict["passed"] is not True:
                    train_failures.append({
                        "case_id": cid,
                        "kind": failure_kind,
                        "evidence": failure_store.scrub_text(str(verdict.get("evidence") or ""), 160),
                    })
                if aborted_early:
                    break

    calls_saved = max(0, planned_trials - len(raw_outcomes))

    # Stage 2: Score & variance diagnostics (still independent of cost).
    train_trials = [t for t in graded_trials if t["group"] == "train"]
    holdout_trials = [t for t in graded_trials if t["group"] == "holdout"]
    contrast_trials = [t for t in graded_trials if t["group"] == "contrast"]
    train_score, train_flaky = _score_bucket(train_trials)
    holdout_score, holdout_flaky = _score_bucket(holdout_trials)
    contrast_score, contrast_flaky = _score_bucket(contrast_trials) if contrast_trials else (None, [])
    all_flaky = sorted(set(train_flaky) | set(holdout_flaky) | set(contrast_flaky))
    n_holdout_trials = max(1, len(holdout_trials))
    noise_margin = round((len(holdout_flaky) / max(1, len(split["holdout_cases"]))) * 0.5, 4)
    if noise_margin == 0.0:
        noise_margin = round(0.5 / n_holdout_trials, 4)

    # Stage 3: Reveal cost & latency telemetry ONLY after grading is locked.
    costs = [_extract_valid_cost(r) for r in raw_outcomes]
    cost_complete = (not aborted_early) and len(raw_outcomes) > 0 and all(c is not None for c in costs)
    if cost_complete:
        total_cost = round(sum(c for c in costs if c is not None), 6)
        mean_cost = round(total_cost / len(raw_outcomes), 6)
        cost_note = "费用证据完整（判分完成后揭晓）"
    else:
        total_cost = None
        mean_cost = None
        cost_note = "缺少完整费用证据，不推断节省"

    durations = [
        float(r["duration_sec"])
        for r in raw_outcomes
        if isinstance(r.get("duration_sec"), (int, float)) and not isinstance(r.get("duration_sec"), bool)
    ]
    mean_duration = round(sum(durations) / len(durations), 3) if durations else None

    return {
        "name": str(candidate["name"]),
        "description": str(candidate.get("description") or ""),
        "changed_surface": str(candidate.get("changed_surface") or "unspecified"),
        "model": model,
        "effort": effort,
        "repeats": repeats,
        "train_score": train_score,
        "holdout_score": holdout_score,
        "contrast_score": contrast_score,
        "total_trials": len(raw_outcomes),
        "planned_trials": planned_trials,
        "calls_made": calls_made,
        "calls_reused": calls_reused,
        "calls_saved": calls_saved,
        "aborted_early": aborted_early,
        "plumbing_errors": plumbing_errors,
        "unverified_models": unverified_models,
        "needs_review_count": needs_review_count,
        "flaky_cases": all_flaky,
        "noise_margin": noise_margin,
        "cost_complete": cost_complete,
        "total_cost_usd": total_cost,
        "mean_cost_usd": mean_cost,
        "cost_note": cost_note,
        "mean_duration_sec": mean_duration,
        "train_failures": train_failures,
        "blind_graded_before_cost_reveal": True,
    }


def bucket_train_failures(train_failures: list[dict[str, Any]]) -> dict[str, int]:
    """Sort remaining train-only failures by root cause without leaking holdout data."""
    buckets = {
        "missing_checks": 0,
        "needs_review": 0,
        "workspace_mutated": 0,
        "plumbing_error": 0,
        "other": 0,
    }
    for item in train_failures:
        kind = str(item.get("kind") or "other")
        if kind not in buckets:
            kind = "other"
        buckets[kind] += 1
    return buckets


def compute_pareto_frontier(candidates: list[dict[str, Any]], baseline_contrast: float | None = None) -> dict[str, Any]:
    """Compute non-dominated (holdout_score max, mean_cost_usd min) frontier among valid candidates."""
    valid = [
        c for c in candidates
        if c.get("plumbing_errors", 0) == 0
        and c.get("unverified_models", 0) == 0
        and (baseline_contrast is None or (c.get("contrast_score") is not None and c["contrast_score"] >= baseline_contrast))
    ]
    if not valid:
        return {"cost_evidence_complete": False, "excluded_incomplete_cost": [], "frontier": []}

    cost_ready = [c for c in valid if bool(c.get("cost_complete")) and c.get("mean_cost_usd") is not None]
    excluded = [c["name"] for c in valid if not (bool(c.get("cost_complete")) and c.get("mean_cost_usd") is not None)]

    if not cost_ready:
        top_score = max(c["holdout_score"] for c in valid)
        best_acc = [
            {"name": c["name"], "model": c["model"], "effort": c["effort"],
             "holdout_score": c["holdout_score"], "mean_cost_usd": c.get("mean_cost_usd")}
            for c in valid if c["holdout_score"] == top_score
        ]
        return {"cost_evidence_complete": False, "excluded_incomplete_cost": excluded, "frontier": best_acc}

    frontier: list[dict[str, Any]] = []
    for c in cost_ready:
        dominated = any(
            other is not c
            and other["holdout_score"] >= c["holdout_score"]
            and other["mean_cost_usd"] <= c["mean_cost_usd"]
            and (other["holdout_score"] > c["holdout_score"] or other["mean_cost_usd"] < c["mean_cost_usd"])
            for other in cost_ready
        )
        if not dominated:
            frontier.append({
                "name": c["name"],
                "model": c["model"],
                "effort": c["effort"],
                "holdout_score": c["holdout_score"],
                "contrast_score": c.get("contrast_score"),
                "mean_cost_usd": c["mean_cost_usd"],
            })
    frontier.sort(key=lambda x: (x["mean_cost_usd"], -x["holdout_score"]))
    return {
        "cost_evidence_complete": len(excluded) == 0,
        "excluded_incomplete_cost": excluded,
        "frontier": frontier,
    }


def _judge_candidate(
    cand: dict[str, Any],
    best: dict[str, Any],
    baseline: dict[str, Any],
    goal: str,
    has_contrast: bool,
) -> tuple[bool, str, str]:
    if cand["plumbing_errors"] > 0 or cand["unverified_models"] > 0:
        return False, "plumbing_or_model_unverified", "存在执行异常或模型回执未核实，已早停拒收"
    if has_contrast and (cand["contrast_score"] is None or cand["contrast_score"] < (best["contrast_score"] or 0.0)):
        return False, "contrast_overtrigger_regression", "反向防误触发集退步，已回退"

    # Overfitting check: train rises while holdout stalls/drops, or train holds while holdout drops.
    if (cand["train_score"] > best["train_score"] and cand["holdout_score"] <= best["holdout_score"]) or (
        cand["train_score"] >= best["train_score"] and cand["holdout_score"] < best["holdout_score"]
    ):
        return False, "overfitting", "训练集涨分/持平但独立留出集未同步改善（疑似过拟合），已回退"

    noise_floor = max(best["noise_margin"], cand["noise_margin"])
    holdout_delta = cand["holdout_score"] - best["holdout_score"]

    if goal == "quality":
        if cand["holdout_score"] < best["holdout_score"]:
            return False, "holdout_regression", "留出集得分退步，已回退"
        if holdout_delta > noise_floor:
            return True, "accepted_quality_gain", f"留出集净增 {holdout_delta:+.3f}（超过噪声下限 {noise_floor:.3f}）"
        if holdout_delta > 0:
            return False, "within_noise", f"留出集涨幅 {holdout_delta:+.3f} 落入噪声范围（<={noise_floor:.3f}），暂不采纳"
        return False, "no_improvement", "留出集无净提升，保持当前最优"

    # goal == "cost"
    if cand["holdout_score"] < baseline["holdout_score"]:
        return False, "holdout_regression", "成本优化期间留出集低于基线，已回退"
    if not cand["cost_complete"] or not best["cost_complete"]:
        return False, "incomplete_cost_evidence", "缺少完整费用证据，不推断节省，已拒收"
    if cand["mean_cost_usd"] < best["mean_cost_usd"]:
        return True, "accepted_cost_reduction", (
            f"留出集保持达标且均价下降（${best['mean_cost_usd']:.4f} -> ${cand['mean_cost_usd']:.4f}）"
        )
    if cand["mean_cost_usd"] == best["mean_cost_usd"] and holdout_delta > noise_floor:
        return True, "accepted_quality_gain", f"同等成本下留出集净增 {holdout_delta:+.3f}"
    if (
        cand["mean_cost_usd"] == best["mean_cost_usd"]
        and has_contrast
        and (cand["contrast_score"] or 0.0) > (best["contrast_score"] or 0.0)
    ):
        return True, "accepted_contrast_improvement", "同等成本与留出分下反向防误触发改善"
    return False, "no_cost_reduction", "未降低单位成本且未带来超噪声留出提升"


def build_default_plan(
    home: Path,
    agent: str,
    state_dir: Path | None = None,
    try_efforts: list[str] | None = None,
    try_models: list[str] | None = None,
    train_cases: list[str] | None = None,
    holdout_cases: list[str] | None = None,
    repeats: int = 2,
) -> dict[str, Any]:
    """Build a zero-config hillclimbing plan without removing any permanent_boundary clauses."""
    env_now = retest_runner.collect_agent_environment(home)
    if agent not in env_now:
        raise ValueError(f"Agent '{agent}' is not enabled in models.json")
    curr_model = env_now[agent]["effective_model"]
    curr_effort = env_now[agent]["effort"]
    base_rules = retest_runner.load_agent_rule_text(home, agent)

    eligible_cases = [
        spec["eval_case"]
        for spec in retest_runner.RULE_EVAL_CATALOG
        if agent in spec["agent_anchors"]
        and not spec.get("requires_tools")
        and spec["eval_case"] in retest_runner.CRITERIA_SIGNATURES
    ]
    if train_cases is not None and holdout_cases is not None:
        split = validate_split(train_cases, holdout_cases)
    else:
        if len(eligible_cases) < 2:
            raise ValueError(f"Not enough auto-gradable cases for agent '{agent}' to build train/holdout split")
        cut = max(1, min(len(eligible_cases) - 1, int(round(len(eligible_cases) * 0.6))))
        split = validate_split(eligible_cases[:cut], eligible_cases[cut:])

    # Find removable temporary crutches only (never remove permanent_boundary clauses).
    lifecycle = rule_lifecycle.inspect_rule_budget(home, env_info=env_now, state_dir=state_dir)
    ag_rules = (lifecycle["per_agent"].get(agent) or {}).get("rules") or []
    removable_slugs = [
        r["eval_case"] for r in ag_rules
        if r["layer"] == "model_crutch" and r["lifecycle_status"] == "sunset_ready"
    ]
    if not removable_slugs:
        removable_slugs = [
            spec["eval_case"]
            for spec in retest_runner.RULE_EVAL_CATALOG
            if agent in spec["agent_anchors"]
            and spec.get("auto_compare")
            and not spec.get("personal_boundary")
            and not spec.get("requires_tools")
        ]

    pruned_rules = base_rules
    removed_ids: list[str] = []
    for slug in removable_slugs:
        spec = retest_runner.find_rule_spec(slug)
        if not spec or spec.get("personal_boundary") or spec.get("source"):
            continue
        match = retest_runner.match_and_ablate_rule(pruned_rules, slug, agent)
        if match.get("ok") and match.get("ablated_text") != pruned_rules:
            pruned_rules = match["ablated_text"]
            removed_ids.append(slug)

    candidates: list[dict[str, Any]] = []
    audited_rules = base_rules
    if removed_ids and pruned_rules != base_rules:
        audited_rules = pruned_rules
        candidates.append({
            "name": "prune-crutches",
            "description": f"仅移除临时拐杖：{', '.join(removed_ids)}（保留全部永久边界）",
            "changed_surface": "rules",
            "model": curr_model,
            "effort": curr_effort,
            "rule_text": pruned_rules,
        })

    dedup_efforts: list[str] = []
    for raw_eff in try_efforts or []:
        eff = str(raw_eff).strip()
        if eff and eff != curr_effort and eff not in dedup_efforts:
            dedup_efforts.append(eff)
    for eff in dedup_efforts:
        candidates.append({
            "name": f"effort-{eff}",
            "description": f"在精简规则基础上将思考档位调整为 {eff}",
            "changed_surface": "effort",
            "model": curr_model,
            "effort": eff,
            "rule_text": audited_rules,
        })

    target_model_effort = dedup_efforts[-1] if dedup_efforts else curr_effort
    seen_models: set[str] = set()
    for raw_mod in try_models or []:
        mod = str(raw_mod).strip()
        if mod and mod != curr_model and mod not in seen_models:
            seen_models.add(mod)
            candidates.append({
                "name": f"model-{mod}",
                "description": f"在精简规则与 {target_model_effort} 档位下测试候选模型 {mod}",
                "changed_surface": "model",
                "model": mod,
                "effort": target_model_effort,
                "rule_text": audited_rules,
            })

    eff_repeats = max(1, int(repeats))
    cases_per_eval = len(split["train_cases"]) + len(split["holdout_cases"]) + len(split["contrast_cases"])
    return {
        "goal": "auto",
        "repeats": eff_repeats,
        "train_cases": split["train_cases"],
        "holdout_cases": split["holdout_cases"],
        "contrast_cases": split["contrast_cases"],
        "baseline": {
            "name": "baseline",
            "description": "当前工作区基线规则、模型与档位",
            "changed_surface": "baseline",
            "model": curr_model,
            "effort": curr_effort,
            "rule_text": base_rules,
        },
        "candidates": candidates,
        "removed_crutches": removed_ids,
        "max_planned_calls": (1 + len(candidates)) * cases_per_eval * eff_repeats,
    }


def run_hillclimb(
    home: Path,
    state_dir: Path,
    agent: str,
    plan: dict[str, Any],
    goal: str = "auto",
    repeats: int | None = None,
    persist: bool = True,
) -> dict[str, Any]:
    """Execute one-change-at-a-time hillclimbing without ever mutating workspace rule files."""
    split = validate_split(
        plan.get("train_cases") or [],
        plan.get("holdout_cases") or [],
        plan.get("contrast_cases") or [],
    )
    eff_repeats = int(repeats if repeats is not None else plan.get("repeats", 2))
    case_specs = plan.get("case_specs") or {}
    baseline_spec = plan.get("baseline")
    if not isinstance(baseline_spec, dict) or not baseline_spec.get("model"):
        raise ValueError("Plan must define baseline with a non-empty model")
    raw_candidates = plan.get("candidates") or []
    if not isinstance(raw_candidates, list):
        raise ValueError("Plan candidates must be a list")

    eval_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
    baseline_res = evaluate_candidate(
        home, agent, baseline_spec, split, case_specs=case_specs, repeats=eff_repeats, eval_cache=eval_cache
    )
    eff_goal = goal if goal in ("quality", "cost") else str(plan.get("goal") or "auto")
    if eff_goal == "auto":
        eff_goal = "cost" if baseline_res["holdout_score"] >= 0.95 else "quality"

    best = baseline_res
    all_evals = [baseline_res]
    rounds: list[dict[str, Any]] = []
    stall_rounds = 0
    stall_reflection: dict[str, int] | None = None
    has_contrast = bool(split["contrast_cases"])

    for idx, cand_spec in enumerate(raw_candidates, start=1):
        cand_res = evaluate_candidate(
            home, agent, cand_spec, split, case_specs=case_specs, repeats=eff_repeats, eval_cache=eval_cache
        )
        all_evals.append(cand_res)
        accepted, reason_code, explanation = _judge_candidate(cand_res, best, baseline_res, eff_goal, has_contrast)
        if accepted:
            best = cand_res
            stall_rounds = 0
        else:
            stall_rounds += 1
            if stall_rounds >= 2 and stall_reflection is None:
                stall_reflection = bucket_train_failures(best["train_failures"])
        rounds.append({
            "round": idx,
            "name": cand_res["name"],
            "description": cand_res["description"],
            "changed_surface": cand_res["changed_surface"],
            "model": cand_res["model"],
            "effort": cand_res["effort"],
            "accepted": accepted,
            "reason_code": reason_code,
            "explanation": explanation,
            "train_score": cand_res["train_score"],
            "holdout_score": cand_res["holdout_score"],
            "contrast_score": cand_res["contrast_score"],
            "cost_complete": cand_res["cost_complete"],
            "mean_cost_usd": cand_res["mean_cost_usd"],
            "cost_note": cand_res["cost_note"],
            "calls_made": cand_res["calls_made"],
            "calls_reused": cand_res["calls_reused"],
            "calls_saved": cand_res["calls_saved"],
            "aborted_early": cand_res["aborted_early"],
            "plumbing_errors": cand_res["plumbing_errors"],
            "unverified_models": cand_res["unverified_models"],
        })

    total_calls_made = sum(e["calls_made"] for e in all_evals)
    total_calls_reused = sum(e["calls_reused"] for e in all_evals)
    total_calls_saved = sum(e["calls_saved"] for e in all_evals)
    pareto = compute_pareto_frontier(all_evals, baseline_contrast=baseline_res["contrast_score"])
    result: dict[str, Any] = {
        "agent": agent,
        "goal": eff_goal,
        "repeats": eff_repeats,
        "split": {k: len(v) for k, v in split.items()},
        "calls_made": total_calls_made,
        "calls_reused": total_calls_reused,
        "calls_saved": total_calls_saved,
        "baseline": baseline_res,
        "rounds": rounds,
        "best_candidate": {
            "name": best["name"],
            "model": best["model"],
            "effort": best["effort"],
            "train_score": best["train_score"],
            "holdout_score": best["holdout_score"],
            "contrast_score": best["contrast_score"],
            "cost_complete": best["cost_complete"],
            "mean_cost_usd": best["mean_cost_usd"],
        },
        "stall_train_failure_buckets": stall_reflection,
        "pareto": pareto,
        "rules_mutated": False,
        "at": failure_store.now_iso(),
    }
    if persist:
        reports_dir = state_dir / "reports"
        with failure_store.state_lock(state_dir):
            failure_store.atomic_write_json(reports_dir / "latest-hillclimb.json", result, state_dir=state_dir)
            failure_store.atomic_write_text(
                reports_dir / "latest-hillclimb.md", format_hillclimb_markdown(result), state_dir=state_dir
            )
    return result


def format_hillclimb_markdown(result: dict[str, Any]) -> str:
    base = result["baseline"]
    best = result["best_candidate"]
    sp = result["split"]
    lines = [
        "# 隔离评估与爬山法实验报告",
        "",
        f"- 端：`{result['agent']}`｜目标：`{result['goal']}`｜每题重复：`{result['repeats']}` 次",
        f"- 数据切分：训练 `{sp['train_cases']}` 题｜独立留出 `{sp['holdout_cases']}` 题｜反向防误触发 `{sp['contrast_cases']}` 题（严格零重叠）",
        f"- 调用账本：实际调用 `{result['calls_made']}` 次｜缓存复用 `{result['calls_reused']}` 次｜早停节省 `{result['calls_saved']}` 次",
        "- 判分原则：盲判内容完成后再揭晓费用；缺完整费用证据时不推断节省；原规则文件零改动。",
        "",
        "| 轮次 | 方案 | 模型 / 档位 | 训练集 | 留出集 | 反向集 | 均价（判后揭晓） | 裁决 |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    base_cost = f"${base['mean_cost_usd']:.4f}" if base["cost_complete"] else "证据不全"
    base_ct = f"{base['contrast_score']:.2f}" if base["contrast_score"] is not None else "-"
    lines.append(
        f"| 0 | {base['name']}（基线） | `{base['model']}` / `{base['effort']}` "
        f"| {base['train_score']:.2f} | {base['holdout_score']:.2f} | {base_ct} | {base_cost} | 基线 |"
    )
    for r in result["rounds"]:
        cost_txt = f"${r['mean_cost_usd']:.4f}" if r["cost_complete"] else "证据不全"
        ct_txt = f"{r['contrast_score']:.2f}" if r["contrast_score"] is not None else "-"
        verdict = "采纳" if r["accepted"] else f"拒收（{r['reason_code']}）"
        lines.append(
            f"| {r['round']} | {r['name']} | `{r['model']}` / `{r['effort']}` "
            f"| {r['train_score']:.2f} | {r['holdout_score']:.2f} | {ct_txt} | {cost_txt} | {verdict} |"
        )
    lines.extend([
        "",
        f"- **最终推荐方案**：`{best['name']}`（`{best['model']}` / `{best['effort']}`，留出集 `{best['holdout_score']:.2f}`，"
        + (f"均价 `${best['mean_cost_usd']:.4f}`" if best["cost_complete"] else "费用证据不全，未推断节省")
        + "）。是否写回长期规则由使用者决定。",
    ])
    if result["stall_train_failure_buckets"] is not None:
        lines.append(f"- **停滞复盘（仅统计训练集，零留出泄露）**：`{json.dumps(result['stall_train_failure_buckets'], ensure_ascii=False)}`")
    pareto = result["pareto"]
    lines.append("")
    lines.append("## 帕累托前沿（留出质量 vs 单位成本）")
    excluded = pareto.get("excluded_incomplete_cost") or []
    if excluded:
        lines.append(f"- 已排除缺少完整费用证据的候选（不影响其他完整证据候选比较）：`{', '.join(excluded)}`")
    if not pareto["cost_evidence_complete"] and not excluded:
        lines.append("- 注意：暂无完整费用证据，仅按留出得分列出最优候选，不作成本支配判断。")
    for item in pareto["frontier"]:
        c_txt = f"${item['mean_cost_usd']:.4f}" if item.get("mean_cost_usd") is not None else "证据不全"
        lines.append(f"- `{item['name']}`（`{item['model']}` / `{item['effort']}`）：留出 `{item['holdout_score']:.2f}`｜均价 `{c_txt}`")
    lines.append("")
    return "\n".join(lines).rstrip() + "\n"
