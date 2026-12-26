"""Bounded, advisory comparisons. Only the cycle owner persists progress and reports."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import failure_store
import retest_runner as runner


def _eligible(spec: dict[str, Any] | None, agent: str) -> bool:
    return bool(spec and spec.get("auto_compare") and not spec["personal_boundary"]
                and not spec.get("requires_tools") and agent in spec["agent_anchors"])


def _control(rules: str, spec: dict[str, Any], agent: str) -> tuple[str, str]:
    """Require the exact reviewed clause. Never remove a newly appended instruction."""
    match = runner.match_and_ablate_rule(rules, spec["eval_case"], agent)
    if not match["ok"]:
        raise ValueError(match["gap"])
    line = match["removed_line"]
    clause = spec.get("auto_clauses", {}).get(agent)
    if clause:
        if line.count(clause) != 1:
            raise ValueError("单句定位不唯一")
        lines = rules.splitlines(keepends=True)
        i = match["line_number"] - 1
        lines[i] = lines[i].replace(clause, "", 1)
        return "".join(lines), clause
    clause = spec["agent_anchors"][agent] + spec.get("example_suffix", "")
    if line.strip() != "- " + clause:
        raise ValueError("目标条款已变化，不能整行移除")
    return match["ablated_text"], clause


def _review(job, message):
    job.update(classification="needs_review", recommendation=message, gap=message)


def _prepare(home, case, job, env, spec):
    agent, cid = job["agent"], job["eval_case"]
    if (not _eligible(spec, agent) or not case.get("safe_to_replay")
            or case.get("custom_checks") or case.get("eval_case", cid) != cid
            or env["effective_model"] != job["model"]):
        raise ValueError("适用范围或模型已变")
    mat = runner.resolve_case_materials(home, case)
    prompt, criteria = mat["prompt_text"], mat["criteria_text"]
    if not prompt or not criteria or runner.UNSAFE_REPLAY_RE.search(prompt):
        raise ValueError("原题或判据不可用")
    rules = runner.load_agent_rule_text(home, agent)

    def fingerprint(text):
        return runner.compute_run_fingerprint(
            cid, "original", agent, env["normalized_model"], env["effort"], text, prompt, criteria)

    fp = fingerprint(rules)
    if fp != job["with_fingerprint"]:
        raise ValueError("题目、规则、判据或思考设置已变")
    record = next((r for r in reversed(case.get("retest_history", []))
                   if r.get("agent") == agent and r.get("variant") == "original"
                   and not r.get("is_simulation") and r.get("run_fingerprint") == fp), None)
    if (not record or record.get("unverified_model") or record.get("passed") is not True or record.get("budget_truncated")
            or record.get("workspace_mutated") or record.get("regraded_from_history")
            or record.get("model") != job["model"] or record.get("objectivity") == "needs_human_review"
            or record.get("passes") != record.get("trials") or not record.get("trials")):
        raise ValueError("缺少同条件下完整通过的原题记录")
    control, removed = _control(rules, spec, agent)
    ctrl_fp = fingerprint(control)
    if ctrl_fp != job.get("without_fingerprint", ctrl_fp):
        raise ValueError("对照范围已变")
    job.update(with_passed=True, with_reused=True, with_evidence=record["evidence"],
               with_response=record["response"], with_trials=record["trials"],
               without_fingerprint=ctrl_fp, removed_line=removed)
    return prompt, criteria, control


class _UsageLimit(Exception):
    pass


def _trial(job, home, env, inputs):
    prompt, criteria, control = inputs
    result = runner.run_isolated_prompt(
        home=home, agent=job["agent"], prompt=prompt, rule_text=control,
        model=env["effective_model"], effort=env["effort"])
    if runner.usage_limited(result):
        raise _UsageLimit
    answer = str(result.get("response") or "").strip()
    if not result.get("ok") or not answer:
        raise RuntimeError("模型未返回有效回答")
    if result.get("workspace_mutated") or runner.identity(result, env) in ("unknown", "mismatch"):
        _review(job, "执行环境或模型不一致，不能判断规则去留。")
        return
    grade = runner.grade_case_response(job["eval_case"], answer, agent=job["agent"], criteria_text=criteria)
    passed = grade["passed"]
    job["trials"].append({"passed": passed, "response": failure_store.scrub_text(answer, 1800),
                          "evidence": failure_store.scrub_text(grade["evidence"], 300)})
    job.update(without_passed=passed, without_response=job["trials"][-1]["response"],
               without_evidence=job["trials"][-1]["evidence"])
    if passed is None:
        _review(job, "无规则回答无法可靠自动判定，保留原规则并复核。")
    elif not passed:
        if not runner.attributable(runner.find_rule_spec(job["eval_case"]), grade):
            _review(job, "差异未命中撤除条款对应的检查项。保留原分，暂不归因。")
        elif len(job["trials"]) > 1:
            _review(job, "无规则时既有通过也有失败，结果不稳定，建议保留。")
        else:
            job.update(classification="still_necessary", recommendation="这次移除后未达标，建议保留。")
    elif len(job["trials"]) >= runner.STABILITY_REQUIRED_PASSES:
        job.update(classification="native_covered_candidate",
                   recommendation=f"仅列为该端精简候选，其他任务仍可能依赖这条规则。由{runner.profile.DECISION_OWNER}决定。")


def advance(home: Path, store: dict, detection: dict, results: list, previous: dict, budget: int) -> dict:
    """Enroll completed model-change passes only. Resume from fingerprints, never saved prompts."""
    jobs = dict(previous.get("jobs", {}))
    changes = dict(previous.get("changes", {}))
    for ag in detection["trigger_agents"]:
        changes[ag] = detection["per_agent"][ag]
    for item in results:
        ag, cid = item["agent"], item["case_id"]
        if ag not in detection["trigger_agents"] or item.get("is_simulation"):
            continue
        key = ag + "|" + cid
        jobs.pop(key, None)
        spec = runner.find_rule_spec(cid)
        if (not _eligible(spec, ag) or item.get("passed") is not True or not item.get("run_fingerprint")
                or item.get("regraded_from_history") or item.get("budget_truncated")
                or item.get("status_after") not in ("resolved", "passed_baseline")):
            continue
        jobs[key] = dict(agent=ag, eval_case=cid, rule_id=spec["id"], label=spec["label"],
                         keep_rationale=spec["keep_rationale"], drop_rationale=spec["drop_rationale"],
                         model=item["model"], with_fingerprint=item["run_fingerprint"], trials=[])
    cases = {c["id"]: c for c in store["cases"]}
    limited = {r["agent"] for r in results if r.get("usage_limited")}
    used = 0
    for job in jobs.values():
        agent, cid = job["agent"], job["eval_case"]
        try:
            env = detection["effective_env"][agent]
            inputs = _prepare(home, cases[cid], job, env, runner.find_rule_spec(cid))
        except Exception as exc:
            _review(job, "对照已跳过，需复核。" + failure_store.scrub_text(str(exc), 140))
            continue
        if agent in limited:
            continue
        while "classification" not in job and used < budget:
            used += 1
            try:
                _trial(job, home, env, inputs)
            except _UsageLimit:
                limited.add(agent)
                break
            except Exception as exc:
                job["errors"] = job.get("errors", 0) + 1
                job["last_error"] = failure_store.scrub_text(str(exc), 140)
                if job["errors"] >= runner.MAX_ERROR_ATTEMPTS:
                    _review(job, "对照连续执行异常，已停止重试。保留原题结论，规则待复核。")
                break
    limits = {ag: previous.get("limits", {}).get(ag, 0) + 1 for ag in limited}
    for job in jobs.values():
        if ("classification" not in job
                and limits.get(job["agent"], 0) >= runner.MAX_ERROR_ATTEMPTS):
            _review(job, "连续两轮达到使用上限，暂停该端对照。未据此判断规则效果。")
    pending = sum("classification" not in j for j in jobs.values())
    return dict(jobs=jobs, changes=changes, limits=limits, calls_used=used, remaining=pending,
                total_calls=previous.get("total_calls", 0) + used)
