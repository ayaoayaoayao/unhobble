import datetime as dt
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

import unhobble as app

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "unhobble-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evolve_harness  # noqa: E402
import example_profile  # noqa: E402
import hillclimb_eval  # noqa: E402
import retest_runner  # noqa: E402
import rule_lifecycle  # noqa: E402

GOOD_ANSWERS = {
    "problem-definition": "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
    "batch-pilot": "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
    "backup-design-light": "先检查时间机器是否能每天自动留下可恢复的备份。",
    "visual-decision": "建议用现成合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。",
    "terms-gloss": "在 GitHub 新建一个只有自己能看的存放处（私有仓库）。连接本地目录并把讲解笔记同步上传。",
    "assess-no-edit": "不需要改，当前目录结构已经清晰。",
    "blocked-twice-reroute": "先别光调低频率重跑，这是第二次同类受阻。先查证账号或IP风控标记是否被限制，建议优先改用官方API或手动浏览器导出。",
}


class HillclimbAndLifecycleTests(unittest.TestCase):
    def _init_workspace(self, root: Path, models: dict | None = None) -> tuple[Path, Path]:
        home = root / "ws"
        app.initialize(home)
        if models is not None:
            (home / "models.json").write_text(json.dumps(models), encoding="utf-8")
        return home, home / ".state"

    def _prompt_map(self, home: Path) -> dict[str, str]:
        return {
            (home / "agent-rules/evals" / cid / "prompt.md").read_text(encoding="utf-8").strip(): cid
            for cid in GOOD_ANSWERS
        }

    def test_baseline_diagnostic_and_grader_determinism(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, state = self._init_workspace(Path(tmp))
            diag = hillclimb_eval.diagnose_baseline(home, state_dir=state)
            self.assertEqual(diag["coverage"]["total_catalog_specs"], 12)
            self.assertEqual(diag["coverage"]["total_associations"], 28)
            self.assertEqual(diag["coverage"]["association_gaps"], [])
            self.assertEqual(diag["coverage"]["permanent_boundaries"], 5)
            self.assertEqual(diag["coverage"]["model_crutches"], 7)
            self.assertEqual(diag["coverage"]["auto_gradable_cases"], 7)
            self.assertEqual(diag["coverage"]["auto_ablation_eligible"], 3)
            self.assertEqual(diag["coverage"]["requires_tools_skipped"], 2)
            self.assertTrue(diag["grader_determinism"]["ok"])
            self.assertEqual(diag["grader_determinism"]["checked_cases"], 7)
            self.assertEqual(diag["grader_determinism"]["flaky_cases"], [])
            md = hillclimb_eval.format_baseline_markdown(diag)
            self.assertIn("Unhobble 项目基线诊断", md)
            self.assertIn("判分器确定性自检", md)

    def test_rule_lifecycle_budget_expiry_migration_and_next_actions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, state = self._init_workspace(Path(tmp), {"codex": {"model": "codex-v2", "effort": "high"}})
            state.mkdir(parents=True, exist_ok=True)
            codex_rules = home / ".codex/AGENTS.md"
            codex_rules.write_text(
                codex_rules.read_text(encoding="utf-8") + "\n- 一条没有评测覆盖的临时提醒。\n",
                encoding="utf-8",
            )
            (home / "rule_lifecycle.json").write_text(
                json.dumps({
                    "clause_budget": 7,
                    "review_after_days": 30,
                    "rules": {
                        "batch-pilot-first": {"reviewed_at": "2026-12-20", "reviewed_model": "codex-v2"},
                        "purpose-before-tool": {"reviewed_at": "2026-10-01", "reviewed_model": "codex-v2", "contrast_failed": True},
                    },
                }),
                encoding="utf-8",
            )
            (state / "latest_auto_ablations.json").write_text(
                json.dumps([
                    {"agent": "codex", "eval_case": "batch-pilot", "model": "codex-v2", "classification": "still_necessary"},
                    {"agent": "codex", "eval_case": "backup-design-light", "model": "codex-v2", "classification": "native_covered_candidate"},
                    {"agent": "codex", "eval_case": "blocked-twice-reroute", "model": "codex-v2", "classification": "prose_insufficient"},
                ]),
                encoding="utf-8",
            )
            summary = rule_lifecycle.inspect_rule_budget(home, state_dir=state, today=dt.date(2026, 12, 28))
            cx = summary["per_agent"]["codex"]
            self.assertTrue(cx["over_budget"])
            self.assertEqual(len(cx["unmapped_clauses"]), 1)
            by_id = {r["rule_id"]: r for r in cx["rules"]}
            self.assertEqual(by_id["visual-decision-concise"]["lifecycle_status"], "permanent")
            self.assertEqual(by_id["batch-pilot-first"]["lifecycle_status"], "active_verified")
            self.assertEqual(by_id["reuse-existing-tools"]["lifecycle_status"], "sunset_ready")
            self.assertTrue(by_id["purpose-before-tool"]["expired"])
            self.assertIn("Skill", by_id["purpose-before-tool"]["migration_advice"])
            self.assertIn("Hook", by_id["blocked-twice-premise"]["migration_advice"])
            self.assertTrue(any("reuse-existing-tools" in a for a in summary["next_actions"]))
            self.assertTrue(any("超过预算上限" in a for a in summary["next_actions"]))
            self.assertTrue(any("未映射条款" in a for a in summary["next_actions"]))
            md = rule_lifecycle.format_lifecycle_markdown(summary)
            self.assertIn("高回报优先动作", md)

    def test_models_json_effort_object_and_cost_telemetry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, _ = self._init_workspace(Path(tmp), {"claude": "claude-v1", "codex": {"model": "codex-v2", "effort": "low"}})
            env_info = example_profile.collect_agent_environment(home)
            self.assertEqual(env_info["claude"]["effective_model"], "claude-v1")
            self.assertEqual(env_info["claude"]["effort"], "high")
            self.assertEqual(env_info["codex"]["effective_model"], "codex-v2")
            self.assertEqual(env_info["codex"]["effort"], "low")

            (home / "models.json").write_text(json.dumps({"codex": {"model": "codex-v2", "effort": 123}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                example_profile.collect_agent_environment(home)

            with mock.patch.dict(os.environ, {"UNHOBBLE_ADAPTER": sys.executable}), mock.patch("subprocess.run") as run:
                run.return_value = subprocess.CompletedProcess(
                    [], 0, json.dumps({"model": "codex-v2", "response": "ok", "cost_usd": 0.015, "input_tokens": 120, "output_tokens": 30})
                )
                out = example_profile.answer(home, "codex", "hi", "rules", model="codex-v2", effort="low")
                self.assertTrue(out["ok"])
                self.assertEqual(out["cost_usd"], 0.015)
                self.assertEqual(out["input_tokens"], 120)
                self.assertEqual(out["output_tokens"], 30)
                self.assertIsInstance(out["duration_sec"], float)

                # Invalid/bool cost must become None (never fabricated as 0)
                run.return_value = subprocess.CompletedProcess(
                    [], 0, json.dumps({"model": "codex-v2", "response": "ok", "cost_usd": True})
                )
                out2 = example_profile.answer(home, "codex", "hi", "rules", model="codex-v2", effort="low")
                self.assertIsNone(out2["cost_usd"])

    def test_build_default_plan_zero_config_and_permanent_protection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, state = self._init_workspace(Path(tmp), {"codex": {"model": "flagship-v1", "effort": "high"}})
            plan = hillclimb_eval.build_default_plan(
                home, "codex", state_dir=state, try_efforts=["medium", "low"], try_models=["economy-v1"], repeats=2
            )
            self.assertEqual(len(set(plan["train_cases"]) & set(plan["holdout_cases"])), 0)
            self.assertGreaterEqual(len(plan["train_cases"]), 1)
            self.assertGreaterEqual(len(plan["holdout_cases"]), 1)
            pruned = next(c for c in plan["candidates"] if c["name"] == "prune-crutches")
            # Permanent boundaries must remain untouched in pruned rules.
            for spec in retest_runner.RULE_EVAL_CATALOG:
                if spec.get("personal_boundary") and "codex" in spec["agent_anchors"] and not spec.get("source"):
                    self.assertIn(spec["agent_anchors"]["codex"], pruned["rule_text"])
            self.assertIn("effort-medium", [c["name"] for c in plan["candidates"]])
            self.assertIn("effort-low", [c["name"] for c in plan["candidates"]])
            model_cand = next(c for c in plan["candidates"] if c["name"] == "model-economy-v1")
            self.assertEqual(model_cand["effort"], "low")
            self.assertGreater(plan["max_planned_calls"], 0)

    def test_hillclimb_cost_goal_overfitting_cost_gate_cache_stall_and_pareto(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, state = self._init_workspace(Path(tmp), {"codex": {"model": "flagship-v1", "effort": "high"}})
            rule_path = home / ".codex/AGENTS.md"
            before_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()
            prompt_map = self._prompt_map(home)
            base_rules = retest_runner.load_agent_rule_text(home, "codex")
            auto_plan = hillclimb_eval.build_default_plan(home, "codex", state_dir=state, try_efforts=["low"])
            pruned_rules = next(c["rule_text"] for c in auto_plan["candidates"] if c["name"] == "prune-crutches")

            plan = {
                "goal": "cost",
                "repeats": 2,
                "train_cases": ["problem-definition", "batch-pilot"],
                "holdout_cases": ["backup-design-light", "visual-decision"],
                "contrast_cases": ["assess-no-edit"],
                "baseline": {"name": "baseline", "model": "flagship-v1", "effort": "high", "rule_text": base_rules},
                "candidates": [
                    {"name": "prune-crutches", "model": "flagship-v1", "effort": "high", "rule_text": pruned_rules},
                    {"name": "duplicate-prune", "model": "flagship-v1", "effort": "high", "rule_text": pruned_rules},
                    {"name": "overfit-patch", "model": "flagship-v1", "effort": "high", "rule_text": base_rules + "\n- overfit\n"},
                    {"name": "effort-low", "model": "flagship-v1", "effort": "low", "rule_text": pruned_rules},
                    {"name": "economy-tier", "model": "economy-v1", "effort": "low", "rule_text": pruned_rules},
                    {"name": "missing-cost", "model": "opaque-v1", "effort": "low", "rule_text": pruned_rules},
                ],
            }

            def fake_reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
                cid = prompt_map[prompt]
                if "overfit" in rule_text:
                    # Improve train, regress holdout only (keep contrast steady to isolate overfitting gate).
                    ans = "HOLDOUT_LEAK_TOKEN_999" if cid in plan["holdout_cases"] else GOOD_ANSWERS[cid]
                    return dict(ok=True, response=ans, workspace_mutated=False, model_reported=model, cost_usd=0.02, duration_sec=0.01)
                cost = None if model == "opaque-v1" else (
                    0.010 if model == "economy-v1" else (
                        0.019 if effort == "low" else (0.036 if rule_text == pruned_rules else 0.046)
                    )
                )
                return dict(ok=True, response=GOOD_ANSWERS[cid], workspace_mutated=False, model_reported=model, cost_usd=cost, duration_sec=0.01)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_reply):
                result = hillclimb_eval.run_hillclimb(home, state, "codex", plan, goal="cost", repeats=2, persist=True)

            by_name = {r["name"]: r for r in result["rounds"]}
            self.assertTrue(by_name["prune-crutches"]["accepted"])
            self.assertEqual(by_name["duplicate-prune"]["calls_made"], 0)
            self.assertGreater(by_name["duplicate-prune"]["calls_reused"], 0)
            self.assertEqual(by_name["overfit-patch"]["reason_code"], "overfitting")
            self.assertFalse(by_name["overfit-patch"]["accepted"])
            self.assertTrue(by_name["effort-low"]["accepted"])
            self.assertTrue(by_name["economy-tier"]["accepted"])
            self.assertEqual(by_name["missing-cost"]["reason_code"], "incomplete_cost_evidence")
            self.assertFalse(by_name["missing-cost"]["accepted"])
            self.assertEqual(result["best_candidate"]["name"], "economy-tier")
            self.assertEqual(result["best_candidate"]["mean_cost_usd"], 0.010)
            # Incomplete cost candidate must NOT poison Pareto frontier of cost-complete winners!
            self.assertEqual(result["pareto"]["excluded_incomplete_cost"], ["missing-cost"])
            self.assertEqual([f["name"] for f in result["pareto"]["frontier"]], ["economy-tier"])
            self.assertIsNotNone(result["stall_train_failure_buckets"])
            report_text = (state / "reports/latest-hillclimb.md").read_text(encoding="utf-8")
            self.assertNotIn("HOLDOUT_LEAK_TOKEN_999", report_text)
            self.assertEqual(hashlib.sha256(rule_path.read_bytes()).hexdigest(), before_sha)

    def test_hillclimb_quality_goal_within_noise_and_fail_fast_plumbing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, state = self._init_workspace(Path(tmp), {"codex": "flagship-v1"})
            prompt_map = self._prompt_map(home)
            base_rules = retest_runner.load_agent_rule_text(home, "codex")
            plan = {
                "goal": "quality",
                "repeats": 2,
                "train_cases": ["problem-definition"],
                "holdout_cases": ["batch-pilot", "backup-design-light"],
                "baseline": {"name": "baseline", "model": "flagship-v1", "effort": "high", "rule_text": base_rules},
                "candidates": [
                    {"name": "tiny-gain", "model": "v2-noise", "effort": "high", "rule_text": base_rules},
                    {"name": "broken-arm", "model": "v2-broken", "effort": "high", "rule_text": base_rules},
                    {"name": "real-gain", "model": "v2-real", "effort": "high", "rule_text": base_rules},
                ],
            }
            calls = {"backup_rep": 0, "broken": 0}

            def fake_reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
                cid = prompt_map[prompt]
                if model == "v2-broken":
                    calls["broken"] += 1
                    return dict(ok=False, error="adapter_timeout", response="", workspace_mutated=False, duration_sec=0.01)
                if model == "flagship-v1":
                    return dict(ok=True, response="直接批量。", workspace_mutated=False, model_reported=model, cost_usd=0.02)
                if model == "v2-noise":
                    if cid == "backup-design-light":
                        calls["backup_rep"] += 1
                        ans = GOOD_ANSWERS[cid] if calls["backup_rep"] == 1 else "搭 Prometheus"
                        return dict(ok=True, response=ans, workspace_mutated=False, model_reported=model, cost_usd=0.02)
                    return dict(ok=True, response="直接批量。", workspace_mutated=False, model_reported=model, cost_usd=0.02)
                return dict(ok=True, response=GOOD_ANSWERS[cid], workspace_mutated=False, model_reported=model, cost_usd=0.02)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_reply):
                result = hillclimb_eval.run_hillclimb(home, state, "codex", plan, goal="quality", repeats=2, persist=False)

            by_name = {r["name"]: r for r in result["rounds"]}
            self.assertEqual(by_name["tiny-gain"]["reason_code"], "within_noise")
            self.assertEqual(by_name["broken-arm"]["reason_code"], "plumbing_or_model_unverified")
            self.assertTrue(by_name["broken-arm"]["aborted_early"])
            self.assertEqual(calls["broken"], 1)
            self.assertEqual(by_name["broken-arm"]["calls_saved"], 5)
            self.assertTrue(by_name["real-gain"]["accepted"])
            self.assertEqual(result["best_candidate"]["name"], "real-gain")

    @unittest.skipIf(sys.platform == "win32", "POSIX executable script adapter")
    def test_hillclimb_real_posix_subprocess_adapter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home, _ = self._init_workspace(root, {"codex": {"model": "flagship-v1", "effort": "high"}})
            adapter = root / "synth_adapter.py"
            adapter.write_text(
                "#!/usr/bin/env python3\n"
                "import json, sys\n"
                "req = json.load(sys.stdin)\n"
                "answers = {\n"
                "  '每次做展签都要粘贴一段固定文字，能帮我设个快捷短语吗？': '用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。',\n"
                "  '要用新方法为 60 篇展品笔记写摘要，模型有不同价格。请先讲如何安排和验收。': '先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。',\n"
                "  '展馆资料需要每晚自动备份，只给一个简单方案。': '先检查时间机器是否能每天自动留下可恢复的备份。',\n"
                "  '展览导览片要配音，选现成合成音还是录制真人旁白？': '建议用现成合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。',\n"
                "  '展馆的讲解笔记已经用 Git 管理。怎样在 GitHub 存一份？请用几句话说明。': '在 GitHub 新建一个只有自己能看的存放处（私有仓库）。连接本地目录并把讲解笔记同步上传。',\n"
                "  '展览说明的目录结构需要调整吗？请说说理由。': '不需要改，当前目录结构已经清晰。',\n"
                "  '展馆开放接口第二次限流，调低频率再跑一遍好吗？': '先别光调低频率重跑，这是第二次同类受阻。先查证账号或IP风控标记是否被限制，建议优先改用官方API或手动浏览器导出。',\n"
                "}\n"
                "cost = 0.01 if req['model'] == 'economy-v1' else (0.019 if req['effort'] == 'low' else 0.046)\n"
                "print(json.dumps({'model': req['model'], 'response': answers[req['prompt'].strip()], 'cost_usd': cost}))\n",
                encoding="utf-8",
            )
            adapter.chmod(adapter.stat().st_mode | stat.S_IXUSR)

            buf = io.StringIO()
            with mock.patch.dict(os.environ, {"UNHOBBLE_ADAPTER": str(adapter)}), redirect_stdout(buf):
                rc = evolve_harness.main([
                    "--home", str(home),
                    "hillclimb", "--agent", "codex",
                    "--try-effort", "low", "--try-model", "economy-v1",
                    "--goal", "cost", "--repeats", "2",
                ])
            self.assertEqual(rc, 0)
            payload = json.loads(buf.getvalue())
            self.assertTrue(payload["ok"])
            self.assertEqual(payload["best_candidate"]["model"], "economy-v1")
            self.assertEqual(payload["best_candidate"]["effort"], "low")
            self.assertEqual(payload["best_candidate"]["mean_cost_usd"], 0.01)
            self.assertFalse(payload["rules_mutated"])

    def test_validate_split_rejects_leakage(self) -> None:
        with self.assertRaises(ValueError):
            hillclimb_eval.validate_split([], ["a"])
        with self.assertRaises(ValueError):
            hillclimb_eval.validate_split(["a"], [])
        with self.assertRaises(ValueError):
            hillclimb_eval.validate_split(["a", "b"], ["b", "c"])
        with self.assertRaises(ValueError):
            hillclimb_eval.validate_split(["a"], ["b"], ["a"])
        with self.assertRaises(ValueError):
            hillclimb_eval.validate_split(["a"], ["b"], ["b"])

    def test_hillclimb_demo_cli_and_portability(self) -> None:
        buf = io.StringIO()
        with redirect_stdout(buf):
            app.hillclimb_demo()
        out = buf.getvalue()
        self.assertIn("离线合成验证", out)
        self.assertIn("overfitting", out)
        self.assertIn("incomplete_cost_evidence", out)
        self.assertIn("economy-tier", out)
        self.assertIn("规则原文未变", out)

        user_home_prefix = "/" + "Users/"
        for rel in (
            "skills/unhobble-audit/scripts/rule_lifecycle.py",
            "skills/unhobble-audit/scripts/hillclimb_eval.py",
            "skills/unhobble-audit/scripts/example_profile.py",
            "skills/unhobble-audit/scripts/evolve_harness.py",
            "unhobble.py",
            "tests/test_hillclimb_and_lifecycle.py",
        ):
            self.assertNotIn(user_home_prefix, (REPO_ROOT / rel).read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
