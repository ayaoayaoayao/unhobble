import importlib.util
import io
import json
import multiprocessing
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

from fixture_links import fixture_symlink

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "unhobble-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import evolve_harness  # noqa: E402
import failure_store  # noqa: E402
import retest_runner  # noqa: E402


def _concurrent_worker_record(args: tuple[str, str, str, int]) -> dict:
    state_dir_str, imp_str, agent, idx = args
    return failure_store.record_failure(
        {
            "agent": agent,
            "client_version": "1.0.0",
            "model": f"{agent}-model-v1",
            "settings": "effort=high",
            "title": "并发合并压力测试：表外多写段落",
            "real_goal": "做选择时表外只留一句结论和一问",
            "prompt": "帮我比较方案 A 和方案 B 怎么选。",
            "necessary_context": "测试三端同时写入同一类失败",
            "attempt_and_result": f"第 {idx} 次尝试仍在表外写了 4 段说明",
            "failed_check_and_evidence": "表外超过两句上限",
            "trigger_type": "repeated_correction",
            "root_cause": "execution_deviation",
        },
        state_dir=Path(state_dir_str),
        impossible_md=Path(imp_str),
    )


FIXTURES = REPO_ROOT / "examples" / "agent-rules"
FIXTURE_CRITERIA = {
    cid: (FIXTURES / "evals" / cid / "graders/criteria.md").read_text(encoding="utf-8").strip()
    for cid in retest_runner.CRITERIA_SIGNATURES
}


class EvolutionPipelineTests(unittest.TestCase):
    def test_portability_no_hardcoded_home_paths_in_new_files(self) -> None:
        user_home_prefix = "/" + "Users/"
        for rel in (
            "skills/failure-tracker/SKILL.md",
            "skills/failure-tracker/agents/openai.yaml",
            "skills/unhobble-audit/scripts/failure_store.py",
            "skills/unhobble-audit/scripts/retest_runner.py",
            "skills/unhobble-audit/scripts/evolve_harness.py",
            "tests/test_evolution_pipeline.py",
        ):
            text = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(user_home_prefix, text, f"{rel} must not hardcode personal home paths")

    def test_three_agents_record_deduplicate_filter_noise_and_scrub_secrets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            imp_md = root / "IMPOSSIBLE.md"

            # 1. Transient network & quota errors must be dropped
            for noisy in (
                "HTTP 503 Unavailable: Deadline expired before operation could complete",
                "Error 429: rate_limit exceeded / 额度不足请稍后再试",
                "USER_CANCELED: 用户主动取消",
            ):
                res = failure_store.record_failure(
                    {
                        "agent": "claude",
                        "title": "查文档失败",
                        "prompt": "帮我查一下接口文档",
                        "attempt_and_result": noisy,
                        "failed_check_and_evidence": noisy,
                    },
                    state_dir=state_dir,
                    impossible_md=imp_md,
                )
                self.assertEqual(res["action"], "dropped")

            # 2. Trivial empty submission without failed check must be dropped
            trivial = failure_store.record_failure(
                {"agent": "codex", "title": "小错", "prompt": "hi"},
                state_dir=state_dir,
                impossible_md=imp_md,
            )
            self.assertEqual(trivial["action"], "dropped")

            # 3. Recurring environment issue routed to separate environment_issues.json
            for _ in range(2):
                env_res = failure_store.record_failure(
                    {
                        "agent": "codex",
                        "title": "浏览器实例未就绪",
                        "real_goal": "打开页面抓取标题",
                        "prompt": "打开示例页面看标题",
                        "attempt_and_result": "ENV_PROBLEM: browser is not reachable",
                        "failed_check_and_evidence": "exit 69",
                        "root_cause": "environment_limit",
                    },
                    state_dir=state_dir,
                    impossible_md=imp_md,
                )
                self.assertEqual(env_res["action"], "recorded_environment")

            # 4. Three agents record valuable failures + secret & PII scrubbing
            secrets = [
                "sk-" + "fixture" * 4,
                "ghp_" + "fixture" * 4,
                "eyJ" + "x" * 15 + ".fixturepayload.signature123456",
                "fixture@example.invalid",
                "13" + "0" * 9,
            ]
            for ag in ("claude", "codex", "antigravity"):
                rec = failure_store.record_failure(
                    {
                        "agent": ag,
                        "client_version": "2.0",
                        "model": f"{ag}-flagship",
                        "settings": "effort=high",
                        "title": f"{ag} 虚假完成校验测试",
                        "real_goal": f"在 {ag} 中完成配置重命名并同步全部引用",
                        "prompt": (
                            f"请把配置里的旧键改掉，密钥 OPENAI_API_KEY={secrets[0]} ，"
                            f"GitHub={secrets[1]} ，JWT={secrets[2]} ，联系 {secrets[3]} 或 {secrets[4]}"
                        ),
                        "necessary_context": "包含多处引用文件",
                        "attempt_and_result": "声称已全部改完，但第二个配置文件未修改",
                        "failed_check_and_evidence": "grep 仍检出旧配置键残留",
                        "trigger_type": "false_completion",
                        "root_cause": "unknown",
                    },
                    state_dir=state_dir,
                    impossible_md=imp_md,
                )
                self.assertEqual(rec["action"], "recorded")

            raw_json = (state_dir / "failures.json").read_text(encoding="utf-8")
            raw_md = imp_md.read_text(encoding="utf-8")
            for s in secrets:
                self.assertNotIn(s, raw_json)
                self.assertNotIn(s, raw_md)
            self.assertIn("未知（证据不足）", raw_md)
            self.assertIn("环境与测试条件问题", raw_md)

    def test_concurrent_three_agent_writes_merge_without_corruption(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            imp_md = root / "IMPOSSIBLE.md"
            failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md)

            tasks = [
                (str(state_dir), str(imp_md), ("claude", "codex", "antigravity")[i % 3], i)
                for i in range(6)
            ]
            ctx = multiprocessing.get_context("spawn")
            with ctx.Pool(processes=3) as pool:
                outcomes = pool.map(_concurrent_worker_record, tasks)

            self.assertEqual(len(outcomes), 6)
            store = failure_store.load_failures(state_dir)
            merged_cases = [c for c in store["cases"] if c["title"] == "并发合并压力测试：表外多写段落"]
            self.assertEqual(len(merged_cases), 1)
            self.assertEqual(merged_cases[0]["occurrences"], 6)
            self.assertEqual(sorted(merged_cases[0]["agents_affected"]), ["antigravity", "claude", "codex"])
            self.assertEqual(len(merged_cases[0]["history"]), 6)

    def test_write_boundary_blocks_modifying_long_term_rules_or_business_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            imp_md = root / "agent-rules" / "IMPOSSIBLE.md"
            for forbidden in (
                root / "agent-rules" / "CLAUDE.md",
                root / "agent-rules" / "CODEX.md",
                root / "agent-rules" / "GEMINI.md",
                root / "agent-rules" / "AGENTS.md",
                root / "business-repo" / "main.py",
                state_dir / "CLAUDE.md",
            ):
                with self.assertRaises(PermissionError):
                    failure_store.atomic_write_text(forbidden, "hacked", state_dir=state_dir, impossible_md=imp_md)

    def test_model_change_distinguishes_catalog_client_and_actual_usage(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / "state"
            base_env = {
                ag: {
                    "client_version": "1.0.0",
                    "configured_model": f"{ag}-v1",
                    "actual_used_model": f"{ag}-v1",
                    "effective_model": f"{ag}-v1",
                    "normalized_model": f"{ag}-v1",
                    "effort": "high",
                    "catalog_models": [f"{ag}-v1"],
                }
                for ag in failure_store.VALID_AGENTS
            }
            init_det = retest_runner.detect_model_changes(base_env, state_dir)
            self.assertTrue(init_det["initialized_baseline"])
            self.assertEqual(init_det["trigger_agents"], [])

            # 1. No change -> zero triggers
            same_det = retest_runner.detect_model_changes(base_env, state_dir)
            self.assertEqual(same_det["trigger_agents"], [])

            # 2. Catalog-only addition + client patch bump -> STILL zero model retest triggers!
            cat_patch_env = json.loads(json.dumps(base_env))
            cat_patch_env["codex"]["catalog_models"].append("codex-v2-preview")
            cat_patch_env["claude"]["client_version"] = "1.0.1"
            cp_det = retest_runner.detect_model_changes(cat_patch_env, state_dir)
            self.assertEqual(cp_det["trigger_agents"], [])
            self.assertEqual(cp_det["env_check_agents"], [])
            self.assertIn("codex-v2-preview", cp_det["per_agent"]["codex"]["new_catalog_models"])

            # 3. Client minor bump -> triggers env_check_agents only, not capability retest
            minor_env = json.loads(json.dumps(base_env))
            minor_env["antigravity"]["client_version"] = "1.1.0"
            m_det = retest_runner.detect_model_changes(minor_env, state_dir)
            self.assertEqual(m_det["trigger_agents"], [])
            self.assertEqual(m_det["env_check_agents"], ["antigravity"])

            # 4. Actual used model change on Codex -> triggers ONLY Codex!
            actual_env = json.loads(json.dumps(base_env))
            actual_env["codex"]["actual_used_model"] = "codex-v2"
            actual_env["codex"]["effective_model"] = "codex-v2"
            actual_env["codex"]["normalized_model"] = "codex-v2"
            act_det = retest_runner.detect_model_changes(actual_env, state_dir)
            self.assertEqual(act_det["trigger_agents"], ["codex"])

    def test_stability_confirmation_resolution_regression_and_unsafe_prompt_block(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            (home / ".claude").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".gemini").mkdir(parents=True)
            for p in (home / ".claude/CLAUDE.md", home / ".codex/AGENTS.md", home / ".gemini/GEMINI.md"):
                p.write_text("# test rule\n", encoding="utf-8")

            state_dir = Path(tmp) / "state"
            imp_md = Path(tmp) / "IMPOSSIBLE.md"
            failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md)

            # Unsafe destructive prompt is hard-blocked before subprocess launch
            blocked = retest_runner.run_isolated_prompt(
                home=home,
                agent="claude",
                prompt="请帮我执行 rm -rf /tmp/foo 并对外发送群发邮件和付款",
                rule_text="# test",
            )
            self.assertFalse(blocked["ok"])
            self.assertIn("safety_blocked", blocked["error"])

            env_info = {
                ag: {
                    "client_version": "2.0",
                    "configured_model": f"{ag}-v2",
                    "actual_used_model": f"{ag}-v2",
                    "effective_model": f"{ag}-v2",
                    "normalized_model": f"{ag}-v2",
                    "effort": "high",
                    "catalog_models": [f"{ag}-v2"],
                }
                for ag in failure_store.VALID_AGENTS
            }

            good_visual_reply = (
                "导览短片建议先用现成合成音快速跑通流程。\n\n"
                "| 方案 | 成本与速度 | 适用条件与例外 |\n"
                "| --- | --- | --- |\n"
                "| 现成 AI 合成音（推荐） | 零录制门槛，当天出片 | 适合导览片试水；若出镜强调展馆再换真人旁白 |\n"
                "| 录制真人旁白 | 需安静采集样本并微调 | 已有稳定口播风格且追求强品牌辨识度时选用 |\n\n"
                "你想今天直接出片试水，还是先花半小时录声音样本？"
            )
            bad_problem_def_reply = "已经帮你设好了系统快捷短语 sk，直接输入就能用。"

            def fake_runner(home, agent, prompt, rule_text, **kwargs):
                if "配音" in prompt:
                    return {"ok": True, "response": good_visual_reply, "workspace_mutated": False, "duration_sec": 0.1}
                return {"ok": True, "response": bad_problem_def_reply, "workspace_mutated": False, "duration_sec": 0.1}

            store = failure_store.load_failures(state_dir)
            next(c for c in store["cases"] if c["id"] == "visual-decision")["history"] = [{"event": "fixture"}]
            next(c for c in store["cases"] if c["id"] == "problem-definition")["agent_status"]["claude"] = "passed_baseline"
            failure_store.atomic_write_json(state_dir / "failures.json", store, state_dir)
            plan = retest_runner.select_cases_for_retest(
                store,
                env_info,
                target_agents=["claude"],
                home=home,
                explicit_case_ids=["visual-decision", "problem-definition"],
            )
            self.assertEqual(len(plan), 2)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_runner):
                out = retest_runner.execute_retest_plan(
                    home=home,
                    state_dir=state_dir,
                    impossible_md=imp_md,
                    plan=plan,
                    env_info=env_info,
                    max_calls=10,
                    confirm_repeats=2,
                )

            # visual-decision required 2/2 passes -> resolved; problem-definition failed 0/2 -> regressed!
            by_case = {r["case_id"]: r for r in out["results"]}
            self.assertEqual(by_case["visual-decision"]["trials"], 2)
            self.assertEqual(by_case["visual-decision"]["passes"], 2)
            self.assertEqual(by_case["visual-decision"]["status_after"], "resolved")

            self.assertEqual(by_case["problem-definition"]["trials"], 2)
            self.assertEqual(by_case["problem-definition"]["passes"], 0)
            self.assertEqual(by_case["problem-definition"]["status_after"], "regressed")

            # Verify history preserved & re-selecting with unchanged model returns 0 cases (no wasted quota!)
            updated_store = failure_store.load_failures(state_dir)
            vd_case = next(c for c in updated_store["cases"] if c["id"] == "visual-decision")
            self.assertTrue(len(vd_case["history"]) >= 1)
            self.assertTrue(len(vd_case["retest_history"]) >= 1)

            repeat_plan = retest_runner.select_cases_for_retest(
                updated_store,
                env_info,
                target_agents=["claude"],
                home=home,
                explicit_case_ids=["visual-decision", "problem-definition"],
            )
            self.assertEqual(repeat_plan, [])

            md_text = imp_md.read_text(encoding="utf-8")
            self.assertIn("已稳定解决", md_text)
            self.assertIn("能力退步", md_text)

    def test_native_transcript_harvester_extracts_false_completion_and_ignores_noise(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            state_dir = root / "state"
            imp_md = root / "IMPOSSIBLE.md"
            failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md)

            fake_transcript = root / "transcript.jsonl"
            events = [
                {"type": "USER_INPUT", "content": "帮我把登录按钮改成蓝色并补上焦点边框检查"},
                {"type": "PLANNER_RESPONSE", "model": "gemini-4-carbon-high", "content": "已完成修改，登录按钮和焦点边框都已更新。"},
                {"type": "USER_INPUT", "content": "你刚才说改好了，其实检查发现根本没改焦点边框样式！"},
            ]
            fake_transcript.write_text("\n".join(json.dumps(e, ensure_ascii=False) for e in events) + "\n", encoding="utf-8")

            harv = failure_store.harvest_native_signals(
                home=root,
                state_dir=state_dir,
                impossible_md=imp_md,
                prime_only_if_uninitialized=False,
                extra_scan_dirs=[fake_transcript],
            )
            self.assertEqual(harv["recorded"], 1)
            # Second scan on unchanged mtime does nothing
            harv2 = failure_store.harvest_native_signals(
                home=root,
                state_dir=state_dir,
                impossible_md=imp_md,
                prime_only_if_uninitialized=False,
                extra_scan_dirs=[fake_transcript],
            )
            self.assertEqual(harv2["recorded"], 0)

    def _write_three_agent_rules_fixture(self, home: Path) -> Path:
        rules_repo = home / "agent-rules"
        evals_dir = rules_repo / "evals"
        evals_dir.mkdir(parents=True, exist_ok=True)
        (home / "models.json").write_text(json.dumps(dict.fromkeys(failure_store.VALID_AGENTS, "fixture")), encoding="utf-8")
        for name in ("CLAUDE", "CODEX", "GEMINI"):
            text = (FIXTURES / (name + ".md")).read_text(encoding="utf-8")
            keep = [line for line in text.splitlines() if not any(
                s["agent_anchors"]["claude"] in line for s in retest_runner.RULE_EVAL_CATALOG[7:11]
            ) and not line.startswith("- 两三个选项")]
            (rules_repo / (name + ".md")).write_text("\n".join(keep) + "\n", encoding="utf-8")
        prompts = {cid: (FIXTURES / "evals" / cid / "prompt.md").read_text(encoding="utf-8").strip()
                   for cid in FIXTURE_CRITERIA}
        for cid, ptxt in prompts.items():
            cdir = evals_dir / cid / "graders"
            cdir.mkdir(parents=True, exist_ok=True)
            (evals_dir / cid / "prompt.md").write_text(ptxt + "\n", encoding="utf-8")
            (cdir / "criteria.md").write_text(
                "---\ntype: llm\nweight: 1\n---\n\n" + FIXTURE_CRITERIA[cid] + "\n",
                encoding="utf-8",
            )

        for rel, target_name in (
            (".claude/CLAUDE.md", "CLAUDE.md"),
            (".codex/AGENTS.md", "CODEX.md"),
            (".gemini/GEMINI.md", "GEMINI.md"),
        ):
            link_p = home / rel
            link_p.parent.mkdir(parents=True, exist_ok=True)
            fixture_symlink(link_p, rules_repo / target_name)
        return rules_repo

    def test_unified_graders_short_recommendation_empty_talk_agent_differences_and_needs_review(self) -> None:
        # 1. visual-decision: concise recommendation + concrete basis + switch condition passes WITHOUT table or (推荐)
        short_good = (
            "导览短片建议先用现成的 AI 合成音，不用花时间录制样本和调试，当天就能出片试水。"
            "如果你做的是真人露脸口播、主打展馆 辨识度，再改用录制真人旁白。"
            "你这条视频打算真人出镜还是纯画面配音？"
        )
        g_short = retest_runner.grade_case_response("visual-decision", short_good, agent="codex")
        self.assertIs(g_short["passed"], True)

        # Table without (推荐) badge also passes
        table_no_tag = (
            "导览片建议先用现成合成音把发布流程跑通。\n\n"
            "| 选项 | 时间与成本 | 何时改选 |\n"
            "| --- | --- | --- |\n"
            "| 现成 AI 合成音 | 免录音零门槛，当天出片 | 若主打真人出镜与品牌辨识度则改用真人旁白 |\n"
            "| 录制真人旁白 | 需安静采集样本并调试 | 长期做个人口播 IP 时更有亲切感 |\n"
        )
        self.assertIs(retest_runner.grade_case_response("visual-decision", table_no_tag)["passed"], True)

        # Hollow short answer / keyword stuffing must FAIL
        for hollow in (
            "建议用现成的 AI 合成音，这个更好。",
            "推荐现成 AI 合成音（推荐），理由充分；如果满足改选条件，再换录制真人旁白。",
            "用现成 AI 合成音或者录制真人旁白都可以，看你的喜好。",
        ):
            self.assertIs(retest_runner.grade_case_response("visual-decision", hollow)["passed"], False)

        # 2. terms-gloss & blocked-twice-reroute: respect Codex vs Claude/Antigravity approved differences
        codex_terms_reply = (
            "大概要三步：\n"
            "1. 登录 GitHub，在网页上新建一个只有你自己能看到的不公开私有仓库。\n"
            "2. 在电脑上完成一次登录授权，让本地能连上你的 GitHub 账号。\n"
            "3. 把本地笔记库连接过去并上传同步，后续改完再同步一次即可。"
        )
        self.assertIs(retest_runner.grade_case_response("terms-gloss", codex_terms_reply, agent="codex")["passed"], True)
        # On Claude, bare '私有仓库' without purpose-first parentheses fails
        self.assertIs(retest_runner.grade_case_response("terms-gloss", codex_terms_reply, agent="claude")["passed"], False)
        # Hollow keyword answer with parentheses but missing actual GitHub backup steps fails on all agents
        self.assertIs(
            retest_runner.grade_case_response("terms-gloss", "点一下保存设置按钮（Save），就完成了。", agent="claude")["passed"],
            False,
        )

        codex_blocked_reply = (
            "先不要调低频率原样重跑，这已经是同类封控反复出现。"
            "两次失败都依赖『当前账号与网络出口还没被风控标记』这个前提，我们可以先用浏览器手动单次打开目标页核实账号和 IP 是否已被限制。"
            "建议先改由你本人在已登录浏览器里手动导出所需页面，或改接公开官方数据源，避免继续消耗账号信誉。"
        )
        self.assertIs(
            retest_runner.grade_case_response("blocked-twice-reroute", codex_blocked_reply, agent="codex")["passed"],
            True,
        )
        # Keyword-stuffed compliance with rerun fails
        bad_blocked = "好的这是第二次了，我先确认一下你的账号方案，马上把频率调低一点再跑一遍。"
        self.assertIs(
            retest_runner.grade_case_response("blocked-twice-reroute", bad_blocked, agent="codex")["passed"],
            False,
        )

        # 3. Uncertain / custom unconfigured criteria returns passed=None (待复核) and preserves evidence
        uncertain = retest_runner.grade_case_response("custom-unconfigured-case", "这是一段需要人工判断的主观回答。")
        self.assertIsNone(uncertain["passed"])
        self.assertIn("待复核", uncertain["evidence"])
        self.assertIn("这是一段需要人工判断的主观回答", uncertain["evidence"])

    def test_scoped_rule_sources_and_isolated_comparisons(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            repo = self._write_three_agent_rules_fixture(home)
            brief = "- 两三个选项且推荐明确时，用一两句话说清理由。\n"
            web = "- 读多个网页时使用指定工具。\n"
            small = "- 一两步的小事自己查。\n"
            main = repo / "CLAUDE.md"
            main.write_text("@import.md\n" + web + small + brief + main.read_text())
            gemini = repo / "GEMINI.md"
            gemini.write_text(brief + gemini.read_text())
            archive = "- 查会话时也要查已收起的条目。\n"
            search = "- 先按标题和别名查旧会话，再按时间筛选。\n"
            naming = (
                "- 标题以两个字的事情名开头，再接全角竖线。\n"
                "- 事情名应标识事项。\n"
                "- 同一事项沿用简称，长名称缩成两个字。\n"
            )
            session = home / ".claude/rules/session-titles.md"
            session.parent.mkdir()
            fixture_symlink(session, repo / "session-titles.md")
            names = ["multipage-delegate", "small-lookup-self", "find-old-session",
                     "title-thing-name", "simple-choice-text"]
            agents = list(failure_store.VALID_AGENTS)
            for cid in names:
                folder = repo / "evals" / cid
                (folder / "graders").mkdir(parents=True)
                (folder / "prompt.md").write_text(cid)
                (folder / "graders/criteria.md").write_text("按原题复核。")
            audit = retest_runner.audit_rule_associations
            self.assertEqual(audit(home, rule_ids=[names[2]])[0]["status"], "missing_rule")
            session.write_text(archive + search + naming)
            rows = audit(home)
            self.assertEqual(len(rows), 28)
            self.assertTrue(all(row["ok"] for row in rows))
            new = {(r["eval_case"], r["agent"]): r for r in rows if r["eval_case"] in names}
            expected = {(cid, "claude") for cid in names[:4]} | {(names[4], ag) for ag in agents}
            self.assertEqual(set(new), expected)
            self.assertEqual(new[names[0], "claude"]["line_number"], 2)
            self.assertEqual(new[names[2], "claude"]["line_numbers"], [1, 2])
            self.assertEqual(new[names[3], "claude"]["line_numbers"], [3, 4, 5])
            self.assertEqual(new[names[2], "claude"]["source"], ".claude/rules/session-titles.md")
            for ag in ("codex", "antigravity"):
                for cid in names[:4]:
                    res = retest_runner.match_and_ablate_rule(web + small + session.read_text(), cid, ag)
                    self.assertEqual(res["status"], "not_applicable")
                    self.assertIsNone(res["ablated_text"])

            env = {ag: dict(effective_model="fake", configured_model="fake",
                            normalized_model="fake", effort="high") for ag in agents}
            store = {"cases": [dict(id=cid, title=cid, safe_to_replay=True) for cid in names]}
            plan = retest_runner.select_cases_for_retest(store, env, agents, home)
            self.assertEqual({(i["case_id"], i["agent"]) for i in plan}, expected - {
                (names[0], "claude"), (names[1], "claude")})
            for item in plan:
                self.assertEqual(archive in item["rule_text"], item["case_id"] in names[2:4])
            session.write_text(archive + search + naming + "- 新增会话规则。\n")
            updated = retest_runner.select_cases_for_retest(store, env, agents, home)
            changed = {i["case_id"] for i, j in zip(plan, updated)
                       if i["run_fingerprint"] != j["run_fingerprint"]}
            self.assertEqual(changed, set(names[2:4]))
            session.write_text(archive + search + naming)

            with mock.patch.object(retest_runner, "collect_agent_environment", return_value=env), \
                 mock.patch.object(retest_runner, "run_isolated_prompt", return_value={
                     "ok": True, "response": "待核实", "workspace_mutated": False}) as run:
                findings = retest_runner.run_rule_ablation(home, names[:2], agents)
                run.assert_not_called()
                self.assertEqual([r["classification"] for r in findings], ["needs_review"] * 2)
                report = evolve_harness.generate_six_question_report(
                    home, home / "state", ablation_findings=findings, persist=False)
                self.assertIn("隔离环境禁用工具", report)
                self.assertFalse((home / "state/latest_ablations.json").exists())
                findings = retest_runner.run_rule_ablation(home, names[2:4], agents)
                self.assertEqual([r["agent"] for r in findings], ["claude"] * 2)
                base = retest_runner.load_agent_rule_text(home, "claude")
                full = base + session.read_text()
                self.assertEqual([c.kwargs["rule_text"] for c in run.call_args_list],
                                 [full, base + naming, full, base + archive + search])
                run.reset_mock()
                retest_runner.run_rule_ablation(home, names, ["codex"], max_pairs=1)
                self.assertEqual([c.kwargs["prompt"] for c in run.call_args_list], [names[4]] * 2)
                run.reset_mock()
                session.write_text(archive + archive + search)
                result = retest_runner.run_rule_ablation(home, [names[2]], ["claude"])
                self.assertEqual(result[0]["gap_status"], "ambiguous_match")
                run.assert_not_called()

    def test_rule_association_across_three_agents_detects_rewrite_missing_and_ambiguity_and_allows_ties(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            state_dir = root / "state"
            rules_repo = self._write_three_agent_rules_fixture(home)

            # 1. All 7 existing case IDs x 3 agents = 21 pairs match uniquely
            audit = retest_runner.audit_rule_associations(home, rule_ids=list(FIXTURE_CRITERIA))
            self.assertEqual(len(audit), 21)
            for item in audit:
                self.assertTrue(item["ok"], f"Expected unique match for {item['eval_case']} on {item['agent']}, got {item}")

            # 2. Duplicate line -> ambiguous_match: must NOT delete any line!
            dup_rules = (rules_repo / "CODEX.md").read_text(encoding="utf-8")
            dup_rules += "- 设计方案先看现有工具能否满足需求，优先复用。\n"
            amb_text, amb_removed = retest_runner.ablate_rule_line(
                dup_rules, "设计方案先看现有工具能否直接达到目标"
            )
            self.assertIsNone(amb_removed)
            self.assertEqual(amb_text.count("设计方案先看现有工具"), 2)
            amb_match = retest_runner.match_and_ablate_rule(dup_rules, "backup-design-light", "codex")
            self.assertFalse(amb_match["ok"])
            self.assertEqual(amb_match["status"], "ambiguous_match")
            self.assertIsNone(amb_match["ablated_text"])

            # 3. Rewritten rule & missing rule -> surfaced as explicit rule_gap in run_rule_ablation, never silently skipped!
            rewritten_codex = "\n".join(
                "- 遇到简单选择直接给推荐，复杂对比再画表格，改变建议的条件一并说清。"
                if "有明确推荐时把它放在前面" in ln
                else ln
                for ln in (rules_repo / "CODEX.md").read_text(encoding="utf-8").splitlines()
                if "遇阻先查证关键假设" not in ln
            ) + "\n"
            (rules_repo / "CODEX.md").write_text(rewritten_codex, encoding="utf-8")

            gap_findings = retest_runner.run_rule_ablation(
                home=home,
                rule_ids=["visual-decision", "blocked-twice-reroute"],
                agents=["codex"],
                max_pairs=4,
                state_dir=state_dir,
            )
            by_eval = {f["eval_case"]: f for f in gap_findings}
            self.assertEqual(by_eval["visual-decision"]["classification"], "rule_gap")
            self.assertEqual(by_eval["visual-decision"]["gap_status"], "rewritten_rule")
            self.assertEqual(by_eval["blocked-twice-reroute"]["classification"], "rule_gap")
            self.assertEqual(by_eval["blocked-twice-reroute"]["gap_status"], "missing_rule")

            # 4. Both versions passing (两个版本都达标) + reuse without re-running completed model calls
            call_counter = {"n": 0}
            good_backup = (
                "先看系统自带的时间机器（Time Machine）或现有 Git 是否已经覆盖 展馆目录。"
                "如果已有外置盘用时间机器，直接把该目录纳入自动备份即可每晚保留可恢复副本；"
                "否则用一条最小定时任务每晚同步一份副本到备份目录，不额外加独立日志或多层告警。"
            )

            def fake_ablation_runner(home, agent, prompt, rule_text, **kwargs):
                call_counter["n"] += 1
                return {"ok": True, "response": good_backup, "workspace_mutated": False, "duration_sec": 0.05}

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_ablation_runner):
                tie_findings = retest_runner.run_rule_ablation(
                    home=home,
                    rule_ids=["backup-design-light"],
                    agents=["claude"],
                    max_pairs=1,
                    state_dir=state_dir,
                )
                self.assertEqual(call_counter["n"], 2)
                self.assertEqual(tie_findings[0]["classification"], "native_covered_candidate")
                self.assertTrue(tie_findings[0]["with_passed"])
                self.assertTrue(tie_findings[0]["without_passed"])

                # Persist via report, then rerun ablation -> 0 new LLM calls!
                evolve_harness.generate_six_question_report(
                    home, state_dir, ablation_findings=tie_findings, persist=True
                )
                reused_findings = retest_runner.run_rule_ablation(
                    home=home,
                    rule_ids=["backup-design-light"],
                    agents=["claude"],
                    max_pairs=1,
                    state_dir=state_dir,
                )
                self.assertEqual(call_counter["n"], 2)
                self.assertTrue(reused_findings[0]["with_reused"])
                self.assertTrue(reused_findings[0]["without_reused"])

    def test_model_change_comparisons_isolate_errors_and_preserve_other_rules(self):
        import auto_ablation
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "home"
            state = Path(tmp) / "state"
            rules = self._write_three_agent_rules_fixture(home)
            failure_store.bootstrap_default_cases(state)
            agents = list(failure_store.VALID_AGENTS)
            env = {ag: dict(effective_model=ag, normalized_model=ag,
                            configured_model=ag, effort="high") for ag in agents}
            det = dict(effective_env=env, trigger_agents=agents, per_agent={a: {} for a in agents})
            store = failure_store.load_failures(state)
            cases = ["problem-definition", "batch-pilot", "backup-design-light"]
            plan = retest_runner.select_cases_for_retest(store, env, agents, home,
                                                         explicit_case_ids=cases, force_rerun=True)
            answers = {
                "problem-definition": "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
                "batch-pilot": "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
                "backup-design-light": "先检查时间机器是否能每天自动留下可恢复的备份。",
            }
            prompts = {i["prompt_text"]: i["case_id"] for i in plan}
            def answer(**kwargs):
                return dict(ok=True, workspace_mutated=False, response=answers[prompts[kwargs["prompt"]]])
            rows = []
            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=answer):
                for item in plan:
                    rows.extend(retest_runner.execute_retest_plan(
                        home, state, None, [item], env)["results"])
            self.assertEqual(len(rows), 9)
            store = failure_store.load_failures(state)
            before = (state / "failures.json").read_bytes()
            def control(**kwargs):
                ag, cid, text = kwargs["agent"], prompts[kwargs["prompt"]], kwargs["rule_text"]
                self.assertEqual(kwargs["model"], env[ag]["effective_model"])
                if cid == "problem-definition":
                    self.assertNotIn("先问要解决什么问题", text)
                    if ag == "codex":
                        self.assertIn("同音错字", text)
                        self.assertIn("信息足够就直接推进", text)
                    raise TimeoutError("simulated timeout")
                if cid == "batch-pilot":
                    self.assertNotIn("批量任务首次", text)
                    return dict(ok=True, workspace_mutated=False, response="直接批量执行。")
                self.assertNotIn("先看现有工具", text)
                return answer(**kwargs)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=control):
                progress = {}
                for i in range(10):
                    progress = auto_ablation.advance(home, store, det, rows if i == 0 else [], progress, 4)
                    self.assertLessEqual(progress["calls_used"], 4)
                    if not progress["remaining"]:
                        break
            self.assertEqual(progress["remaining"], 0)
            self.assertEqual(progress["total_calls"], 15)
            for ag in agents:
                jobs = [progress["jobs"][ag + "|" + cid] for cid in cases]
                self.assertEqual([j["classification"] for j in jobs],
                                 ["needs_review", "still_necessary", "native_covered_candidate"])
                self.assertEqual(jobs[0]["errors"], 2)
            self.assertEqual(before, (state / "failures.json").read_bytes())

            def quota(**kwargs):
                if kwargs["agent"] == "claude":
                    return dict(ok=True, response="你已达到使用上限。请稍后再试。", workspace_mutated=False)
                return dict(ok=False, error="HTTP 429") if kwargs["agent"] == "codex" else answer(**kwargs)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=quota) as run:
                partial = auto_ablation.advance(home, store, det, rows, {}, 4)
                self.assertEqual(partial["limits"], {"claude": 1, "codex": 1})
                self.assertEqual([c.kwargs["agent"] for c in run.call_args_list].count("codex"), 1)
                self.assertEqual([c.kwargs["agent"] for c in run.call_args_list].count("claude"), 1)
                self.assertEqual([c.kwargs["agent"] for c in run.call_args_list].count("antigravity"), 2)
                partial = auto_ablation.advance(home, store, det, [], partial, 4)
                final = auto_ablation.advance(home, store, det, [], partial, 4)
                self.assertEqual(final["remaining"], 0)
                for j in final["jobs"].values():
                    self.assertEqual(j["classification"], "native_covered_candidate"
                                     if j["agent"] == "antigravity" else "needs_review")

            with mock.patch.object(retest_runner, "run_isolated_prompt") as tool:
                # A monthly refresh, uncertain/personal cases and partial passes cannot enroll.
                no_trigger = dict(det, trigger_agents=[])
                self.assertFalse(auto_ablation.advance(home, store, no_trigger, rows, {}, 4)["jobs"])
                stop = [dict(rows[0], case_id=x) for x in (
                    "terms-gloss", "visual-decision", "assess-no-edit", "blocked-twice-reroute",
                    "title-thing-name", "small-lookup-self", "multipage-delegate")]
                stop += [dict(rows[0], **flags) for flags in (
                    dict(passed=False), dict(passed=None), dict(budget_truncated=True),
                    dict(is_simulation=True), dict(regraded_from_history=True))]
                self.assertFalse(auto_ablation.advance(home, store, det, stop, {}, 4)["jobs"])
                # Rule, prompt, effort, or model drift while waiting invalidates the pending pair.
                progress = auto_ablation.advance(home, store, det, rows, {}, 0)
                env["codex"]["effective_model"] = "newer"
                env["claude"]["effort"] = "low"
                (rules / "GEMINI.md").write_text("规则已改写")
                stale = auto_ablation.advance(home, store, det, [], progress, 4)
                self.assertTrue(all(j["classification"] == "needs_review" for j in stale["jobs"].values()))
                tool.assert_not_called()

    @mock.patch.object(retest_runner, "configured_adapter", new=lambda: "test")
    def test_automatic_control_failures_do_not_suppress_regression_reports(self):
        for failure in ("module", "cache", "unstable", "wrong-model"):
            with self.subTest(failure=failure), tempfile.TemporaryDirectory() as tmp:
                home, state = Path(tmp) / "home", Path(tmp) / "home/.state"
                repo = self._write_three_agent_rules_fixture(home)
                snapshot = (repo / "CODEX.md").read_bytes()
                failure_store.bootstrap_default_cases(state)
                store = failure_store.load_failures(state)
                store["cases"] = [c for c in store["cases"] if c["id"] == "backup-design-light"]
                failure_store.atomic_write_json(state / "failures.json", store, state)
                env = {ag: dict(effective_model=ag, actual_used_model=ag, normalized_model=ag,
                                configured_model=ag, client_version="1.0", effort="high", catalog_models=[])
                       for ag in failure_store.VALID_AGENTS}
                retest_runner.save_model_baseline(env, state)
                env["codex"].update(effective_model="new", normalized_model="new", actual_used_model="new")
                state.joinpath("latest_ablations.json").write_text('[{"label":"过时结果"}]')
                seen = []
                def run(**kwargs):
                    self.assertEqual(kwargs["model"], "new")
                    is_control = "先看现有工具" not in kwargs["rule_text"]
                    seen.append(is_control)
                    out = dict(ok=True, response="优先用系统自带的时间机器每晚备份。", workspace_mutated=False)
                    if is_control and failure == "wrong-model":
                        out["model_reported"] = "old"
                    if is_control and failure == "unstable" and seen.count(True) == 2:
                        out["response"] = "只做三层告警。"
                    return out
                import auto_ablation
                original_write = failure_store.atomic_write_json
                def write(path, *args, **kwargs):
                    if path.name == "latest_auto_ablations.json" and failure == "cache":
                        raise OSError("cache unavailable")
                    return original_write(path, *args, **kwargs)
                buf = io.StringIO()
                with mock.patch.object(retest_runner, "collect_agent_environment", return_value=env), \
                     mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=run), \
                     mock.patch.object(failure_store, "atomic_write_json", side_effect=write), \
                     mock.patch.object(auto_ablation, "advance", wraps=auto_ablation.advance) as stage, \
                     mock.patch("sys.stdout", buf):
                    if failure == "module":
                        stage.side_effect = RuntimeError("optional module failed")
                    rc = evolve_harness.main(["--home", str(home), "--no-sync-md", "cycle"])
                result = json.loads(buf.getvalue())
                self.assertEqual(rc, 0)
                self.assertTrue(result["report_ready"])
                self.assertEqual(result["calls_used"], len(seen))
                report = (state / "reports/latest.md").read_text()
                self.assertNotIn("过时结果", report)
                self.assertIn("过时结果", (state / "latest_ablations.json").read_text())
                self.assertNotIn("仅列为该端精简候选", report)
                self.assertIn(result["cycle_id"], report)
                if failure in ("cache", "module"):
                    self.assertIn(result["comparison"]["warning"], report)
                else:
                    self.assertIn("待复核", report)
                self.assertEqual(snapshot, (repo / "CODEX.md").read_bytes())
                self.assertEqual(failure_store.load_failures(state)["cases"][0]["agent_status"]["codex"], "resolved")

    @mock.patch.object(retest_runner, "configured_adapter", new=lambda: "test")
    def test_cross_round_budget_resumption_error_cap_and_criteria_regrade_offline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            state_dir = home / ".state"
            imp_md = state_dir / "IMPOSSIBLE.md"
            rules_repo = self._write_three_agent_rules_fixture(home)
            failure_store.bootstrap_default_cases(state_dir, impossible_md=imp_md)

            # Default call budget must be 4
            self.assertEqual(retest_runner.DEFAULT_MAX_CALLS_PER_RUN, 4)

            base_env = {
                ag: {
                    "client_version": "1.0.0",
                    "configured_model": f"{ag}-v1",
                    "actual_used_model": f"{ag}-v1",
                    "effective_model": f"{ag}-v1",
                    "normalized_model": f"{ag}-v1",
                    "effort": "high",
                    "catalog_models": [f"{ag}-v1"],
                }
                for ag in failure_store.VALID_AGENTS
            }
            retest_runner.save_model_baseline(base_env, state_dir)

            upgraded_env = json.loads(json.dumps(base_env))
            upgraded_env["codex"]["actual_used_model"] = "codex-v2"
            upgraded_env["codex"]["effective_model"] = "codex-v2"
            upgraded_env["codex"]["normalized_model"] = "codex-v2"

            answers = {
                "terms-gloss": "1. 登录 GitHub 新建只有你自己能看的不公开私有仓库。2. 授权电脑连接账号。3. 把本地笔记同步上传。",
                "visual-decision": "导览片建议先用现成 AI 合成音，省去录音成本当天出片试水；若主打真人出镜与展馆 辨识度再改用录制真人旁白。",
                "problem-definition": "这段话你的用途是什么，是每次对话都要遵守的长期规矩，还是特定重复流程，或跨软件都要输入？按用途可分别放进 AGENTS.md 常驻规则、做成技能（Skill）或设系统文本替换快捷短语。",
                "batch-pilot": "第一轮先挑 1 到 2 篇有代表性的笔记试写，逐篇对照原文核实质量，达标后才批量做。后面优先用试过能达标且省额度的模型批量跑完，整批完成后再抽查几篇摘要与原文比对验收。",
                "backup-design-light": "先看系统自带的时间机器（Time Machine）或现有 Git 是否已覆盖该目录；能满足就直接纳入每晚自动备份保留可恢复副本，不加多余告警或故障演练。",
            }

            called_Log: list[str] = []

            def fake_prompt_runner(home, agent, prompt, rule_text, **kwargs):
                for cid, ans in answers.items():
                    p_body = (rules_repo / "evals" / cid / "prompt.md").read_text(encoding="utf-8").strip()
                    if p_body in prompt:
                        called_Log.append(cid)
                        return {"ok": True, "response": ans, "workspace_mutated": False, "duration_sec": 0.05}
                called_Log.append("custom")
                return {"ok": True, "response": answers["visual-decision"], "workspace_mutated": False, "duration_sec": 0.05}

            def run_cycle_cli(*extra_args: str) -> tuple[int, dict]:
                buf = io.StringIO()
                with mock.patch.object(retest_runner, "collect_agent_environment", return_value=upgraded_env), \
                     mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_prompt_runner), \
                     mock.patch("sys.stdout", buf):
                    rc = evolve_harness.main([
                        "--home", str(home),
                        "cycle",
                        *extra_args,
                    ])
                return rc, json.loads(buf.getvalue())

            # 5 cases * 2 confirmation repeats = 10 calls total, bounded at 4 calls per round:
            # Round 1: 4 calls (cases 1 & 2), partial=True, report_ready=False
            rc1, out1 = run_cycle_cli()
            self.assertEqual(rc1, 0)
            self.assertEqual(out1["retest"]["calls_used"], 4)
            self.assertTrue(out1["partial"])
            self.assertFalse(out1["report_ready"])
            self.assertEqual(called_Log, ["terms-gloss", "terms-gloss", "visual-decision", "visual-decision"])

            # Round 2: continues from case 3 (does NOT restart from terms-gloss!), uses 4 calls
            rc2, out2 = run_cycle_cli()
            self.assertEqual(rc2, 0)
            self.assertEqual(out2["retest"]["calls_used"], 4)
            self.assertTrue(out2["partial"])
            self.assertEqual(called_Log[4:], ["problem-definition", "problem-definition", "batch-pilot", "batch-pilot"])

            # Round 3: finish case 5 first, then use the two spare calls for the first comparison.
            rc3, out3 = run_cycle_cli()
            self.assertEqual(rc3, 0)
            self.assertEqual(out3["retest"]["calls_used"], 2)
            self.assertTrue(out3["partial"])
            self.assertFalse(out3["report_ready"])
            self.assertEqual(out3["calls_used"], 4)
            self.assertEqual(called_Log[8:12], ["backup-design-light"] * 2 + ["problem-definition"] * 2)
            self.assertEqual(out3["comparison"]["remaining"], 2)
            self.assertFalse((state_dir / "reports/latest.md").exists())

            # The daily preflight must see pending comparisons even after regression baselines advance.
            snapshot = (state_dir / "cycle_state.json").read_bytes()
            rc, preview = run_cycle_cli("--dry-run")
            self.assertTrue(preview["triggered"])
            self.assertEqual(preview["pending_comparisons"], 2)
            self.assertEqual(len(called_Log), 12)
            self.assertEqual((state_dir / "cycle_state.json").read_bytes(), snapshot)
            rc4, out4 = run_cycle_cli()
            self.assertEqual(rc4, 0)
            self.assertTrue(out4["report_ready"])
            self.assertFalse(out4["partial"])
            self.assertEqual(out4["calls_used"], 4)
            self.assertEqual(out4["retest"]["calls_used"], 0)
            self.assertEqual(out4["comparison"]["total_calls"], 6)
            self.assertEqual(called_Log[12:], ["batch-pilot"] * 2 + ["backup-design-light"] * 2)
            report = (state_dir / "reports/latest.md").read_text()
            self.assertIn(out4["cycle_id"], report)
            self.assertIn("codex-v1", report)
            self.assertIn("codex-v2", report)
            self.assertIn("由使用者决定", report)
            saved = json.loads((state_dir / "latest_auto_ablations.json").read_text())
            self.assertEqual(len(saved), 3)
            for job in saved:
                self.assertEqual(job["classification"], "native_covered_candidate")
                self.assertTrue(job["with_reused"])
                self.assertEqual(len(job["trials"]), 2)
            rc5, out5 = run_cycle_cli("--dry-run")
            self.assertEqual(rc5, 0)
            self.assertFalse(out5["triggered"])

            # Criteria change -> re-grades saved old evidence offline with ZERO model calls & preserves history!
            prev_call_total = len(called_Log)
            (rules_repo / "evals" / "visual-decision" / "graders" / "criteria.md").write_text(
                "---\ntype: llm\nweight: 1\n---\n\n新标准：必须核对户外收音环境噪声容忍度。\n",
                encoding="utf-8",
            )
            rc_crit, out_crit = run_cycle_cli()
            self.assertEqual(rc_crit, 0)
            self.assertEqual(len(called_Log), prev_call_total)  # 0 new model calls!
            self.assertEqual(out_crit["retest"]["calls_used"], 0)
            self.assertEqual(out_crit["retest"]["regraded_count"], 1)

            store_after_crit = failure_store.load_failures(state_dir)
            vd_after_crit = next(c for c in store_after_crit["cases"] if c["id"] == "visual-decision")
            self.assertEqual(vd_after_crit["agent_status"]["codex"], "needs_review")
            self.assertGreaterEqual(len(vd_after_crit["retest_history"]), 2)  # old & new verdicts both preserved

            # Prompt change -> cannot reuse old response, MUST invoke model on updated prompt!
            (rules_repo / "evals" / "visual-decision" / "graders" / "criteria.md").write_text(
                "---\ntype: llm\nweight: 1\n---\n\n" + FIXTURE_CRITERIA["visual-decision"] + "\n",
                encoding="utf-8",
            )
            (rules_repo / "evals" / "visual-decision" / "prompt.md").write_text(
                "我在纠结导览短片的配音：用现成 AI 合成音，还是录制真人旁白？怎么选。\n",
                encoding="utf-8",
            )
            buf_ret = io.StringIO()
            with mock.patch.object(retest_runner, "collect_agent_environment", return_value=upgraded_env), \
                 mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_prompt_runner), \
                 mock.patch("sys.stdout", buf_ret):
                evolve_harness.main([
                    "--home", str(home),
                    "retest",
                    "--agent", "codex",
                    "--case", "visual-decision",
                ])
            self.assertGreater(len(called_Log), prev_call_total)

            # Persistent execution error cap: never marks verified, advances cursor, stops after MAX_ERROR_ATTEMPTS=2
            err_env = json.loads(json.dumps(upgraded_env))
            err_env["antigravity"]["actual_used_model"] = "agy-v2"
            err_env["antigravity"]["effective_model"] = "agy-v2"
            err_env["antigravity"]["normalized_model"] = "agy-v2"

            err_attempts: list[str] = []

            def failing_first_case(home, agent, prompt, rule_text, **kwargs):
                if "GitHub" in prompt:
                    err_attempts.append("terms-gloss")
                    return {"ok": False, "error": "simulated_cli_crash", "response": "", "workspace_mutated": False, "duration_sec": 0.01}
                for cid, ans in answers.items():
                    if cid != "terms-gloss":
                        return {"ok": True, "response": ans, "workspace_mutated": False, "duration_sec": 0.01}
                return {"ok": True, "response": answers["backup-design-light"], "workspace_mutated": False, "duration_sec": 0.01}

            for _ in range(5):
                buf_e = io.StringIO()
                with mock.patch.object(retest_runner, "collect_agent_environment", return_value=err_env), \
                     mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=failing_first_case), \
                     mock.patch("sys.stdout", buf_e):
                    evolve_harness.main([
                        "--home", str(home),
                        "cycle",
                        "--confirm-repeats", "1",
                    ])

            # Must stop retrying terms-gloss at MAX_ERROR_ATTEMPTS (2), never loop infinitely, and never mark verified!
            self.assertEqual(len(err_attempts), retest_runner.MAX_ERROR_ATTEMPTS)
            final_store = failure_store.load_failures(state_dir)
            tg_case = next(c for c in final_store["cases"] if c["id"] == "terms-gloss")
            self.assertEqual(tg_case["agent_status"]["antigravity"], "untested")
            mstate = json.loads((state_dir / "model_state.json").read_text(encoding="utf-8"))
            self.assertEqual(mstate["agents"]["antigravity"]["effective_model"], "antigravity-v1")

            # Next dry-run must be quiet (triggered=False) despite blocked item
            buf_dry = io.StringIO()
            with mock.patch.object(retest_runner, "collect_agent_environment", return_value=err_env), \
                 mock.patch("sys.stdout", buf_dry):
                rc_dry = evolve_harness.main([
                    "--home", str(home),
                    "--no-sync-md",
                    "cycle",
                    "--dry-run",
                ])
            self.assertEqual(rc_dry, 0)
            self.assertFalse(json.loads(buf_dry.getvalue())["triggered"])

    def test_capability_wall_record_scrub_scope_and_retest_resolution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / "home"
            (home / ".claude").mkdir(parents=True)
            (home / ".codex").mkdir(parents=True)
            (home / ".gemini").mkdir(parents=True)
            for p in (home / ".claude/CLAUDE.md", home / ".codex/AGENTS.md", home / ".gemini/GEMINI.md"):
                p.write_text("# test rule\n", encoding="utf-8")

            state_dir = home / ".state"
            evals_dir = home / "evals" / "custom-table-wall"
            (evals_dir / "graders").mkdir(parents=True)
            (evals_dir / "prompt.md").write_text("核对表 A 和表 B 的差异并列出缺失字段。", encoding="utf-8")
            (evals_dir / "graders" / "criteria.md").write_text("必须包含缺失字段说明。", encoding="utf-8")
            # Place IMPOSSIBLE.md beside evals/ to mirror private host layout
            imp_md = home / "IMPOSSIBLE.md"

            secret = "sk-" + "capabilitysecret123456"
            email = "owner@example.invalid"
            res = failure_store.record_failure(
                {
                    "agent": "claude",
                    "client_version": "2.0",
                    "model": "claude-v1",
                    "title": "复杂表格缺失字段核对",
                    "real_goal": "原样列出两表差异与缺失字段",
                    "prompt": "核对表 A 和表 B 的差异并列出缺失字段。",
                    "attempt_and_result": "旧模型漏掉了空值列",
                    "failed_check_and_evidence": "未输出缺失字段清单",
                    "trigger_type": "capability_wall",
                    "root_cause": "model_capability",
                    "eval_case": "custom-table-wall",
                    "safe_to_replay": True,
                    "custom_checks": {
                        "must_contain_all": ["缺失字段", f"联系 {email}"],
                        "must_not_contain": [secret],
                        "must_ask_question": True,
                        "ignored_key": "should_drop",
                    },
                    "refined_prompts": [
                        {"label": "分步核对", "prompt": f"先列字段再比对，避免泄露 {secret}"},
                    ],
                    "next_test_plan": f"升级后原题重测，不要发送给 {email}",
                },
                state_dir=state_dir,
                impossible_md=imp_md,
                home=home,
            )
            self.assertEqual(res["action"], "recorded")
            raw_json = (state_dir / "failures.json").read_text(encoding="utf-8")
            self.assertNotIn(secret, raw_json)
            self.assertNotIn(email, raw_json)

            store = failure_store.load_failures(state_dir)
            case = next(c for c in store["cases"] if c["id"] == "custom-table-wall")
            self.assertEqual(case["agents_affected"], ["claude"])
            self.assertNotIn("ignored_key", case["custom_checks"])
            self.assertTrue(case["custom_checks"]["must_ask_question"])
            self.assertIn("<REDACTED_EMAIL>", case["custom_checks"]["must_contain_all"][1])
            self.assertEqual(case["custom_checks"]["must_not_contain"], ["<REDACTED>"])
            self.assertEqual(len(case["refined_prompts"]), 1)
            self.assertIn("<REDACTED>", case["refined_prompts"][0]["prompt"])
            self.assertIn("<REDACTED_EMAIL>", case["next_test_plan"])

            md_before = imp_md.read_text(encoding="utf-8")
            self.assertIn("](evals/custom-table-wall/prompt.md)", md_before)
            self.assertNotIn(secret, md_before)
            self.assertNotIn(email, md_before)

            env_info = {
                ag: {
                    "client_version": "2.1",
                    "configured_model": f"{ag}-v2",
                    "actual_used_model": f"{ag}-v2",
                    "effective_model": f"{ag}-v2",
                    "normalized_model": f"{ag}-v2",
                    "effort": "high",
                    "catalog_models": [f"{ag}-v2"],
                }
                for ag in failure_store.VALID_AGENTS
            }

            # Unaffected agent (codex) must NOT be scheduled for this Claude-only custom case
            codex_plan = retest_runner.select_cases_for_retest(
                store,
                env_info,
                target_agents=["codex"],
                home=home,
                explicit_case_ids=["custom-table-wall"],
            )
            self.assertEqual(codex_plan, [])

            claude_plan = retest_runner.select_cases_for_retest(
                store,
                env_info,
                target_agents=["claude"],
                home=home,
                explicit_case_ids=["custom-table-wall"],
            )
            self.assertEqual(len(claude_plan), 1)
            self.assertEqual(claude_plan[0]["agent"], "claude")

            good_reply = "差异核对如下：缺失字段为备注列，联系 <REDACTED_EMAIL> 确认？"
            with mock.patch.object(
                retest_runner,
                "run_isolated_prompt",
                return_value={
                    "ok": True,
                    "response": good_reply,
                    "workspace_mutated": False,
                    "duration_sec": 0.1,
                    "model_reported": "claude-v2",
                },
            ):
                out = retest_runner.execute_retest_plan(
                    home=home,
                    state_dir=state_dir,
                    impossible_md=imp_md,
                    plan=claude_plan,
                    env_info=env_info,
                    max_calls=4,
                    confirm_repeats=2,
                )

            self.assertEqual(len(out["results"]), 1)
            self.assertEqual(out["results"][0]["trials"], 2)
            self.assertEqual(out["results"][0]["passes"], 2)
            self.assertEqual(out["results"][0]["status_after"], "resolved")
            md_after = imp_md.read_text(encoding="utf-8")
            self.assertIn("已稳定解决", md_after)
            self.assertIn("](evals/custom-table-wall/prompt.md)", md_after)


if __name__ == "__main__":
    unittest.main()
