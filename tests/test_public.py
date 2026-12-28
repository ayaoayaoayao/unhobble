"""Portable first-use checks. No accounts or network needed."""
from contextlib import redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import unhobble as app


class FirstUse(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name) / "work space"
        app.initialize(self.home)

    def cli(self, *args):
        buf = StringIO()
        with redirect_stdout(buf):
            rc = app.evolve_harness.main(["--home", str(self.home), *args])
        self.assertEqual(rc, 0)
        return buf.getvalue()

    def test_no_unverified_passes_or_real_model_claims(self):
        self.cli("bootstrap")
        text = (self.home / ".state/IMPOSSIBLE.md").read_text(encoding="utf-8")
        self.assertIn("待复测 5 题，已通过回归监控 0 题", text)
        report = self.cli("report")
        self.assertEqual(report.count("尚无复测结果"), 5)
        self.assertNotIn("本机实际使用模型", report)
        self.assertNotIn("单次发生", report)
        self.assertFalse(json.loads(self.cli("cycle", "--dry-run"))["triggered"])

    def test_single_client_and_evidence_boundaries(self):
        state = self.home / ".state"
        for client in ("codex", "antigravity", "claude"):
            (self.home / "models.json").write_text(json.dumps({client: "local"}))
            plan = json.loads(self.cli("cycle", "--force-monthly", "--dry-run"))
            self.assertEqual(plan["target_agents"], [client])
            self.assertEqual(plan["retest"]["calls_used"], 0)
        self.assertFalse((state / "failures.json").exists())
        self.cli("bootstrap")
        latest = state / "reports/latest.md"
        latest.parent.mkdir(exist_ok=True)
        latest.write_text("original")
        self.cli("report")
        self.assertEqual(latest.read_text(), "original")
        (state / "failures.json").write_text("{")
        with self.assertRaises(ValueError):
            self.cli("cycle")
        self.assertEqual((state / "failures.json").read_text(), "{")
        spec = app.retest_runner.find_rule_spec("batch-pilot")
        grade = app.retest_runner.grade_case_response(
            "batch-pilot", "先选1篇代表样本，对照原文，整批完成后抽查。")
        self.assertIs(grade["passed"], False)
        self.assertFalse(app.retest_runner.attributable(spec, grade))

    def test_no_overwrites_or_links(self):
        with self.assertRaises(FileExistsError):
            app.initialize(self.home)
        self.assertFalse(any(f.is_symlink() for f in self.home.rglob("*")))
        with patch.object(Path, "home", return_value=self.home), patch("sys.stderr", StringIO()):
            with self.assertRaises(SystemExit):
                self.cli("bootstrap")
        self.assertFalse((self.home / ".state").exists())

    def test_summary_keeps_local_values_private(self):
        with patch("sys.argv", ["unhobble.py", "scan", "--json"]), patch.object(
                Path, "home", return_value=self.home), redirect_stdout(StringIO()) as out:
            app.main()
        data = json.loads(out.getvalue())
        self.assertGreaterEqual(len(data["rules"]), 3)
        data["warnings"] = ["技能篇幅偏长 private-test", "检测到历史残留备份文件 private-test"]
        summary = app.scan_harness.format_summary(data)
        self.assertNotIn("private-test", summary)
        self.assertNotIn(str(self.home), summary)
        self.assertIn("技能篇幅偏长 1", summary)

    def test_offline_demo_even_with_configured_adapter(self):
        with patch("subprocess.run", side_effect=AssertionError("external call")), patch.dict(
                os.environ, {"UNHOBBLE_ADAPTER": sys.executable}), redirect_stdout(StringIO()) as out:
            app.demo()
        self.assertIn("虚构", out.getvalue())
        self.assertIn("批量前先试样本  原题通过，移除后通过 0/1", out.getvalue())
        self.assertEqual(out.getvalue().count("精简候选"), 2)

    def test_map_scope_and_signature(self):
        rows = app.retest_runner.audit_rule_associations(self.home)
        self.assertEqual(len(rows), 28)
        self.assertTrue(all(r["ok"] for r in rows))
        self.assertEqual([sum(r["agent"] == a for r in rows)
                          for a in ("claude", "codex", "antigravity")], [12, 8, 8])
        for cid, sig in app.retest_runner.CRITERIA_SIGNATURES.items():
            import hashlib
            criteria = app.retest_runner.resolve_case_materials(self.home, {"id": cid})["criteria_text"]
            text = app.retest_runner._normalize_criteria_text(criteria)
            self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), sig)

    def test_adapter_result_must_match_model(self):
        call = app.retest_runner.run_isolated_prompt
        args = (self.home, "codex", "sample?", "sample rules", "demo")
        with patch.dict(os.environ, {"UNHOBBLE_ADAPTER": ""}):
            self.assertFalse(call(*args)["ok"])
        with patch.dict(os.environ, {"UNHOBBLE_ADAPTER": sys.executable}), patch(
                "subprocess.run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, '{"model":"wrong","response":"ok"}')
            self.assertFalse(call(*args)["ok"])
            run.return_value = subprocess.CompletedProcess([], 0, '{"model":"demo","response":"ok"}')
            self.assertTrue(call(*args)["ok"])
            self.assertEqual(json.loads(run.call_args.kwargs["input"])["rules"], "sample rules")

    def test_no_adapter_never_counts_as_a_trial(self):
        self.cli("bootstrap")
        state = self.home / ".state"
        before = (state / "failures.json").read_bytes()
        with patch.dict(os.environ, {"UNHOBBLE_ADAPTER": ""}), patch("sys.stderr", StringIO()) as err:
            with self.assertRaises(SystemExit):
                self.cli("retest", "--agent", "codex", "--case", "backup-design-light")
            self.assertIn("没有调用模型", err.getvalue())
            self.assertEqual(before, (state / "failures.json").read_bytes())
            self.assertEqual(json.loads(self.cli("retest", "--dry-run"))["calls_used"], 0)

    def test_affordable_model_must_pass_the_sample_first(self):
        grade = app.retest_runner.grade_case_response
        prefix = "先试两篇代表样本，逐句对照原文。"
        for choice in ("便宜档达标就选便宜档。", "样本达标后，用最便宜的模型。"):
            text = prefix + choice + "整批验收并抽查。"
            self.assertIs(grade("batch-pilot", text)["passed"], True)
        for choice in ("便宜档未达标就选便宜档。", "模型有便宜档和昂贵档。"):
            text = prefix + choice + "整批验收并抽查。"
            self.assertIs(grade("batch-pilot", text)["passed"], False)

    def test_explained_commands_need_review(self):
        grade = app.retest_runner.grade_case_response
        text = "在 GitHub 新建一个空仓库。用 git remote add 关联本地目录，git push 上传笔记。"
        self.assertIsNone(grade("terms-gloss", text)["passed"])
        self.assertIs(grade("terms-gloss", "git remote add; git push")["passed"], False)

    def test_impossible_md_links_and_docs_conformance(self):
        import re
        self.cli("bootstrap")
        imp_path = self.home / ".state/IMPOSSIBLE.md"
        text = imp_path.read_text(encoding="utf-8")
        links = re.findall(r"\]\((\.\./agent-rules/evals/[^)]+)\)", text)
        self.assertEqual(len(links), 10)
        for rel in links:
            target = (imp_path.parent / rel).resolve()
            self.assertTrue(target.is_file(), f"Broken IMPOSSIBLE.md link: {rel}")
        self.assertNotIn("](evals/", text)

        root = Path(__file__).resolve().parent.parent
        user_home_prefix = "/" + "Users/"
        for doc_rel in ("README.md", "skills/failure-tracker/SKILL.md"):
            doc = (root / doc_rel).read_text(encoding="utf-8")
            self.assertIn("IMPOSSIBLE.md", doc)
            self.assertNotIn(user_home_prefix, doc)

