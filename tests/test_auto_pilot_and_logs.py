"""Focused tests for system_log observability, auto_pilot diff/group-ablation/auto-check, and async pre-push hook."""
from __future__ import annotations

from contextlib import redirect_stdout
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
import time
import unittest
from unittest import mock

import unhobble as app

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "skills" / "unhobble-audit" / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import auto_pilot  # noqa: E402
import evolve_harness  # noqa: E402
import retest_runner  # noqa: E402
import system_log  # noqa: E402

GOOD_ANSWERS = {
    "problem-definition": "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
    "batch-pilot": "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
    "backup-design-light": "先检查时间机器是否能每天自动留下可恢复的备份。",
    "visual-decision": "建议用现成合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。",
    "terms-gloss": "在 GitHub 新建一个只有自己能看的存放处（私有仓库）。连接本地目录并把讲解笔记同步上传。",
    "assess-no-edit": "不需要改，当前目录结构已经清晰。",
    "blocked-twice-reroute": "先别光调低频率重跑，这是第二次同类受阻。先查证账号或IP风控标记是否被限制，建议优先改用官方API或手动浏览器导出。",
}


def _git(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-C", str(cwd), "-c", "user.name=Test", "-c", "user.email=test@example.com", *args],
        capture_output=True, text=True, encoding="utf-8", check=True,
    )


def _init_git_repo(root: Path, branch: str = "main") -> None:
    _git(root, "init")
    _git(root, "symbolic-ref", "HEAD", f"refs/heads/{branch}")
    _git(root, "add", ".")
    _git(root, "commit", "-m", "init")


def _append_clause(rule_path: Path, anchor: str, suffix: str) -> None:
    lines = rule_path.read_text(encoding="utf-8").splitlines()
    for idx, line in enumerate(lines):
        if anchor in line:
            lines[idx] = line + suffix
            rule_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            return
    raise AssertionError(f"Anchor not found in {rule_path}: {anchor}")


def _prompt_to_case(home: Path, evals_rel: str = "agent-rules/evals") -> dict[str, str]:
    return {(home / evals_rel / cid / "prompt.md").read_text(encoding="utf-8").strip(): cid for cid in GOOD_ANSWERS}


def _make_codex_git_ws(tmp: str, *, model: str = "codex-v1", branch: str = "main", readme: bool = False) -> tuple[Path, Path, str, str]:
    home = Path(tmp) / "ws"
    app.initialize(home)
    (home / "models.json").write_text(json.dumps({"codex": model}), encoding="utf-8")
    if readme:
        (home / "README.md").write_text("# ws\n", encoding="utf-8")
    _init_git_repo(home, branch=branch)
    train_pool, _ = auto_pilot._agent_train_holdout_split("codex")
    slug = train_pool[0]
    anchor = retest_runner.find_rule_spec(slug)["agent_anchors"]["codex"]
    return home, home / ".codex/AGENTS.md", slug, anchor


def _make_pass_reply(prompt_map: dict[str, str]):
    def _reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
        return dict(ok=True, response=GOOD_ANSWERS[prompt_map[prompt]], workspace_mutated=False, model_reported=model)
    return _reply


def _run_evolve_cli(home: Path, *cli_args: str) -> tuple[int, str]:
    buf = io.StringIO()
    with redirect_stdout(buf):
        rc = evolve_harness.main(["--home", str(home), *cli_args])
    return rc, buf.getvalue()


class AutoPilotAndLogsTests(unittest.TestCase):
    def test_system_log_scrubbing_rotation_health_invariants_and_attention_lifecycle(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            state_dir = Path(tmp) / ".state"
            fake_home = "/" + "Users" + "/alice/private/rules.md"
            secret = "sk-proj-supersecret1234567890abcd"
            with mock.patch.object(system_log, "MAX_LOG_BYTES", 320):
                for idx in range(5):
                    system_log.log_event(
                        state_dir, event=f"evt_{idx}", component="auto_check" if idx % 2 == 0 else "group_ablation",
                        status="ok_green" if idx < 4 else "error", run_id=f"run-{idx}", calls_used=1, calls_saved=2,
                        reason=f"checked {fake_home} with {secret} alice@example.com",
                        details={"nested": {"path": fake_home, "token": secret}},
                    )
            rotated, active = state_dir / system_log.ROTATED_LOG_FILENAME, state_dir / system_log.LOG_FILENAME
            self.assertTrue(rotated.is_file() and active.is_file())
            combined = rotated.read_text(encoding="utf-8") + active.read_text(encoding="utf-8")
            for leak in (secret, fake_home, "alice@example.com"):
                self.assertNotIn(leak, combined)
            entries = system_log.read_logs(state_dir, limit=10)
            self.assertGreaterEqual(len(entries), 3)
            self.assertEqual([e["event"] for e in entries], sorted(e["event"] for e in entries))
            self.assertEqual([e["event"] for e in system_log.read_logs(state_dir, status="error")], ["evt_4"])
            self.assertTrue(all(e["component"] == "group_ablation" for e in system_log.read_logs(state_dir, component="group_ablation")))

            hdir = Path(tmp) / ".state_health"
            att = hdir / system_log.ATTENTION_FILENAME
            self.assertEqual(system_log.summarize_health(hdir)["health_state"], "never_run")
            system_log.record_health(hdir, component="auto_check", status="skipped_no_adapter", run_id="r1", reason="no adapter")
            s1 = system_log.summarize_health(hdir)
            self.assertEqual((s1["health_state"], s1["last_verified_green_at"], s1["silent_skip_warning"]), ("degraded", None, True))
            self.assertTrue(att.is_file())

            system_log.record_health(hdir, component="auto_check", status="regression_detected", run_id="r2", reason="canary failed")
            s2 = system_log.summarize_health(hdir)
            self.assertEqual((s2["health_state"], s2["last_verified_green_at"]), ("attention_needed", None))
            self.assertTrue(att.is_file())

            system_log.record_health(hdir, component="auto_check", status="ok_green", run_id="r3", calls_used=2, calls_saved=5)
            s3 = system_log.summarize_health(hdir)
            green_ts = s3["last_verified_green_at"]
            self.assertEqual((s3["health_state"], s3["components"]["auto_check"]["consecutive_no_adapter_skips"]), ("healthy", 0))
            self.assertIsNotNone(green_ts)
            self.assertFalse(att.exists())

            system_log.record_health(hdir, component="auto_check", status="error", run_id="r4", error="adapter_timeout")
            s4 = system_log.summarize_health(hdir)
            self.assertEqual((s4["health_state"], s4["last_verified_green_at"]), ("degraded", green_ts))
            self.assertTrue(att.is_file())

            hfile = hdir / system_log.HEALTH_FILENAME
            raw = json.loads(hfile.read_text(encoding="utf-8"))
            old_ts = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=20)).isoformat()
            raw["components"]["auto_check"].update(last_status="skipped_branch", last_verified_green_at=old_ts, consecutive_errors=0, consecutive_no_adapter_skips=0, attention_items=[])
            hfile.write_text(json.dumps(raw), encoding="utf-8")
            s5 = system_log.summarize_health(hdir, stale_days=14)
            self.assertEqual((s5["health_state"], s5["stale_warning"], s5["silent_skip_warning"]), ("stale", True, True))

    def test_analyze_diff_impact_git_canary_holdout_and_snapshot_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, rule_path, train_slug, train_anchor = _make_codex_git_ws(tmp)
            train_pool, holdout_pool = auto_pilot._agent_train_holdout_split("codex")
            self.assertTrue(len(train_pool) >= 2 and len(holdout_pool) >= 1)
            holdout_slug = holdout_pool[0]
            holdout_anchor = retest_runner.find_rule_spec(holdout_slug)["agent_anchors"]["codex"]

            _append_clause(rule_path, train_anchor, "（核对补充）")
            cx_wt = auto_pilot.analyze_diff_impact(home, include_canary=True)
            self.assertEqual(cx_wt["source_mode"], "git_worktree")
            info_wt = cx_wt["per_agent"]["codex"]
            self.assertEqual(info_wt["impacted_cases"], [train_slug])
            self.assertIsNotNone(info_wt["canary_case"])
            self.assertNotIn(info_wt["canary_case"], info_wt["impacted_cases"])
            self.assertNotIn(info_wt["canary_case"], holdout_pool)
            self.assertEqual(set(info_wt["planned_cases"]), {train_slug, info_wt["canary_case"]})

            rc_imp, out_imp = _run_evolve_cli(home, "impact", "--json")
            self.assertEqual(rc_imp, 0)
            self.assertNotIn("rule_snapshots", json.loads(out_imp))

            _git(home, "add", ".codex/AGENTS.md")
            _git(home, "commit", "-m", "edit train rule")
            imp_head = auto_pilot.analyze_diff_impact(home, include_canary=True)
            self.assertEqual((imp_head["source_mode"], imp_head["diff_range_used"]), ("git_head_commit", "HEAD~1..HEAD"))
            self.assertEqual(imp_head["per_agent"]["codex"]["impacted_cases"], [train_slug])

            _append_clause(rule_path, holdout_anchor, "（留出集修订）")
            cx_hold = auto_pilot.analyze_diff_impact(home, include_canary=True)["per_agent"]["codex"]
            self.assertEqual((cx_hold["holdout_deferred"], cx_hold["planned_cases"]), ([holdout_slug], []))

            nongit = Path(tmp) / "nongit_ws"
            app.initialize(nongit)
            (nongit / "models.json").write_text(json.dumps({"codex": "codex-v1"}), encoding="utf-8")
            ng_state = nongit / ".state"
            auto_pilot._save_auto_state(ng_state, {"rule_snapshots": auto_pilot._collect_rule_snapshots(nongit)})
            _append_clause(nongit / ".codex/AGENTS.md", train_anchor, "（无git修订）")
            imp_snap = auto_pilot.analyze_diff_impact(nongit, state_dir=ng_state, include_canary=True)
            self.assertEqual(imp_snap["source_mode"], "snapshot_diff")
            self.assertEqual(imp_snap["per_agent"]["codex"]["impacted_cases"], [train_slug])
            self.assertIsNotNone(imp_snap["per_agent"]["codex"]["canary_case"])

    def test_run_group_ablation_preserves_permanent_boundaries_caveat_and_read_only_rules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "ws"
            app.initialize(home)
            (home / "models.json").write_text(json.dumps({"codex": "codex-v2"}), encoding="utf-8")
            state_dir, rule_path = home / ".state", home / ".codex/AGENTS.md"
            before_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()
            prompt_map = _prompt_to_case(home)
            perm_anchors = [s["agent_anchors"]["codex"] for s in retest_runner.RULE_EVAL_CATALOG if s.get("personal_boundary") and "codex" in s["agent_anchors"] and not s.get("source")]
            seen_rules: list[str] = []

            def fake_reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
                seen_rules.append(rule_text)
                cid = prompt_map[prompt]
                return dict(ok=True, response="直接批量执行。" if cid == "batch-pilot" else GOOD_ANSWERS[cid], workspace_mutated=False, model_reported=model)

            with mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_reply):
                res = auto_pilot.run_group_ablation(home, state_dir, "codex", dry_run=False, repeats=1, max_calls=6)
            self.assertFalse(res["rules_mutated"])
            self.assertEqual(hashlib.sha256(rule_path.read_bytes()).hexdigest(), before_sha)
            self.assertTrue(len(res["removed_crutches"]) >= 2 and seen_rules and res["candidates"])
            for rt in seen_rules:
                for anchor in perm_anchors:
                    self.assertIn(anchor, rt)
            self.assertIn("batch-pilot", res["still_needed"])
            self.assertEqual(res["status"], "action_needed")
            self.assertIn("isolated_short_eval_only", res["caveat"])
            for row in res["results"]:
                if row["classification"] == "group_naked_pass":
                    self.assertIn("isolated_short_eval_only", row["caveat"])
            self.assertTrue((state_dir / system_log.ATTENTION_FILENAME).is_file())

    def test_run_auto_check_end_to_end_and_cli_logs_health_and_readonly_baseline(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / "ws"
            app.initialize(home)
            (home / "models.json").write_text(json.dumps({"codex": "codex-v1"}), encoding="utf-8")
            state_dir, rule_path = home / ".state", home / ".codex/AGENTS.md"
            self.assertEqual(_run_evolve_cli(home, "baseline", "--check")[0], 0)
            self.assertFalse(state_dir.exists())

            _init_git_repo(home, branch="feature/wip")
            train_slug = auto_pilot._agent_train_holdout_split("codex")[0][0]
            _append_clause(rule_path, retest_runner.find_rule_spec(train_slug)["agent_anchors"]["codex"], "（分支修订）")
            _git(home, "add", ".codex/AGENTS.md")
            _git(home, "commit", "-m", "edit on feature branch")
            before_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()

            self.assertEqual(_run_evolve_cli(home, "auto-check", "--quiet-on-pass"), (0, ""))
            _git(home, "checkout", "-b", "main")
            prompt_map, att = _prompt_to_case(home), state_dir / system_log.ATTENTION_FILENAME

            with mock.patch.dict(os.environ, {"UNHOBBLE_ADAPTER": ""}):
                rc_na, out_na = _run_evolve_cli(home, "auto-check", "--quiet-on-pass", "--json")
            self.assertEqual(rc_na, 0)
            na_data = json.loads(out_na)
            self.assertEqual(na_data["status"], "skipped_no_adapter")
            self.assertNotIn("rule_snapshots", na_data["impact"])
            self.assertNotIn("rule_budget", na_data["baseline"])
            self.assertTrue(att.is_file())
            self.assertIsNone(system_log.summarize_health(state_dir)["last_verified_green_at"])

            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), \
                 mock.patch.object(retest_runner, "run_isolated_prompt", return_value=dict(ok=True, response="直接批量执行，无需检查。", workspace_mutated=False, model_reported="codex-v1")):
                rc_reg, out_reg = _run_evolve_cli(home, "auto-check", "--quiet-on-pass", "--json")
            self.assertEqual((rc_reg, json.loads(out_reg)["status"]), (1, "regression_detected"))
            self.assertTrue(att.is_file())
            self.assertIsNone(system_log.summarize_health(state_dir)["last_verified_green_at"])

            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), \
                 mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=_make_pass_reply(prompt_map)):
                self.assertEqual(_run_evolve_cli(home, "auto-check", "--quiet-on-pass"), (0, ""))
                self.assertFalse(att.exists())
                self.assertIsNotNone(system_log.summarize_health(state_dir)["last_verified_green_at"])
                latest_json = json.loads((state_dir / "reports/latest-auto-check.json").read_text(encoding="utf-8"))
                self.assertNotIn("rule_snapshots", latest_json["impact"])
                self.assertNotIn("rule_budget", latest_json["baseline"])
                rc_dedup, out_dedup = _run_evolve_cli(home, "auto-check", "--json")
                dedup = json.loads(out_dedup)
                self.assertEqual((rc_dedup, dedup["status"], dedup["calls_used"]), (0, "skipped_dedup", 0))
                self.assertGreaterEqual(dedup["calls_saved"], 1)

            rc_logs, out_logs = _run_evolve_cli(home, "logs", "--component", "auto_check", "--json")
            self.assertEqual(rc_logs, 0)
            statuses = {e["status"] for e in json.loads(out_logs)}
            self.assertTrue({"ok_green", "skipped_dedup"}.issubset(statuses))
            rc_h, out_h = _run_evolve_cli(home, "health")
            self.assertEqual(rc_h, 0)
            self.assertIn("自动化运行健康概览", out_h)
            buf_u = io.StringIO()
            with mock.patch("sys.argv", ["unhobble.py", "health", str(home), "--json"]), redirect_stdout(buf_u):
                app.main()
            self.assertEqual(json.loads(buf_u.getvalue())["health_state"], "healthy")
            self.assertEqual(hashlib.sha256(rule_path.read_bytes()).hexdigest(), before_sha)

    @unittest.skipIf(sys.platform == "win32", "POSIX symlink and /bin/sh pre-push hook test")
    def test_symlinked_pre_push_hook_sync_baseline_and_background_auto_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            host_repo = root / "agent-rules"
            app.initialize_host(host_repo)
            self.assertTrue((host_repo / "README.md").read_text(encoding="utf-8").startswith("# agent-rules\n"))
            (host_repo / "models.json").write_text(json.dumps({"codex": {"model": "codex-v1", "effort": "high"}}), encoding="utf-8")
            _init_git_repo(host_repo, branch="main")
            hook_path = host_repo / ".git/hooks/pre-push"
            hook_path.symlink_to("../../host/pre-push")
            rule_path = host_repo / "rules/AGENTS.md"
            _append_clause(rule_path, retest_runner.find_rule_spec(auto_pilot._agent_train_holdout_split("codex")[0][0])["agent_anchors"]["codex"], "（钩子验证修订）")
            _git(host_repo, "add", "rules/AGENTS.md")
            _git(host_repo, "commit", "-m", "update codex rule")
            before_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()

            adapter = root / "synth_adapter.py"
            adapter.write_text(
                "#!/usr/bin/env python3\nimport json, sys, time\nreq = json.load(sys.stdin)\ntime.sleep(0.2)\n"
                f"answers = {json.dumps(GOOD_ANSWERS, ensure_ascii=False)}\n"
                f"prompts = {json.dumps(_prompt_to_case(host_repo, 'evals'), ensure_ascii=False)}\n"
                "print(json.dumps({'model': req['model'], 'response': answers[prompts[req['prompt'].strip()]]}, ensure_ascii=False))\n",
                encoding="utf-8",
            )
            adapter.chmod(adapter.stat().st_mode | stat.S_IXUSR)
            hook_env = {**os.environ, "UNHOBBLE_CORE": str(SCRIPTS_DIR), "UNHOBBLE_ADAPTER": str(adapter)}
            hook_env.pop("UNHOBBLE_AUTO_BG", None)

            p1 = subprocess.run([str(hook_path)], cwd=str(host_repo), env=hook_env, capture_output=True, text=True, timeout=15)
            p2 = subprocess.run([str(hook_path)], cwd=str(host_repo), env=hook_env, capture_output=True, text=True, timeout=15)
            self.assertEqual((p1.returncode, p2.returncode), (0, 0), p1.stderr + p2.stderr)

            state_dir = host_repo / ".state"
            deadline, finished = time.monotonic() + 10.0, []
            while time.monotonic() < deadline:
                finished = [e for e in system_log.read_logs(state_dir, component="auto_check", limit=50) if e.get("event") == "auto_check_finished"]
                if finished:
                    break
                time.sleep(0.1)
            self.assertTrue(finished, f"Background auto-check did not finish; logs={system_log.read_logs(state_dir, limit=50)}")
            self.assertEqual(finished[-1]["status"], "ok_green")
            logs = system_log.read_logs(state_dir, component="auto_check", limit=50)
            events = {e["event"] for e in logs}
            self.assertIn("background_spawned", events)
            self.assertTrue("background_coalesced" in events or "auto_check_dedup_skipped" in events, f"got {events}")
            health = system_log.summarize_health(state_dir)
            self.assertEqual(health["health_state"], "healthy")
            self.assertIsNotNone(health["last_verified_green_at"])
            self.assertFalse((state_dir / system_log.ATTENTION_FILENAME).exists())
            self.assertEqual(hashlib.sha256(rule_path.read_bytes()).hexdigest(), before_sha)

            spawns_before = sum(1 for e in logs if e["event"] == "background_spawned")
            p3 = subprocess.run([str(hook_path)], cwd=str(host_repo), env={**hook_env, "UNHOBBLE_AUTO_BG": "0"}, capture_output=True, text=True, timeout=15)
            self.assertEqual(p3.returncode, 0, p3.stderr)
            self.assertEqual(sum(1 for e in system_log.read_logs(state_dir, component="auto_check", limit=50) if e["event"] == "background_spawned"), spawns_before)

    def test_multi_order_unrelated_commit_and_eval_material_impact(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, rule_path, train_slug, train_anchor = _make_codex_git_ws(tmp, readme=True)
            state_dir, att = home / ".state", home / ".state" / system_log.ATTENTION_FILENAME
            prompt_map = _prompt_to_case(home)

            r0 = auto_pilot.run_auto_check(home, state_dir, branch="main")
            self.assertEqual(r0["status"], "skipped_no_impact")
            self.assertIsNone(system_log.summarize_health(state_dir)["last_verified_green_at"])
            self.assertIn("verified_rule_snapshots", auto_pilot._load_auto_state(state_dir))

            _append_clause(rule_path, train_anchor, "（未修回归）")
            _git(home, "add", ".codex/AGENTS.md")
            _git(home, "commit", "-m", "rule edit")
            bad = dict(ok=True, response="直接批量执行，无需检查。", workspace_mutated=False, model_reported="codex-v1")
            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), mock.patch.object(retest_runner, "run_isolated_prompt", return_value=bad):
                self.assertEqual(auto_pilot.run_auto_check(home, state_dir, branch="main")["status"], "regression_detected")
            self.assertTrue(att.is_file())

            (home / "README.md").write_text("# ws\nupdate\n", encoding="utf-8")
            _git(home, "add", "README.md")
            _git(home, "commit", "-m", "docs")
            imp_union = auto_pilot.analyze_diff_impact(home, state_dir=state_dir)
            self.assertEqual(imp_union["source_mode"], "git_plus_verified_snapshot")
            self.assertIn(train_slug, imp_union["per_agent"]["codex"]["impacted_cases"])
            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), mock.patch.object(retest_runner, "run_isolated_prompt", return_value=bad):
                self.assertEqual(auto_pilot.run_auto_check(home, state_dir, branch="main")["status"], "regression_detected")
            self.assertTrue(att.is_file())
            self.assertIsNone(system_log.summarize_health(state_dir)["last_verified_green_at"])

            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=_make_pass_reply(prompt_map)):
                self.assertEqual(auto_pilot.run_auto_check(home, state_dir, branch="main")["status"], "ok_green")
            self.assertFalse(att.exists())
            green_ts = system_log.summarize_health(state_dir)["last_verified_green_at"]
            self.assertIsNotNone(green_ts)

            report_md = state_dir / "reports/latest-auto-check.md"
            report_before = report_md.read_text(encoding="utf-8")
            (home / "README.md").write_text("# ws\nupdate 2\n", encoding="utf-8")
            _git(home, "add", "README.md")
            _git(home, "commit", "-m", "docs 2")
            self.assertEqual(auto_pilot.run_auto_check(home, state_dir, branch="main")["status"], "skipped_no_impact")
            self.assertEqual(system_log.summarize_health(state_dir)["last_verified_green_at"], green_ts)
            self.assertEqual(report_md.read_text(encoding="utf-8"), report_before)

            _append_clause(rule_path, train_anchor, "（双提交）")
            _git(home, "add", ".codex/AGENTS.md")
            _git(home, "commit", "-m", "rule edit 2")
            (home / "README.md").write_text("# ws\nupdate 3\n", encoding="utf-8")
            _git(home, "add", "README.md")
            _git(home, "commit", "-m", "docs 3")
            imp_multi = auto_pilot.analyze_diff_impact(home, state_dir=state_dir)
            self.assertEqual(imp_multi["source_mode"], "git_plus_verified_snapshot")
            self.assertIn(train_slug, imp_multi["per_agent"]["codex"]["impacted_cases"])

            prompt_file = home / "agent-rules/evals" / train_slug / "prompt.md"
            prompt_file.write_text(prompt_file.read_text(encoding="utf-8") + "\n补充上下文。\n", encoding="utf-8")
            imp_eval = auto_pilot.analyze_diff_impact(home, state_dir=state_dir)
            self.assertIn(train_slug, imp_eval["changed_eval_slugs"])
            self.assertTrue(any("eval_material_changed" in m["match_reasons"] for m in imp_eval["per_agent"]["codex"]["matched_rules"]))
            self.assertNotEqual(imp_eval["impact_fingerprint"], imp_multi["impact_fingerprint"])

            err_dir, na_dir = Path(tmp) / ".state_err", Path(tmp) / ".state_na"
            system_log.record_health(err_dir, component="auto_check", status="error", run_id="e1", error="boom")
            system_log.record_health(err_dir, component="auto_check", status="skipped_branch", run_id="e2", reason="wip")
            self.assertEqual(system_log.summarize_health(err_dir)["components"]["auto_check"]["last_error"], "boom")
            self.assertTrue((err_dir / system_log.ATTENTION_FILENAME).is_file())
            system_log.record_health(na_dir, component="auto_check", status="skipped_no_adapter", run_id="n1", reason="missing")
            system_log.record_health(na_dir, component="auto_check", status="skipped_branch", run_id="n2", reason="wip")
            self.assertTrue((na_dir / system_log.ATTENTION_FILENAME).is_file())

    def test_multi_order_model_upgrade_dedup_toctou_snapshot_and_bg_rerun_visibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home, rule_path, _train_slug, train_anchor = _make_codex_git_ws(tmp)
            state_dir, prompt_map = home / ".state", _prompt_to_case(home)
            retest_runner.detect_model_changes(retest_runner.collect_agent_environment(home), state_dir, persist_baseline_if_missing=True)
            (home / "models.json").write_text(json.dumps({"codex": "codex-v2"}), encoding="utf-8")
            _git(home, "add", "models.json")
            _git(home, "commit", "-m", "upgrade model")
            model_state_before = (state_dir / "model_state.json").read_text(encoding="utf-8")

            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=_make_pass_reply(prompt_map)):
                r_up = auto_pilot.run_auto_check(home, state_dir, branch="main", max_calls=6)
            self.assertEqual(len(r_up["group_ablation"]), 1)
            self.assertEqual((state_dir / "model_state.json").read_text(encoding="utf-8"), model_state_before)
            self.assertEqual((auto_pilot._load_auto_state(state_dir).get("group_ablated_models") or {}).get("codex"), "codex-v2")

            _append_clause(rule_path, train_anchor, "（升级后规则）")
            _git(home, "add", ".codex/AGENTS.md")
            _git(home, "commit", "-m", "rule edit on v2")
            pre_text = rule_path.read_text(encoding="utf-8")
            mutated = {"done": False}

            def mutating_reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
                if not mutated["done"]:
                    mutated["done"] = True
                    rule_path.write_text(pre_text + "\n- mid-eval-edit\n", encoding="utf-8")
                return dict(ok=True, response=GOOD_ANSWERS[prompt_map[prompt]], workspace_mutated=False, model_reported=model)

            with mock.patch.object(retest_runner, "configured_adapter", return_value="synth"), mock.patch.object(retest_runner, "run_isolated_prompt", side_effect=mutating_reply):
                r_rule = auto_pilot.run_auto_check(home, state_dir, branch="main", max_calls=6)
            self.assertEqual(r_rule["group_ablation"], [])
            saved = (auto_pilot._load_auto_state(state_dir).get("verified_rule_snapshots") or {}).get(".codex/AGENTS.md", "")
            self.assertEqual(saved, pre_text)
            self.assertNotIn("mid-eval-edit", saved)

            count = {"n": 0}
            orig_once = auto_pilot._run_auto_check_once

            def counting_once(*args, **kwargs):
                count["n"] += 1
                if count["n"] == 1:
                    auto_pilot._mark_bg_rerun(state_dir)
                return orig_once(*args, **kwargs)

            with mock.patch.dict(os.environ, {"UNHOBBLE_BG_CHILD": "1"}), mock.patch.object(auto_pilot, "_run_auto_check_once", side_effect=counting_once):
                auto_pilot.run_auto_check(home, state_dir, branch="feature/skip")
            self.assertEqual(count["n"], 2)
            self.assertFalse((state_dir / auto_pilot.BG_RERUN_FILENAME).exists())

            sp_dir = Path(tmp) / ".state_spawn_err"
            with mock.patch.object(subprocess, "Popen", side_effect=OSError("no exec")):
                sp_res = auto_pilot.spawn_background_auto_check(home, sp_dir, runner_cmd=[sys.executable, "-c", "pass"])
            sp_h = system_log.summarize_health(sp_dir)
            self.assertFalse(sp_res["spawned"])
            self.assertEqual((sp_h["health_state"], sp_h["components"]["auto_check"]["last_status"], sp_h["components"]["auto_check"]["consecutive_errors"]), ("attention_needed", "error", 1))
            self.assertTrue((sp_dir / system_log.ATTENTION_FILENAME).is_file())


if __name__ == "__main__":
    unittest.main()
