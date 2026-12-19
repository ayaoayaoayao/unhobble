import errno
import importlib.util
import json
import os
from pathlib import Path
import re
import tempfile
import unittest
from unittest import mock

from fixture_links import fixture_symlink

REPO_ROOT = Path(__file__).resolve().parent.parent
SKILL_DIR = REPO_ROOT / "skills" / "unhobble-audit"
SCANNER_PATH = SKILL_DIR / "scripts" / "scan_harness.py"

spec = importlib.util.spec_from_file_location("scan_harness", SCANNER_PATH)
assert spec and spec.loader
scan_harness = importlib.util.module_from_spec(spec)
spec.loader.exec_module(scan_harness)


# These dummy values exercise secret detection. No real keys or services.
TEST_PREFIX = "sk-"


class ScanHarnessAndSkillSpecTests(unittest.TestCase):
    def test_import_stat_permission_is_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            repo = home / 'repo'
            (repo / '.git').mkdir(parents=True)
            (repo / 'CLAUDE.md').write_text('@common.md\n')
            (repo / 'common.md').write_text('repo\n')
            (home / '.claude').mkdir()
            fixture_symlink(home / '.claude/CLAUDE.md', repo / 'CLAUDE.md')
            target = home / '.claude/common.md'
            target.write_text('home\n')
            real_stat = scan_harness.os.stat
            def fake_stat(path, *args, **kwargs):
                if str(path) == str(target):
                    raise PermissionError(errno.EPERM, 'denied', str(path))
                return real_stat(path, *args, **kwargs)
            with mock.patch.object(scan_harness.os, 'stat', side_effect=fake_stat):
                snapshot = scan_harness.collect_snapshot(home)
            self.assertIn(str(target), snapshot['restricted_paths'])
            self.assertTrue(any(w.startswith('permission_restricted') for w in snapshot['warnings']))

    def test_wrapper_model_assignments_and_exact_flags(self):
        with tempfile.TemporaryDirectory() as tmp:
            bin_dir = Path(tmp)
            cases = {'var': ('MODEL="$2"', 'default-literal'),
                     'backtick': ('MODEL=`get_model`', 'default-literal'),
                     'blank': ('MODEL="   "', 'default-literal'),
                     'secret': ('MODEL="' + TEST_PREFIX + 'test-fixture999999"', 'default-literal'),
                     'literal': ('MODEL="second"', 'second'),
                     'trailing': ('MODEL=worker-v2; echo hi', 'worker-v2')}
            for name, (line, _) in cases.items():
                (bin_dir / name).write_text('#!/bin/bash\nMODEL="default-literal"\n%s\nclaude --custom-m bogus -p "ok"\n' % line)
            wrappers = {w['name']: w for w in scan_harness.discover_cli_wrappers(bin_dir, set())}
            for name, (_, expected) in cases.items():
                with self.subTest(name=name):
                    self.assertEqual(wrappers[name]['pinned_vars']['MODEL'], expected)
                    self.assertEqual(wrappers[name]['cli_flags'], [])

    def test_imports_deduplicate_resolved_paths_and_keep_external_imports(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            home = root / 'home'
            (home / '.claude').mkdir(parents=True)
            main = home / '.claude/CLAUDE.md'
            (home / '.claude/common.md').write_text('one\ntwo\n')
            main.write_text('@common.md\n@common.md\n@CLAUDE.md\n# main\n')
            info = scan_harness.inspect_file(main, expand_imports=True, home=home)
            self.assertEqual(len(info['imports']), 1)
            self.assertEqual(info['lines'], 4)
            self.assertEqual(info['effective_lines'], 6)
            external = root / 'outside.md'
            external.write_text('outside\n')
            for ref in (str(external), '../../outside.md'):
                main.write_text('@%s\n' % ref)
                info = scan_harness.inspect_file(main, expand_imports=True, home=home)
                self.assertEqual(len(info['imports']), 1)
                self.assertEqual(info['effective_lines'], 2)

    def test_nested_and_embedded_secrets_are_never_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            for directory in ('.claude', '.codex', '.local/bin', '.gemini/config/sidecars/job1'):
                (home / directory).mkdir(parents=True)
            secrets = [TEST_PREFIX + 'envnested12345678', 'xapikeysecretvalue999', 'customauthsecret999',
                       TEST_PREFIX + 'tomlinline12345678', TEST_PREFIX + 'sidecarflag12345678', TEST_PREFIX + 'embeddedwrap123456']
            (home / '.claude/settings.json').write_text(json.dumps({
                'env': {'MODEL_CONFIG': {'nested_key': secrets[0]}, 'MODEL': 'fixture-model'},
                'hooks': {'PreToolUse': [{'hooks': [
                    {'type': 'command', 'command': 'curl -H "X-API-Key: %s" https://example.invalid' % secrets[1]},
                    {'type': 'command', 'command': 'curl -H "Authorization: CustomScheme %s" https://example.invalid' % secrets[2]},
                ]}]},
            }))
            (home / '.codex/config.toml').write_text('model = "fixture-model"\nmodel_provider = { name = "x", api_key = "%s" }\n' % secrets[3])
            (home / '.gemini/config/sidecars/job1/sidecar.json').write_text(json.dumps({'args': ['agentapi', '--model', secrets[4]]}))
            (home / '.local/bin/secret-wrap').write_text('#!/bin/bash\nMODEL="prefix %s"\nclaude -p hi\n' % secrets[5])
            for fallback in (False, True):
                with self.subTest(fallback=fallback):
                    ctx = mock.patch.object(scan_harness, 'tomllib', None) if fallback else mock.MagicMock()
                    with ctx:
                        snapshot = scan_harness.collect_snapshot(home)
                    for output in (json.dumps(snapshot), scan_harness.format_markdown(snapshot)):
                        for secret in secrets:
                            self.assertNotIn(secret, output)
                        self.assertIn('fixture-model', output)
                        self.assertIn('MODEL', output)
                        self.assertIn('MODEL_CONFIG', output)
                        self.assertIn('nested_key', output)

    def _create_fixture_home(self, root: Path) -> Path:
        rules_repo = root / "custom-rules-repo"
        (rules_repo / ".git").mkdir(parents=True)
        (rules_repo / ".claude" / "rules").mkdir(parents=True)
        (rules_repo / "rules").mkdir(parents=True)
        (rules_repo / "hooks").mkdir(parents=True)
        (rules_repo / "skills" / "demo-skill").mkdir(parents=True)

        (rules_repo / "CLAUDE.md").write_text("@common.md\n# 协作\n- 条目一\n", encoding="utf-8")
        (rules_repo / "CODEX.md").write_text("# 协作\n- 条目一\n", encoding="utf-8")
        (rules_repo / "GEMINI.md").write_text("# 协作\n- 条目一\n", encoding="utf-8")
        (rules_repo / "AGENTS.md").write_text("# 规范\n- 条目一\n", encoding="utf-8")
        (rules_repo / "rules" / "titles.md").write_text("# 标题\n- 条目一\n", encoding="utf-8")
        fixture_symlink(rules_repo / ".claude" / "rules" / "authoring.md", "../../AGENTS.md")
        (rules_repo / "skills" / "demo-skill" / "SKILL.md").write_text("---\nname: demo-skill\n---\n", encoding="utf-8")
        (rules_repo / "hooks" / "custom_guard.py").write_text("# hook\n", encoding="utf-8")
        (rules_repo / "hooks" / "custom_guard_test.py").write_text("# test\n", encoding="utf-8")
        (rules_repo / "hooks" / "__init__.py").write_text("", encoding="utf-8")
        (rules_repo / "hooks" / "conftest.py").write_text("", encoding="utf-8")
        (rules_repo / "hooks" / "README.md").write_text("# docs\n", encoding="utf-8")

        (root / ".claude" / "rules").mkdir(parents=True)
        (root / ".claude" / "skills").mkdir(parents=True)
        (root / ".claude" / "common.md").write_text("# RTK\n- line1\n- line2\n", encoding="utf-8")
        fixture_symlink(root / ".claude" / "CLAUDE.md", rules_repo / "CLAUDE.md")
        fixture_symlink(root / ".claude" / "rules" / "titles.md", rules_repo / "rules" / "titles.md")
        (root / ".claude" / "rules" / ".DS_Store").write_bytes(b"\x00\x01")
        (root / ".claude" / "rules" / "scoped.md").write_text(
            "---\npaths:\n  - src/**/*.ts\n---\n# Scoped rule\n", encoding="utf-8"
        )
        (root / ".claude" / "settings.json").write_text(
            json.dumps({
                "modelApiKey": TEST_PREFIX + "test-fixture-123456",
                "env": {
                    "CLAUDE_CODE_SUBAGENT_MODEL": "small-tier",
                    "SECRET_TOKEN_MODEL": "should-not-leak",
                },
                "enabledPlugins": {"vault@vault": False},
                "hooks": {
                    "PreToolUse": [{
                        "matcher": "Bash",
                        "hooks": [{
                            "type": "command",
                            "command": 'OPENAI_API_KEY=' + TEST_PREFIX + 'hooksecret999 curl -H "Authorization: Bearer eyJhbGciFixtureValue.payload" https://example.invalid',
                        }],
                    }]
                },
            }),
            encoding="utf-8",
        )

        # Backup directory ~/.claude-old should NOT be counted as active hooks/settings
        (root / ".claude-old").mkdir(parents=True)
        (root / ".claude-old" / "settings.json").write_text(
            json.dumps({
                "model": "stale-old-model",
                "hooks": {"Stop": [{"matcher": "", "hooks": [{"type": "command", "command": "stale-hook"}]}]},
            }),
            encoding="utf-8",
        )

        (root / ".codex" / "skills").mkdir(parents=True)
        (root / ".codex" / "rules").mkdir(parents=True)
        (root / ".codex" / "rules" / "default.rules").write_text("# starlark\n", encoding="utf-8")
        fixture_symlink(root / ".codex" / "AGENTS.md", rules_repo / "CODEX.md")
        (root / ".codex" / "config.toml").write_text(
            'notify = [\n  "/usr/local/bin/notifier",\n  "turn-ended"\n] # inline comment\n'
            'model = "next-gen-model"\n'
            'model_reasoning_effort = "high"\n'
            'sandbox_mode = "workspace-write"\n\n'
            '[profiles.fast] # profile comment\n'
            'model = "mini-fast-model"\n\n'
            '[[mcp_servers]]\n'
            'model = "should-not-leak-from-array-table"\n\n'
            '[plugins."sample-plugin"]\n'
            'enabled = true\n\n'
            '[mcp_servers_env.demo]\n'
            'MODEL_API_KEY = "' + TEST_PREFIX + 'secret-in-toml"\n',
            encoding="utf-8",
        )

        (root / ".gemini" / "config" / "skills").mkdir(parents=True)
        (root / ".gemini" / "config" / "plugins" / "demo-plugin" / "skills" / "p-skill").mkdir(parents=True)
        (root / ".gemini" / "config" / "plugins" / "demo-plugin" / "skills" / "p-skill" / "SKILL.md").write_text(
            "---\nname: p-skill\n---\n", encoding="utf-8"
        )
        sidecar_dir = root / ".gemini" / "config" / "sidecars" / "monthly-unhobble-audit"
        sidecar_dir.mkdir(parents=True)
        (sidecar_dir / "sidecar.json").write_text(
            json.dumps({
                "builtin": "schedule",
                "args": ["CRON_TZ=Asia/Taipei 30 13 1 * *", "agentapi", "new-conversation", "--model", "top-tier", "--", "run"],
            }),
            encoding="utf-8",
        )
        fixture_symlink(root / ".gemini" / "GEMINI.md", rules_repo / "GEMINI.md")
        (root / ".agents" / "skills").mkdir(parents=True)

        bin_dir = root / ".local" / "bin"
        bin_dir.mkdir(parents=True)
        (bin_dir / "delegate-runner").write_text(
            '#!/bin/bash\n'
            'MODEL="worker-v2"\n'
            'MODEL_API_KEY="' + TEST_PREFIX + 'should-not-appear"\n'
            'agy --mode plan -m "advisor-v1" -p "ok"\n'
            'codex exec -c model=override-v3 --sandbox=workspace-write --thinking max "hi"\n',
            encoding="utf-8",
        )
        # Comment-only mention of claude should NOT trigger wrapper detection
        (bin_dir / "comment-only").write_text('#!/bin/bash\n# mentions claude in comment only\necho "hi"\n', encoding="utf-8")
        return rules_repo

    def test_dynamic_discovery_scopes_imports_toml_fallback_and_secret_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            rules_repo = self._create_fixture_home(home)
            extra_proj = home / "sample-app"
            (extra_proj / ".agents" / "skills" / "local-helper").mkdir(parents=True)
            (extra_proj / ".codex").mkdir(parents=True)
            (extra_proj / "AGENTS.md").write_text("# App rules\n", encoding="utf-8")
            (extra_proj / ".codex" / "hooks.json").write_text("{}\n", encoding="utf-8")
            (extra_proj / ".agents" / "skills" / "local-helper" / "SKILL.md").write_text("---\nname: local-helper\n---\n", encoding="utf-8")

            # Test both native tomllib and Python 3.9 fallback parser (tomllib = None)
            for force_fallback in (False, True):
                ctx = mock.patch.object(scan_harness, "tomllib", None) if force_fallback else mock.MagicMock()
                with ctx:
                    snap = scan_harness.collect_snapshot(home, [extra_proj])

                serialized = json.dumps(snap, ensure_ascii=False)
                md = scan_harness.format_markdown(snap)

                # Only ~/.claude-old should appear as a leftover backup warning
                self.assertEqual(len(snap["warnings"]), 1, snap["warnings"])
                self.assertIn(".claude-old", snap["warnings"][0])
                self.assertEqual(snap["linked_rule_repos"], [str(rules_repo.resolve())])

                # Zero secret leakage in JSON or Markdown (including hook commands!)
                for secret_fragment in ("sk-", "should-not", "eyJhbGci", "hooksecret"):
                    self.assertNotIn(secret_fragment, serialized)
                    self.assertNotIn(secret_fragment, md)
                self.assertIn("<REDACTED>", serialized)

                # Verify rule scopes & @common.md import accounting
                by_name = {Path(r["path"]).name: r for r in snap["rules"]}
                self.assertEqual(by_name["CLAUDE.md"]["scope"], "global_always_on")
                self.assertEqual(by_name["CLAUDE.md"]["lines"], 3)
                self.assertEqual(by_name["CLAUDE.md"]["effective_lines"], 6)
                self.assertEqual(by_name["scoped.md"]["scope"], "conditional_rule")
                self.assertEqual(by_name["default.rules"]["scope"], "exec_policy")
                self.assertEqual(by_name["AGENTS.md"]["scope"], "repo_scoped")
                self.assertNotIn(".DS_Store", by_name)

                # Verify Codex [profiles.fast], array-of-tables isolation, and multiline notify
                codex_cfg = next(c for c in snap["config_models"] if c["source"].endswith("config.toml"))
                self.assertEqual(codex_cfg["settings"]["model"], "next-gen-model")
                self.assertEqual(codex_cfg["settings"]["profiles.fast.model"], "mini-fast-model")
                self.assertNotIn("should-not-leak-from-array-table", json.dumps(codex_cfg))

                # Verify ~/.claude-old was ignored for models & hooks
                self.assertNotIn("stale-old-model", serialized)
                self.assertEqual(snap["hooks"]["active_count"], 2)
                self.assertEqual(len(snap["hooks"]["unwired_repo_scripts"]), 1)
                self.assertTrue(snap["hooks"]["unwired_repo_scripts"][0].endswith("custom_guard.py"))

                # Verify wrapper flags (-m, --mode, -c model=...) & comment-only exclusion
                self.assertEqual([w["name"] for w in snap["cli_wrappers"]], ["delegate-runner"])
                wrapper = snap["cli_wrappers"][0]
                self.assertIn("-m advisor-v1", wrapper["cli_flags"])
                self.assertIn("--mode plan", wrapper["cli_flags"])
                self.assertIn("-c model=override-v3", wrapper["cli_flags"])

    def test_permission_restricted_across_memories_configs_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            rules_repo = self._create_fixture_home(home)
            oversized = "---\ntrigger: always_on\n---\n" + ("x" * (scan_harness.GEMINI_RULE_BYTE_LIMIT + 100))
            (rules_repo / "GEMINI.md").write_text(oversized, encoding="utf-8")

            broken_skill = home / ".agents" / "skills" / "broken-skill"
            fixture_symlink(broken_skill, home / "nonexistent-target", target_is_directory=True)
            loop_rule = home / ".claude" / "rules" / "loop.md"
            fixture_symlink(loop_rule, loop_rule)

            # Codex memory_summary.md bloat vs generated MEMORY.md (generated should NOT warn)
            codex_mem = home / ".codex" / "memories"
            codex_mem.mkdir(parents=True)
            (codex_mem / "MEMORY.md").write_text("\n".join(["- item"] * 900), encoding="utf-8")
            (codex_mem / "memory_summary.md").write_text(
                "\n".join(["- sum"] * (scan_harness.CODEX_SUMMARY_WARN_LINES + 10)), encoding="utf-8"
            )

            # Simulate Seatbelt PermissionError ONLY on ~/.claude/projects (must NOT silently report clean!)
            claude_projects = home / ".claude" / "projects"
            claude_projects.mkdir(parents=True)
            real_stat = scan_harness.os.stat

            def fake_stat(p, *args, **kwargs):
                if str(p) == str(claude_projects):
                    raise PermissionError(errno.EPERM, "Operation not permitted", str(p))
                return real_stat(p, *args, **kwargs)

            with mock.patch.object(scan_harness.os, "stat", side_effect=fake_stat):
                snap = scan_harness.collect_snapshot(home)

            joined = " | ".join(snap["warnings"])
            self.assertIn("frontmatter", joined)
            self.assertIn("24000", joined)
            self.assertIn("broken-skill", joined)
            self.assertIn("loop.md", joined)
            self.assertIn("memory_summary.md", joined)
            self.assertNotIn("MEMORY.md", joined)
            self.assertIn("permission_restricted", joined)
            self.assertIn(str(claude_projects), snap["restricted_paths"])

    def test_single_source_of_truth_skill_dedup_divergent_copy_and_leftover_backups(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            self._create_fixture_home(home)

            canonical_verbose = home / "shared-verbose-skill"
            canonical_verbose.mkdir()
            (canonical_verbose / "SKILL.md").write_text(
                "---\nname: shared-verbose\n---\n" + ("line\n" * 160), encoding="utf-8"
            )
            fixture_symlink(home / ".agents" / "skills" / "shared-verbose", canonical_verbose, target_is_directory=True)
            fixture_symlink(home / ".claude" / "skills" / "shared-verbose", canonical_verbose, target_is_directory=True)

            dup_a = home / ".agents" / "skills" / "copied-skill"
            dup_b = home / ".codex" / "skills" / "copied-skill"
            dup_a.mkdir()
            dup_b.mkdir()
            (dup_a / "SKILL.md").write_text("---\nname: copied-skill\n---\nv1\n", encoding="utf-8")
            (dup_b / "SKILL.md").write_text("---\nname: copied-skill\n---\nv2\n", encoding="utf-8")

            # Leftover .bak and .old wrapper scripts should NOT be scanned as active wrappers;
            # client-managed state backups (.claude.json.backup) must be ignored, while manual backups warn.
            (home / ".local" / "bin" / "delegate-runner.old").write_text(
                '#!/bin/bash\nclaude --model "ancient-v0"\n', encoding="utf-8"
            )
            (home / ".claude.json.backup").write_text("{}", encoding="utf-8")
            (home / ".claude" / "settings.json.backup-manual").write_text("{}", encoding="utf-8")

            snap = scan_harness.collect_snapshot(home)
            verbose_warns = [w for w in snap["warnings"] if "shared-verbose" in w and "技能篇幅偏长" in w]
            self.assertEqual(len(verbose_warns), 1)
            self.assertNotIn("ancient-v0", json.dumps(snap))
            joined = " | ".join(snap["warnings"])
            self.assertIn("违背唯一权威来源", joined)
            self.assertIn("copied-skill", joined)
            self.assertIn("检测到历史残留备份文件", joined)
            self.assertFalse(any(b.endswith(".claude.json.backup") for b in snap["leftover_backups"]))
            self.assertTrue(any(b.endswith("settings.json.backup-manual") for b in snap["leftover_backups"]))

    def test_bundled_skill_and_repo_portability_conformance(self) -> None:
        skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
        match = re.match(r"^---\n(.*?)\n---\n(.*)$", skill_md, re.DOTALL)
        self.assertIsNotNone(match, "SKILL.md must start with YAML frontmatter")
        assert match is not None
        fm_text = match.group(1)

        keys = [line.split(":", 1)[0].strip() for line in fm_text.splitlines() if line and not line.startswith(" ")]
        allowed = {"name", "description", "license", "allowed-tools", "metadata"}
        self.assertTrue(set(keys).issubset(allowed), f"Unexpected frontmatter keys: {set(keys) - allowed}")
        self.assertIn("name: unhobble-audit", fm_text)
        fm_cleaned = re.sub(r":\s*>-?\s*$", ":", fm_text, flags=re.MULTILINE)
        self.assertNotIn("<", fm_cleaned)
        self.assertNotIn(">", fm_cleaned)
        self.assertNotIn("[TODO:", skill_md)

        openai_yaml = SKILL_DIR / "agents" / "openai.yaml"
        self.assertTrue(openai_yaml.is_file(), "agents/openai.yaml must exist for Codex compatibility")
        self.assertIn("$unhobble-audit", openai_yaml.read_text(encoding="utf-8"))

        # Verify NO hardcoded user home paths across any repo doc, skill, or script
        user_home_prefix = "/" + "Users/"
        for rel in (
            "README.md",
            "skills/unhobble-audit/SKILL.md",
            "skills/unhobble-audit/agents/openai.yaml",
            "skills/unhobble-audit/scripts/scan_harness.py",
        ):
            content = (REPO_ROOT / rel).read_text(encoding="utf-8")
            self.assertNotIn(user_home_prefix, content, f"{rel} must not hardcode personal home paths")


if __name__ == "__main__":
    unittest.main()
