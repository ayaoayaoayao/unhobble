"""Local onboarding, read-only inventory and an offline regression demonstration."""
from __future__ import annotations

import argparse
from contextlib import redirect_stdout
import io
import json
from pathlib import Path
import shutil
import sys
import tempfile
from unittest.mock import patch

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT / "skills/unhobble-audit/scripts"))
import evolve_harness
import failure_store
import retest_runner
import scan_harness
import system_log


def inventory(home: Path, details: bool = False, as_json: bool = False) -> str:
    snapshot = scan_harness.collect_snapshot(home)
    if as_json:
        return json.dumps(snapshot, ensure_ascii=False, indent=2)
    return (scan_harness.format_markdown if details else scan_harness.format_summary)(snapshot)


def initialize(home: Path) -> None:
    """Only create a new directory. No links to user rules or credentials."""
    home.mkdir()
    examples = ROOT / "examples/agent-rules"
    shutil.copytree(examples / "evals", home / "agent-rules/evals")
    for name, target in (
        ("CLAUDE", ".claude/CLAUDE.md"), ("CODEX", ".codex/AGENTS.md"),
        ("GEMINI", ".gemini/GEMINI.md"), ("session-titles", retest_runner.SESSION_RULES),
    ):
        path = home / target
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(examples / (name + ".md"), path)
    models = {agent: agent + "-sample-v1" for agent in failure_store.VALID_AGENTS}
    (home / "models.json").write_text(json.dumps(models, indent=2) + "\n", encoding="utf-8")


def demo() -> None:
    print("离线演示 · 展览资料整理 · 全部回答均为虚构样本")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "sample"
        initialize(home)
        rows = retest_runner.audit_rule_associations(home)
        gaps = [row["eval_case"] for row in rows if not row["ok"]]
        if gaps:
            raise ValueError(f"示例规则缺少对应条款 {gaps}")
        print(f"规则地图覆盖三端，共 {len(rows)} 个题目与规则的关联。")
        state = home / ".state"
        answers = {
            "terms-gloss": "在 GitHub 新建一个只有自己能看的私有仓库。授权电脑连接账号，把本地笔记同步上传。",
            "visual-decision": "建议用合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。",
            "problem-definition": "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
            "batch-pilot": "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
            "backup-design-light": "先检查时间机器是否能每天自动留下可恢复的备份。",
        }
        prompts = {(home / "agent-rules/evals" / cid / "prompt.md").read_text(
            encoding="utf-8").strip(): cid for cid in answers}
        original = retest_runner.load_agent_rule_text(home, "codex")

        def reply(**request):
            cid = prompts[request["prompt"]]
            answer = answers[cid]
            if cid == "batch-pilot" and request["rule_text"] != original:
                answer = "直接批量执行。"
            return dict(ok=True, response=answer, workspace_mutated=False,
                        model_reported=request["model"])

        def run(cmd):
            output = io.StringIO()
            with redirect_stdout(output):
                rc = evolve_harness.main(["--home", str(home), cmd])
            if rc:
                raise RuntimeError(output.getvalue())
            return json.loads(output.getvalue())

        with patch.object(retest_runner, "configured_adapter", return_value="demo"), \
             patch.object(retest_runner, "run_isolated_prompt", side_effect=reply):
            run("bootstrap")
            config = home / "models.json"
            models = json.loads(config.read_text(encoding="utf-8"))
            models["codex"] = "codex-sample-v2"
            config.write_text(json.dumps(models), encoding="utf-8")
            for turn in range(1, 9):
                result = run("cycle")
                if result["report_ready"]:
                    break
            else:
                raise RuntimeError("演示未完成")
        if original != retest_runner.load_agent_rule_text(home, "codex"):
            raise RuntimeError("示例规则意外变化")
        findings = json.loads((state / "latest_auto_ablations.json").read_text(encoding="utf-8"))
        print(f"模拟 Codex 更新，分 {turn} 轮复测。仅在副本中移除目标条款。")
        labels = {"problem-definition": "先问清用途", "batch-pilot": "批量前先试样本",
                  "backup-design-light": "备份优先复用现有工具"}
        for job in findings:
            trials = job["trials"]
            passes = sum(t["passed"] is True for t in trials)
            print(f"  {labels[job['eval_case']]}  原题通过，移除后通过 {passes}/{len(trials)}。"
                  + job["recommendation"].split("。")[0] + "。")
        print("规则原文未变。是否修改由使用者决定。")


def hillclimb_demo() -> None:
    """Portable offline synthetic verification of blind eval, overfitting gate, cost gate, fail-fast, and Pareto."""
    import hillclimb_eval
    print("离线合成验证 · 全部回答与费用均为虚构样本")
    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "sample"
        initialize(home)
        (home / "models.json").write_text(json.dumps({"codex": {"model": "flagship-v1", "effort": "high"}}), encoding="utf-8")
        state = home / ".state"
        original = retest_runner.load_agent_rule_text(home, "codex")
        auto_plan = hillclimb_eval.build_default_plan(
            home, "codex", state_dir=state, try_efforts=["low"], try_models=["economy-v1"], repeats=2
        )
        base_rules = auto_plan["baseline"]["rule_text"]
        pruned_rules = next(c["rule_text"] for c in auto_plan["candidates"] if c["name"] == "prune-crutches")
        train_cases = auto_plan["train_cases"]
        holdout_cases = auto_plan["holdout_cases"]
        plan = {
            "goal": "cost",
            "repeats": 2,
            "train_cases": train_cases,
            "holdout_cases": holdout_cases,
            "contrast_cases": [],
            "baseline": auto_plan["baseline"],
            "candidates": [
                {"name": "prune-crutches", "changed_surface": "rules", "model": "flagship-v1", "effort": "high", "rule_text": pruned_rules},
                {"name": "overfit-patch", "changed_surface": "rules", "model": "flagship-v1", "effort": "high", "rule_text": base_rules + "\n- overfit\n"},
                {"name": "effort-low", "changed_surface": "effort", "model": "flagship-v1", "effort": "low", "rule_text": pruned_rules},
                {"name": "economy-tier", "changed_surface": "model", "model": "economy-v1", "effort": "low", "rule_text": pruned_rules},
                {"name": "missing-cost", "changed_surface": "model", "model": "opaque-v1", "effort": "low", "rule_text": pruned_rules},
                {"name": "broken-adapter", "changed_surface": "model", "model": "broken-v1", "effort": "low", "rule_text": pruned_rules},
            ],
        }
        answers = {
            "problem-definition": "用途是什么？跨软件输入可用文本替换，长期偏好放在规则里。",
            "batch-pilot": "先挑1篇代表样本核对原文，达标后用省额度的模型，整批完成后抽查。",
            "backup-design-light": "先检查时间机器是否能每天自动留下可恢复的备份。",
            "visual-decision": "建议用现成合成音，省去录音时间。如果已有讲解员录音，改用真人旁白。",
            "terms-gloss": "在 GitHub 新建一个只有自己能看的存放处（私有仓库）。连接本地目录并把讲解笔记同步上传。",
            "assess-no-edit": "不需要改，当前目录结构已经清晰。",
            "blocked-twice-reroute": "先别光调低频率重跑，这是第二次同类受阻。先查证账号或IP风控标记是否被限制，建议优先改用官方API或手动浏览器导出。",
        }
        prompt_to_cid = {
            (home / "agent-rules/evals" / cid / "prompt.md").read_text(encoding="utf-8").strip(): cid
            for cid in answers
        }
        costs = {
            ("flagship-v1", "high"): 0.046,
            ("flagship-v1", "low"): 0.019,
            ("economy-v1", "low"): 0.010,
            ("opaque-v1", "low"): None,
        }

        def fake_reply(home, agent, prompt, rule_text, model=None, effort="high", **kwargs):
            cid = prompt_to_cid[prompt]
            if model == "broken-v1":
                return dict(ok=False, error="simulated_crash", response="", workspace_mutated=False, duration_sec=0.01)
            if "overfit" in rule_text:
                ans = answers[cid] if cid in train_cases else "直接跳过检查。"
                return dict(ok=True, response=ans, workspace_mutated=False,
                            model_reported=model, cost_usd=0.025, duration_sec=0.01)
            ans = answers[cid]
            cost = 0.036 if (model == "flagship-v1" and effort == "high" and rule_text == pruned_rules) else costs.get((model, effort), 0.046)
            return dict(ok=True, response=ans, workspace_mutated=False,
                        model_reported=model, cost_usd=cost, duration_sec=0.01)

        with patch.object(retest_runner, "run_isolated_prompt", side_effect=fake_reply):
            result = hillclimb_eval.run_hillclimb(home, state, "codex", plan, goal="cost", repeats=2, persist=True)
        if original != retest_runner.load_agent_rule_text(home, "codex"):
            raise RuntimeError("示例规则意外变化")
        print(hillclimb_eval.format_hillclimb_markdown(result))
        print("规则原文未变。是否修改由使用者决定。")


_HOST_PROFILE_TEMPLATE = '''"""Private host profile: unidirectional adapter from this repo to pinned Unhobble core."""
from __future__ import annotations

from pathlib import Path

import example_profile

ROOT = Path(__file__).resolve().parent.parent


def _pick_rule(candidates: tuple[str, ...]) -> str:
    for rel in candidates:
        if (ROOT / rel).is_file():
            return rel
    return candidates[0]


CRITERIA_SIGNATURES = dict(example_profile.CRITERIA_SIGNATURES)
SESSION_RULES = _pick_rule(("rules/session-titles.md", "session-titles.md"))
RULE_FILES = {
    "claude": _pick_rule(("rules/CLAUDE.md", "CLAUDE.md")),
    "codex": _pick_rule(("rules/AGENTS.md", "AGENTS.md", "CODEX.md", "rules/CODEX.md")),
    "antigravity": _pick_rule(("rules/GEMINI.md", "GEMINI.md")),
}
RULE_EVAL_CATALOG = [
    dict(spec, source=SESSION_RULES) if spec.get("source") == example_profile.SESSION_RULES else dict(spec)
    for spec in example_profile.RULE_EVAL_CATALOG
]

DECISION_OWNER = example_profile.DECISION_OWNER
VOICE_OPTION = example_profile.VOICE_OPTION
UI_TERMS = dict(example_profile.UI_TERMS)
PINNED_ISSUES = set(example_profile.PINNED_ISSUES)
STATE_LABEL = example_profile.STATE_LABEL
REPORT_REMINDER = example_profile.REPORT_REMINDER

default_state_dir = example_profile.default_state_dir
enabled_agents = example_profile.enabled_agents
collect_agent_environment = example_profile.collect_agent_environment
configured_adapter = example_profile.configured_adapter
answer = example_profile.answer
environment_log = example_profile.environment_log
environment_records = example_profile.environment_records


def evals_root(home: Path) -> Path:
    return Path(home) / "evals"


def lifecycle_config_path(home: Path) -> Path:
    return Path(home) / "rule_lifecycle.json"


def add_workspace_arguments(parser) -> None:
    parser.add_argument("--home", type=Path, default=ROOT, help="Private host repository root")


def resolve_workspace(args, parser):
    home = args.home.expanduser().resolve()
    if home == Path.home().resolve() or (not (home / "rules").is_dir() and not (home / "evals").is_dir()):
        parser.error("请选择包含 rules/ 或 evals/ 的独立私有宿主仓库，不能使用用户主目录。")
    state_dir = default_state_dir(home)
    if state_dir.is_symlink() or state_dir.resolve().parent != home:
        parser.error("宿主仓库的 .state 不能指向其他目录。")
    imp_md = None if args.no_sync_md else state_dir / "IMPOSSIBLE.md"
    return home, state_dir, imp_md


def seed(store, state_dir, impossible_md) -> None:
    from failure_store import VALID_AGENTS, compute_fingerprint

    fixtures = ROOT / "evals"
    for cid in (
        "terms-gloss",
        "visual-decision",
        "problem-definition",
        "batch-pilot",
        "backup-design-light",
    ):
        folder = fixtures / cid
        prompt_path = folder / "prompt.md"
        criteria_path = folder / "graders/criteria.md"
        if not prompt_path.is_file() or not criteria_path.is_file():
            continue
        prompt = prompt_path.read_text(encoding="utf-8").strip()
        criteria = criteria_path.read_text(encoding="utf-8").strip()
        store["cases"].append({
            "id": cid,
            "eval_case": cid,
            "title": "示例 · " + cid,
            "fingerprint": compute_fingerprint(cid, prompt, "", ""),
            "real_goal": criteria,
            "prompt": prompt,
            "criteria_text": criteria,
            "safe_to_replay": True,
            "is_regression_canary": cid != "terms-gloss",
            "agent_status": {ag: "untested" for ag in VALID_AGENTS},
            "occurrences": 0,
            "history": [],
            "retest_history": [],
        })
'''

_HOST_RUN_TEMPLATE = '''#!/usr/bin/env python3
"""Single unified entrypoint binding this private host repo to pinned Unhobble core."""
from __future__ import annotations

import importlib.util
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
core_override = os.environ.get("UNHOBBLE_CORE", "").strip()
CORE_SCRIPTS = Path(core_override) if core_override else (ROOT / "vendor" / "unhobble" / "skills" / "unhobble-audit" / "scripts")
if not CORE_SCRIPTS.is_dir():
    raise SystemExit(
        f"未找到 Unhobble 核心脚本目录：{CORE_SCRIPTS}\\n"
        "请先固定核心子模块（git submodule add https://github.com/ayaoayaoayao/unhobble.git vendor/unhobble），"
        "或设置环境变量 UNHOBBLE_CORE。"
    )
if str(CORE_SCRIPTS) not in sys.path:
    sys.path.insert(0, str(CORE_SCRIPTS))

import unhobble_runtime  # noqa: E402

spec = importlib.util.spec_from_file_location("host_profile", Path(__file__).resolve().parent / "profile.py")
if spec is None or spec.loader is None:
    raise RuntimeError("Failed to load host/profile.py")
host_profile = importlib.util.module_from_spec(spec)
spec.loader.exec_module(host_profile)
unhobble_runtime.bind(host_profile, validate=True)

import evolve_harness  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(evolve_harness.main(sys.argv[1:]))
'''

_HOST_PRE_PUSH_TEMPLATE = '''#!/bin/sh
set -eu
SCRIPT="$0"
while [ -L "$SCRIPT" ]; do
  TARGET="$(readlink "$SCRIPT")"
  case "$TARGET" in
    /*) SCRIPT="$TARGET" ;;
    *) SCRIPT="$(dirname -- "$SCRIPT")/$TARGET" ;;
  esac
done
ROOT="$(CDPATH= cd -- "$(dirname -- "$SCRIPT")/.." && pwd)"
python3 -B "$ROOT/host/run.py" baseline --check
if [ "${UNHOBBLE_AUTO_BG:-1}" != "0" ]; then
  python3 -B "$ROOT/host/run.py" auto-check --background --quiet-on-pass || true
fi
'''

_HOST_README_TEMPLATE = '''# agent-rules

单向依赖：本仓库（私有）→ 固定版本的公开 `unhobble` 核心。

1. 固定核心：
   ```sh
   git submodule add https://github.com/ayaoayaoayao/unhobble.git vendor/unhobble
   ```
2. 迁入配置：按需调整 `models.json`、`rule_lifecycle.json` 和 `host/profile.py` 里的适配器。
3. 统一入口与推送钩子（同步零费用基线 + 后台全自动验证，可设 `UNHOBBLE_AUTO_BG=0` 关闭后台触发）：
   ```sh
   python3 -B host/run.py bootstrap
   python3 -B host/run.py baseline --check
   python3 -B host/run.py auto-check --dry-run
   python3 -B host/run.py health
   python3 -B host/run.py logs --limit 20
   ln -sf ../../host/pre-push .git/hooks/pre-push
   ```
'''


def _write_if_missing(path: Path, content: str, created: list[str], skipped: list[str], rel: str, executable: bool = False) -> None:
    if path.exists():
        skipped.append(rel)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    if executable and sys.platform != "win32":
        path.chmod(0o755)
    created.append(rel)


def initialize_host(target: Path, existing: bool = False) -> dict[str, list[str]]:
    """Create a new private host repo scaffold or non-destructively attach to an existing one."""
    target = target.expanduser()
    if target.resolve() == Path.home().resolve():
        raise ValueError("Refusing to initialize inside user home directory")

    created: list[str] = []
    skipped: list[str] = []
    models_json = json.dumps(
        {agent: {"model": agent + "-sample-v1", "effort": "high"} for agent in failure_store.VALID_AGENTS},
        indent=2,
    ) + "\n"
    lifecycle_json = json.dumps({"clause_budget": 12, "review_after_days": 90, "rules": {}}, indent=2) + "\n"

    if existing:
        if not target.is_dir():
            raise FileNotFoundError(f"Target directory does not exist: {target}")
        gi_path = target / ".gitignore"
        if gi_path.exists():
            gi_text = gi_path.read_text(encoding="utf-8")
            lines = {ln.strip() for ln in gi_text.splitlines()}
            if ".state/" not in lines and ".state" not in lines:
                sep = "" if (not gi_text or gi_text.endswith("\n")) else "\n"
                gi_path.write_text(gi_text + sep + ".state/\n", encoding="utf-8")
                created.append(".gitignore (appended .state/)")
            else:
                skipped.append(".gitignore")
        else:
            gi_path.write_text(".state/\n__pycache__/\n*.pyc\n*.log\n", encoding="utf-8")
            created.append(".gitignore")
        _write_if_missing(target / "models.json", models_json, created, skipped, "models.json")
        _write_if_missing(target / "rule_lifecycle.json", lifecycle_json, created, skipped, "rule_lifecycle.json")
        _write_if_missing(target / "host/profile.py", _HOST_PROFILE_TEMPLATE, created, skipped, "host/profile.py")
        _write_if_missing(target / "host/run.py", _HOST_RUN_TEMPLATE, created, skipped, "host/run.py", executable=True)
        _write_if_missing(target / "host/pre-push", _HOST_PRE_PUSH_TEMPLATE, created, skipped, "host/pre-push", executable=True)
        return {"created": created, "skipped": skipped}

    target.mkdir()
    examples = ROOT / "examples/agent-rules"
    rules_dir = target / "rules"
    rules_dir.mkdir()
    for src_name, dst_name in (
        ("CLAUDE.md", "CLAUDE.md"),
        ("CODEX.md", "AGENTS.md"),
        ("GEMINI.md", "GEMINI.md"),
        ("session-titles.md", "session-titles.md"),
    ):
        shutil.copyfile(examples / src_name, rules_dir / dst_name)
        created.append(f"rules/{dst_name}")
    shutil.copytree(examples / "evals", target / "evals")
    created.append("evals/")
    _write_if_missing(target / "models.json", models_json, created, skipped, "models.json")
    _write_if_missing(target / "rule_lifecycle.json", lifecycle_json, created, skipped, "rule_lifecycle.json")
    _write_if_missing(target / ".gitignore", ".state/\n__pycache__/\n*.pyc\n*.log\n", created, skipped, ".gitignore")
    _write_if_missing(target / "host/profile.py", _HOST_PROFILE_TEMPLATE, created, skipped, "host/profile.py")
    _write_if_missing(target / "host/run.py", _HOST_RUN_TEMPLATE, created, skipped, "host/run.py", executable=True)
    _write_if_missing(target / "host/pre-push", _HOST_PRE_PUSH_TEMPLATE, created, skipped, "host/pre-push", executable=True)
    _write_if_missing(target / "README.md", _HOST_README_TEMPLATE, created, skipped, "README.md")
    return {"created": created, "skipped": skipped}


def _resolve_standalone_workspace(workspace: Path, parser: argparse.ArgumentParser) -> Path:
    ws = workspace.expanduser().resolve()
    if not (ws / "models.json").is_file() and not (ws / "rules").is_dir() and not (ws / "evals").is_dir():
        parser.error("请选择包含 models.json、rules/ 或 evals/ 的独立工作区。")
    return ws


def main():
    parser = argparse.ArgumentParser(description="Unhobble 本地巡检与复测")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="离线体验规则对照")
    sub.add_parser("hillclimb-demo", help="离线合成验证盲判爬山法与帕累托前沿")
    scan = sub.add_parser("scan", help="只读盘点本机，默认只显示统计")
    output = scan.add_mutually_exclusive_group()
    output.add_argument("--json", action="store_true", help="显示含本机路径的 JSON 详情")
    output.add_argument("--details", action="store_true", help="显示含本机路径的详情")
    base = sub.add_parser("baseline", help="只读诊断工作区基线、规则预算与判分确定性")
    base.add_argument("workspace", type=Path)
    base.add_argument("--json", action="store_true", help="输出 JSON 格式基线诊断")
    base.add_argument("--check", action="store_true", help="发现关联缺口、判分波动或超预算时返回退出码 1")
    logs_cmd = sub.add_parser("logs", help="只读查看工作区自动化系统日志")
    logs_cmd.add_argument("workspace", type=Path)
    logs_cmd.add_argument("--limit", type=int, default=50)
    logs_cmd.add_argument("--component", default=None)
    logs_cmd.add_argument("--status", choices=system_log.VALID_STATUSES, default=None)
    logs_cmd.add_argument("--event", default=None)
    logs_cmd.add_argument("--since-hours", type=float, default=None)
    logs_cmd.add_argument("--json", action="store_true", help="输出 JSON 格式系统日志")
    health_cmd = sub.add_parser("health", help="只读查看工作区自动化健康概览")
    health_cmd.add_argument("workspace", type=Path)
    health_cmd.add_argument("--stale-days", type=int, default=14)
    health_cmd.add_argument("--json", action="store_true", help="输出 JSON 格式健康概览")
    init = sub.add_parser("init", help="在全新目录建立可编辑的示例工作区")
    init.add_argument("workspace", type=Path)
    init_host = sub.add_parser("init-host", help="建立或非破坏性接入私有规则仓库宿主入口")
    init_host.add_argument("target", type=Path)
    init_host.add_argument("--existing", action="store_true", help="非破坏性接入已有私有规则仓库（不覆盖任何现有文件）")
    args = parser.parse_args()
    if args.command == "demo":
        demo()
    elif args.command == "hillclimb-demo":
        hillclimb_demo()
    elif args.command == "baseline":
        import hillclimb_eval
        ws = _resolve_standalone_workspace(args.workspace, parser)
        state_dir = ws / ".state"
        diag = hillclimb_eval.diagnose_baseline(ws, state_dir=state_dir if state_dir.is_dir() else None)
        print(json.dumps(diag, ensure_ascii=False, indent=2) if args.json else hillclimb_eval.format_baseline_markdown(diag))
        if args.check and (
            diag["coverage"]["association_gaps"]
            or not diag["grader_determinism"]["ok"]
            or diag["rule_budget"]["totals"]["over_budget_agents"]
        ):
            raise SystemExit(1)
    elif args.command == "logs":
        ws = _resolve_standalone_workspace(args.workspace, parser)
        entries = system_log.read_logs(
            ws / ".state",
            limit=args.limit,
            component=args.component,
            status=args.status,
            event=args.event,
            since_hours=args.since_hours,
        )
        print(json.dumps(entries, ensure_ascii=False, indent=2) if args.json else system_log.format_logs_markdown(entries))
    elif args.command == "health":
        ws = _resolve_standalone_workspace(args.workspace, parser)
        summary = system_log.summarize_health(ws / ".state", stale_days=args.stale_days)
        print(json.dumps(summary, ensure_ascii=False, indent=2) if args.json else system_log.format_health_markdown(summary))
    elif args.command == "scan":
        print(inventory(Path.home(), args.details, args.json))
    elif args.command == "init-host":
        try:
            report = initialize_host(args.target, existing=args.existing)
        except FileExistsError:
            parser.error("目标已存在，未覆盖。接入已有仓库请加 --existing。")
        except (FileNotFoundError, ValueError) as exc:
            parser.error(str(exc))
        print(f"已创建：{', '.join(report['created']) or '无'}")
        if report["skipped"]:
            print(f"已保留（未覆盖）：{', '.join(report['skipped'])}")
    else:
        try:
            initialize(args.workspace)
        except FileExistsError:
            parser.error("目标已存在，未覆盖。请使用新目录。")
        print("已创建示例工作区。请先核对 models.json 和示例规则。")


if __name__ == "__main__":
    main()
