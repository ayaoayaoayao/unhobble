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
    init = sub.add_parser("init", help="在全新目录建立可编辑的示例工作区")
    init.add_argument("workspace", type=Path)
    args = parser.parse_args()
    if args.command == "demo":
        demo()
    elif args.command == "hillclimb-demo":
        hillclimb_demo()
    elif args.command == "baseline":
        import hillclimb_eval
        ws = args.workspace.expanduser().resolve()
        if not (ws / "models.json").is_file():
            parser.error("请选择包含 models.json 的独立工作区。")
        state_dir = ws / ".state"
        diag = hillclimb_eval.diagnose_baseline(ws, state_dir=state_dir if state_dir.is_dir() else None)
        print(json.dumps(diag, ensure_ascii=False, indent=2) if args.json else hillclimb_eval.format_baseline_markdown(diag))
    elif args.command == "scan":
        print(inventory(Path.home(), args.details, args.json))
    else:
        try:
            initialize(args.workspace)
        except FileExistsError:
            parser.error("目标已存在，未覆盖。请使用新目录。")
        print("已创建示例工作区。请先核对 models.json 和示例规则。")


if __name__ == "__main__":
    main()
