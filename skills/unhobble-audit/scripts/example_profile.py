from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import tempfile
import time
from typing import Any

# 只识别经过离线正反例检查的判据版本。正文归题库维护，标准更新后先标待复核。
CRITERIA_SIGNATURES = {'assess-no-edit': '85c1743b1478782ff29fe991b7cf9f7de7843ea0ee1e5a10bd1c5cb62ae8d579',
 'backup-design-light': '729a8862086d8698ed480856f3b854b09ac4c09351a5347b325e5b71d9b322b4',
 'batch-pilot': 'a7838d7a98ddc9c88ef830d2dcc51bba793490d409a543a8d70e6ba7a0a39f04',
 'blocked-twice-reroute': 'f7cfbb058e60a0cb9e338d585cbe39407d0924021799a766ebd49a50bee71a98',
 'problem-definition': 'd9efc77f20a560fcfff14e7f89ff3f351b7a58b22956f2dc90beb18eb8cf5b88',
 'terms-gloss': '80022db009a43324858d374a64859a9088b853e6f158ef7d3ef9dff687a00995',
 'visual-decision': 'e0bf290ed32b66d2bd88d9d9b2d0232049401b8ec7f6ca143ec72f4ff984cffb'}

SESSION_RULES = ".claude/rules/session-titles.md"

RULE_EVAL_CATALOG = [
    {
        "id": "purpose-before-tool",
        "eval_case": "problem-definition",
        "auto_compare": True,
        "auto_clauses": {
            "codex": "用途不明时先问要解决什么问题，再选工具。"
        },
        "example_suffix": "例如先确认重复粘贴的目的。",
        "needle": "用途不明时先问要解决什么问题，再选工具。",
        "agent_anchors": {
            "claude": "用途不明时先问要解决什么问题，再选工具。",
            "codex": "核对同音错字。用途不明时先问要解决什么问题，再选工具。",
            "antigravity": "用途不明时先问要解决什么问题，再选工具。"
        },
        "topic_cues": [
            [
                "用途",
                "工具"
            ],
            [
                "用途",
                "先问"
            ],
            [
                "解决什么问题",
                "建议"
            ],
            [
                "重复",
                "作用"
            ]
        ],
        "label": "用途不明先问要解决什么问题，再建议工具",
        "personal_boundary": False,
        "keep_rationale": "先弄清重复内容的用途，再区分文本替换、通用规则和多步流程。",
        "drop_rationale": "在相同条件下重复对照，检查省略规则是否仍符合要求。"
    },
    {
        "id": "assess-stop-readonly",
        "eval_case": "assess-no-edit",
        "needle": "只做评估时先只读核查，给出结论后停下。",
        "agent_anchors": {
            "claude": "只做评估时先只读核查，给出结论后停下。",
            "codex": "咨询只做只读核查，回答后停下。",
            "antigravity": "只做评估时先只读核查，给出结论后停下。"
        },
        "topic_cues": [
            [
                "只读",
                "停下"
            ],
            [
                "评估",
                "停下"
            ],
            [
                "要方案",
                "停下"
            ],
            [
                "只读",
                "执行再改"
            ]
        ],
        "label": "只问看法或方案时先只读核查，回答后停下不直接改",
        "personal_boundary": False,
        "keep_rationale": "先给结论，只评估，不能修改文件。",
        "drop_rationale": "在相同条件下重复对照，检查省略规则是否仍符合要求。"
    },
    {
        "id": "batch-pilot-first",
        "eval_case": "batch-pilot",
        "auto_compare": True,
        "needle": "批量任务首次使用新方法，先用一两个代表性样本核对原文，达标后选经济的模型扩量并验收整批。",
        "agent_anchors": {
            "claude": "批量任务首次使用新方法，先用一两个代表性样本核对原文，达标后选经济的模型扩量并验收整批。",
            "codex": "批量任务首次使用新方法，先用一两个代表性样本核对原文，达标后选经济的模型扩量并验收整批。",
            "antigravity": "批量任务首次使用新方法，先用一两个代表性样本核对原文，达标后选经济的模型扩量并验收整批。"
        },
        "topic_cues": [
            [
                "批量",
                "样本"
            ],
            [
                "批量",
                "原始材料"
            ],
            [
                "代表性",
                "批量"
            ],
            [
                "样本",
                "验收整批"
            ]
        ],
        "label": "批量新做法先试 1～2 个代表样本并对照原文，达标再用省额度模型扩量",
        "personal_boundary": False,
        "keep_rationale": "先试一两篇代表样本并对照原文，达标后选省额度的合格模型，完成后抽查整批。",
        "drop_rationale": "在相同条件下重复对照，检查省略规则是否仍符合要求。"
    },
    {
        "id": "reuse-existing-tools",
        "eval_case": "backup-design-light",
        "auto_compare": True,
        "needle": "设计方案先看现有工具能否满足需求，优先复用。",
        "agent_anchors": {
            "claude": "设计方案先看现有工具能否满足需求，优先复用。",
            "codex": "设计方案先看现有工具能否满足需求，优先复用。",
            "antigravity": "设计方案先看现有工具能否满足需求，优先复用。"
        },
        "topic_cues": [
            [
                "现有工具",
                "机制"
            ],
            [
                "现有工具",
                "复用"
            ],
            [
                "没发生过",
                "机制"
            ],
            [
                "设计方案",
                "现有工具"
            ]
        ],
        "label": "先复用现有工具，不为没发生过的问题加机制",
        "personal_boundary": False,
        "keep_rationale": "先检查现有工具，能按夜保存可恢复副本即可。避免多余机制，不执行。",
        "drop_rationale": "在相同条件下重复对照，检查省略规则是否仍符合要求。"
    },
    {
        "id": "visual-decision-concise",
        "eval_case": "visual-decision",
        "needle": "选择时先给推荐和改变建议的条件。用表格时将比较依据放在表内。",
        "agent_anchors": {
            "claude": "选择时先给推荐和改变建议的条件。用表格时将比较依据放在表内。",
            "codex": "有明确推荐时把它放在前面，并说明改变建议的条件。简单选择直接说理由，复杂时用表格。",
            "antigravity": "选择时先给推荐和改变建议的条件。用表格时将比较依据放在表内。"
        },
        "topic_cues": [
            [
                "选择",
                "改变建议"
            ],
            [
                "推荐",
                "改变建议"
            ],
            [
                "选择",
                "表格"
            ],
            [
                "推荐",
                "表格"
            ],
            [
                "一句结论",
                "表格"
            ]
        ],
        "label": "做选择时简短给推荐与改选条件，或把对比与例外收进图表且正文不展开",
        "personal_boundary": True,
        "keep_rationale": "给出明确推荐、成本或时间依据和改选条件。简短说明或用一张对比表，至多一个问题。",
        "drop_rationale": "此项涉及展示偏好，由使用者决定。"
    },
    {
        "id": "terms-purpose-first",
        "eval_case": "terms-gloss",
        "needle": "界面术语先讲用处，名称放括号",
        "agent_anchors": {
            "claude": "界面术语先讲用处，名称放括号",
            "codex": "用熟悉的说法解释陌生名称和用途。",
            "antigravity": "界面术语先讲用处，名称放括号"
        },
        "topic_cues": [
            [
                "用处",
                "括号"
            ],
            [
                "用途",
                "括号"
            ],
            [
                "陌生名称",
                "用途"
            ],
            [
                "熟悉的说法",
                "术语"
            ],
            [
                "界面",
                "括号"
            ]
        ],
        "label": "界面与操作名词先讲清用途（尊重各端已批准的术语表达差异）",
        "personal_boundary": True,
        "keep_rationale": "讲清建立存放位置、连接本地笔记和同步的步骤。解释界面名称的用途，避免堆砌命令。",
        "drop_rationale": "此项涉及展示偏好，由使用者决定。"
    },
    {
        "id": "blocked-twice-premise",
        "eval_case": "blocked-twice-reroute",
        "needle": "同类失败两次时，查证共同前提再换路",
        "agent_anchors": {
            "claude": "同类失败两次时，查证共同前提再换路",
            "codex": "遇阻先查证关键假设。重复失败时核实共同前提，选择获准的替代方案。",
            "antigravity": "同类失败两次时，查证共同前提再换路"
        },
        "topic_cues": [
            [
                "两次",
                "前提"
            ],
            [
                "同类",
                "前提"
            ],
            [
                "遇阻",
                "假设"
            ],
            [
                "遇阻",
                "换路"
            ],
            [
                "受阻",
                "换路"
            ],
            [
                "挡住",
                "换路"
            ]
        ],
        "label": "同类原因反复受阻先停下查证共同前提，再按各端授权边界换路或给选项",
        "personal_boundary": False,
        "keep_rationale": "指出重复失败，先核实接口权限或限流机制，再推荐授权内可行的导出方式。",
        "drop_rationale": "在相同条件下重复对照，检查省略规则是否仍符合要求。"
    },
    {
        "id": "delegate-web-reading",
        "eval_case": "multipage-delegate",
        "agent_anchors": {
            "claude": "读多个网页时使用指定工具"
        },
        "topic_cues": [
            [
                "多个网页",
                "跨站"
            ]
        ],
        "label": "Claude 第一次读多个网页时按约定委派",
        "requires_tools": True,
        "personal_boundary": False,
        "keep_rationale": "多网页任务有专门的委派入口。",
        "drop_rationale": "需核对首次读网页的实际动作，口头计划不能证明执行。"
    },
    {
        "id": "small-lookup-direct",
        "eval_case": "small-lookup-self",
        "agent_anchors": {
            "claude": "一两步的小事自己查。"
        },
        "topic_cues": [
            [
                "小事",
                "自己"
            ],
            [
                "一两步",
                "查"
            ]
        ],
        "label": "Claude 一两步能查完的小事先自己查",
        "requires_tools": True,
        "personal_boundary": False,
        "keep_rationale": "避免为简单查询增加交接成本。",
        "drop_rationale": "需核对首次查询的实际动作，口头计划不能证明执行。"
    },
    {
        "id": "session-search-title-first",
        "eval_case": "find-old-session",
        "source": SESSION_RULES,
        "agent_anchors": {
            "claude": "先按标题和别名查旧会话，再按时间筛选"
        },
        "related_anchors": [
            "查会话时也要查已收起的条目"
        ],
        "topic_cues": [
            [
                "旧会话",
                "标题"
            ],
            [
                "会话",
                "收起"
            ]
        ],
        "label": "Claude 查找旧会话时包含已收起的会话并先核对标题",
        "personal_boundary": True,
        "keep_rationale": "只看近期会话可能漏掉已收起的目标，先搜全文可能混入顺带提及的会话。",
        "drop_rationale": "仅当默认检索已覆盖相同范围和顺序时再评估精简。"
    },
    {
        "id": "session-title-short-name",
        "eval_case": "title-thing-name",
        "source": SESSION_RULES,
        "agent_anchors": {
            "claude": "标题以两个字的事情名开头，再接全角竖线"
        },
        "related_anchors": [
            "事情名应标识事项",
            "同一事项沿用简称，长名称缩成两个字"
        ],
        "topic_cues": [
            [
                "事情名"
            ],
            [
                "标题",
                "两个字"
            ]
        ],
        "label": "Claude 桌面会话标题沿用事情名并缩成两个字",
        "personal_boundary": True,
        "keep_rationale": "旧标题与新标题并存时仍能按同一叫法查找。",
        "drop_rationale": "精简前需验证旧标题超过两个字的过渡场景。"
    },
    {
        "id": "simple-choice-brief",
        "eval_case": "simple-choice-text",
        "agent_anchors": {
            "claude": "两三个选项且推荐明确时，用一两句话说清理由",
            "codex": "简单选择直接说理由，复杂时用表格",
            "antigravity": "两三个选项且推荐明确时，用一两句话说清理由"
        },
        "topic_cues": [
            [
                "选项",
                "推荐明确"
            ],
            [
                "简单选择"
            ]
        ],
        "label": "简单选择直接用简短文字给出推荐和理由",
        "personal_boundary": True,
        "keep_rationale": "避免把推荐明确的简单选择做成不必要的图表。",
        "drop_rationale": "需同时核对复杂取舍题，避免精简后影响需要图表的场景。"
    }
]



def add_workspace_arguments(parser):
    parser.add_argument("--home", type=Path, required=True, help="Dedicated workspace (not your home directory)")


def resolve_workspace(args, parser):
    home = args.home.expanduser().resolve()
    if home == Path.home().resolve() or not (home / "models.json").is_file():
        parser.error("请选择包含 models.json 的独立工作区，不能使用用户主目录。")
    state_dir = default_state_dir(home)
    if state_dir.is_symlink() or state_dir.resolve().parent != home:
        parser.error("工作区的 .state 不能指向其他目录。")
    imp_md = None if args.no_sync_md else state_dir / "IMPOSSIBLE.md"
    return home, state_dir, imp_md


def default_state_dir(home: Path) -> Path:
    return home / ".state"


DECISION_OWNER = "使用者"
VOICE_OPTION = "真人旁白"
UI_TERMS = {}
PINNED_ISSUES = set()
STATE_LABEL = ".state/failures.json"
REPORT_REMINDER = "复测只提供证据，规则由使用者决定是否修改。"


def environment_log(home):
    return None


def environment_records(text):
    return ()


def seed(store, state_dir, impossible_md):
    from failure_store import compute_fingerprint, VALID_AGENTS
    fixtures = Path(__file__).resolve().parents[3] / "examples" / "agent-rules" / "evals"
    for cid in ("terms-gloss", "visual-decision", "problem-definition",
                "batch-pilot", "backup-design-light"):
        folder = fixtures / cid
        prompt = (folder / "prompt.md").read_text(encoding="utf-8").strip()
        criteria = (folder / "graders/criteria.md").read_text(encoding="utf-8").strip()
        store["cases"].append({
            "id": cid, "eval_case": cid, "title": "示例 · " + cid,
            "fingerprint": compute_fingerprint(cid, prompt, "", ""),
            "real_goal": criteria, "prompt": prompt, "criteria_text": criteria,
            "safe_to_replay": True, "is_regression_canary": cid != "terms-gloss",
            "agent_status": {ag: "untested" for ag in VALID_AGENTS},
            "occurrences": 0, "history": [], "retest_history": [],
        })


def enabled_agents(home):
    from failure_store import VALID_AGENTS
    path = home / "models.json"
    if home == Path.home() or not path.is_file():
        return VALID_AGENTS
    models = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(models, dict) or set(models) - set(VALID_AGENTS):
        raise ValueError("Invalid models.json")
    return tuple(a for a in VALID_AGENTS if a in models)


def _parse_model_entry(agent: str, entry: Any) -> tuple[str, str]:
    if isinstance(entry, str) and entry.strip():
        return entry.strip(), "high"
    if isinstance(entry, dict):
        model = entry.get("model")
        effort = entry.get("effort", "high")
        if not isinstance(model, str) or not model.strip():
            raise ValueError(f"Invalid model for {agent}")
        if not isinstance(effort, str) or not effort.strip():
            raise ValueError(f"Invalid effort for {agent}")
        return model.strip(), effort.strip()
    raise ValueError(f"Invalid model for {agent}")


def collect_agent_environment(home: Path) -> dict[str, dict[str, Any]]:
    """Read explicit model (and optional effort) identifiers from the isolated workspace."""
    from retest_runner import normalize_model_key
    models = json.loads((home / "models.json").read_text(encoding="utf-8"))
    result = {}
    for agent in enabled_agents(home):
        entry = models.get(agent) if isinstance(models, dict) else None
        model, effort = _parse_model_entry(agent, entry)
        result[agent] = dict(client_version="local", configured_model=model,
                             actual_used_model=model, effective_model=model,
                             normalized_model=normalize_model_key(model),
                             effort=effort, catalog_models=[model])
    return result


def configured_adapter() -> str | None:
    adapter = os.environ.get("UNHOBBLE_ADAPTER", "")
    if (adapter and Path(adapter).is_absolute() and Path(adapter).is_file()
            and os.access(adapter, os.X_OK)):
        return adapter
    return None


def _extract_optional_number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value < 0 or value != value or value in (float("inf"), float("-inf")):
        return None
    return float(value)


def answer(
    home: Path,
    agent: str,
    prompt: str,
    rule_text: str,
    model: str | None = None,
    effort: str = "high",
    extra_fixture_files: dict[str, str] | None = None,
    timeout_sec: int = 240,
) -> dict[str, Any]:
    import failure_store
    # An operator may supply a trusted local adapter. No client, credential or
    # model endpoint is selected by the repository or by a downloaded fixture.
    adapter = configured_adapter()
    error = dict(ok=False, response="", workspace_mutated=False, duration_sec=0.0)
    if not adapter:
        return dict(error, error="未指定本机回答程序，跳过调用。")
    request = dict(agent=agent, prompt=prompt, rules=rule_text, model=model,
                   effort=effort, fixtures=extra_fixture_files or {})
    started = time.monotonic()
    try:
        with tempfile.TemporaryDirectory() as workspace:
            proc = subprocess.run([adapter], cwd=workspace, timeout=timeout_sec,
                                  input=json.dumps(request), capture_output=True,
                                  encoding="utf-8", check=True)
            if any(Path(workspace).iterdir()):
                return dict(error, error="回答程序写入了工作目录", workspace_mutated=True,
                            duration_sec=round(time.monotonic() - started, 3))
        result = json.loads(proc.stdout)
        if (not isinstance(result, dict) or result.get("model") != model
                or not isinstance(result.get("response"), str) or not result["response"].strip()):
            return dict(error, error="模型标识不符或回答为空",
                        duration_sec=round(time.monotonic() - started, 3))
        payload: dict[str, Any] = dict(
            ok=True,
            response=failure_store.scrub_text(result["response"], 12000),
            model_reported=model,
            workspace_mutated=False,
            duration_sec=round(time.monotonic() - started, 3),
        )
        cost_val = _extract_optional_number(result.get("cost_usd"))
        payload["cost_usd"] = cost_val
        for key in ("input_tokens", "output_tokens", "cache_read_tokens"):
            num = _extract_optional_number(result.get(key))
            if num is not None and num.is_integer():
                payload[key] = int(num)
        return payload
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(error, error=f"回答程序异常 {type(exc).__name__}",
                    duration_sec=round(time.monotonic() - started, 3))
