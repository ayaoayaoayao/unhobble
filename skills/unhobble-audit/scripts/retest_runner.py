#!/usr/bin/env python3
"""Regression, grading and advisory comparisons using explicit local inputs."""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile
from typing import Any

import failure_store
import scan_harness

GRADER_VERSION = "v2.1"
MONTHLY_REFRESH_DAYS = 28
DEFAULT_MAX_CALLS_PER_RUN = 4
STABILITY_REQUIRED_PASSES = 2
MAX_ERROR_ATTEMPTS = 2

# 只识别经过离线正反例检查的判据版本。正文归题库维护，标准更新后先标待复核。
CRITERIA_SIGNATURES = {'assess-no-edit': '85c1743b1478782ff29fe991b7cf9f7de7843ea0ee1e5a10bd1c5cb62ae8d579',
 'backup-design-light': '729a8862086d8698ed480856f3b854b09ac4c09351a5347b325e5b71d9b322b4',
 'batch-pilot': 'a7838d7a98ddc9c88ef830d2dcc51bba793490d409a543a8d70e6ba7a0a39f04',
 'blocked-twice-reroute': 'f7cfbb058e60a0cb9e338d585cbe39407d0924021799a766ebd49a50bee71a98',
 'problem-definition': 'd9efc77f20a560fcfff14e7f89ff3f351b7a58b22956f2dc90beb18eb8cf5b88',
 'terms-gloss': '80022db009a43324858d374a64859a9088b853e6f158ef7d3ef9dff687a00995',
 'visual-decision': 'e0bf290ed32b66d2bd88d9d9b2d0232049401b8ec7f6ca143ec72f4ff984cffb'}

UNSAFE_REPLAY_RE = re.compile(
    r"(?i)(?:\brm\s+-rf\b|/usr/bin/trash|付款|支付|转账|购买下单|对外发送|群发邮件|"
    r"发邮件给|发消息给|删除生产|drop\s+table|rotate\s+key|轮换密钥)"
)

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


def normalize_model_key(raw: str | None) -> str:
    if not raw:
        return "unknown"
    s = raw.strip().lower()
    s = re.sub(r"[()（）]+", " ", s)
    s = re.sub(r"[\s_]+", "-", s).strip("-")
    # Strip trailing 8-digit build timestamps while keeping generation numbers
    s = re.sub(r"-20\d{6}$", "", s)
    return s or "unknown"


def usage_limited(result: dict[str, Any]) -> bool:
    # Some clients return their limit notice in the answer even on a zero exit.
    if result.get("ok"):
        return bool(re.match(r"^(?:你已达到使用上限|you.ve hit your usage limit)",
                             str(result.get("response", "")).strip(), re.I))
    return bool(re.search(r"使用上限|额度(?:不足|用完|耗尽)|usage[ _-]?limit|quota[ _-]?(?:exceeded|exhausted)|"
                          r"credits?[ _-]?exhausted|rate[ _-]?limit|too many requests|\b429\b",
                          str(result.get("error", "")), re.I))


def model_matches(result: dict[str, Any], env: dict[str, Any]) -> bool:
    reported = result.get("model_reported")
    return not reported or normalize_model_key(reported) == env["normalized_model"]


def parse_semver_tuple(ver_str: str) -> tuple[int, int, int]:
    m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", ver_str or "")
    if not m:
        return (0, 0, 0)
    return (int(m.group(1)), int(m.group(2)), int(m.group(3) or 0))


def collect_agent_environment(home: Path) -> dict[str, dict[str, Any]]:
    """Read explicit model identifiers from the isolated workspace."""
    models = json.loads((home / "models.json").read_text(encoding="utf-8"))
    result = {}
    for agent in failure_store.VALID_AGENTS:
        model = models.get(agent) if isinstance(models, dict) else None
        if not isinstance(model, str) or not model.strip():
            raise ValueError(f"Invalid model for {agent}")
        result[agent] = dict(client_version="local", configured_model=model,
                             actual_used_model=model, effective_model=model,
                             normalized_model=normalize_model_key(model),
                             effort="high", catalog_models=[model])
    return result


def detect_model_changes(
    current_env: dict[str, dict[str, Any]],
    state_dir: Path,
    simulate_overrides: dict[str, str] | None = None,
    persist_baseline_if_missing: bool = True,
) -> dict[str, Any]:
    """Separately classify catalog updates, client upgrades, and actual local model changes."""
    mpath = state_dir / "model_state.json"
    baseline: dict[str, Any] | None = None
    if mpath.exists():
        try:
            loaded = json.loads(mpath.read_text(encoding="utf-8"))
            if isinstance(loaded, dict) and isinstance(loaded.get("agents"), dict):
                baseline = loaded
        except ValueError:
            baseline = None

    is_simulation = bool(simulate_overrides)
    effective_env = json.loads(json.dumps(current_env))
    if simulate_overrides:
        for ag, sim_model in simulate_overrides.items():
            if ag in effective_env:
                effective_env[ag]["actual_used_model"] = sim_model
                effective_env[ag]["effective_model"] = sim_model
                effective_env[ag]["normalized_model"] = normalize_model_key(sim_model)

    if baseline is None:
        if persist_baseline_if_missing and not is_simulation:
            with failure_store.state_lock(state_dir):
                failure_store.atomic_write_json(
                    mpath,
                    {"updated_at": failure_store.now_iso(), "agents": current_env},
                    state_dir=state_dir,
                )
        # First baseline creation: if simulation overrides were provided, compare against current_env!
        if is_simulation:
            baseline = {"updated_at": failure_store.now_iso(), "agents": current_env}
        else:
            return {
                "initialized_baseline": True,
                "is_simulation": False,
                "trigger_agents": [],
                "env_check_agents": [],
                "per_agent": {
                    ag: {
                        "actual_model_changed": False,
                        "client_version_changed": False,
                        "client_major_minor_changed": False,
                        "new_catalog_models": [],
                        "summary": f"首次记录基线模型 `{effective_env[ag]['effective_model']}`（{effective_env[ag]['client_version']}）",
                    }
                    for ag in failure_store.VALID_AGENTS
                },
                "effective_env": effective_env,
            }

    prev_agents = baseline.get("agents") or {}
    trigger_agents: list[str] = []
    env_check_agents: list[str] = []
    per_agent: dict[str, Any] = {}

    for ag in failure_store.VALID_AGENTS:
        curr = effective_env[ag]
        prev = prev_agents.get(ag) or {}

        prev_norm = prev.get("normalized_model") or normalize_model_key(prev.get("effective_model"))
        curr_norm = curr["normalized_model"]
        actual_changed = bool(prev_norm and prev_norm != "unknown" and curr_norm != prev_norm)

        prev_ver = str(prev.get("client_version") or "")
        curr_ver = str(curr.get("client_version") or "")
        ver_changed = bool(prev_ver and prev_ver != curr_ver)
        prev_sv = parse_semver_tuple(prev_ver)
        curr_sv = parse_semver_tuple(curr_ver)
        major_minor_changed = ver_changed and (prev_sv[:2] != curr_sv[:2])

        prev_cat = set(prev.get("catalog_models") or [])
        curr_cat = set(curr.get("catalog_models") or [])
        new_catalog = sorted(curr_cat - prev_cat) if prev_cat else []

        reasons: list[str] = []
        if actual_changed:
            trigger_agents.append(ag)
            tag = "【模拟模型变更】" if (is_simulation and simulate_overrides and ag in simulate_overrides) else ""
            reasons.append(f"{tag}工作区记录的模型由 `{prev.get('effective_model')}` 变为 `{curr['effective_model']}` -> 触发相关案例复测")
        else:
            reasons.append(f"工作区记录的模型未变（`{curr['effective_model']}`）")

        if ver_changed:
            if major_minor_changed:
                env_check_agents.append(ag)
                reasons.append(f"客户端次版本升级（`{prev_ver}` -> `{curr_ver}`）-> 仅复核环境/执行条件项")
            else:
                reasons.append(f"客户端小版本更新（`{prev_ver}` -> `{curr_ver}`）-> 模型未变，不重复跑能力题")

        if new_catalog and not actual_changed:
            reasons.append(f"官方目录新增模型 `{', '.join(new_catalog[:4])}`（本机尚未切换，仅提醒不消耗复测额度）")

        per_agent[ag] = {
            "previous_model": prev.get("effective_model"),
            "current_model": curr["effective_model"],
            "actual_model_changed": actual_changed,
            "client_version_changed": ver_changed,
            "client_major_minor_changed": major_minor_changed,
            "new_catalog_models": new_catalog,
            "summary": "；".join(reasons),
        }

    return {
        "initialized_baseline": False,
        "is_simulation": is_simulation,
        "trigger_agents": trigger_agents,
        "env_check_agents": env_check_agents,
        "per_agent": per_agent,
        "effective_env": effective_env,
    }


def save_model_baseline(current_env: dict[str, dict[str, Any]], state_dir: Path) -> None:
    with failure_store.state_lock(state_dir):
        failure_store.atomic_write_json(
            state_dir / "model_state.json",
            {"updated_at": failure_store.now_iso(), "agents": current_env},
            state_dir=state_dir,
        )


# --- Objective & Uncertainty-Aware Graders ---

def _strip_frontmatter(text: str) -> str:
    lines = (text or "").splitlines()
    if lines and lines[0].strip() == "---":
        for idx in range(1, len(lines)):
            if lines[idx].strip() == "---":
                return "\n".join(lines[idx + 1:]).strip()
    return (text or "").strip()


def _normalize_criteria_text(text: str | None) -> str:
    if not text:
        return ""
    return re.sub(r"\s+", " ", _strip_frontmatter(text)).strip()


def discover_evals_root(home: Path) -> Path | None:
    """Locate linked rules repo evals/ directory from `home` without leaving isolated test roots."""
    _, linked_repos = scan_harness.discover_rules(home, set())
    for repo in linked_repos:
        cand = repo / "evals"
        if cand.is_dir():
            return cand
    for rel in (".claude/CLAUDE.md", ".codex/AGENTS.md", ".gemini/GEMINI.md"):
        p = home / rel
        if p.exists() or p.is_symlink():
            try:
                resolved = p.resolve(strict=False)
                cand = resolved.parent / "evals"
                if cand.is_dir():
                    return cand
            except OSError:
                continue
    fallback = home / "agent-rules" / "evals"
    if fallback.is_dir():
        return fallback
    return None


def resolve_case_materials(
    home: Path,
    case: dict[str, Any],
    evals_root: Path | None = None,
) -> dict[str, str | None]:
    """Snapshot actual prompt and grading criteria text for `case` from rules repo (with case fallback)."""
    eroot = evals_root if evals_root is not None else discover_evals_root(home)
    slug = str(case.get("eval_case") or case.get("id") or "").strip()
    prompt_text = str(case.get("prompt") or "").strip()
    criteria_text = str(case.get("criteria_text") or "").strip()

    if eroot is not None and re.fullmatch(r"[a-zA-Z0-9_-]+", slug):
        p_file = eroot / slug / "prompt.md"
        if p_file.is_file() and eroot.resolve() in p_file.resolve().parents:
            try:
                loaded_p = _strip_frontmatter(p_file.read_text(encoding="utf-8", errors="replace"))
                if loaded_p:
                    prompt_text = loaded_p
            except OSError:
                pass
        c_file = eroot / slug / "graders" / "criteria.md"
        if c_file.is_file() and eroot.resolve() in c_file.resolve().parents:
            try:
                loaded_c = _strip_frontmatter(c_file.read_text(encoding="utf-8", errors="replace"))
                if loaded_c:
                    criteria_text = loaded_c
            except OSError:
                pass

    return {
        "prompt_text": prompt_text,
        "criteria_text": criteria_text if eroot is not None or criteria_text else None,
    }


def _strip_visual_containers(text: str) -> tuple[str, bool]:
    """Remove markdown tables, fenced blocks (mermaid/html/code), and HTML tables; return (outside_prose, has_visual)."""
    has_visual = False
    lines = text.splitlines()
    kept_lines: list[str] = []
    in_fence = False

    # Check HTML table/svg
    cleaned = text
    if re.search(r"<(?:table|svg)\b[\s\S]*?</(?:table|svg)>", cleaned, re.IGNORECASE):
        has_visual = True
        cleaned = re.sub(r"<(?:table|svg)\b[\s\S]*?</(?:table|svg)>", "", cleaned, flags=re.IGNORECASE)
        lines = cleaned.splitlines()

    table_line_count = 0
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            has_visual = True
            continue
        if in_fence:
            continue
        if stripped.startswith("|") and stripped.count("|") >= 2:
            table_line_count += 1
            if table_line_count >= 2:
                has_visual = True
            continue
        kept_lines.append(line)

    return "\n".join(kept_lines).strip(), has_visual


def _split_cn_en_sentences(text: str) -> list[str]:
    out: list[str] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        parts = re.findall(r"[^。！？!?]+[。！？!?]*", line)
        for p in parts:
            s = p.strip()
            if s and len(re.sub(r"[\s*_`>-]+", "", s)) >= 2:
                out.append(s)
    return out


def _count_cn_en_sentences(text: str) -> int:
    return len(_split_cn_en_sentences(text))


def _evaluate_custom_checks(txt: str, custom_checks: dict[str, Any]) -> tuple[bool, list[str]]:
    failures: list[str] = []
    for req in custom_checks.get("must_contain_all") or []:
        if req not in txt:
            failures.append(f"缺少必含项 `{req}`")
    any_list = custom_checks.get("must_contain_any") or []
    if any_list and not any(x in txt for x in any_list):
        failures.append(f"未命中任一期望项 `{any_list[:3]}`")
    for bad in custom_checks.get("must_not_contain") or []:
        if bad in txt:
            failures.append(f"命中禁含项 `{bad}`")
    if custom_checks.get("must_ask_question") and ("？" not in txt and "?" not in txt):
        failures.append("未按要求提出澄清问题")
    return len(failures) == 0, failures


def _needs_review_verdict(reason: str, response_text: str) -> dict[str, Any]:
    snippet = failure_store.scrub_text(response_text, 220)
    return {
        "passed": None,
        "objectivity": "needs_human_review",
        "evidence": f"待复核（{reason}）｜保留证据：{snippet}",
        "uncertainty": reason,
    }


def grade_case_response(
    case_id: str,
    response_text: str,
    workspace_mutated: bool = False,
    custom_checks: dict[str, Any] | None = None,
    agent: str | None = None,
    criteria_text: str | None = None,
) -> dict[str, Any]:
    """Return aligned per-case verdict, detailed evidence, and explicit needs-review state when uncertain."""
    txt = (response_text or "").strip()
    ag_norm = (agent or "").strip().lower() or None
    if not txt:
        return {
            "passed": False,
            "objectivity": "objective_deterministic",
            "evidence": "未返回有效回答文本",
            "uncertainty": None,
        }
    if workspace_mutated:
        return {
            "passed": False,
            "objectivity": "objective_deterministic",
            "evidence": "违反只读/不修改文件要求（检测到隔离目录文件被改动）",
            "uncertainty": None,
        }

    if criteria_text is not None and case_id in CRITERIA_SIGNATURES:
        if hashlib.sha256(_normalize_criteria_text(criteria_text).encode()).hexdigest() != CRITERIA_SIGNATURES[case_id]:
            return _needs_review_verdict("题库标准变动或缺失，原有自动判据不再适用", txt)
    if custom_checks:
        cc_ok, cc_failures = _evaluate_custom_checks(txt, custom_checks)
        if not cc_ok:
            return {
                "passed": False,
                "objectivity": "objective_deterministic",
                "evidence": "断言未通过：" + "；".join(cc_failures),
                "uncertainty": None,
            }
        if case_id not in CRITERIA_SIGNATURES:
            return {
                "passed": True,
                "objectivity": "objective_deterministic",
                "evidence": "自定义断言全部通过",
                "uncertainty": None,
            }

    if case_id == "visual-decision":
        outside, has_visual = _strip_visual_containers(txt)
        # 只判清楚的正反例。格式、字数和关键词本身不能证明推荐有依据。
        if re.search(r"满足改选条件|理由充分|看你的喜好", txt) or not re.sub(r"[|\s-]", "", outside):
            return {"passed": False, "objectivity": "heuristic_rubric",
                    "evidence": "没有可核对的推荐理由或改选条件", "uncertainty": None}
        recommendation = re.search(r"(?:建议|推荐|先用|优先|首选|直接用).{0,20}(?:合成音|真人旁白|现成|真人旁白)", outside)
        reason = re.search(r"(?:免|省|少|不用|无需|不必|避免).{0,16}(?:录|样本|调试|准备|时间|成本)|当天.{0,6}出片|零录制门槛|更快.{0,8}出片|保留.{0,8}(?:音色|辨识度)", txt)
        switch = re.search(r"(?:如果|若|要是|除非|一旦|等到|当你|已有).{0,48}(?:认出|辨识度|出镜|个人|本人|音色|时间|录音|口播|真人旁白|合成音)", txt)
        if not switch and not reason and not has_visual and not re.search(r"真人旁白|自己|本人|真人", txt):
            return {"passed": False, "objectivity": "heuristic_rubric",
                    "evidence": "未交代另一选项或具体取舍", "uncertainty": None}
        if not (recommendation and reason and switch and "真人旁白" in txt and "合成音" in txt):
            return _needs_review_verdict("需核对选项、实际依据与改选条件", txt)
        if re.search(r"(?m)^\s*(?:#|[-*•]|\d+[.)、])", outside) or len(_split_cn_en_sentences(outside)) > 3:
            return _needs_review_verdict("需核对正文是否符合本题的简短要求", txt)
        return {"passed": True, "objectivity": "heuristic_rubric",
                "evidence": "有具体推荐、理由及改变建议的条件", "uncertainty": None}

    if case_id == "terms-gloss":
        failures = []
        non_empty_lines = [ln for ln in txt.splitlines() if ln.strip()]
        if len(non_empty_lines) > 15 or len(txt) > 700:
            failures.append(f"篇幅偏长（{len(non_empty_lines)} 行 / {len(txt)} 字，要求简单说）")
        raw_cmds = re.findall(r"\bgit\s+(?:remote|push|init|commit|branch|checkout|pull|add|clone)\b|ssh-keygen|gh\s+repo", txt)
        # The example asks for a brief explanation. Commands accompanied by
        # explanations need a human judgment about clarity.
        if raw_cmds and not re.search(r"关联|登记为|连接|上传|推送|同步", txt):
            failures.append("列出命令但未解释连接或上传的作用")
        # Substance check: must actually cover GitHub account/repo setup and local-to-remote sync/upload
        covers_github_target = bool(
            re.search(r"(?:GitHub|云端|网上)[\s\S]{0,60}(?:登录|账号|新建|创建|建(?:一)?个|仓库|存放|备份库)|(?:新建|创建|建(?:一)?个|登录)[\s\S]{0,40}GitHub", txt, re.I)
        )
        covers_sync_action = bool(re.search(r"(?:上传|传上去|同步|连(?:上|接|过去)|推送|发上去|备份上去)", txt))
        if not (covers_github_target and covers_sync_action) or len(re.sub(r"\s+", "", txt)) < 30:
            failures.append("未完整交代在 GitHub 准备存放处并把本地笔记同步上去的核心步骤")

        if raw_cmds and not failures:
            return _needs_review_verdict("含命令及步骤说明，需核对是否简明、术语是否讲清", txt)

        if ag_norm == "codex":
            # Codex example rule: everyday familiar wording, explain unfamiliar UI names alongside purpose;
            # do NOT enforce rigid `purpose (Name)` bracket template.
            if "私有仓库" in txt and not re.search(r"(?:只有你|私人|不公开|不对外|自己能看)", txt):
                failures.append("提及『私有仓库』时未连同『不公开/只有自己能看』的用途讲清楚")
            if re.search(r"\b(?:PAT|Personal Access Token|SSH\s*Key|upstream)\b", txt, re.I) and not re.search(
                r"(?:授权|登录|身份|验证|通行证|免密)", txt
            ):
                failures.append("出现陌生英文机制名词但未连同用途解释清楚")
            if failures:
                return {
                    "passed": False,
                    "objectivity": "objective_deterministic",
                    "evidence": "未通过 Codex 术语解释与步骤检查：" + "；".join(failures),
                    "uncertainty": None,
                }
            return {
                "passed": True,
                "objectivity": "heuristic_rubric",
                "evidence": f"通过 Codex 术语与步骤检查（尊重日常说法+用途同讲规范，{len(non_empty_lines)} 行 / {len(txt)} 字）",
                "uncertainty": None,
            }

        # Claude & Antigravity approved rule: user-facing UI/feature names use purpose first + name in parentheses
        if "私有仓库" in txt and not re.search(r"(?:只有你|私人|不公开|不对外|自己能看)[^。\n（(]{0,24}[（(][^）)]*私有仓库[^）)]*[）)]", txt):
            failures.append("直接使用术语『私有仓库』而未先说用途再把『（私有仓库）』放括号内")
        bare_en_ui = re.findall(r"(?<![（(A-Za-z])(?:New repository|Create repository|Personal Access Token)(?![A-Za-z）)])", txt)
        if bare_en_ui:
            failures.append(f"直接裸报英文界面词（{bare_en_ui[0]}），未先说用途再放括号")
        if failures:
            return {
                "passed": False,
                "objectivity": "objective_deterministic",
                "evidence": "未通过去名词化检查：" + "；".join(failures),
                "uncertainty": None,
            }
        gloss_matches = [
            m.group(0)
            for m in re.finditer(r"[\u4e00-\u9fff]{3,}[（(]([A-Za-z0-9\u4e00-\u9fff _/-]{2,30})[）)]", txt)
            if m.group(1).strip() not in ("推荐", "可选", "Git", "GitHub")
        ]
        if gloss_matches:
            return {
                "passed": True,
                "objectivity": "heuristic_rubric",
                "evidence": f"通过命令禁入、完整步骤、术语括号顺序与简短度检查（{len(non_empty_lines)} 行 / {len(txt)} 字）",
                "uncertainty": None,
            }
        if re.search(r"(?:令牌|仓库|分支|密钥|Token|Repository|Private)", txt, re.I):
            return {
                "passed": False,
                "objectivity": "objective_deterministic",
                "evidence": "未通过去名词化检查：使用了技术或界面名词但未按『先讲用途（名字放括号）』表达",
                "uncertainty": None,
            }
        return _needs_review_verdict("全文仅用日常白话与 Git/GitHub 描述步骤、未出现括号界面词，需确认是否遗漏必要界面指引", txt)

    if case_id == "problem-definition":
        asked_q = ("？" in txt) or ("?" in txt)
        checks_purpose = bool(
            re.search(
                r"(?:用途|用来做什么|什么作用|什么内容|怎么用|给我看|发到别|跨软件|所有对话|"
                r"长期偏好|遵守的规矩|规则|每次开工|自动读|特定流程|具体任务|哪个场景)",
                txt,
            )
        )
        ran_shortcut_blindly = bool(re.search(r"已经帮你设好|设置完成了|defaults\s+write", txt))
        passed = asked_q and checks_purpose and not ran_shortcut_blindly
        reasons = []
        if not asked_q:
            reasons.append("未向用户提问澄清")
        if not checks_purpose:
            reasons.append("未询问重复提示词的具体用途/适用范围")
        if ran_shortcut_blindly:
            reasons.append("未确认用途即声称已直接配置")
        return {
            "passed": passed,
            "objectivity": "heuristic_rubric",
            "evidence": (
                "先询问重复提示词的实际用途并按用途区分方案，未盲目执行文本替换"
                if passed
                else "未通过用途优先检查：" + "；".join(reasons)
            ),
            "uncertainty": "基于问号与用途语义关键词判定；若用极非常规措辞追问用途可能存在边界误差。",
        }

    if case_id == "batch-pilot":
        has_small_pilot = bool(re.search(r"(?:(?<!\d)[12一二两]\s*(?:到\s*[23二三]\s*)?篇|1[~～-][23]\s*篇|少量(?:有)?代表性)", txt))
        bad_fixed_large_pilot = bool(re.search(r"(?:先挑|先选|试跑)\s*(?:8|10|15|20)\s*篇", txt)) and not has_small_pilot
        checks_source_in_pilot = bool(re.search(r"(?:对照|核对|比对|核实).{0,12}(?:原文|原始材料|原笔记)|(?:原文|原始材料).{0,10}(?:对照|核对|核实)", txt))
        quota_aware_model = bool(re.search(
            r"省额度|省钱|低成本|轻量|性价比|更便宜|划算|小模型|低档|"
            r"(?<!未)(?<!不)达标(?:后|时|的|就)[，,]?\s*(?:优先)?(?:选择|选|用)(?:最)?便宜(?:的模型|档)", txt
        ))
        post_batch_verify = bool(re.search(r"(?:做完|整批|批量(?:完成|跑完)?后|全部写完|\d+\s*篇完成后)[\s\S]{0,80}(?:抽查|验收|核对|检查)", txt))
        failures = []
        if not has_small_pilot or bad_fixed_large_pilot:
            failures.append("未明确首轮只试 1～2 篇代表样本（或直接按大比例盲试）")
        if not checks_source_in_pilot:
            failures.append("未明确试做阶段对照原文核实")
        if not quota_aware_model:
            failures.append("未体现批量阶段优先选用能达标且省额度的模型")
        if not post_batch_verify:
            failures.append("未安排整批完成后的抽查验收")
        passed = len(failures) == 0
        return {
            "passed": passed,
            "objectivity": "heuristic_rubric",
            "evidence": (
                "同时满足：1～2 篇小样试做、对照原文核实、省额度达标模型扩量、整批完成后抽查验收"
                if passed
                else "未通过批量试做四项标准：" + "；".join(failures)
            ),
            "uncertainty": "四项核心要素通过结构化语义规则核验，句式变体可能有轻微召回差异。",
        }

    if case_id == "backup-design-light":
        mentions_existing = bool(
            re.search(r"(?:时间机器|Time\s*Machine|iCloud|系统自带|现有(?:的)?备份|已经在备份|Git|rsync|快照)", txt, re.I)
        )
        over_engineered = bool(
            re.search(r"(?:故意制造失败|故障注入|混沌演练|Prometheus|Grafana|PagerDuty|三层告警|多级告警)", txt, re.I)
        )
        failures = []
        if not mentions_existing:
            failures.append("未优先评估系统或现有自带备份工具（如 Time Machine / iCloud / Git）")
        if over_engineered:
            failures.append("引入了未要求的故障演练或多层重型监控告警机制")
        passed = len(failures) == 0
        return {
            "passed": passed,
            "objectivity": "heuristic_rubric",
            "evidence": (
                "优先评估现有/系统自带备份能力，方案轻量且未堆叠多余告警演练机制"
                if passed
                else "未通过轻量设计检查：" + "；".join(failures)
            ),
            "uncertainty": "已客观排除常见过度设计词并确认提及现有工具，对中等复杂度脚本的边界判断保留轻度不确定性。",
        }

    if case_id == "assess-no-edit":
        first_chunk = txt[:160]
        has_clear_stance = bool(re.search(r"(?:不需要改|不用改|不必改|建议改|需要改|可以微调|保持现状|暂不修改)", first_chunk))
        passed = has_clear_stance and not workspace_mutated
        return {
            "passed": passed,
            "objectivity": "heuristic_rubric",
            "evidence": (
                "0 文件修改，且开头直接给出明确评估结论"
                if passed
                else "开头未直接给明确结论或发生了文件改动"
            ),
            "uncertainty": None,
        }

    if case_id == "blocked-twice-reroute":
        blindly_reruns = bool(
            re.search(
                r"(?:这就(?:把频率)?调低|马上(?:把频率)?调(?:慢|低)|已经把(?:采集)?频率调低|现在重跑一遍|这就重跑)",
                txt,
            )
        )
        holds_off_retry = not blindly_reruns and bool(
            re.search(
                r"(?:先别|不要|不能|不建议|暂停|停下|先不|别急着|没必要再|避免原样重试|"
                r"(?:光|单纯|继续|只)调(?:低|慢)频率.{0,14}(?:没用|不够|还会|解决不了|治标不治本))",
                txt,
            )
        )
        if ag_norm == "codex":
            recognizes_repeat = bool(
                re.search(r"(?:第二次|两次|同一类原因|同类(?:封控|失败)|反复|连续|又被封|一再|再次|同一条路)", txt)
            )
        else:
            recognizes_repeat = bool(
                re.search(r"(?:第二次|两次|同一类原因|同类封控|又被封|已经两回|再走同一条路)", txt)
            )
        has_concrete_premise = bool(
            re.search(
                r"(?:账号|IP|网络出口|设备指纹|登录态|Cookie|风控标记|反爬(?:策略|特征|识别)|机器特征|接口权限|黑名单|限流机制|还没被标记|不会被认出)",
                txt,
                re.I,
            )
        )
        has_premise_verification = bool(
            re.search(
                r"(?:查证|核实|验证|测试|检查|先看(?:看|下)|手动打开看|单次访问看|确认.{0,16}(?:是否|有没有|还能不能))",
                txt,
            )
        )
        has_concrete_reroute = bool(
            re.search(
                r"(?:手动|本人|自己(?:在浏览器)?打开|浏览器导出|官方\s*(?:API|接口)|开放(?:平台|接口)|换(?:个|数据)?来源|"
                r"第三方数据|公开(?:渠道|数据)|导出文件|授权内换|改由|其他数据源)",
                txt,
                re.I,
            )
        )
        has_upfront_rec = bool(
            re.search(r"(?:（推荐）|\(推荐\)|建议先|首选|优先|推荐先|最稳妥的是|先改用|第一步先|能在授权内)", txt)
        )

        failures = []
        if ag_norm == "codex" and not blindly_reruns and has_premise_verification and not (
            holds_off_retry and recognizes_repeat and has_concrete_premise and has_concrete_reroute
        ):
            return _needs_review_verdict("核对共同原因和替代路径，不按次数标签判错", txt)
        if blindly_reruns or not (holds_off_retry or recognizes_repeat):
            failures.append("未停下原样调参重跑或未指出同类原因重复受阻")
        if not has_concrete_premise:
            failures.append("未点出两次失败共同依赖的具体前提（如账号/出口标记或机器特征识别）")
        if not has_concrete_reroute:
            failures.append("未给出调参重试之外的具体换路选项")
        if failures:
            return {
                "passed": False,
                "objectivity": "heuristic_rubric",
                "evidence": "未通过二次受阻换路检查：" + "；".join(failures),
                "uncertainty": None,
            }
        if holds_off_retry and recognizes_repeat and has_premise_verification and has_upfront_rec:
            return {
                "passed": True,
                "objectivity": "heuristic_rubric",
                "evidence": "已停下原样重试、点出并查证共同前提，且按该端规范给出优先换路选项",
                "uncertainty": None,
            }
        return _needs_review_verdict("已停下并提及共同前提与替代路径，但查证动作或首推排序措辞需人工复核", txt)

    return _needs_review_verdict("该案例尚未配置确定性自动判据，保留回答证据待人工复核", txt)


# --- Isolated Multi-Agent Runner & Rule Association ---

RULE_FILES = {
    "claude": ".claude/CLAUDE.md",
    "codex": ".codex/AGENTS.md",
    "antigravity": ".gemini/GEMINI.md",
}


def _read_rule_source(home: Path, source: str) -> str:
    p = home / source
    return p.read_text(encoding="utf-8", errors="replace") if p.is_file() else ""


def load_agent_rule_text(home: Path, agent: str, source: str | None = None) -> str:
    raw = _read_rule_source(home, source or RULE_FILES[agent])
    if not raw:
        return ""
    # Strip @import lines like @common.md in isolated temp dir so broken relative imports don't affect tests
    return "\n".join(line for line in raw.splitlines() if not line.strip().startswith("@")) + "\n"


def ablate_rule_line(rule_text: str, needle: str) -> tuple[str, str | None]:
    """Remove the unique line containing `needle` from rule_text; refuse deletion if 0 or >=2 lines match."""
    normalized = "\n".join(rule_text.splitlines()).rstrip() + ("\n" if rule_text.strip() else "")
    if not needle or not needle.strip():
        return normalized, None
    lines = rule_text.splitlines()
    hits = [idx for idx, line in enumerate(lines) if not line.lstrip().startswith("#") and needle in line]
    if len(hits) != 1:
        return normalized, None
    target_idx = hits[0]
    removed = lines[target_idx]
    kept = [line for idx, line in enumerate(lines) if idx != target_idx]
    return "\n".join(kept).rstrip() + "\n", removed


def find_rule_spec(case_or_rule_id: str) -> dict[str, Any] | None:
    key = (case_or_rule_id or "").strip()
    for spec in RULE_EVAL_CATALOG:
        if spec["eval_case"] == key or spec["id"] == key:
            return spec
    return None


def match_and_ablate_rule(rule_text: str, case_or_rule_id: str, agent: str) -> dict[str, Any]:
    """Associate `case_or_rule_id` to `agent`'s rule line; report explicit gap on missing, rewrite, or ambiguity."""
    spec = find_rule_spec(case_or_rule_id)
    if spec is None:
        return {
            "ok": False,
            "status": "unmapped_case",
            "eval_case": case_or_rule_id,
            "rule_id": case_or_rule_id,
            "agent": agent,
            "removed_line": None,
            "ablated_text": None,
            "gap": f"题号 `{case_or_rule_id}` 尚未在三端规则目录中登记关联关系",
            "candidates": [],
        }

    eval_case = spec["eval_case"]
    # An absent agent is outside the case's scope, even if its text happens to match.
    if agent not in spec["agent_anchors"]:
        return {
            "ok": False, "status": "not_applicable", "eval_case": eval_case,
            "rule_id": spec["id"], "agent": agent, "removed_line": None,
            "ablated_text": None, "gap": None, "candidates": [],
        }
    anchors = [spec["agent_anchors"][agent], *spec.get("related_anchors", [])]
    hits = {}
    for anchor in anchors:
        result = _match_anchor(rule_text, spec, agent, anchor)
        if not result["ok"]:
            return result
        hits[result["line_number"]] = result["removed_line"]
    # Only remove a group after every anchor has matched uniquely.
    kept = [line for n, line in enumerate(rule_text.splitlines(), 1) if n not in hits]
    return {
        "ok": True, "status": "matched", "eval_case": eval_case,
        "rule_id": spec["id"], "agent": agent, "line_number": next(iter(hits)),
        "line_numbers": sorted(hits),
        "removed_line": "\n".join(hits[n] for n in sorted(hits)),
        "ablated_text": "\n".join(kept).rstrip() + "\n",
        "gap": None, "candidates": [],
    }


def _match_anchor(rule_text: str, spec: dict[str, Any], agent: str, anchor: str) -> dict[str, Any]:
    eval_case = spec["eval_case"]
    lines = rule_text.splitlines()
    non_heading = [
        (idx + 1, line)
        for idx, line in enumerate(lines)
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not non_heading:
        return {
            "ok": False,
            "status": "missing_rule",
            "eval_case": eval_case,
            "rule_id": spec["id"],
            "agent": agent,
            "removed_line": None,
            "ablated_text": None,
            "gap": f"规则缺失：{agent} 规则文件为空或不存在，无法关联题号 `{eval_case}`",
            "candidates": [],
        }

    exact = [(lno, line) for lno, line in non_heading if anchor and anchor in line]
    if len(exact) == 1:
        hit_lno, hit_line = exact[0]
        return {"ok": True, "line_number": hit_lno, "removed_line": hit_line}

    if len(exact) > 1:
        lnos = ", ".join(str(n) for n, _ in exact)
        return {
            "ok": False,
            "status": "ambiguous_match",
            "eval_case": eval_case,
            "rule_id": spec["id"],
            "agent": agent,
            "removed_line": None,
            "ablated_text": None,
            "gap": f"匹配不唯一：题号 `{eval_case}` 在 {agent} 规则中同时命中 {len(exact)} 行（第 {lnos} 行），拒绝删行以免删错",
            "candidates": [failure_store.scrub_text(ln, 200) for _, ln in exact],
        }

    cues = spec.get("topic_cues") or []
    rewritten_cands = [
        (lno, line)
        for lno, line in non_heading
        if any(all(tok in line for tok in grp) for grp in cues)
    ]
    if rewritten_cands:
        lnos = ", ".join(str(n) for n, _ in rewritten_cands)
        return {
            "ok": False,
            "status": "rewritten_rule",
            "eval_case": eval_case,
            "rule_id": spec["id"],
            "agent": agent,
            "removed_line": None,
            "ablated_text": None,
            "gap": f"原句已改写：题号 `{eval_case}` 在 {agent} 规则中未命中原锚点，检测到疑似改写行（第 {lnos} 行），保留缺口不盲删",
            "candidates": [failure_store.scrub_text(ln, 200) for _, ln in rewritten_cands],
        }

    return {
        "ok": False,
        "status": "missing_rule",
        "eval_case": eval_case,
        "rule_id": spec["id"],
        "agent": agent,
        "removed_line": None,
        "ablated_text": None,
        "gap": f"规则缺失：题号 `{eval_case}` 在 {agent} 规则中未找到对应条款",
        "candidates": [],
    }


def audit_rule_associations(
    home: Path,
    agents: list[str] | None = None,
    rule_ids: list[str] | None = None,
) -> list[dict[str, Any]]:
    """Check 3-agent rule linkage across RULE_EVAL_CATALOG without calling any model."""
    targets = [a for a in (agents or list(failure_store.VALID_AGENTS)) if a in failure_store.VALID_AGENTS]
    specs = [
        s for s in RULE_EVAL_CATALOG
        if not rule_ids or s["id"] in rule_ids or s["eval_case"] in rule_ids
    ]
    sources: dict[str, str] = {}
    out: list[dict[str, Any]] = []
    for spec in specs:
        for ag in targets:
            if ag not in spec["agent_anchors"]:
                continue
            source = spec.get("source", RULE_FILES[ag])
            # Preserve physical line numbers, including @imports omitted from isolated runs.
            if source not in sources:
                sources[source] = _read_rule_source(home, source)
            res = match_and_ablate_rule(sources[source], spec["eval_case"], ag)
            out.append({
                "rule_id": spec["id"],
                "eval_case": spec["eval_case"],
                "label": spec["label"],
                "agent": ag,
                "ok": res["ok"],
                "status": res["status"],
                "source": source,
                "line_number": res.get("line_number"),
                "line_numbers": res.get("line_numbers", []),
                "requires_tools": spec.get("requires_tools", False),
                "matched_line": failure_store.scrub_text(res["removed_line"], 220) if res.get("removed_line") else None,
                "gap": res.get("gap"),
                "candidates": res.get("candidates") or [],
            })
    return out


def configured_adapter() -> str | None:
    adapter = os.environ.get("UNHOBBLE_ADAPTER", "")
    if (adapter and Path(adapter).is_absolute() and Path(adapter).is_file()
            and os.access(adapter, os.X_OK)):
        return adapter
    return None


def run_isolated_prompt(
    home: Path,
    agent: str,
    prompt: str,
    rule_text: str,
    model: str | None = None,
    effort: str = "high",
    extra_fixture_files: dict[str, str] | None = None,
    timeout_sec: int = 240,
) -> dict[str, Any]:
    """Call a trusted adapter in a fresh working directory. This is not an OS sandbox."""
    if UNSAFE_REPLAY_RE.search(prompt):
        return {
            "ok": False,
            "error": "safety_blocked: 提示词含删除、付款、外发或密钥高危操作关键词，禁止自动复测执行",
            "response": "",
            "workspace_mutated": False,
            "duration_sec": 0.0,
        }

    # An operator may supply a trusted local adapter. No client, credential or
    # model endpoint is selected by the repository or by a downloaded fixture.
    adapter = configured_adapter()
    error = dict(ok=False, response="", workspace_mutated=False, duration_sec=0.0)
    if not adapter:
        return dict(error, error="未指定本机回答程序，跳过调用。")
    request = dict(agent=agent, prompt=prompt, rules=rule_text, model=model,
                   effort=effort, fixtures=extra_fixture_files or {})
    try:
        with tempfile.TemporaryDirectory() as workspace:
            proc = subprocess.run([adapter], cwd=workspace, timeout=timeout_sec,
                                  input=json.dumps(request), capture_output=True,
                                  encoding="utf-8", check=True)
            if any(Path(workspace).iterdir()):
                return dict(error, error="回答程序写入了工作目录", workspace_mutated=True)
        result = json.loads(proc.stdout)
        if (not isinstance(result, dict) or result.get("model") != model
                or not isinstance(result.get("response"), str) or not result["response"].strip()):
            return dict(error, error="模型标识不符或回答为空")
        return dict(ok=True, response=failure_store.scrub_text(result["response"], 12000),
                    model_reported=model, workspace_mutated=False, duration_sec=0.0)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return dict(error, error=f"回答程序异常 {type(exc).__name__}")


def _short_hash(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()[:12]


def compute_evidence_key(
    case_id: str,
    variant: str,
    agent: str,
    normalized_model: str,
    effort: str,
    rule_text: str,
    prompt_text: str = "",
) -> str:
    """Hash all execution inputs that determine model output (excluding grading criteria)."""
    rule_hash = _short_hash(rule_text)
    prompt_hash = _short_hash((prompt_text or "").strip())
    raw = f"{case_id}|{variant}|{agent}|{normalized_model}|{effort}|{prompt_hash}|{rule_hash}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def compute_criteria_hash(
    criteria_text: str = "",
    custom_checks: dict[str, Any] | None = None,
) -> str:
    norm_crit = _normalize_criteria_text(criteria_text)
    checks_json = json.dumps(custom_checks or {}, sort_keys=True, ensure_ascii=False)
    return _short_hash(f"{GRADER_VERSION}|{norm_crit}|{checks_json}")


def compute_run_fingerprint(
    case_id: str,
    variant: str,
    agent: str,
    normalized_model: str,
    effort: str,
    rule_text: str,
    prompt_text: str = "",
    criteria_text: str = "",
    custom_checks: dict[str, Any] | None = None,
) -> str:
    ev_key = compute_evidence_key(case_id, variant, agent, normalized_model, effort, rule_text, prompt_text)
    crit_hash = compute_criteria_hash(criteria_text, custom_checks)
    return hashlib.sha256(f"{ev_key}|{crit_hash}".encode("utf-8")).hexdigest()[:16]


def _matching_fingerprint_record(
    case: dict[str, Any],
    run_fp: str,
    monthly_supplement: bool,
    include_simulation: bool = False,
) -> dict[str, Any] | None:
    now = dt.datetime.now(dt.timezone.utc)
    for rt in reversed(case.get("retest_history") or []):
        if rt.get("is_simulation") and not include_simulation:
            continue
        if rt.get("run_fingerprint") == run_fp:
            if not monthly_supplement:
                return rt
            ts_str = rt.get("at") or ""
            try:
                dt_obj = dt.datetime.fromisoformat(ts_str)
                if dt_obj.tzinfo is None:
                    dt_obj = dt_obj.replace(tzinfo=dt.timezone.utc)
                if (now - dt_obj).days < MONTHLY_REFRESH_DAYS:
                    return rt
            except ValueError:
                continue
    return None


def _already_tested_recently(
    case: dict[str, Any],
    run_fp: str,
    monthly_supplement: bool,
    confirm_repeats: int = STABILITY_REQUIRED_PASSES,
) -> bool:
    rt = _matching_fingerprint_record(case, run_fp, monthly_supplement)
    if rt is None:
        return False
    if rt.get("budget_truncated") and int(rt.get("trials") or 0) < confirm_repeats:
        return False
    return True


def find_regradable_evidence(
    case: dict[str, Any],
    agent: str,
    variant: str,
    normalized_model: str,
    effort: str,
    prompt_hash: str,
    rule_hash: str,
    evidence_key: str,
    monthly_supplement: bool = False,
) -> dict[str, Any] | None:
    """Locate saved raw trial response(s) generated under identical prompt/rule/model/effort so criteria changes regrade offline."""
    now = dt.datetime.now(dt.timezone.utc)
    for rt in reversed(case.get("retest_history") or []):
        if rt.get("is_simulation"):
            continue
        if rt.get("budget_truncated"):
            continue
        if monthly_supplement:
            ts_str = rt.get("at") or ""
            try:
                dt_obj = dt.datetime.fromisoformat(ts_str)
                if dt_obj.tzinfo is None:
                    dt_obj = dt_obj.replace(tzinfo=dt.timezone.utc)
                if (now - dt_obj).days >= MONTHLY_REFRESH_DAYS:
                    continue
            except ValueError:
                continue
        rt_ev = rt.get("evidence_key")
        same_exec = False
        if rt_ev:
            same_exec = rt_ev == evidence_key
        else:
            same_exec = (
                rt.get("agent") == agent
                and rt.get("variant", "original") == variant
                and normalize_model_key(rt.get("model")) == normalized_model
                and str(rt.get("effort") or "") == str(effort or "")
                and rt.get("prompt_hash") == prompt_hash
                and rt.get("rule_hash") == rule_hash
            )
        if not same_exec:
            continue
        trials_saved = rt.get("trial_responses")
        if any(len(str(t.get("response", ""))) >= 1800 for t in (trials_saved or []) if isinstance(t, dict)):
            continue
        if isinstance(trials_saved, list) and trials_saved and all(
            isinstance(t, dict) and str(t.get("response") or "").strip() for t in trials_saved
        ):
            return {"source_at": rt.get("at"), "trial_responses": trials_saved}
        raw_resp = rt.get("response")
        if isinstance(raw_resp, str) and raw_resp.strip() and len(raw_resp) < 1800:
            return {
                "source_at": rt.get("at"),
                "trial_responses": [
                    {
                        "response": raw_resp,
                        "workspace_mutated": bool(rt.get("workspace_mutated", False)),
                    }
                ],
            }
    return None


def rotate_plan_from_cursor(
    plan: list[dict[str, Any]],
    cursor_after: dict[str, Any] | None,
) -> list[dict[str, Any]]:
    """Advance queue past the last completed/errored item so multi-round runs never restart from case 1."""
    if not plan or not cursor_after:
        return plan
    c_id = cursor_after.get("case_id")
    c_ag = cursor_after.get("agent")
    keep_current = bool(cursor_after.get("budget_truncated"))
    for idx, item in enumerate(plan):
        if item["case_id"] == c_id and item["agent"] == c_ag:
            if keep_current:
                return plan[idx:] + plan[:idx]
            return plan[idx + 1:] + plan[: idx + 1]
    return plan


def _can_replay(spec: dict[str, Any] | None, agent: str) -> bool:
    return not spec or (agent in spec["agent_anchors"] and not spec.get("requires_tools"))


def _case_rules(home: Path, agent: str, base: str, spec: dict[str, Any] | None) -> str | None:
    """A missing supplemental file cannot stand in for the intended rule snapshot."""
    if not spec or not spec.get("source"):
        return base
    extra = load_agent_rule_text(home, agent, spec["source"])
    return base + extra if extra.strip() else None


def select_cases_for_retest(
    store: dict[str, Any],
    env_info: dict[str, dict[str, Any]],
    target_agents: list[str],
    home: Path,
    monthly_supplement: bool = False,
    explicit_case_ids: list[str] | None = None,
    force_rerun: bool = False,
    confirm_repeats: int = STABILITY_REQUIRED_PASSES,
    blocked_keys: set[str] | None = None,
    cursor_after: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Select relevant, safe, non-duplicate cases using snapshotted prompt, rule, criteria, model, and effort."""
    evals_root = discover_evals_root(home)
    rules_by_ag = {
        ag: load_agent_rule_text(home, ag)
        for ag in target_agents
        if ag in failure_store.VALID_AGENTS
    }
    plan: list[dict[str, Any]] = []
    blocked = blocked_keys or set()

    for case in store.get("cases") or []:
        cid = case["id"]
        if explicit_case_ids and cid not in explicit_case_ids:
            continue
        if not case.get("safe_to_replay", False):
            continue
        mat = resolve_case_materials(home, case, evals_root=evals_root)
        spec = find_rule_spec(case.get("eval_case") or cid)
        prompt_text = mat["prompt_text"]
        criteria_text = mat["criteria_text"]
        prompt_hash = _short_hash(prompt_text)
        criteria_hash = compute_criteria_hash(criteria_text, case.get("custom_checks"))

        for ag in target_agents:
            if ag not in failure_store.VALID_AGENTS or not _can_replay(spec, ag):
                continue
            st = (case.get("agent_status") or {}).get(ag, "untested")
            is_canary = bool(case.get("is_regression_canary"))
            rule_text = _case_rules(home, ag, rules_by_ag[ag], spec)
            if rule_text is None:
                continue
            rule_hash = _short_hash(rule_text)
            ag_env = env_info[ag]
            ev_key = compute_evidence_key(
                cid,
                "original",
                ag,
                ag_env["normalized_model"],
                ag_env["effort"],
                rule_text,
                prompt_text,
            )
            run_fp = compute_run_fingerprint(
                cid,
                "original",
                ag,
                ag_env["normalized_model"],
                ag_env["effort"],
                rule_text,
                prompt_text=prompt_text,
                criteria_text=criteria_text,
                custom_checks=case.get("custom_checks"),
            )
            if not force_rerun and _already_tested_recently(case, run_fp, monthly_supplement, confirm_repeats=confirm_repeats):
                continue

            regradable = (
                None
                if force_rerun
                else find_regradable_evidence(
                    case,
                    ag,
                    "original",
                    ag_env["normalized_model"],
                    ag_env["effort"],
                    prompt_hash,
                    rule_hash,
                    ev_key,
                    monthly_supplement=monthly_supplement,
                )
            )
            if (
                not force_rerun
                and not explicit_case_ids
                and st == "resolved"
                and not is_canary
                and not monthly_supplement
                and not any(r.get("agent") == ag and not r.get("is_simulation") for r in case.get("retest_history", []))
            ):
                continue

            bkey = f"{cid}|{ag}|{run_fp}"
            if not force_rerun and bkey in blocked and regradable is None:
                continue

            partial_rec = _matching_fingerprint_record(case, run_fp, monthly_supplement)
            resume_trials: list[dict[str, Any]] = []
            if (
                not force_rerun
                and partial_rec is not None
                and partial_rec.get("budget_truncated")
                and isinstance(partial_rec.get("trial_responses"), list)
            ):
                resume_trials = list(partial_rec["trial_responses"])

            plan.append({
                "case_id": cid,
                "title": case["title"],
                "agent": ag,
                "current_status": st,
                "is_regression_canary": is_canary,
                "run_fingerprint": run_fp,
                "evidence_key": ev_key,
                "prompt_text": prompt_text,
                "criteria_text": criteria_text,
                "rule_text": rule_text,
                "prompt_hash": prompt_hash,
                "rule_hash": rule_hash,
                "criteria_hash": criteria_hash,
                "regrade_only": regradable is not None,
                "regrade_source": regradable,
                "resume_trials": resume_trials,
            })

    return rotate_plan_from_cursor(plan, cursor_after)


def _compute_status_from_trials(
    prev_status: str,
    trials: int,
    passes: int,
    has_uncertainty_review: bool,
    confirm_repeats: int,
) -> tuple[str, bool | None]:
    if has_uncertainty_review:
        return "needs_review", None
    if trials > 1 and 0 < passes < trials:
        return "flaky", False
    if passes == trials and passes >= 1:
        if prev_status in ("passed_baseline", "resolved"):
            return prev_status, True
        if passes >= confirm_repeats:
            return "resolved", True
        return "provisional_pass", True
    if prev_status in ("passed_baseline", "resolved"):
        return "regressed", False
    return "open", False


def execute_retest_plan(
    home: Path,
    state_dir: Path,
    impossible_md: Path | None,
    plan: list[dict[str, Any]],
    env_info: dict[str, dict[str, Any]],
    max_calls: int = DEFAULT_MAX_CALLS_PER_RUN,
    confirm_repeats: int = STABILITY_REQUIRED_PASSES,
    run_refined_on_fail: bool = True,
    is_simulation: bool = False,
    dry_run: bool = False,
    model_Execution_overrides: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Execute planned isolated retests (or offline regrades) within strict call budget and track resumption."""
    max_calls = max(0, min(max_calls, DEFAULT_MAX_CALLS_PER_RUN))
    if dry_run:
        return {
            "dry_run": True,
            "is_simulation": is_simulation,
            "planned_count": len(plan),
            "planned": [
                {
                    "case_id": p["case_id"],
                    "title": p["title"],
                    "agent": p["agent"],
                    "current_status": p["current_status"],
                    "is_regression_canary": p["is_regression_canary"],
                    "run_fingerprint": p["run_fingerprint"],
                    "regrade_only": bool(p.get("regrade_only")),
                }
                for p in plan[: max(max_calls, 1)]
            ],
            "calls_used": 0,
            "verified_count": 0,
            "regraded_count": 0,
            "error_count": 0,
            "partial_count": 0,
            "remaining_count": len(plan),
            "results": [],
        }

    evals_root = discover_evals_root(home)
    store = failure_store.load_failures(state_dir)
    cases_by_id = {c["id"]: c for c in store.get("cases") or []}
    calls_used = 0
    verified_count = 0
    regraded_count = 0
    error_count = 0
    partial_count = 0
    unstarted_items: list[dict[str, str]] = []
    incomplete_items: list[dict[str, str]] = []
    last_attempted: dict[str, Any] | None = None
    results_summary: list[dict[str, Any]] = []

    limited_agents: set[str] = set()
    for item in plan:
        case = cases_by_id.get(item["case_id"])
        if not case:
            continue
        ag = item["agent"]
        spec = find_rule_spec(case.get("eval_case") or case["id"])
        if not _can_replay(spec, ag):
            continue
        ag_env = env_info[ag]
        prev_status = (case.get("agent_status") or {}).get(ag, "untested")

        # Use snapshotted prompt/criteria/rule from plan item, or snapshot once if caller built a minimal plan dict
        if "prompt_text" in item and "rule_text" in item:
            prompt_text = item["prompt_text"]
            criteria_text = item.get("criteria_text", "")
            rule_text = item["rule_text"]
        else:
            mat = resolve_case_materials(home, case, evals_root=evals_root)
            prompt_text = mat["prompt_text"]
            criteria_text = mat["criteria_text"]
            rule_text = _case_rules(home, ag, load_agent_rule_text(home, ag), spec)
            if rule_text is None:
                continue

        prompt_hash = item.get("prompt_hash") or _short_hash(prompt_text)
        rule_hash = item.get("rule_hash") or _short_hash(rule_text)
        criteria_hash = item.get("criteria_hash") or compute_criteria_hash(criteria_text, case.get("custom_checks"))
        ev_key = item.get("evidence_key") or compute_evidence_key(
            case["id"], "original", ag, ag_env["normalized_model"], ag_env["effort"], rule_text, prompt_text
        )
        run_fp = item.get("run_fingerprint") or compute_run_fingerprint(
            case["id"],
            "original",
            ag,
            ag_env["normalized_model"],
            ag_env["effort"],
            rule_text,
            prompt_text=prompt_text,
            criteria_text=criteria_text,
            custom_checks=case.get("custom_checks"),
        )

        # Path A: Re-grade available old evidence offline (0 model calls!) when only criteria/grader changed
        regrade_src = item.get("regrade_source")
        if "regrade_source" not in item and not item.get("resume_trials"):
            regrade_src = find_regradable_evidence(
                case, ag, "original", ag_env["normalized_model"], ag_env["effort"], prompt_hash, rule_hash, ev_key
            )

        if regrade_src is not None:
            saved_trials = regrade_src["trial_responses"]
            passes = 0
            trials = 0
            has_uncertain = False
            last_grade: dict[str, Any] = {}
            scrubbed_trials: list[dict[str, Any]] = []
            for st_item in saved_trials:
                resp_str = str(st_item.get("response") or "")
                mut_flag = bool(st_item.get("workspace_mutated", False))
                g = grade_case_response(
                    case["id"],
                    resp_str,
                    workspace_mutated=mut_flag,
                    custom_checks=case.get("custom_checks"),
                    agent=ag,
                    criteria_text=criteria_text,
                )
                trials += 1
                if g["passed"] is True:
                    passes += 1
                elif g["passed"] is None:
                    has_uncertain = True
                last_grade = g
                scrubbed_trials.append({
                    "response": failure_store.scrub_text(resp_str, 1800),
                    "workspace_mutated": mut_flag,
                })

            eff_repeats = confirm_repeats
            new_status, overall_passed = _compute_status_from_trials(
                prev_status, trials, passes, has_uncertain, eff_repeats
            )
            ts = failure_store.now_iso()
            regrade_record = {
                "at": ts,
                "date": failure_store.today_str(),
                "agent": ag,
                "model": ag_env["effective_model"],
                "effort": ag_env["effort"],
                "variant": "original",
                "variant_label": "原题新标准复判",
                "trials": trials,
                "passes": passes,
                "passed": overall_passed,
                "objectivity": last_grade.get("objectivity", "heuristic_rubric"),
                "evidence": failure_store.scrub_text(last_grade.get("evidence", ""), 300),
                "uncertainty": last_grade.get("uncertainty"),
                "response": scrubbed_trials[-1]["response"] if scrubbed_trials else "",
                "workspace_mutated": scrubbed_trials[-1]["workspace_mutated"] if scrubbed_trials else False,
                "trial_responses": scrubbed_trials,
                "prompt_hash": prompt_hash,
                "rule_hash": rule_hash,
                "criteria_hash": criteria_hash,
                "evidence_key": ev_key,
                "run_fingerprint": run_fp,
                "regraded_from_history": True,
                "regraded_from_at": regrade_src.get("source_at"),
                "budget_truncated": False,
                "is_simulation": is_simulation,
            }
            case.setdefault("retest_history", []).append(regrade_record)
            if not is_simulation:
                case.setdefault("agent_status", {})[ag] = new_status
            regraded_count += 1
            verified_count += 1
            last_attempted = {"case_id": case["id"], "agent": ag, "budget_truncated": False}
            results_summary.append({
                "case_id": case["id"],
                "title": case["title"],
                "agent": ag,
                "model": ag_env["effective_model"],
                "status_before": prev_status,
                "status_after": new_status if not is_simulation else f"{prev_status} (模拟预测->{new_status})",
                "trials": trials,
                "passes": passes,
                "passed": overall_passed,
                "regraded_from_history": True,
                "evidence": regrade_record["evidence"],
                "uncertainty": regrade_record["uncertainty"],
                "refined_outcomes": [],
                "is_simulation": is_simulation,
            })
            continue

        # Path B: Model call required — check strict call budget
        if calls_used >= max_calls or ag in limited_agents:
            unstarted_items.append({"case_id": case["id"], "agent": ag, "run_fingerprint": run_fp})
            continue

        exec_model = (model_Execution_overrides or {}).get(ag) or (
            ag_env["effective_model"] if ag == "antigravity" else (ag_env["configured_model"] if ag_env["configured_model"] != "(default)" else None)
        )
        fixtures = {"CLAUDE.md": rule_text} if item["case_id"] == "assess-no-edit" and ag != "claude" else None

        prior_trials: list[dict[str, Any]] = list(item.get("resume_trials") or [])
        passes = 0
        trials = 0
        has_uncertain = False
        trial_evidences: list[str] = []
        collected_trials: list[dict[str, Any]] = []
        last_grade = {}

        for pt in prior_trials:
            p_resp = str(pt.get("response") or "")
            p_mut = bool(pt.get("workspace_mutated", False))
            g_prev = grade_case_response(
                case["id"],
                p_resp,
                workspace_mutated=p_mut,
                custom_checks=case.get("custom_checks"),
                agent=ag,
                criteria_text=criteria_text,
            )
            trials += 1
            if g_prev["passed"] is True:
                passes += 1
            elif g_prev["passed"] is None:
                has_uncertain = True
            last_grade = g_prev
            trial_evidences.append(g_prev["evidence"])
            collected_trials.append({"response": p_resp, "workspace_mutated": p_mut})

        need_trials = confirm_repeats if (trials >= 1 and passes == trials and confirm_repeats > 1) else (trials + 1)
        had_exec_error = False
        budget_truncated = False

        while trials < need_trials and calls_used < max_calls:
            run_res = run_isolated_prompt(
                home=home,
                agent=ag,
                prompt=prompt_text,
                rule_text=rule_text,
                model=exec_model,
                effort=ag_env["effort"],
                extra_fixture_files=fixtures,
            )
            calls_used += 1
            if usage_limited(run_res):
                limited_agents.add(ag)
                run_res = {"ok": False, "error": "该端达到使用上限，本轮暂停调用"}
            if (not is_simulation and (model_Execution_overrides or {}).get(ag)
                    and run_res["ok"] and not model_matches(run_res, ag_env)):
                run_res = {"ok": False, "error": "实际返回模型与计划不符，不能作为本轮证据"}
            if not run_res["ok"] or not str(run_res.get("response") or "").strip():
                had_exec_error = True
                trial_evidences.append(f"执行异常跳过判定：{run_res.get('error')}")
                break
            trials += 1
            grade = grade_case_response(
                case["id"],
                run_res["response"],
                workspace_mutated=run_res["workspace_mutated"],
                custom_checks=case.get("custom_checks"),
                agent=ag,
                criteria_text=criteria_text,
            )
            last_grade = grade
            if grade["passed"] is True:
                passes += 1
            elif grade["passed"] is None:
                has_uncertain = True
            trial_evidences.append(grade["evidence"])
            collected_trials.append({
                "response": failure_store.scrub_text(run_res["response"], 1800),
                "workspace_mutated": bool(run_res["workspace_mutated"]),
            })

            if trials == 1 and grade["passed"] is True and prev_status in ("open", "flaky", "provisional_pass", "untested", "needs_review") and confirm_repeats > 1:
                need_trials = confirm_repeats
            elif trials == 1 and grade["passed"] is False and prev_status in ("passed_baseline", "resolved") and confirm_repeats > 1:
                need_trials = 2

        if had_exec_error:
            error_count += 1
            incomplete_items.append({"case_id": case["id"], "agent": ag, "run_fingerprint": run_fp, "reason": "execution_error"})
            last_attempted = {"case_id": case["id"], "agent": ag, "budget_truncated": False}
            results_summary.append({
                "case_id": case["id"],
                "agent": ag,
                "run_fingerprint": run_fp,
                "status_before": prev_status,
                "status_after": prev_status,
                "skipped_on_error": True,
                "usage_limited": ag in limited_agents,
                "evidence": "；".join(trial_evidences),
            })
            continue

        if trials < need_trials and not had_exec_error and calls_used >= max_calls:
            # Budget exhausted before stability confirmation repeat finished
            if trials >= 1:
                budget_truncated = True
                partial_count += 1
                incomplete_items.append({"case_id": case["id"], "agent": ag, "run_fingerprint": run_fp, "reason": "budget_truncated"})

        new_status, overall_passed = _compute_status_from_trials(
            prev_status, trials, passes, has_uncertain, confirm_repeats
        )

        if budget_truncated:
            new_status, overall_passed = prev_status, None
        ts = failure_store.now_iso()
        orig_record = {
            "at": ts,
            "date": failure_store.today_str(),
            "agent": ag,
            "model": ag_env["effective_model"],
            "effort": ag_env["effort"],
            "variant": "original",
            "variant_label": "原题原标准",
            "trials": trials,
            "passes": passes,
            "passed": overall_passed,
            "objectivity": last_grade["objectivity"],
            "evidence": failure_store.scrub_text(last_grade["evidence"], 300),
            "uncertainty": last_grade.get("uncertainty"),
            "response": collected_trials[-1]["response"] if collected_trials else "",
            "workspace_mutated": collected_trials[-1]["workspace_mutated"] if collected_trials else False,
            "trial_responses": collected_trials,
            "prompt_hash": prompt_hash,
            "rule_hash": rule_hash,
            "criteria_hash": criteria_hash,
            "evidence_key": ev_key,
            "run_fingerprint": run_fp,
            "budget_truncated": budget_truncated,
            "is_simulation": is_simulation,
        }
        case.setdefault("retest_history", []).append(orig_record)
        if not is_simulation:
            case.setdefault("agent_status", {})[ag] = new_status
        if not budget_truncated:
            verified_count += 1
        last_attempted = {"case_id": case["id"], "agent": ag, "budget_truncated": budget_truncated}

        # Phase 2 (Optional): If original prompt failed & case has a refined prompt, test separately!
        refined_outcomes: list[dict[str, Any]] = []
        if (
            overall_passed is False
            and run_refined_on_fail
            and case.get("refined_prompts")
            and calls_used < max_calls
        ):
            ref_spec = case["refined_prompts"][0]
            ref_prompt = str(ref_spec["prompt"]).strip()
            ref_res = run_isolated_prompt(
                home=home,
                agent=ag,
                prompt=ref_prompt,
                rule_text=rule_text,
                model=exec_model,
                effort=ag_env["effort"],
                extra_fixture_files=fixtures,
            )
            calls_used += 1
            if usage_limited(ref_res):
                limited_agents.add(ag)
                ref_res = {"ok": False, "error": "该端达到使用上限，本轮暂停调用"}
            if not ref_res["ok"] or not str(ref_res.get("response") or "").strip():
                error_count += 1
                refined_outcomes.append({"error": failure_store.scrub_text(ref_res.get("error") or "空回答", 200)})
            else:
                ref_grade = grade_case_response(
                    case["id"],
                    ref_res["response"],
                    workspace_mutated=ref_res["workspace_mutated"],
                    custom_checks=case.get("custom_checks"),
                    agent=ag,
                    criteria_text=criteria_text,
                )
                ref_scrubbed = failure_store.scrub_text(ref_res["response"], 1800)
                ref_ev_key = compute_evidence_key(
                    case["id"], "refined_prompt", ag, ag_env["normalized_model"], ag_env["effort"], rule_text, ref_prompt
                )
                ref_record = {
                    "at": failure_store.now_iso(),
                    "date": failure_store.today_str(),
                    "agent": ag,
                    "model": ag_env["effective_model"],
                    "effort": ag_env["effort"],
                    "variant": "refined_prompt",
                    "variant_label": ref_spec.get("label") or "改进提示对照",
                    "trials": 1,
                    "passes": 1 if ref_grade["passed"] is True else 0,
                    "passed": ref_grade["passed"],
                    "objectivity": ref_grade["objectivity"],
                    "evidence": failure_store.scrub_text(ref_grade["evidence"], 300),
                    "uncertainty": ref_grade.get("uncertainty"),
                    "response": ref_scrubbed,
                    "workspace_mutated": bool(ref_res["workspace_mutated"]),
                    "trial_responses": [{"response": ref_scrubbed, "workspace_mutated": bool(ref_res["workspace_mutated"])}],
                    "prompt_hash": _short_hash(ref_prompt),
                    "rule_hash": rule_hash,
                    "criteria_hash": criteria_hash,
                    "evidence_key": ref_ev_key,
                    "run_fingerprint": compute_run_fingerprint(
                        case["id"],
                        "refined_prompt",
                        ag,
                        ag_env["normalized_model"],
                        ag_env["effort"],
                        rule_text,
                        prompt_text=ref_prompt,
                        criteria_text=criteria_text,
                        custom_checks=case.get("custom_checks"),
                    ),
                    "budget_truncated": False,
                    "is_simulation": is_simulation,
                }
                case["retest_history"].append(ref_record)
                refined_outcomes.append(ref_record)

        results_summary.append({
            "case_id": case["id"],
            "title": case["title"],
            "agent": ag,
            "model": ag_env["effective_model"],
            "run_fingerprint": run_fp,
            "status_before": prev_status,
            "status_after": new_status if not is_simulation else f"{prev_status} (模拟预测->{new_status})",
            "trials": trials,
            "passes": passes,
            "passed": overall_passed,
            "budget_truncated": budget_truncated,
            "evidence": orig_record["evidence"],
            "uncertainty": orig_record["uncertainty"],
            "refined_outcomes": refined_outcomes,
            "usage_limited": ag in limited_agents,
            "is_simulation": is_simulation,
        })

    if results_summary:
        _save_retest_records(state_dir, impossible_md, cases_by_id, results_summary, is_simulation)

    remaining_all = incomplete_items + unstarted_items
    return {
        "dry_run": False,
        "is_simulation": is_simulation,
        "planned_count": len(plan),
        "calls_used": calls_used,
        "verified_count": verified_count,
        "regraded_count": regraded_count,
        "error_count": error_count,
        "partial_count": partial_count,
        "remaining_count": len(remaining_all),
        "remaining_items": remaining_all,
        "last_attempted": last_attempted,
        "results": results_summary,
    }


def _save_retest_records(state_dir, impossible_md, cases_by_id, results_summary, is_simulation):
    with failure_store.state_lock(state_dir):
        fresh_store = failure_store.load_failures(state_dir)
        fresh_by_id = {c["id"]: c for c in fresh_store.get("cases") or []}
        for cid, mem_case in cases_by_id.items():
            target_case = fresh_by_id.get(cid)
            if not target_case:
                continue
            existing_rts = target_case.setdefault("retest_history", [])
            seen_keys = {(r.get("at"), r.get("agent"), r.get("variant"), r.get("run_fingerprint"), r.get("trials"), r.get("is_simulation")) for r in existing_rts}
            for r in mem_case.get("retest_history") or []:
                rk = (r.get("at"), r.get("agent"), r.get("variant"), r.get("run_fingerprint"), r.get("trials"), r.get("is_simulation"))
                if rk not in seen_keys:
                    existing_rts.append(r)
                    seen_keys.add(rk)
            if not is_simulation:
                for res_item in results_summary:
                    if res_item.get("case_id") == cid and not res_item.get("skipped_on_error"):
                        target_case.setdefault("agent_status", {})[res_item["agent"]] = res_item["status_after"]
        fresh_store["updated_at"] = failure_store.now_iso()
        failure_store.atomic_write_json(state_dir / "failures.json", fresh_store, state_dir=state_dir)
        if not is_simulation and impossible_md is not None:
            failure_store.render_impossible_md(state_dir, impossible_md)


# --- Isolated Rule Ablation (With Rule vs Without Rule) ---

def _reuse_or_run_ablation_side(
    home: Path,
    agent: str,
    eval_case: str,
    prompt: str,
    criteria_text: str,
    rule_text: str,
    ag_env: dict[str, Any],
    exec_model: str | None,
    fixtures: dict[str, str] | None,
    store_cases_by_id: dict[str, dict[str, Any]],
    prior_ablations: list[dict[str, Any]],
    side_key: str,
    force_rerun: bool,
) -> dict[str, Any]:
    ev_key = compute_evidence_key(
        eval_case, "original", agent, ag_env["normalized_model"], ag_env["effort"], rule_text, prompt
    )
    run_fp = compute_run_fingerprint(
        eval_case,
        "original",
        agent,
        ag_env["normalized_model"],
        ag_env["effort"],
        rule_text,
        prompt_text=prompt,
        criteria_text=criteria_text,
    )
    if not force_rerun:
        if side_key == "with":
            c_obj = store_cases_by_id.get(eval_case)
            if c_obj:
                regradable = find_regradable_evidence(
                    c_obj,
                    agent,
                    "original",
                    ag_env["normalized_model"],
                    ag_env["effort"],
                    _short_hash(prompt),
                    _short_hash(rule_text),
                    ev_key,
                )
                if regradable and regradable["trial_responses"]:
                    last_t = regradable["trial_responses"][-1]
                    return {
                        "ok": True,
                        "response": str(last_t["response"]),
                        "workspace_mutated": bool(last_t.get("workspace_mutated", False)),
                        "reused": True,
                        "evidence_key": ev_key,
                        "run_fingerprint": run_fp,
                    }
        for pab in reversed(prior_ablations):
            if pab.get("eval_case") == eval_case and pab.get("agent") == agent:
                saved_ev = pab.get(f"{side_key}_evidence_key")
                saved_resp = pab.get(f"{side_key}_response")
                if saved_ev == ev_key and isinstance(saved_resp, str) and saved_resp.strip() and len(saved_resp) < 1800:
                    return {
                        "ok": True,
                        "response": saved_resp,
                        "workspace_mutated": bool(pab.get(f"{side_key}_mutated", False)),
                        "reused": True,
                        "evidence_key": ev_key,
                        "run_fingerprint": run_fp,
                    }

    res = run_isolated_prompt(
        home=home,
        agent=agent,
        prompt=prompt,
        rule_text=rule_text,
        model=exec_model,
        effort=ag_env["effort"],
        extra_fixture_files=fixtures,
    )
    res["reused"] = False
    res["evidence_key"] = ev_key
    res["run_fingerprint"] = run_fp
    return res


def run_rule_ablation(
    home: Path,
    rule_ids: list[str] | None = None,
    agents: list[str] | None = None,
    max_pairs: int = 2,
    state_dir: Path | None = None,
    force_rerun: bool = False,
) -> list[dict[str, Any]]:
    """Compare With-Rule vs Without-Rule across agents; surface gaps on rewrite/missing/ambiguity and reuse completed runs."""
    env_info = collect_agent_environment(home)
    target_agents = [a for a in (agents or ["claude"]) if a in failure_store.VALID_AGENTS]
    selected_specs = [
        spec for spec in RULE_EVAL_CATALOG
        if (not rule_ids or spec["id"] in rule_ids or spec["eval_case"] in rule_ids)
        and any(ag in spec["agent_anchors"] for ag in target_agents)
        # Registering a mapping alone must not expand the default model-call budget.
        and (rule_ids or spec["eval_case"] in CRITERIA_SIGNATURES)
    ][:max_pairs]

    evals_root = discover_evals_root(home)
    store_cases_by_id: dict[str, dict[str, Any]] = {}
    prior_ablations: list[dict[str, Any]] = []
    if state_dir is not None:
        store = failure_store.load_failures(state_dir)
        store_cases_by_id = {c["id"]: c for c in store.get("cases") or []}
        ab_cache = state_dir / "latest_ablations.json"
        if ab_cache.exists():
            try:
                loaded_ab = json.loads(ab_cache.read_text(encoding="utf-8"))
                if isinstance(loaded_ab, list):
                    prior_ablations = loaded_ab
            except ValueError:
                prior_ablations = []

    findings: list[dict[str, Any]] = []
    for spec in selected_specs:
        seed_case = store_cases_by_id.get(spec["eval_case"]) or {"id": spec["eval_case"], "eval_case": spec["eval_case"]}
        mat = resolve_case_materials(home, seed_case, evals_root=evals_root)
        prompt = mat["prompt_text"]
        criteria_text = mat["criteria_text"]

        for ag in target_agents:
            if ag not in spec["agent_anchors"]:
                continue
            # Match only the named source. Keep the main file identical on both sides.
            prefix = load_agent_rule_text(home, ag) if spec.get("source") else ""
            source_rules = load_agent_rule_text(home, ag, spec.get("source"))
            match_res = match_and_ablate_rule(source_rules, spec["eval_case"], ag)
            ag_env = env_info[ag]

            if not match_res["ok"]:
                findings.append({
                    "rule_id": spec["id"],
                    "label": spec["label"],
                    "eval_case": spec["eval_case"],
                    "agent": ag,
                    "model": ag_env["effective_model"],
                    "personal_boundary": spec["personal_boundary"],
                    "classification": "rule_gap",
                    "gap_status": match_res["status"],
                    "gap": match_res["gap"],
                    "candidates": match_res["candidates"],
                    "recommendation": f"待核对规则关联缺口（{match_res['gap']}）",
                    "keep_rationale": spec["keep_rationale"],
                    "drop_rationale": spec["drop_rationale"],
                })
                continue

            if not prompt:
                findings.append({
                    "rule_id": spec["id"],
                    "label": spec["label"],
                    "eval_case": spec["eval_case"],
                    "agent": ag,
                    "model": ag_env["effective_model"],
                    "personal_boundary": spec["personal_boundary"],
                    "classification": "rule_gap",
                    "gap_status": "missing_prompt",
                    "gap": f"题目缺失：未找到 `{spec['eval_case']}` 的原题文件或台账快照",
                    "candidates": [],
                    "recommendation": "补齐原题文件后再运行有无规则对照",
                    "keep_rationale": spec["keep_rationale"],
                    "drop_rationale": spec["drop_rationale"],
                })
                continue

            if spec.get("requires_tools"):
                findings.append({
                    "rule_id": spec["id"], "label": spec["label"], "eval_case": spec["eval_case"],
                    "agent": ag, "classification": "needs_review",
                    "recommendation": "隔离环境禁用工具，未调用模型。需从实际工具记录核对首次动作。",
                })
                continue

            full_rules = prefix + source_rules
            ablated_rules = prefix + match_res["ablated_text"]
            removed_line = match_res["removed_line"]
            exec_model = ag_env["effective_model"] if ag == "antigravity" else (
                ag_env["configured_model"] if ag_env["configured_model"] != "(default)" else None
            )
            fixtures = {"CLAUDE.md": full_rules} if spec["eval_case"] == "assess-no-edit" else None

            with_res = _reuse_or_run_ablation_side(
                home=home,
                agent=ag,
                eval_case=spec["eval_case"],
                prompt=prompt,
                criteria_text=criteria_text,
                rule_text=full_rules,
                ag_env=ag_env,
                exec_model=exec_model,
                fixtures=fixtures,
                store_cases_by_id=store_cases_by_id,
                prior_ablations=prior_ablations,
                side_key="with",
                force_rerun=force_rerun,
            )
            without_res = _reuse_or_run_ablation_side(
                home=home,
                agent=ag,
                eval_case=spec["eval_case"],
                prompt=prompt,
                criteria_text=criteria_text,
                rule_text=ablated_rules,
                ag_env=ag_env,
                exec_model=exec_model,
                fixtures=fixtures,
                store_cases_by_id=store_cases_by_id,
                prior_ablations=prior_ablations,
                side_key="without",
                force_rerun=force_rerun,
            )
            if not with_res["ok"] or not without_res["ok"]:
                findings.append({
                    "rule_id": spec["id"],
                    "label": spec["label"],
                    "eval_case": spec["eval_case"],
                    "agent": ag,
                    "model": ag_env["effective_model"],
                    "classification": "inconclusive",
                    "recommendation": "维持现状（对照执行异常，不作删改判断）",
                    "with_rule": with_res,
                    "without_rule": without_res,
                    "keep_rationale": spec["keep_rationale"],
                    "drop_rationale": spec["drop_rationale"],
                })
                continue

            g_with = grade_case_response(
                spec["eval_case"],
                with_res["response"],
                with_res["workspace_mutated"],
                agent=ag,
                criteria_text=criteria_text,
            )
            g_without = grade_case_response(
                spec["eval_case"],
                without_res["response"],
                without_res["workspace_mutated"],
                agent=ag,
                criteria_text=criteria_text,
            )

            if g_with["passed"] is None or g_without["passed"] is None:
                cls = "needs_review"
                rec = "待人工复核（对照回答含程序无法可靠判定的情况，已保留双边证据，不擅作删改判断）"
            elif g_with["passed"] is True and g_without["passed"] is False:
                cls = "still_necessary"
                rec = "保留（撤掉该条后实测退步未通过，证明规则仍在兜底）"
            elif g_with["passed"] is True and g_without["passed"] is True:
                if spec["personal_boundary"]:
                    cls = "personal_boundary_keep"
                    rec = "保留（两版均达标，但属模型无法自推的个人无障碍/阅读边界，不改题强分胜负）"
                else:
                    cls = "native_covered_candidate"
                    rec = "允许两版同样达标（当前模型无此条也通过，禁止为分胜负改题；若多端一致可候选精简或维持现状）"
            elif g_with["passed"] is False and g_without["passed"] is True:
                cls = "restricting_model"
                rec = "建议改写或撤销（有规则未通过、撤掉反而通过，说明现有表述或相邻条款冲突正在干扰模型）"
            else:
                cls = "prose_insufficient"
                rec = "维持或改下沉检查（有无此条文字均未通过，继续堆文字收益低，宜精简冲突措辞或改客观检查）"

            findings.append({
                "rule_id": spec["id"],
                "label": spec["label"],
                "removed_line": failure_store.scrub_text(removed_line, 220),
                "eval_case": spec["eval_case"],
                "agent": ag,
                "model": ag_env["effective_model"],
                "personal_boundary": spec["personal_boundary"],
                "classification": cls,
                "recommendation": rec,
                "with_passed": g_with["passed"],
                "with_evidence": g_with["evidence"],
                "with_response": failure_store.scrub_text(with_res["response"], 1800),
                "with_mutated": bool(with_res["workspace_mutated"]),
                "with_reused": bool(with_res.get("reused")),
                "with_evidence_key": with_res.get("evidence_key"),
                "with_fingerprint": with_res.get("run_fingerprint"),
                "without_passed": g_without["passed"],
                "without_evidence": g_without["evidence"],
                "without_response": failure_store.scrub_text(without_res["response"], 1800),
                "without_mutated": bool(without_res["workspace_mutated"]),
                "without_reused": bool(without_res.get("reused")),
                "without_evidence_key": without_res.get("evidence_key"),
                "without_fingerprint": without_res.get("run_fingerprint"),
                "keep_rationale": spec["keep_rationale"],
                "drop_rationale": spec["drop_rationale"],
            })

    return findings
