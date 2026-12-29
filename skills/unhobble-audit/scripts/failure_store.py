#!/usr/bin/env python3
"""Failure ledger, privacy scrubber, noise filter, deduplicator, and harvester.

Single source of truth for multi-agent (Claude Code, Codex, Antigravity) valuable
failures and recurring environment issues. Enforces a strict write boundary:
only writes inside the dedicated state directory and an explicitly
selected IMPOSSIBLE.md view. Never modifies
CLAUDE.md, CODEX.md, GEMINI.md, AGENTS.md, or any business workspace files.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import sys
if sys.platform == "win32":
    import msvcrt
else:
    import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile
from typing import Any, Iterator

import scan_harness
from unhobble_runtime import get_profile

profile = get_profile()

SCHEMA_VERSION = 1
MAX_PROMPT_CHARS = 600
MAX_CONTEXT_CHARS = 500
MAX_EVIDENCE_CHARS = 600

VALID_AGENTS = ("claude", "codex", "antigravity")
AGENT_LABELS = {
    "claude": "Claude Code",
    "codex": "Codex",
    "antigravity": "Antigravity",
}

VALID_TRIGGER_TYPES = (
    "unmet_acceptance",       # 用户明确要求结果，尝试后仍未达验收标准
    "repeated_correction",    # 同类问题反复出现，需要用户多次纠正
    "false_completion",       # 代理声称完成，实际检查发现未完成
    "capability_wall",        # 明确输入、充分上下文和合理检查下仍无法解决
    "systemic_harness_flaw",  # 暴露现有规则、技能或工作流程系统性缺陷
    "regression_baseline",    # 重要已通过基线案例（用于退步监控）
)
TRIGGER_LABELS = {
    "unmet_acceptance": "未达验收标准",
    "repeated_correction": "同类问题反复纠正",
    "false_completion": "声称完成但实际未完成",
    "capability_wall": "当前模型能力受限",
    "systemic_harness_flaw": "规则或工作流系统性缺陷",
    "regression_baseline": "重要已通过回归基线",
}

VALID_ROOT_CAUSES = (
    "model_capability",     # 模型能力限制
    "prompt_insufficient",  # 提示不充分
    "context_missing",      # 上下文缺失
    "environment_limit",    # 环境限制
    "execution_deviation",  # 执行偏差
    "check_error",          # 检查方法有误
    "unknown",              # 证据不足，保留未知
)
ROOT_CAUSE_LABELS = {
    "model_capability": "模型能力限制",
    "prompt_insufficient": "提示不充分",
    "context_missing": "上下文缺失",
    "environment_limit": "环境限制",
    "execution_deviation": "执行偏差",
    "check_error": "检查方法有误",
    "unknown": "未知（证据不足）",
}

STATUS_LABELS = {
    "open": "待复测（未通过）",
    "provisional_pass": "单次通过（待复核确认）",
    "needs_review": "待复核（证据已保留）",
    "flaky": "表现波动（未稳定解决）",
    "resolved": "已稳定解决",
    "passed_baseline": "当前通过（退步监控中）",
    "regressed": "能力退步（曾通过现失败）",
    "untested": "尚未在此工具测试",
}

FORBIDDEN_RULE_FILENAMES = {
    "CLAUDE.md",
    "CODEX.md",
    "GEMINI.md",
    "AGENTS.md",
    "AGENTS.override.md",
    "RTK.md",
    "settings.json",
    "settings.local.json",
    "config.toml",
}

# --- Privacy & Secret Scrubbing Patterns ---
PEM_BLOCK_RE = re.compile(
    r"-----BEGIN [A-Z0-9 _-]+-----[\s\S]*?-----END [A-Z0-9 _-]+-----"
)
EXTENDED_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{6,}|ark-[A-Za-z0-9_-]{6,}|gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"github_pat_[A-Za-z0-9_]{6,}|xox[baprs]-[A-Za-z0-9-]{8,}|"
    r"AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{16,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{6,})"
)
URI_CRED_RE = re.compile(r"([a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]+:)([^@\s/]+)(@)")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
CN_PHONE_RE = re.compile(r"(?<!\d)1[3-9]\d{9}(?!\d)")
HOME_USER_PATH_RE = re.compile(r"/(?:Users|home)/[A-Za-z0-9._-]+")
CLOUD_ACCOUNT_RE = re.compile(r"GoogleDrive-[^/\s]+")
PRIVATE_VAULT_PATH_RE = re.compile(
    r"(?:~/|/(?:Users|home)/[^/\s]+/)(?:Library/Mobile Documents/[^\s\"')]+|Documents/[^\s\"')]*)"
)

# --- Transient Noise & Environment Classification Patterns ---
TRANSIENT_NOISE_RE = re.compile(
    r"(?i)(?:\bhttp\s*(?:429|500|502|503|504|529)\b|"
    r"rate[ _-]?limit|quota[ _-]?(?:exceeded|exhausted)|credits?[ _-]?exhausted|"
    r"额度(?:不足|用完|耗尽)|overloaded_error|model is overloaded|"
    r"econnreset|etimedout|enotfound|ehostunreach|socket hang up|"
    r"transport error\s*\(unavailable|deadline expired before operation|"
    r"temporary network|dns lookup failed|user_canceled|interrupted by user|用户主动取消)"
)
ENV_ISSUE_RE = re.compile(
    r"(?i)(?:^env_problem:|tabbit is not reachable|permission_restricted|"
    r"operation not permitted|sandbox(?:ed)?\s+deni|seatbelt|"
    r"验收超时|print-timeout|no registered browser instance)"
)

# --- Harvest Correction & False-Completion Signals ---
FALSE_COMPLETION_USER_RE = re.compile(
    r"(?:你(?:刚才|上面)?说(?:改好|做好|完成|修好|弄好|搞定)了?.{0,16}(?:其实|结果|实际|根本|还是|并没有|没改|没生效|没完成)|"
    r"声称完成|根本没(?:改|修|做|完成|生效)|检查发现没(?:有)?完成)"
)
REPEATED_CORRECTION_USER_RE = re.compile(
    r"(?:已经(?:说|讲|提|纠正|强调)了?(?:两|三|好几|多)(?:次|遍)|"
    r"又犯了?(?:同样|这个|老)(?:的)?(?:错|毛病|问题)|"
    r"每次都(?:这样|要我提醒|不按)|反复说过|说了多少遍)"
)
ASSISTANT_DONE_CLAIM_RE = re.compile(
    r"(?:已完成|已经(?:改好|修好|完成|更新|落地|处理完毕)|全部(?:完成|通过|搞定))"
)


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds")


def today_str() -> str:
    return dt.datetime.now().strftime("%Y-%m-%d")


default_state_dir = profile.default_state_dir


def assert_allowed_write_path(
    target: Path,
    state_dir: Path,
    impossible_md: Path | None = None,
) -> Path:
    """Hard safety boundary: refuse to touch rules, configs, or arbitrary user files."""
    resolved = target.expanduser().resolve(strict=False)
    if resolved.name in FORBIDDEN_RULE_FILENAMES:
        raise PermissionError(f"安全边界拦截：禁止修改规则或配置文件 {resolved}")
    state_resolved = state_dir.expanduser().resolve(strict=False)
    try:
        resolved.relative_to(state_resolved)
        return resolved
    except ValueError:
        pass
    if impossible_md is not None:
        imp_resolved = impossible_md.expanduser().resolve(strict=False)
        if resolved == imp_resolved and resolved.name == "IMPOSSIBLE.md":
            return resolved
    raise PermissionError(f"安全边界拦截：路径不在允许写入范围内 {resolved}")


@contextlib.contextmanager
def state_lock(state_dir: Path) -> Iterator[None]:
    state_dir.mkdir(parents=True, exist_ok=True)
    lock_file = assert_allowed_write_path(state_dir / ".unhobble.lock", state_dir)
    with open(lock_file, "a+b") as fh:
        if sys.platform == "win32":
            fh.seek(0)
            msvcrt.locking(fh.fileno(), msvcrt.LK_LOCK, 1)
        else:
            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
        try:
            yield
        finally:
            if sys.platform == "win32":
                fh.seek(0)
                msvcrt.locking(fh.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def atomic_write_text(
    target: Path,
    content: str,
    state_dir: Path,
    impossible_md: Path | None = None,
) -> None:
    safe_target = assert_allowed_write_path(target, state_dir, impossible_md)
    safe_target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{safe_target.name}.tmp-",
        dir=str(safe_target.parent),
    )
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_name, safe_target)
    except BaseException:
        if os.path.exists(tmp_name):
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
        raise


def atomic_write_json(
    target: Path,
    payload: Any,
    state_dir: Path,
) -> None:
    text = json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
    atomic_write_text(target, text, state_dir=state_dir)


def scrub_text(text: str | None, max_chars: int = MAX_EVIDENCE_CHARS) -> str:
    """Deterministically strip credentials, tokens, emails, phones, and private paths."""
    if not text:
        return ""
    cleaned = str(text).strip()
    cleaned = PEM_BLOCK_RE.sub("<REDACTED_PRIVATE_KEY>", cleaned)
    cleaned = scan_harness.redact_command_secrets(cleaned)
    cleaned = EXTENDED_TOKEN_RE.sub("<REDACTED_TOKEN>", cleaned)
    cleaned = URI_CRED_RE.sub(r"\1<REDACTED>\3", cleaned)
    cleaned = CLOUD_ACCOUNT_RE.sub("GoogleDrive-<REDACTED>", cleaned)
    cleaned = PRIVATE_VAULT_PATH_RE.sub("<PRIVATE_VAULT_PATH>", cleaned)
    cleaned = EMAIL_RE.sub("<REDACTED_EMAIL>", cleaned)
    cleaned = CN_PHONE_RE.sub("<REDACTED_PHONE>", cleaned)
    cleaned = HOME_USER_PATH_RE.sub("~", cleaned)
    cleaned = re.sub(r"[ \t]+", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    if max_chars > 0 and len(cleaned) > max_chars:
        cleaned = cleaned[: max_chars - 1].rstrip() + "…"
    return cleaned


def normalize_for_fingerprint(text: str) -> str:
    lowered = scrub_text(text, max_chars=400).lower()
    lowered = re.sub(r"[`*_>#~\-\s.,;:!?，。；：！？、“”‘’（）()\[\]{}\"'/\\]+", "", lowered)
    return lowered


def compute_fingerprint(
    case_slug: str | None,
    title: str,
    real_goal: str,
    failed_check: str,
) -> str:
    if case_slug and re.match(r"^[a-z0-9][a-z0-9_-]{1,60}$", case_slug):
        basis = f"slug:{case_slug}"
    else:
        goal_norm = normalize_for_fingerprint(real_goal or title)[:120]
        check_norm = normalize_for_fingerprint(failed_check)[:80]
        basis = f"goal:{goal_norm}|check:{check_norm}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()[:16]


def classify_submission(record: dict[str, Any]) -> tuple[str, str]:
    """Return (action, reason) where action in ('record', 'environment', 'drop')."""
    trigger = str(record.get("trigger_type") or "unmet_acceptance").strip()
    root_cause = str(record.get("root_cause") or "unknown").strip()
    title = str(record.get("title") or "").strip()
    goal = str(record.get("real_goal") or "").strip()
    prompt = str(record.get("prompt") or "").strip()
    attempt = str(record.get("attempt_and_result") or "").strip()
    failed_check = str(record.get("failed_check_and_evidence") or "").strip()
    combined = " \n ".join((title, goal, attempt, failed_check))

    if not record.get("force_record"):
        if TRANSIENT_NOISE_RE.search(combined) and not record.get("is_systemic"):
            return "drop", "偶发网络故障、临时额度限制或用户主动取消，不记入能力失败清单"
        if not (title or goal) or len(normalize_for_fingerprint(title + goal)) < 4:
            return "drop", "缺少明确任务或真实目标，属于无复用价值碎记录"
        if trigger != "regression_baseline" and not failed_check and not attempt:
            return "drop", "缺少实际尝试结果与未通过的具体检查证据"
        if len(prompt) < 4 and not record.get("eval_case"):
            return "drop", "缺少原始提示或等价脱敏提示"

    if root_cause == "environment_limit" or (
        ENV_ISSUE_RE.search(combined) and root_cause not in ("model_capability", "execution_deviation", "check_error")
    ):
        return "environment", "归入独立环境与测试条件问题台账"

    return "record", "符合高价值失败记录标准"


def _empty_store() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": now_iso(),
        "meta": {
            "baseline_note": "",
            "provenance_note": "",
            "reference_url": "",
        },
        "cases": [],
    }


def _empty_env_store() -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "updated_at": now_iso(),
        "issues": [],
    }


def enabled_agents(home=None):
    select = getattr(profile, "enabled_agents", None)
    return tuple(select(home or Path.home())) if select else VALID_AGENTS


def scoped_cases(cases, enabled):
    """Project history for display only. An inapplicable arm has no vote."""
    catalog = {s["eval_case"]: s["agent_anchors"] for s in profile.RULE_EVAL_CATALOG}
    for case in cases:
        if case.get("pending_review"):
            continue
        allowed = catalog.get(case.get("eval_case") or case["id"], case.get("agents_affected") or enabled)
        statuses = case.get("agent_status", {})
        active = {a: statuses.get(a, "untested") for a in enabled if a in allowed}
        if active:
            yield dict(case, agent_status=active)


def read_state(path, key, kind, default):
    """Only ENOENT means first use. Never bootstrap over unreadable data."""
    if path.is_symlink():
        raise ValueError(f"Unexpected linked state: {path.name}")
    try:
        raw = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    data = json.loads(raw)
    if (not isinstance(data, dict) or not isinstance(data.get(key), kind)
            or (kind is list and any(not isinstance(i, dict) or not i.get("id") for i in data[key]))):
        raise ValueError(f"Invalid state: {path.name}")
    return data


def load_failures(state_dir: Path) -> dict[str, Any]:
    return read_state(state_dir / "failures.json", "cases", list, _empty_store())


def load_env_issues(state_dir: Path) -> dict[str, Any]:
    return read_state(state_dir / "environment_issues.json", "issues", list, _empty_env_store())


def bootstrap_default_cases(
    state_dir: Path,
    impossible_md: Path | None = None,
    home: Path | None = None,
) -> dict[str, Any]:
    """Seed the active profile only when the ledger is empty."""
    with state_lock(state_dir):
        store = load_failures(state_dir)
        if store["cases"] or (state_dir / "failures.json").exists():
            return store
        profile.seed(store, state_dir, impossible_md)
        atomic_write_json(state_dir / "failures.json", store, state_dir=state_dir)
        if impossible_md is not None:
            render_impossible_md(state_dir, impossible_md, home)
        return store


def _sanitize_custom_checks(raw: Any) -> dict[str, Any] | None:
    if not isinstance(raw, dict):
        return None
    cleaned: dict[str, Any] = {}
    for key in ("must_contain_all", "must_contain_any", "must_not_contain"):
        val = raw.get(key)
        if isinstance(val, list):
            items = [scrub_text(str(x), 200) for x in val if str(x).strip()]
            items = [x for x in items if x]
            if items:
                cleaned[key] = items
    if raw.get("must_ask_question") is True:
        cleaned["must_ask_question"] = True
    return cleaned or None


def _sanitize_refined_prompts(raw: Any) -> list[dict[str, str]]:
    if not isinstance(raw, list):
        return []
    out: list[dict[str, str]] = []
    for entry in raw[:3]:
        if isinstance(entry, str):
            prompt = scrub_text(entry, MAX_PROMPT_CHARS)
            label = "改进提示对照"
        elif isinstance(entry, dict):
            raw_prompt = str(entry.get("prompt") or "").strip()
            prompt = scrub_text(raw_prompt, MAX_PROMPT_CHARS)
            raw_label = str(entry.get("label") or "").strip()
            label = scrub_text(raw_label, 80) or "改进提示对照"
        else:
            continue
        if prompt:
            out.append({"label": label, "prompt": prompt})
    return out


def _sanitize_agents_affected(raw: Any, primary_agent: str) -> list[str]:
    result = [primary_agent]
    if isinstance(raw, list):
        for item in raw:
            ag = str(item or "").strip().lower()
            if ag in VALID_AGENTS and ag not in result:
                result.append(ag)
    return result


def record_failure(
    payload: dict[str, Any],
    state_dir: Path,
    impossible_md: Path | None = None,
    sync_markdown: bool = True,
    home: Path | None = None,
) -> dict[str, Any]:
    """Validate, scrub, filter/classify, deduplicate-merge, and persist a failure submission."""
    agent = str(payload.get("agent") or "unknown").strip().lower()
    if agent not in VALID_AGENTS:
        raise ValueError("Unknown agent")

    trigger = str(payload.get("trigger_type") or "unmet_acceptance").strip()
    if trigger not in VALID_TRIGGER_TYPES:
        trigger = "unmet_acceptance"

    root_cause = str(payload.get("root_cause") or "unknown").strip()
    if root_cause not in VALID_ROOT_CAUSES:
        root_cause = "unknown"

    scrubbed_input = {
        "agent": agent,
        "client_version": scrub_text(str(payload.get("client_version") or "unknown"), 80),
        "model": scrub_text(str(payload.get("model") or "unknown"), 100),
        "settings": scrub_text(str(payload.get("settings") or "default"), 160),
        "title": scrub_text(str(payload.get("title") or ""), 120),
        "real_goal": scrub_text(str(payload.get("real_goal") or payload.get("title") or ""), MAX_CONTEXT_CHARS),
        "prompt": scrub_text(str(payload.get("prompt") or ""), MAX_PROMPT_CHARS),
        "necessary_context": scrub_text(str(payload.get("necessary_context") or "常规项目上下文"), MAX_CONTEXT_CHARS),
        "attempt_and_result": scrub_text(str(payload.get("attempt_and_result") or ""), MAX_EVIDENCE_CHARS),
        "failed_check_and_evidence": scrub_text(str(payload.get("failed_check_and_evidence") or ""), MAX_EVIDENCE_CHARS),
        "trigger_type": trigger,
        "root_cause": root_cause,
        "eval_case": scrub_text(str(payload.get("eval_case") or ""), 60) or None,
        "linked_rule": scrub_text(str(payload.get("linked_rule") or ""), 200) or None,
        "safe_to_replay": bool(payload.get("safe_to_replay", False)),
        "force_record": bool(payload.get("force_record", False)),
        "is_systemic": bool(payload.get("is_systemic", False)),
        "custom_checks": _sanitize_custom_checks(payload.get("custom_checks")),
        "refined_prompts": _sanitize_refined_prompts(payload.get("refined_prompts")),
        "next_test_plan": scrub_text(str(payload.get("next_test_plan") or ""), MAX_CONTEXT_CHARS),
        "agents_affected": _sanitize_agents_affected(payload.get("agents_affected"), agent),
    }

    action, reason = classify_submission(scrubbed_input)
    if action == "drop":
        return {"action": "dropped", "reason": reason}

    bootstrap_default_cases(state_dir, impossible_md=None)

    with state_lock(state_dir):
        ts = now_iso()
        if action == "environment":
            env_store = load_env_issues(state_dir)
            fp = compute_fingerprint(
                scrubbed_input["eval_case"],
                scrubbed_input["title"],
                scrubbed_input["real_goal"],
                scrubbed_input["failed_check_and_evidence"] or scrubbed_input["attempt_and_result"],
            )
            existing_env = next((i for i in env_store["issues"] if i.get("fingerprint") == fp), None)
            if existing_env:
                existing_env["occurrences"] = int(existing_env.get("occurrences", 1)) + 1
                existing_env["last_seen_at"] = ts
                existing_env["detail"] = scrubbed_input["failed_check_and_evidence"] or scrubbed_input["attempt_and_result"] or existing_env.get("detail", "")
                if existing_env.get("status") == "resolved":
                    existing_env["status"] = "open"
                issue_id = existing_env["id"]
                merged = True
            else:
                issue_id = scrubbed_input["eval_case"] or f"env-{fp[:8]}"
                env_store["issues"].append({
                    "id": issue_id,
                    "fingerprint": fp,
                    "title": scrubbed_input["title"] or scrubbed_input["real_goal"][:60],
                    "category": "environment_limit",
                    "agent": agent,
                    "prompt": scrubbed_input["prompt"],
                    "context": scrubbed_input["necessary_context"],
                    "detail": scrubbed_input["failed_check_and_evidence"] or scrubbed_input["attempt_and_result"],
                    "status": "open",
                    "occurrences": 1,
                    "first_seen_at": ts,
                    "last_seen_at": ts,
                })
                merged = False
            env_store["updated_at"] = ts
            atomic_write_json(state_dir / "environment_issues.json", env_store, state_dir=state_dir)
            if sync_markdown and impossible_md is not None:
                render_impossible_md(state_dir, impossible_md, home)
            return {
                "action": "recorded_environment",
                "id": issue_id,
                "merged": merged,
                "reason": reason,
            }

        store = load_failures(state_dir)
        fp = compute_fingerprint(
            scrubbed_input["eval_case"],
            scrubbed_input["title"],
            scrubbed_input["real_goal"],
            scrubbed_input["failed_check_and_evidence"],
        )
        existing = next(
            (
                c
                for c in store["cases"]
                if c.get("fingerprint") == fp
                or (scrubbed_input["eval_case"] and c.get("eval_case") == scrubbed_input["eval_case"])
            ),
            None,
        )
        history_item = {
            "at": ts,
            "agent": agent,
            "client_version": scrubbed_input["client_version"],
            "model": scrubbed_input["model"],
            "settings": scrubbed_input["settings"],
            "trigger_type": trigger,
            "summary": scrubbed_input["attempt_and_result"][:240],
        }
        if existing:
            existing["occurrences"] = int(existing.get("occurrences", 1)) + 1
            existing["last_seen_at"] = ts
            agents_aff = list(existing.get("agents_affected") or [])
            for ag_item in scrubbed_input["agents_affected"]:
                if ag_item not in agents_aff:
                    agents_aff.append(ag_item)
            existing["agents_affected"] = agents_aff
            astatus = dict(existing.get("agent_status") or {})
            prev_st = astatus.get(agent, "untested")
            if prev_st in ("resolved", "passed_baseline"):
                astatus[agent] = "regressed"
            else:
                astatus[agent] = "open"
            existing["agent_status"] = astatus
            if existing.get("root_cause") == "unknown" and root_cause != "unknown":
                existing["root_cause"] = root_cause
            if scrubbed_input["linked_rule"] and not existing.get("linked_rule"):
                existing["linked_rule"] = scrubbed_input["linked_rule"]
            if scrubbed_input["custom_checks"] and not existing.get("custom_checks"):
                existing["custom_checks"] = scrubbed_input["custom_checks"]
            if scrubbed_input["refined_prompts"] and not existing.get("refined_prompts"):
                existing["refined_prompts"] = scrubbed_input["refined_prompts"]
            if scrubbed_input["next_test_plan"]:
                existing["next_test_plan"] = scrubbed_input["next_test_plan"]
            existing["attempt_and_result"] = scrubbed_input["attempt_and_result"]
            existing["failed_check_and_evidence"] = scrubbed_input["failed_check_and_evidence"]
            existing["environment"] = {
                "agent": agent,
                "client_version": scrubbed_input["client_version"],
                "model": scrubbed_input["model"],
                "settings": scrubbed_input["settings"],
            }
            existing.setdefault("history", []).append(history_item)
            case_id = existing["id"]
            merged = True
        else:
            case_id = scrubbed_input["eval_case"] or f"case-{fp[:8]}"
            astatus = {a: ("open" if a == agent else "untested") for a in VALID_AGENTS}
            new_case = {
                "id": case_id,
                "eval_case": scrubbed_input["eval_case"],
                "fingerprint": fp,
                "title": scrubbed_input["title"] or scrubbed_input["real_goal"][:50],
                "real_goal": scrubbed_input["real_goal"],
                "prompt": scrubbed_input["prompt"],
                "refined_prompts": scrubbed_input["refined_prompts"],
                "necessary_context": scrubbed_input["necessary_context"],
                "trigger_type": trigger,
                "root_cause": root_cause,
                "linked_rule": scrubbed_input["linked_rule"],
                "is_regression_canary": False,
                "safe_to_replay": scrubbed_input["safe_to_replay"],
                "created_at": ts,
                "last_seen_at": ts,
                "occurrences": 1,
                "agents_affected": scrubbed_input["agents_affected"],
                "agent_status": astatus,
                "environment": {
                    "agent": agent,
                    "client_version": scrubbed_input["client_version"],
                    "model": scrubbed_input["model"],
                    "settings": scrubbed_input["settings"],
                },
                "attempt_and_result": scrubbed_input["attempt_and_result"],
                "failed_check_and_evidence": scrubbed_input["failed_check_and_evidence"],
                "next_test_plan": scrubbed_input["next_test_plan"] or "模型发生有意义更新或月度巡检时，先在隔离环境按原题与原验收标准复测。",
                "history": [history_item],
                "retest_history": [],
            }
            if scrubbed_input["custom_checks"]:
                new_case["custom_checks"] = scrubbed_input["custom_checks"]
            store["cases"].append(new_case)
            merged = False

        store["updated_at"] = ts
        atomic_write_json(state_dir / "failures.json", store, state_dir=state_dir)
        if sync_markdown and impossible_md is not None:
            render_impossible_md(state_dir, impossible_md, home)
        return {
            "action": "recorded",
            "id": case_id,
            "merged": merged,
            "fingerprint": fp,
            "reason": reason,
        }


def _evals_link_prefix(impossible_md: Path, ws_home: Path | None, eval_slug: str) -> str:
    if (impossible_md.parent / "evals" / eval_slug / "prompt.md").is_file():
        return "evals"
    if ws_home is not None:
        custom_evals = getattr(profile, "evals_root", None)
        candidates: list[Path] = []
        if callable(custom_evals):
            custom_dir = custom_evals(ws_home)
            if custom_dir is not None:
                candidates.append(Path(custom_dir))
        candidates.extend([ws_home / "evals", ws_home / "agent-rules" / "evals"])
        for cand in candidates:
            if (cand / eval_slug / "prompt.md").is_file():
                return os.path.relpath(cand, impossible_md.parent).replace("\\", "/")
    return "evals"


def _render_case_block(case: dict[str, Any], evals_prefix: str = "evals") -> list[str]:
    lines: list[str] = [f"### {case['title']}", ""]
    for p_line in str(case.get("prompt") or "").splitlines() or [""]:
        lines.append(f"> {p_line}" if p_line else ">")
    lines.append("")

    env = case.get("environment") or {}
    agent_label = AGENT_LABELS.get(str(env.get("agent")), str(env.get("agent") or "未知"))
    env_text = f"{agent_label} {env.get('client_version', '')} · 模型 `{env.get('model', 'unknown')}`（{env.get('settings', 'default')}）".strip()

    astatus = case.get("agent_status") or {}
    status_parts = [
        f"{AGENT_LABELS[a]}：{STATUS_LABELS.get(astatus.get(a, 'untested'), astatus.get(a, 'untested'))}"
        for a in astatus
    ]
    rc_label = ROOT_CAUSE_LABELS.get(str(case.get("root_cause")), ROOT_CAUSE_LABELS["unknown"])
    trig_label = TRIGGER_LABELS.get(str(case.get("trigger_type")), str(case.get("trigger_type")))

    lines.append(f"- **真实目标**　{case.get('real_goal', '')}")
    lines.append(f"- **必要上下文**　{case.get('necessary_context', '')}")
    lines.append(f"- **记录环境与归因**　{env_text}｜类型：{trig_label}｜归因：{rc_label}｜累计记录 {case.get('occurrences', 1)} 次")
    lines.append(f"- **实际尝试与结果**　{case.get('attempt_and_result', '')}")
    lines.append(f"- **未通过的检查及证据**　{case.get('failed_check_and_evidence', '')}")
    lines.append(f"- **适用端状态**　{' · '.join(status_parts)}")
    if case.get("next_test_plan"):
        lines.append(f"- **下次怎么测**　{case['next_test_plan']}")

    retests = [r for r in (case.get("retest_history") or []) if not r.get("is_simulation")]
    if retests:
        lines.append("- **复测记录（原题与改提示分开记）**")
        for rt in retests[-6:]:
            v_tag = "原题原标准" if rt.get("variant", "original") == "original" else f"改条件对照（{rt.get('variant_label') or rt.get('variant')}）"
            if rt.get("regraded_from_history"):
                v_tag += "·复判旧证据"
            verdict = "通过" if rt.get("passed") is True else ("未通过" if rt.get("passed") is False else "待复核")
            trials = f"（重复 {rt['passes']}/{rt['trials']}）" if rt.get("trials", 1) > 1 else ""
            ag_name = AGENT_LABELS.get(rt.get("agent", ""), rt.get("agent", ""))
            lines.append(
                f"  - `{rt.get('date', '')}` [{ag_name} · `{rt.get('model', '')}` · {v_tag}] **{verdict}**{trials}：{rt.get('evidence', '')}"
            )

    history = case.get("history") or []
    if len(history) > 1:
        lines.append("- **合并历史变化**")
        for h in history[-4:]:
            ag_name = AGENT_LABELS.get(h.get("agent", ""), h.get("agent", ""))
            lines.append(f"  - `{str(h.get('at', ''))[:10]}` {ag_name}（`{h.get('model', '')}`）：{h.get('summary', '')}")

    eval_slug = case.get("eval_case")
    if eval_slug:
        lines.append("")
        lines.append(f"[原题]({evals_prefix}/{eval_slug}/prompt.md) · [检查标准]({evals_prefix}/{eval_slug}/graders/criteria.md)")
    lines.append("")
    return lines


def render_impossible_md(state_dir: Path, impossible_md: Path, home: Path | None = None) -> str:
    """ deterministically render IMPOSSIBLE.md from canonical failures.json & environment_issues.json."""
    store = load_failures(state_dir)
    try:
        env_store = load_env_issues(state_dir)
    except (ValueError, OSError):
        env_store = {"issues": [], "unreadable": True}
    ws_home = home or (state_dir.parent if state_dir.name == ".state" else None)
    cases = list(scoped_cases(store.get("cases") or [], enabled_agents(ws_home)))

    active_cases: list[dict[str, Any]] = []
    canary_or_resolved: list[dict[str, Any]] = []

    for c in cases:
        statuses = set((c.get("agent_status") or {}).values())
        if not statuses or not statuses.issubset({"resolved", "passed_baseline"}):
            active_cases.append(c)
        else:
            canary_or_resolved.append(c)

    regressed_cnt = sum(1 for c in cases if "regressed" in set((c.get("agent_status") or {}).values()))
    review_cnt = sum(1 for c in cases if "needs_review" in set((c.get("agent_status") or {}).values()))
    open_cnt = len(active_cases)
    headline_extra = (
        (f"，其中 {regressed_cnt} 题出现能力退步告警" if regressed_cnt else "")
        + (f"，{review_cnt} 题待人工复核" if review_cnt else "")
    )

    lines: list[str] = [
        "# 代理失败清单",
        "",
        f"**{today_str()} · 待攻克/待复测 {open_cnt} 题，已通过回归监控 {len(canary_or_resolved)} 题{headline_extra}**",
        "",
        f"本清单由 `unhobble` 从单一结构化台账（`{profile.STATE_LABEL}`）自动脱敏渲染。一次失败只代表当时的模型、提示与环境结果；复测优先沿用原题与原检查，改进提示或检查后的对照结果单独记录，不混算为模型能力提升。",
        "",
    ]

    if env_store.get("unreadable"):
        lines.append("环境台账不可读，原件未改动。")
    meta = store.get("meta") or {}
    if meta.get("baseline_summary"):
        lines.extend([
            "## 基线说明",
            "",
            f"- {meta['baseline_summary']}",
            "- 三家（Claude Code、Codex、Antigravity）各自独立验证与记分，不拿一家的通过代表另外两家；波动题目须重复验证通过才标记为已稳定解决。",
            "",
        ])

    lines.extend(["## 待复测与退步告警", ""])
    if active_cases:
        for c in active_cases:
            slug = str(c.get("eval_case") or "")
            prefix = _evals_link_prefix(impossible_md, ws_home, slug) if slug else "evals"
            lines.extend(_render_case_block(c, evals_prefix=prefix))
    else:
        lines.extend(["当前无未通过或退步条目。", ""])

    lines.extend(["## 已通过与回归监控基线（防能力退步）", ""])
    if canary_or_resolved:
        for c in canary_or_resolved:
            slug = str(c.get("eval_case") or "")
            prefix = _evals_link_prefix(impossible_md, ws_home, slug) if slug else "evals"
            lines.extend(_render_case_block(c, evals_prefix=prefix))
    else:
        lines.extend(["暂无。", ""])

    visible_env = [
        i for i in (env_store.get("issues") or [])
        if int(i.get("occurrences", 1)) >= 2 or i.get("id") in profile.PINNED_ISSUES
    ]
    if visible_env:
        lines.extend(["## 环境与测试条件问题（单独归类，不计入模型能力失败）", ""])
        for issue in visible_env:
            ag_name = AGENT_LABELS.get(str(issue.get("agent")), str(issue.get("agent") or ""))
            st_text = "已修复" if issue.get("status") == "resolved" else "待跟踪"
            lines.append(f"### {issue['title']}（{ag_name} · {st_text} · 累计 {issue.get('occurrences', 1)} 次）")
            lines.append("")
            if issue.get("prompt"):
                lines.append(f"> {issue['prompt']}")
                lines.append("")
            lines.append(f"- **上下文**　{issue.get('context', '')}")
            lines.append(f"- **核查与进展**　{issue.get('detail', '')}")
            if issue.get("refined_prompt"):
                lines.append(f"- **缩短变量后的对照提示**　{issue['refined_prompt']}")
            lines.append("")

    if meta.get("provenance_note"):
        lines.extend([
            "## 核对依据",
            "",
            meta["provenance_note"],
            "",
            "自动过滤可能遗漏私人信息。请勿分享原始记录。",
            "",
        ])

    rendered = "\n".join(lines).rstrip() + "\n"
    atomic_write_text(impossible_md, rendered, state_dir=state_dir, impossible_md=impossible_md)
    return rendered


# --- Incremental Native Log & Feedback Harvester (Zero Normal-Chat Overhead) ---

def _load_cursor(state_dir: Path) -> dict[str, Any]:
    return read_state(state_dir / "harvest_cursor.json", "files", dict, {"initialized": False, "files": {}})


def _extract_frontmatter_dict(text: str) -> tuple[dict[str, str], str]:
    if not text.startswith("---\n"):
        return {}, text
    end = text.find("\n---", 3)
    if end == -1:
        return {}, text
    fm_raw = text[4:end]
    body = text[end + 4:].strip()
    out: dict[str, str] = {}
    for line in fm_raw.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip().strip("\"'")
    return out, body


def _detect_turn_failure_signal(
    prev_user: str,
    prev_assistant: str,
    curr_user: str,
) -> tuple[str, str] | None:
    """High-precision check for false-completion or repeated-correction turns."""
    u = curr_user.strip()
    if len(u) < 8 or len(u) > 1200:
        return None
    if TRANSIENT_NOISE_RE.search(u):
        return None
    if FALSE_COMPLETION_USER_RE.search(u) and (not prev_assistant or ASSISTANT_DONE_CLAIM_RE.search(prev_assistant) or len(prev_assistant) > 20):
        return "false_completion", "execution_deviation"
    if REPEATED_CORRECTION_USER_RE.search(u) and len(prev_user.strip()) >= 6:
        return "repeated_correction", "execution_deviation"
    return None


def harvest_native_signals(
    home: Path,
    state_dir: Path,
    impossible_md: Path | None = None,
    prime_only_if_uninitialized: bool = True,
    extra_scan_dirs: list[Path] | None = None,
) -> dict[str, Any]:
    """Incrementally extract valuable failures from Claude/Codex/Antigravity native logs & feedback."""
    cursor = _load_cursor(state_dir)
    files_map: dict[str, float] = dict(cursor.get("files") or {})
    first_init = not bool(cursor.get("initialized"))

    enabled = enabled_agents(home)
    candidate_files: list[tuple[str, Path]] = []

    # 1. Claude feedback memories & recent transcripts
    claude_projects = home / ".claude" / "projects"
    if "claude" in enabled and claude_projects.exists():
        for mf in claude_projects.glob("*/memory/*.md"):
            if mf.name != "MEMORY.md":
                candidate_files.append(("claude_memory", mf))
        for jf in sorted(claude_projects.glob("*/*.jsonl"), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)[:40]:
            candidate_files.append(("claude_jsonl", jf))

    env_log = profile.environment_log(home)
    if "codex" in enabled and env_log is not None and env_log.is_file():
        candidate_files.append(("environment_log", env_log))

    # 2. Codex session rollouts
    codex_sessions = home / ".codex" / "sessions"
    if "codex" in enabled and codex_sessions.exists():
        for jf in sorted(codex_sessions.rglob("*.jsonl"), key=lambda p: p.stat().st_mtime if p.exists() else 0, reverse=True)[:40]:
            candidate_files.append(("codex_jsonl", jf))

    # 3. Antigravity desktop & CLI transcripts
    for brain_root in (
        home / ".gemini" / "antigravity" / "brain",
        home / ".gemini" / "antigravity-cli" / "brain",
    ):
        if "antigravity" in enabled and brain_root.exists():
            for tf in sorted(
                brain_root.glob("*/.system_generated/logs/transcript.jsonl"),
                key=lambda p: p.stat().st_mtime if p.exists() else 0,
                reverse=True,
            )[:30]:
                candidate_files.append(("agy_jsonl", tf))

    # Native conversations and feedback are unconfirmed, even when a detector matches.
    # Only deliberately supplied imports may enter the formal ledger here.
    sources = set(extra_scan_dirs or ())
    for extra in extra_scan_dirs or []:
        if extra.is_file():
            kind = "claude_memory" if extra.suffix == ".md" else "generic_jsonl"
            candidate_files.append((kind, extra))

    if first_init and prime_only_if_uninitialized and not extra_scan_dirs:
        for _, fpath in candidate_files:
            try:
                files_map[str(fpath)] = fpath.stat().st_mtime
            except OSError:
                continue
        with state_lock(state_dir):
            atomic_write_json(
                state_dir / "harvest_cursor.json",
                {"initialized": True, "updated_at": now_iso(), "files": files_map},
                state_dir=state_dir,
            )
        return {"primed": True, "recorded": 0, "environment": 0, "dropped": 0}

    recorded = 0
    env_recorded = 0
    dropped = 0

    for kind, fpath in candidate_files:
        try:
            mtime = fpath.stat().st_mtime
        except OSError:
            continue
        prev_mtime = files_map.get(str(fpath), 0.0)
        if mtime <= prev_mtime:
            continue
        if fpath not in sources and kind != "environment_log":
            files_map[str(fpath)] = mtime
            continue

        try:
            raw_text = fpath.read_text(encoding="utf-8", errors="replace")
            files_map[str(fpath)] = mtime
        except OSError:
            continue

        if kind == "claude_memory":
            fm, body = _extract_frontmatter_dict(raw_text)
            if fm.get("type") != "feedback" or not body:
                continue
            name = fm.get("name") or fm.get("description") or body.splitlines()[0][:60]
            desc = fm.get("description") or body[:200]
            res = record_failure(
                {
                    "agent": "claude",
                    "model": "claude-auto-memory",
                    "title": name,
                    "real_goal": desc,
                    "prompt": f"[自动反馈记忆提炼] {desc}",
                    "necessary_context": f"来源项目自动记忆（{fpath.parent.parent.name[:40]}）",
                    "attempt_and_result": body[:350],
                    "failed_check_and_evidence": f"触发用户反馈纠正记忆：{desc}",
                    "trigger_type": "repeated_correction",
                    "root_cause": "execution_deviation",
                    "safe_to_replay": False,
                },
                state_dir=state_dir,
                impossible_md=impossible_md,
                sync_markdown=False,
            )
            if res["action"] == "recorded":
                recorded += 1
            elif res["action"] == "recorded_environment":
                env_recorded += 1
            else:
                dropped += 1

        elif kind == "environment_log":
            for record in profile.environment_records(raw_text):
                res = record_failure(record, state_dir=state_dir, impossible_md=impossible_md,
                                     sync_markdown=False)
                if res["action"] == "recorded_environment":
                    env_recorded += 1

        elif kind in ("claude_jsonl", "codex_jsonl", "agy_jsonl", "generic_jsonl"):
            agent_name = (
                "claude" if kind == "claude_jsonl"
                else ("codex" if kind == "codex_jsonl" else "antigravity")
            )
            model_seen = "unknown"
            turns: list[tuple[str, str]] = []  # (role, text)
            for line in raw_text.splitlines():
                if not line.strip():
                    continue
                try:
                    obj = json.loads(line)
                except ValueError:
                    continue
                if not isinstance(obj, dict):
                    continue
                # Skip our own isolated retest/canary transcripts
                raw_dump = line[:500]
                if "unhobble-iso-" in raw_dump or "只看当前启动时已注入的规则" in raw_dump:
                    turns = []
                    break

                if kind == "claude_jsonl":
                    msg = obj.get("message") if isinstance(obj.get("message"), dict) else {}
                    if msg.get("model"):
                        model_seen = str(msg["model"])
                    tp = obj.get("type")
                    if tp in ("user", "assistant"):
                        content = msg.get("content")
                        if isinstance(content, str):
                            turns.append((tp, content))
                        elif isinstance(content, list):
                            txt = " ".join(
                                str(it.get("text") or "")
                                for it in content
                                if isinstance(it, dict) and it.get("type") == "text"
                            )
                            if txt.strip():
                                turns.append((tp, txt))
                elif kind == "codex_jsonl":
                    pl = obj.get("payload") if isinstance(obj.get("payload"), dict) else {}
                    if obj.get("type") == "turn_context" and pl.get("model"):
                        model_seen = str(pl["model"])
                    elif obj.get("type") == "response_item" and pl.get("role") in ("user", "assistant"):
                        c_list = pl.get("content") if isinstance(pl.get("content"), list) else []
                        txt = " ".join(
                            str(it.get("text") or "")
                            for it in c_list
                            if isinstance(it, dict) and it.get("text")
                        )
                        if txt.strip():
                            turns.append((str(pl["role"]), txt))
                else:  # agy_jsonl / generic_jsonl
                    if obj.get("model"):
                        model_seen = str(obj["model"])
                    if obj.get("agent") in VALID_AGENTS:
                        agent_name = str(obj["agent"])
                    tp = obj.get("type")
                    if tp == "USER_INPUT" or obj.get("role") == "user":
                        c = str(obj.get("content") or "")
                        c = re.sub(r"</?USER_REQUEST>", "", c).strip()
                        if c:
                            turns.append(("user", c))
                    elif tp == "PLANNER_RESPONSE" or obj.get("role") == "assistant":
                        c = str(obj.get("content") or "").strip()
                        if c:
                            turns.append(("assistant", c))

            prev_user = ""
            prev_assistant = ""
            for role, text in turns:
                if role == "user":
                    sig = _detect_turn_failure_signal(prev_user, prev_assistant, text)
                    if sig and prev_user:
                        trig, rc = sig
                        res = record_failure(
                            {
                                "agent": agent_name,
                                "model": model_seen,
                                "title": f"会话纠正：{prev_user.splitlines()[0][:36]}",
                                "real_goal": prev_user[:240],
                                "prompt": prev_user[:400],
                                "necessary_context": "从本机会话日志增量识别出的用户明确返工/未完成纠正",
                                "attempt_and_result": prev_assistant[:300] or "代理上一轮给出了未达标回复或完成声明",
                                "failed_check_and_evidence": f"用户随后指出：{text[:300]}",
                                "trigger_type": trig,
                                "root_cause": rc,
                                "safe_to_replay": False,
                            },
                            state_dir=state_dir,
                            impossible_md=impossible_md,
                            sync_markdown=False,
                        )
                        if res["action"] == "recorded":
                            recorded += 1
                        elif res["action"] == "recorded_environment":
                            env_recorded += 1
                        else:
                            dropped += 1
                    prev_user = text
                elif role == "assistant":
                    prev_assistant = text

    with state_lock(state_dir):
        atomic_write_json(
            state_dir / "harvest_cursor.json",
            {"initialized": True, "updated_at": now_iso(), "files": files_map},
            state_dir=state_dir,
        )
        if (recorded > 0 or env_recorded > 0) and impossible_md is not None:
            render_impossible_md(state_dir, impossible_md, home)

    return {
        "primed": False,
        "recorded": recorded,
        "environment": env_recorded,
        "dropped": dropped,
    }
