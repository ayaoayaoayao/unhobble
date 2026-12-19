#!/usr/bin/env python3
"""Dynamic, read-only harness scanner for multi-agent setups (Codex, Claude, Antigravity).

Safely inspects global & repo-scoped rules (including @imports and conditional rules),
plugins, skills, hooks, CLI wrappers, scheduled sidecars, leftover backups, and
Claude/Codex auto-memory sizes without hardcoding fixed script names, silently
swallowing sandbox permission denials, or intentionally printing raw secret values. Treat detailed output as private.
"""

from __future__ import annotations

import argparse
import errno
import json
import os
from pathlib import Path
import re
import stat as stat_mod
from typing import Any

try:
    import tomllib  # type: ignore[attr-defined]
except ImportError:
    tomllib = None  # Python < 3.11 fallback handled and unit-tested explicitly

GEMINI_RULE_BYTE_LIMIT = 24_000
SKILL_VERBOSE_LINES = 150
CLAUDE_MEMORY_WARN_LINES = 200
CODEX_SUMMARY_WARN_LINES = 250

AGENT_CLI_PATTERN = re.compile(
    r"(?:\b(?:claude|codex|agy|gemini|agentapi)\b|(?:^|[;&|]\s*|\$\(\s*)pi\b)",
    re.MULTILINE,
)
SHELL_ASSIGN_PATTERN = re.compile(
    r'^\s*(?:export\s+)?([A-Za-z_]*(?:MODEL|EFFORT|THINKING)[A-Za-z0-9_]*)=["\']?([^"\'\n#;]+)',
    re.MULTILINE,
)
CLI_FLAG_PATTERN = re.compile(
    r'(?<![\w-])(--(?:model|effort|reasoning-effort|thinking|sandbox|mode|permission-mode)|-m)(?:=|\s+)["\']?([^"\'\s\\;#)]+)["\']?'
)
CODEX_CONFIG_OVERRIDE_PATTERN = re.compile(
    r'-c\s+["\']?((?:model|model_reasoning_effort|sandbox_mode)\s*=\s*[^"\'\s;#)]+)["\']?'
)

TOML_SECTION_HEADER = re.compile(r"^\s*(\[\[?[^\]]+\]\]?)\s*$")
TOML_KV_LINE = re.compile(r"^\s*([A-Za-z0-9_-]+)\s*=\s*(.+?)\s*$")
RULE_IMPORT_LINE = re.compile(r"^@([^\s#]+\.md)\s*$")

SECRET_KEY_RE = re.compile(
    r"key|token|secret|password|passwd|cred|auth|bearer|cookie|private",
    re.IGNORECASE,
)
SECRET_VAL_RE = re.compile(
    r"^(?:sk-|ark-|gh[pousr]_|github_pat_|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{16,}|eyJ[A-Za-z0-9_-]{10,})"
)
INLINE_SECRET_ASSIGN_RE = re.compile(
    r'(?i)(\b[A-Za-z0-9_]*(?:key|token|secret|password|passwd|cred|auth|bearer|cookie|private)[A-Za-z0-9_]*'
    r'|--[A-Za-z0-9-]*(?:key|token|secret|password|passwd|auth|bearer)[A-Za-z0-9-]*)(\s*=\s*|\s+)'
    r'(?:"[^"]*"|\'[^\']*\'|[^\s"\';&|]+)'
)
AUTH_HEADER_RE = re.compile(r"(?i)((?:Authorization|X-API-Key)\s*:\s*)[^\"'\r\n;&|]+")
BEARER_TOKEN_RE = re.compile(r"(?i)(\bBearer\s+)[A-Za-z0-9._~+/=-]{6,}")
RAW_TOKEN_IN_CMD_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{6,}|ark-[A-Za-z0-9_-]{6,}|gh[pousr]_[A-Za-z0-9_]{6,}|"
    r"github_pat_[A-Za-z0-9_]{6,}|AKIA[0-9A-Z]{12,}|AIza[0-9A-Za-z_-]{16,}|eyJ[A-Za-z0-9_-]{10,}[A-Za-z0-9._-]*)"
)

BACKUP_FILE_RE = re.compile(r"(?:\.(?:bak|backup|old|orig)(?:[._-].*)?|~)$", re.IGNORECASE)
BACKUP_DIR_RE = re.compile(r"(?:\.(?:bak|backup|old|orig)|-(?:bak|backup|old))(?:[._-].*)?$", re.IGNORECASE)
CLIENT_MANAGED_BACKUPS = {".claude.json.backup", ".codex-global-state.json.bak"}
HOOK_SCRIPT_SUFFIXES = {".py", ".sh", ".js", ".mjs", ".cjs", ".ts"}
HOOK_HELPER_FILENAMES = {"__init__.py", "conftest.py", "setup.py"}
CODEX_GENERATED_MEMORY_FILES = {"MEMORY.md", "raw_memories.md", "phase2_workspace_diff.md"}


def classify_os_error(exc: BaseException) -> str:
    if isinstance(exc, RuntimeError):
        return "symlink_loop"
    if isinstance(exc, PermissionError):
        return "permission_restricted"
    err = getattr(exc, "errno", None)
    if err in (errno.EPERM, errno.EACCES):
        return "permission_restricted"
    if err == errno.ELOOP:
        return "symlink_loop"
    if isinstance(exc, FileNotFoundError) or err in (errno.ENOENT, errno.ENOTDIR):
        return "missing"
    return f"os_error_{err if err is not None else type(exc).__name__}"


def safe_lstat(path: Path) -> tuple[os.stat_result | None, str]:
    try:
        return os.lstat(path), "ok"
    except OSError as exc:
        return None, classify_os_error(exc)


def safe_stat(path: Path) -> tuple[os.stat_result | None, str]:
    try:
        return os.stat(path), "ok"
    except OSError as exc:
        return None, classify_os_error(exc)


def safe_resolve(path: Path) -> tuple[str | None, str]:
    try:
        return str(path.resolve(strict=False)), "ok"
    except (OSError, RuntimeError) as exc:
        st = classify_os_error(exc)
        try:
            return str(os.readlink(path)), st
        except OSError:
            return None, st


def safe_iterdir(directory: Path, restricted: set[str] | None = None) -> tuple[list[Path], str]:
    st, status = safe_stat(directory)
    if status != "ok" or st is None:
        if status == "permission_restricted" and restricted is not None:
            restricted.add(str(directory))
        return [], status
    if not stat_mod.S_ISDIR(st.st_mode):
        return [], "not_directory"
    try:
        return sorted(directory.iterdir(), key=lambda p: p.name), "ok"
    except OSError as exc:
        err_status = classify_os_error(exc)
        if err_status == "permission_restricted" and restricted is not None:
            restricted.add(str(directory))
        return [], err_status


def safe_read_bytes(path: Path, restricted: set[str] | None = None) -> tuple[bytes | None, str]:
    try:
        return path.read_bytes(), "ok"
    except OSError as exc:
        status = classify_os_error(exc)
        if status == "permission_restricted" and restricted is not None:
            restricted.add(str(path))
        return None, status


def is_secret_pair(key: str, value: Any) -> bool:
    if SECRET_KEY_RE.search(key):
        return True
    if isinstance(value, dict):
        return any(is_secret_pair(str(k), v) for k, v in value.items())
    if isinstance(value, list):
        return any(is_secret_pair('', v) for v in value)
    if isinstance(value, str) and (SECRET_VAL_RE.match(value.strip()) or RAW_TOKEN_IN_CMD_RE.search(value)):
        return True
    return False


def redact_setting(key: str, value: Any) -> Any:
    if SECRET_KEY_RE.search(key):
        return "<REDACTED>"
    if isinstance(value, dict):
        return {k: redact_setting(str(k), v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact_setting("", v) for v in value]
    return "<REDACTED>" if is_secret_pair(key, value) else value


def redact_command_secrets(cmd: str) -> str:
    """Scrub inline credentials, auth headers, and token literals before storing hook commands."""
    scrubbed = AUTH_HEADER_RE.sub(r"\1<REDACTED>", cmd)
    scrubbed = BEARER_TOKEN_RE.sub(r"\1<REDACTED>", scrubbed)
    scrubbed = INLINE_SECRET_ASSIGN_RE.sub(r"\1\2<REDACTED>", scrubbed)
    scrubbed = RAW_TOKEN_IN_CMD_RE.sub("<REDACTED>", scrubbed)
    return scrubbed


def extract_frontmatter(text: str) -> str | None:
    if not (text.startswith("---\n") or text.startswith("---\r\n")):
        return None
    end_idx = text.find("\n---", 3)
    if end_idx == -1:
        return None
    return text[4:end_idx]


def is_conditional_frontmatter(fm: str | None) -> bool:
    if not fm:
        return False
    for line in fm.splitlines():
        stripped = line.strip()
        if stripped.startswith(("paths:", "globs:")):
            return True
        if stripped.startswith("trigger:"):
            val = stripped.split(":", 1)[1].strip().strip("\"'")
            if val and val != "always_on":
                return True
    return False


def inspect_file(
    path: Path,
    scope: str = "global_always_on",
    restricted: set[str] | None = None,
    expand_imports: bool = False,
    home: Path | None = None,
) -> dict[str, Any]:
    lst, lstatus = safe_lstat(path)
    is_link = bool(lst and stat_mod.S_ISLNK(lst.st_mode))
    info: dict[str, Any] = {
        "path": str(path),
        "scope": scope,
        "is_symlink": is_link,
        "target": None,
        "status": lstatus,
        "exists": False,
        "lines": 0,
        "bytes": 0,
        "effective_lines": 0,
        "effective_bytes": 0,
        "imports": [],
        "has_frontmatter": False,
    }
    if lstatus != "ok":
        if lstatus == "permission_restricted" and restricted is not None:
            restricted.add(str(path))
        return info

    if is_link:
        target_str, rstatus = safe_resolve(path)
        info["target"] = target_str
        if rstatus == "symlink_loop":
            info["status"] = "symlink_loop"
            return info

    st, sstatus = safe_stat(path)
    if sstatus != "ok" or st is None:
        if sstatus == "permission_restricted" and restricted is not None:
            restricted.add(str(path))
        info["status"] = "broken_symlink" if is_link and sstatus == "missing" else sstatus
        return info
    if not stat_mod.S_ISREG(st.st_mode):
        info["status"] = "not_regular_file"
        return info

    data, rstatus = safe_read_bytes(path, restricted=restricted)
    if rstatus != "ok" or data is None:
        info["status"] = rstatus
        return info

    text = data.decode("utf-8", errors="replace")
    fm = extract_frontmatter(text)
    if scope == "global_always_on" and is_conditional_frontmatter(fm):
        info["scope"] = "conditional_rule"

    info["status"] = "ok"
    info["exists"] = True
    info["bytes"] = len(data)
    info["lines"] = len(text.splitlines())
    info["effective_bytes"] = info["bytes"]
    info["effective_lines"] = info["lines"]
    info["has_frontmatter"] = fm is not None

    if expand_imports:
        seen_imports = {safe_resolve(path)[0]}
        for line in text.splitlines():
            m = RULE_IMPORT_LINE.match(line.strip())
            if not m:
                continue
            raw_ref = m.group(1)
            if raw_ref.startswith("~/") and home is not None:
                imp_path = home / raw_ref[2:]
            else:
                imp_path = path.parent / raw_ref
                imp_st, imp_status = safe_stat(imp_path)
                if imp_status == "permission_restricted" and restricted is not None:
                    restricted.add(str(imp_path))
                if (imp_status != "ok" or imp_st is None) and info["target"]:
                    imp_path = Path(info["target"]).parent / raw_ref
            resolved, resolve_status = safe_resolve(imp_path)
            if resolve_status == "permission_restricted" and restricted is not None:
                restricted.add(str(imp_path))
            if resolved is not None and resolved in seen_imports:
                continue
            imp_data, imp_rstatus = safe_read_bytes(imp_path, restricted=restricted)
            if imp_rstatus == "ok" and imp_data is not None:
                if resolved is not None:
                    seen_imports.add(resolved)
                imp_lines = len(imp_data.decode("utf-8", errors="replace").splitlines())
                info["imports"].append({
                    "ref": raw_ref,
                    "resolved": str(imp_path),
                    "lines": imp_lines,
                    "bytes": len(imp_data),
                })
                info["effective_lines"] += imp_lines
                info["effective_bytes"] += len(imp_data)

    return info


def iter_rule_files_in_dir(
    directory: Path, default_scope: str, restricted: set[str]
) -> list[tuple[Path, str]]:
    """Collect regular/symlink rule files in a rules directory, skipping dotfiles/backups/subdirs cleanly."""
    collected: list[tuple[Path, str]] = []
    entries, status = safe_iterdir(directory, restricted=restricted)
    if status != "ok":
        return collected
    for entry in entries:
        if entry.name.startswith(".") or entry.name.endswith("-workspace") or BACKUP_FILE_RE.search(entry.name):
            continue
        lst, lstatus = safe_lstat(entry)
        if lstatus != "ok" or lst is None:
            if lstatus == "permission_restricted":
                restricted.add(str(entry))
            continue
        if stat_mod.S_ISDIR(lst.st_mode) and not stat_mod.S_ISLNK(lst.st_mode):
            collected.extend(iter_rule_files_in_dir(entry, default_scope, restricted))
            continue
        scope = "exec_policy" if entry.suffix == ".rules" else default_scope
        collected.append((entry, scope))
    return collected


def discover_rules(home: Path, restricted: set[str]) -> tuple[list[dict[str, Any]], list[Path]]:
    """Scan global rule locations, classify scopes, expand @imports, and discover linked rule repos."""
    candidates: list[tuple[Path, str]] = [
        (home / ".claude" / "CLAUDE.md", "global_always_on"),
        (home / ".codex" / "AGENTS.override.md", "global_always_on"),
        (home / ".codex" / "AGENTS.md", "global_always_on"),
        (home / ".gemini" / "GEMINI.md", "global_always_on"),
        (home / ".gemini" / "AGENTS.md", "global_always_on"),
        (home / ".gemini" / "config" / "GEMINI.md", "global_always_on"),
        (home / ".gemini" / "config" / "AGENTS.md", "global_always_on"),
    ]
    for extra_dir, default_scope in (
        (home / ".claude" / "rules", "global_always_on"),
        (home / ".codex" / "rules", "exec_policy"),
        (home / ".gemini" / "config" / "rules", "global_always_on"),
    ):
        candidates.extend(iter_rule_files_in_dir(extra_dir, default_scope, restricted))

    results: list[dict[str, Any]] = []
    linked_repos: dict[str, Path] = {}
    seen_paths: set[str] = set()

    for path, scope in candidates:
        key = str(path)
        if key in seen_paths:
            continue
        lst, lstatus = safe_lstat(path)
        if lstatus == "missing" and lst is None:
            continue
        seen_paths.add(key)
        expand = path.name in ("CLAUDE.md", "AGENTS.md")
        item = inspect_file(path, scope=scope, restricted=restricted, expand_imports=expand, home=home)
        results.append(item)
        if item["target"]:
            resolved = Path(item["target"])
            for parent in [resolved.parent, *resolved.parents]:
                gst, gstatus = safe_lstat(parent / ".git")
                if gstatus == "ok" and gst is not None:
                    linked_repos[str(parent)] = parent
                    break

    global_targets = {r["target"] for r in results if r.get("target")}
    for repo in sorted(linked_repos.values(), key=str):
        for rel in ("AGENTS.md", "CLAUDE.md", "GEMINI.md"):
            repo_file = repo / rel
            resolved_str, _ = safe_resolve(repo_file)
            lst, lstatus = safe_lstat(repo_file)
            if lstatus == "permission_restricted":
                restricted.add(str(repo_file))
            elif lstatus == "ok" and lst is not None and resolved_str not in global_targets:
                results.append(inspect_file(repo_file, scope="repo_scoped", restricted=restricted, home=home))
        for p, _ in iter_rule_files_in_dir(repo / ".claude" / "rules", "repo_scoped", restricted):
            results.append(inspect_file(p, scope="repo_scoped", restricted=restricted, home=home))

    return results, sorted(linked_repos.values(), key=str)


def strip_toml_inline_comment(line: str) -> str:
    in_quote: str | None = None
    escaped = False
    for idx, ch in enumerate(line):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_quote == '"':
            escaped = True
            continue
        if ch in ('"', "'"):
            if in_quote is None:
                in_quote = ch
            elif in_quote == ch:
                in_quote = None
            continue
        if ch == "#" and in_quote is None:
            return line[:idx].rstrip()
    return line.rstrip()


def parse_codex_toml(toml_path: Path, restricted: set[str] | None = None) -> dict[str, Any]:
    """Safely extract top-level scalars, [profiles.*], notify, and [plugins.*] without touching secrets."""
    out: dict[str, Any] = {"scalars": {}, "profiles": {}, "notify": None, "plugins": {}}
    st, status = safe_stat(toml_path)
    if status != "ok" or st is None:
        if status == "permission_restricted" and restricted is not None:
            restricted.add(str(toml_path))
        return out
    raw, rstatus = safe_read_bytes(toml_path, restricted=restricted)
    if rstatus != "ok" or raw is None:
        return out

    if tomllib is not None:
        try:
            parsed = tomllib.loads(raw.decode("utf-8", errors="replace"))
        except Exception:
            parsed = None
        if isinstance(parsed, dict):
            for k, v in parsed.items():
                if k == "notify" and isinstance(v, list) and v:
                    out["notify"] = " ".join(str(x) for x in v[:2])
                elif isinstance(v, (str, int, float, bool)):
                    if re.search(r"model|effort|sandbox|tier", k, re.IGNORECASE) and not is_secret_pair(k, v):
                        out["scalars"][k] = v
            profiles_tbl = parsed.get("profiles")
            if isinstance(profiles_tbl, dict):
                for prof_name, pval in profiles_tbl.items():
                    if isinstance(pval, dict):
                        pscalars = {
                            pk: pv
                            for pk, pv in pval.items()
                            if isinstance(pv, (str, int, float, bool))
                            and re.search(r"model|effort|sandbox|tier", pk, re.IGNORECASE)
                            and not is_secret_pair(pk, pv)
                        }
                        if pscalars:
                            out["profiles"][str(prof_name)] = pscalars
            plugins_tbl = parsed.get("plugins")
            if isinstance(plugins_tbl, dict):
                for pname, pval in plugins_tbl.items():
                    if isinstance(pval, dict) and "enabled" in pval:
                        out["plugins"][str(pname)] = bool(pval.get("enabled"))
            return out

    # Fallback parser for Python < 3.11: handles [[array_tables]], inline # comments, profiles, and multiline notify
    text = raw.decode("utf-8", errors="replace")
    section = ""
    is_array_section = False
    pending_notify = False
    notify_buf: list[str] = []

    for raw_line in text.splitlines():
        cleaned = strip_toml_inline_comment(raw_line).strip()
        if not cleaned:
            continue
        if pending_notify:
            notify_buf.append(cleaned)
            if "]" in cleaned:
                pending_notify = False
                joined = " ".join(notify_buf)
                tokens = re.findall(r'"([^"]+)"|\'([^\']+)\'', joined)
                vals = [a or b for a, b in tokens if (a or b)]
                if vals:
                    out["notify"] = " ".join(vals[:2])
                notify_buf = []
            continue

        sec_m = TOML_SECTION_HEADER.match(cleaned)
        if sec_m:
            raw_hdr = sec_m.group(1)
            is_array_section = raw_hdr.startswith("[[") and raw_hdr.endswith("]]")
            section = raw_hdr.strip("[]").strip()
            continue
        if is_array_section:
            continue

        kv_m = TOML_KV_LINE.match(cleaned)
        if not kv_m:
            continue
        key, raw_val = kv_m.group(1), kv_m.group(2)
        if section == "":
            if key == "notify" and raw_val.startswith("["):
                if "]" in raw_val:
                    tokens = re.findall(r'"([^"]+)"|\'([^\']+)\'', raw_val)
                    vals = [a or b for a, b in tokens if (a or b)]
                    if vals:
                        out["notify"] = " ".join(vals[:2])
                else:
                    pending_notify = True
                    notify_buf = [raw_val]
            elif re.search(r"model|effort|sandbox|tier", key, re.IGNORECASE):
                if raw_val.startswith("{"):
                    continue
                m_str = re.match(r'^["\']([^"\']*)["\']$', raw_val)
                val = m_str.group(1) if m_str else raw_val
                if not is_secret_pair(key, val):
                    out["scalars"][key] = val
        elif section.startswith("profiles.") and re.search(r"model|effort|sandbox|tier", key, re.IGNORECASE):
            if raw_val.startswith("{"):
                continue
            prof_name = section.split(".", 1)[1].strip("\"'")
            m_str = re.match(r'^["\']([^"\']*)["\']$', raw_val)
            val = m_str.group(1) if m_str else raw_val
            if not is_secret_pair(key, val):
                out["profiles"].setdefault(prof_name, {})[key] = val
        elif section.startswith("plugins.") and key == "enabled":
            pname = section.split(".", 1)[1].strip("\"'")
            out["plugins"][pname] = raw_val.lower() == "true"
    return out


def active_claude_profile_dirs(home: Path, restricted: set[str]) -> list[Path]:
    """Return active ~/.claude* profile dirs, excluding backup directories like ~/.claude-old."""
    dirs: list[Path] = []
    entries, status = safe_iterdir(home, restricted=restricted)
    if status != "ok":
        return [home / ".claude"]
    for d in entries:
        if not d.name.startswith(".claude"):
            continue
        if BACKUP_DIR_RE.search(d.name) or BACKUP_FILE_RE.search(d.name):
            continue
        dst, dstatus = safe_stat(d)
        if dstatus == "permission_restricted":
            restricted.add(str(d))
        elif dstatus == "ok" and dst is not None and stat_mod.S_ISDIR(dst.st_mode):
            dirs.append(d)
    return dirs or [home / ".claude"]


def discover_config_models_and_plugins(
    home: Path, restricted: set[str]
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Dynamically extract *model*/*effort* settings and plugin states without reading secrets."""
    findings: list[dict[str, Any]] = []
    plugins_summary: dict[str, Any] = {
        "claude_enabled_plugins": {},
        "codex_plugins": {},
        "gemini_plugins": [],
    }

    json_candidates: list[Path] = []
    for cdir in active_claude_profile_dirs(home, restricted):
        json_candidates.append(cdir / "settings.json")
        json_candidates.append(cdir / "settings.local.json")
    json_candidates.extend([
        home / ".gemini" / "antigravity-cli" / "settings.json",
        home / ".gemini" / "settings.json",
    ])

    for jpath in json_candidates:
        st, status = safe_stat(jpath)
        if status != "ok" or st is None:
            if status == "permission_restricted":
                restricted.add(str(jpath))
            continue
        raw, rstatus = safe_read_bytes(jpath, restricted=restricted)
        if rstatus != "ok" or raw is None:
            continue
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if not isinstance(data, dict):
            continue

        if jpath.parent.name == ".claude" and isinstance(data.get("enabledPlugins"), dict):
            for k, v in data["enabledPlugins"].items():
                plugins_summary["claude_enabled_plugins"][str(k)] = bool(v)

        extracted: dict[str, Any] = {}
        for k, v in data.items():
            if isinstance(v, (str, int, float, bool)) and re.search(r"model|effort", k, re.IGNORECASE):
                if not is_secret_pair(k, v):
                    extracted[k] = v
        env = data.get("env")
        if isinstance(env, dict):
            for k, v in env.items():
                if re.search(r"model|effort", k, re.IGNORECASE):
                    if isinstance(v, (dict, list)) and not SECRET_KEY_RE.search(k):
                        extracted[f"env.{k}"] = redact_setting(k, v)
                    elif not is_secret_pair(k, v):
                        extracted[f"env.{k}"] = v
        if extracted:
            findings.append({"source": str(jpath), "settings": extracted})

    toml_path = home / ".codex" / "config.toml"
    codex_parsed = parse_codex_toml(toml_path, restricted=restricted)
    combined_codex_settings: dict[str, Any] = dict(codex_parsed["scalars"])
    for prof_name, pmap in codex_parsed["profiles"].items():
        for pk, pv in pmap.items():
            combined_codex_settings[f"profiles.{prof_name}.{pk}"] = pv
    if combined_codex_settings:
        findings.append({"source": str(toml_path), "settings": combined_codex_settings})
    if codex_parsed["plugins"]:
        plugins_summary["codex_plugins"] = codex_parsed["plugins"]

    sidecars_dir = home / ".gemini" / "config" / "sidecars"
    sc_entries, sc_status = safe_iterdir(sidecars_dir, restricted=restricted)
    if sc_status == "ok":
        for sc_dir in sc_entries:
            spath = sc_dir / "sidecar.json"
            st, sstatus = safe_stat(spath)
            if sstatus != "ok" or st is None:
                if sstatus == "permission_restricted":
                    restricted.add(str(spath))
                continue
            raw, rstatus = safe_read_bytes(spath, restricted=restricted)
            if rstatus != "ok" or raw is None:
                continue
            try:
                sdata = json.loads(raw.decode("utf-8", errors="replace"))
            except ValueError:
                continue
            args = sdata.get("args") if isinstance(sdata, dict) else None
            if isinstance(args, list):
                model_flags: list[str] = []
                for idx, item in enumerate(args):
                    s_item = str(item)
                    if s_item.startswith("--model="):
                        if not is_secret_pair("model", s_item.partition("=")[2]):
                            model_flags.append(s_item)
                    elif s_item == "--model" and idx + 1 < len(args):
                        if not is_secret_pair("model", args[idx + 1]):
                            model_flags.append(f"--model {args[idx + 1]}")
                if model_flags:
                    findings.append({
                        "source": str(spath),
                        "settings": {"args.model": ", ".join(model_flags)},
                    })

    gplugins_dir = home / ".gemini" / "config" / "plugins"
    gp_entries, gp_status = safe_iterdir(gplugins_dir, restricted=restricted)
    if gp_status == "ok":
        for pdir in gp_entries:
            if pdir.name.startswith("."):
                continue
            skills_sub = scan_skills_root(pdir / "skills", restricted=restricted)
            plugins_summary["gemini_plugins"].append({
                "name": pdir.name,
                "skill_count": len(skills_sub["items"]),
                "skills": [i["name"] for i in skills_sub["items"]],
            })
    elif gp_status == "permission_restricted":
        plugins_summary["gemini_plugins_status"] = "permission_restricted"

    return findings, plugins_summary


def discover_cli_wrappers(bin_dir: Path, restricted: set[str]) -> list[dict[str, Any]]:
    """Dynamically scan ~/.local/bin scripts that wrap agent CLIs, skipping backups and redacting secrets."""
    wrappers: list[dict[str, Any]] = []
    entries, status = safe_iterdir(bin_dir, restricted=restricted)
    if status != "ok":
        return wrappers

    for entry in entries:
        if entry.name.startswith(".") or entry.name.endswith("-workspace") or BACKUP_FILE_RE.search(entry.name):
            continue
        st, fstatus = safe_stat(entry)
        if fstatus != "ok" or st is None:
            if fstatus == "permission_restricted":
                restricted.add(str(entry))
            continue
        if not stat_mod.S_ISREG(st.st_mode) or st.st_size > 65_536:
            continue
        raw, rstatus = safe_read_bytes(entry, restricted=restricted)
        if rstatus != "ok" or raw is None or b"\x00" in raw[:1024]:
            continue
        text = raw.decode("utf-8", errors="replace")
        if not text.startswith("#!"):
            continue
        code_lines = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
        if not AGENT_CLI_PATTERN.search(code_lines):
            continue

        vars_found: dict[str, str] = {}
        for k, v in SHELL_ASSIGN_PATTERN.findall(code_lines):
            v_clean = v.strip()
            if not v_clean or v_clean.startswith(("$", "`")) or is_secret_pair(k, v_clean):
                continue
            vars_found[k] = v_clean
        flags_found: list[str] = []
        for flag, val in CLI_FLAG_PATTERN.findall(code_lines):
            if val.startswith(("$", "-")):
                continue
            if not is_secret_pair(flag, val):
                flags_found.append(f"{flag} {val}")
        for cov in CODEX_CONFIG_OVERRIDE_PATTERN.findall(code_lines):
            k_part, _, v_part = cov.partition("=")
            v_clean = v_part.strip().strip('\\"\'')
            if not v_clean or v_clean.startswith(("$", "-")):
                continue
            if not is_secret_pair(k_part.strip(), v_clean):
                flags_found.append(f"-c {k_part.strip()}={v_clean}")
        wrappers.append({
            "name": entry.name,
            "path": str(entry),
            "lines": len(text.splitlines()),
            "pinned_vars": vars_found,
            "cli_flags": sorted(set(flags_found)),
        })
    return wrappers


def scan_skills_root(directory: Path, restricted: set[str] | None = None) -> dict[str, Any]:
    lst, lstatus = safe_lstat(directory)
    if lstatus == "missing" and lst is None:
        return {"path": str(directory), "status": "missing", "items": []}
    if lstatus != "ok":
        if lstatus == "permission_restricted" and restricted is not None:
            restricted.add(str(directory))
        return {"path": str(directory), "status": lstatus, "items": []}

    entries, status = safe_iterdir(directory, restricted=restricted)
    if status != "ok":
        return {"path": str(directory), "status": status, "items": []}

    items: list[dict[str, Any]] = []
    for entry in entries:
        if entry.name.startswith(".") or entry.name.endswith("-workspace") or BACKUP_FILE_RE.search(entry.name):
            continue
        elst, elstatus = safe_lstat(entry)
        if elstatus != "ok" or elst is None:
            if elstatus == "permission_restricted" and restricted is not None:
                restricted.add(str(entry))
            continue
        is_link = stat_mod.S_ISLNK(elst.st_mode)
        est, estatus = safe_stat(entry)
        if estatus != "ok" or est is None:
            if estatus == "permission_restricted" and restricted is not None:
                restricted.add(str(entry))
            item_status = "broken_symlink" if is_link and estatus == "missing" else estatus
            items.append({
                "name": entry.name,
                "is_symlink": is_link,
                "resolved_target": None,
                "status": item_status,
                "skill_md_lines": None,
                "has_openai_yaml": False,
                "verbose": False,
            })
            continue
        if not stat_mod.S_ISDIR(est.st_mode):
            continue

        skill_md = entry / "SKILL.md"
        sm_info = inspect_file(skill_md, scope="skill", restricted=restricted)
        resolved_dir, _ = safe_resolve(entry)
        oai_st, oai_status = safe_stat(entry / "agents" / "openai.yaml")
        lines = sm_info["lines"] if sm_info["status"] == "ok" else None
        items.append({
            "name": entry.name,
            "is_symlink": is_link,
            "resolved_target": resolved_dir,
            "status": sm_info["status"],
            "skill_md_lines": lines,
            "has_openai_yaml": bool(oai_status == "ok" and oai_st and stat_mod.S_ISREG(oai_st.st_mode)),
            "verbose": bool(lines is not None and lines > SKILL_VERBOSE_LINES),
        })
    return {"path": str(directory), "status": "ok", "items": items}


def discover_leftover_backups(home: Path, directories: list[Path], restricted: set[str]) -> list[str]:
    """Detect leftover .bak/.backup/.old/.orig/*~ files in config, rule, and wrapper directories."""
    found: list[str] = []
    seen: set[str] = set()

    home_entries, hstatus = safe_iterdir(home, restricted=restricted)
    if hstatus == "ok":
        for entry in home_entries:
            if entry.name in CLIENT_MANAGED_BACKUPS:
                continue
            if entry.name.startswith((".claude", ".codex", ".gemini")) and (
                BACKUP_FILE_RE.search(entry.name) or BACKUP_DIR_RE.search(entry.name)
            ):
                seen.add(str(entry))
                found.append(str(entry))

    for d in directories:
        entries, status = safe_iterdir(d, restricted=restricted)
        if status != "ok":
            continue
        for entry in entries:
            if entry.name in (".", "..", ".DS_Store") or entry.name in CLIENT_MANAGED_BACKUPS:
                continue
            if BACKUP_FILE_RE.search(entry.name):
                p_str = str(entry)
                if p_str not in seen:
                    seen.add(p_str)
                    found.append(p_str)
    return sorted(found)


def _extract_hooks_from_json_map(
    source_label: str,
    hooks_map: Any,
    raw_commands: list[str],
    active_hooks: list[dict[str, Any]],
) -> None:
    if not isinstance(hooks_map, dict):
        return
    for event, blocks in hooks_map.items():
        if not isinstance(blocks, list):
            continue
        for block in blocks:
            if not isinstance(block, dict):
                continue
            matcher = str(block.get("matcher", ""))
            for hook in block.get("hooks") or []:
                if not isinstance(hook, dict):
                    continue
                raw_cmd = str(hook.get("command", ""))
                raw_commands.append(raw_cmd)
                safe_cmd = redact_command_secrets(raw_cmd)
                active_hooks.append({
                    "source": source_label,
                    "event": str(event),
                    "matcher": matcher,
                    "command": safe_cmd if len(safe_cmd) <= 80 else safe_cmd[:77] + "...",
                })


def discover_hooks(
    home: Path,
    linked_repos: list[Path],
    enabled_claude_plugins: dict[str, bool],
    restricted: set[str],
) -> dict[str, Any]:
    active_hooks: list[dict[str, Any]] = []
    raw_commands: list[str] = []

    hook_files: list[Path] = []
    for cdir in active_claude_profile_dirs(home, restricted):
        hook_files.append(cdir / "settings.json")
        hook_files.append(cdir / "settings.local.json")
    hook_files.extend([
        home / ".codex" / "hooks.json",
        home / ".gemini" / "config" / "hooks.json",
    ])

    for hf in hook_files:
        st, status = safe_stat(hf)
        if status != "ok" or st is None:
            if status == "permission_restricted":
                restricted.add(str(hf))
            continue
        raw, rstatus = safe_read_bytes(hf, restricted=restricted)
        if rstatus != "ok" or raw is None:
            continue
        try:
            data = json.loads(raw.decode("utf-8", errors="replace"))
        except ValueError:
            continue
        if isinstance(data, dict):
            _extract_hooks_from_json_map(str(hf), data.get("hooks"), raw_commands, active_hooks)

    # Also inspect hooks registered by currently enabled Claude plugins
    enabled_names = {k.split("@", 1)[0] for k, v in enabled_claude_plugins.items() if v}
    if enabled_names:
        mkt_root = home / ".claude" / "plugins" / "marketplaces"
        mkt_entries, mkt_status = safe_iterdir(mkt_root, restricted=restricted)
        if mkt_status == "ok":
            for mkt in mkt_entries:
                for sub in ("plugins", "external_plugins"):
                    p_entries, p_status = safe_iterdir(mkt / sub, restricted=restricted)
                    if p_status != "ok":
                        continue
                    for pdir in p_entries:
                        if pdir.name not in enabled_names:
                            continue
                        phf = pdir / "hooks" / "hooks.json"
                        raw, rstatus = safe_read_bytes(phf, restricted=restricted)
                        if rstatus == "ok" and raw is not None:
                            try:
                                pdata = json.loads(raw.decode("utf-8", errors="replace"))
                            except ValueError:
                                continue
                            if isinstance(pdata, dict):
                                hmap = pdata.get("hooks", pdata)
                                _extract_hooks_from_json_map(str(phf), hmap, raw_commands, active_hooks)

    codex_toml = home / ".codex" / "config.toml"
    codex_parsed = parse_codex_toml(codex_toml, restricted=restricted)
    if codex_parsed["notify"]:
        raw_cmd = codex_parsed["notify"]
        raw_commands.append(raw_cmd)
        safe_cmd = redact_command_secrets(raw_cmd)
        active_hooks.append({
            "source": str(codex_toml),
            "event": "notify",
            "matcher": "turn-ended",
            "command": safe_cmd if len(safe_cmd) <= 80 else safe_cmd[:77] + "...",
        })

    unwired_scripts: list[str] = []
    for repo in linked_repos:
        entries, status = safe_iterdir(repo / "hooks", restricted=restricted)
        if status != "ok":
            continue
        for script in entries:
            name = script.name
            if (
                name.startswith(("test_", "."))
                or name in HOOK_HELPER_FILENAMES
                or BACKUP_FILE_RE.search(name)
                or "_test." in name
                or ".test." in name
            ):
                continue
            st, fstatus = safe_stat(script)
            if fstatus != "ok" or st is None or not stat_mod.S_ISREG(st.st_mode):
                if fstatus == "permission_restricted":
                    restricted.add(str(script))
                continue
            is_exec = bool(st.st_mode & stat_mod.S_IXUSR)
            if script.suffix.lower() not in HOOK_SCRIPT_SUFFIXES and not is_exec:
                continue
            if not any(re.search(rf"(?:^|[/\s\"']){re.escape(name)}(?:$|[\s\"'])", cmd) for cmd in raw_commands):
                unwired_scripts.append(str(script))

    return {
        "active_count": len(active_hooks),
        "active": active_hooks,
        "unwired_repo_scripts": unwired_scripts,
    }


def scan_auto_memories(home: Path, restricted: set[str]) -> dict[str, Any]:
    """Count lines/bytes locally for Claude per-project MEMORY.md and Codex memory_summary.md (never outputs text)."""
    claude_memories: list[dict[str, Any]] = []
    proj_entries, pstatus = safe_iterdir(home / ".claude" / "projects", restricted=restricted)
    if pstatus == "ok":
        for proj in proj_entries:
            minfo = inspect_file(proj / "memory" / "MEMORY.md", scope="memory", restricted=restricted)
            if minfo["status"] == "ok" and minfo["lines"] > 0:
                claude_memories.append({
                    "project": proj.name,
                    "lines": minfo["lines"],
                    "bytes": minfo["bytes"],
                    "needs_review": minfo["lines"] > CLAUDE_MEMORY_WARN_LINES,
                })

    codex_summary: dict[str, Any] | None = None
    codex_generated: list[dict[str, Any]] = []
    cm_entries, cm_status = safe_iterdir(home / ".codex" / "memories", restricted=restricted)
    if cm_status == "ok":
        for mf in cm_entries:
            if mf.suffix.lower() != ".md":
                continue
            minfo = inspect_file(mf, scope="memory", restricted=restricted)
            if minfo["status"] != "ok" or minfo["lines"] == 0:
                continue
            if mf.name == "memory_summary.md":
                codex_summary = {
                    "file": mf.name,
                    "path": str(mf),
                    "lines": minfo["lines"],
                    "bytes": minfo["bytes"],
                    "needs_review": minfo["lines"] > CODEX_SUMMARY_WARN_LINES,
                }
            elif mf.name in CODEX_GENERATED_MEMORY_FILES:
                codex_generated.append({
                    "file": mf.name,
                    "lines": minfo["lines"],
                    "bytes": minfo["bytes"],
                })
            else:
                codex_generated.append({
                    "file": mf.name,
                    "lines": minfo["lines"],
                    "bytes": minfo["bytes"],
                })

    return {
        "claude_non_empty_count": len(claude_memories),
        "claude_status": pstatus,
        "claude_projects": claude_memories,
        "codex_status": cm_status,
        "codex_summary": codex_summary,
        "codex_generated_files": codex_generated,
    }


def scan_project_dir(project: Path, restricted: set[str], home: Path) -> dict[str, Any]:
    rule_files: list[dict[str, Any]] = []
    for name in ("AGENTS.override.md", "AGENTS.md", "CLAUDE.md", "_CLAUDE.md", "GEMINI.md"):
        candidate = project / name
        lst, lstatus = safe_lstat(candidate)
        if lstatus != "missing" or lst is not None:
            expand = name in ("CLAUDE.md", "AGENTS.md")
            rule_files.append(
                inspect_file(candidate, scope="project_local", restricted=restricted, expand_imports=expand, home=home)
            )

    for sub in (".agents/rules", ".claude/rules"):
        for entry, _ in iter_rule_files_in_dir(project / sub, "project_local", restricted):
            rule_files.append(inspect_file(entry, scope="project_local", restricted=restricted, home=home))

    skill_dirs: dict[str, Any] = {}
    for rel in (".agents/skills", ".claude/skills"):
        lst, lstatus = safe_lstat(project / rel)
        if lstatus != "missing" or lst is not None:
            skill_dirs[rel] = scan_skills_root(project / rel, restricted=restricted)

    local_configs: list[str] = []
    for cfg_rel in (".codex/hooks.json", ".claude/settings.json", ".claude/settings.local.json"):
        st, cstatus = safe_stat(project / cfg_rel)
        if cstatus == "permission_restricted":
            restricted.add(str(project / cfg_rel))
        elif cstatus == "ok" and st is not None:
            local_configs.append(cfg_rel)

    return {
        "project": str(project),
        "rules": rule_files,
        "skills": skill_dirs,
        "local_configs": local_configs,
    }


def collect_snapshot(home: Path, extra_projects: list[Path] | None = None) -> dict[str, Any]:
    restricted: set[str] = set()
    rules, linked_repos = discover_rules(home, restricted)
    config_models, plugins = discover_config_models_and_plugins(home, restricted)
    wrappers = discover_cli_wrappers(home / ".local" / "bin", restricted)
    hooks = discover_hooks(home, linked_repos, plugins["claude_enabled_plugins"], restricted)

    skill_roots = [
        home / ".agents" / "skills",
        home / ".claude" / "skills",
        home / ".codex" / "skills",
        home / ".gemini" / "skills",
        home / ".gemini" / "config" / "skills",
    ]
    for repo in linked_repos:
        lst, lstatus = safe_lstat(repo / "skills")
        if lstatus != "missing" or lst is not None:
            skill_roots.append(repo / "skills")

    skills: list[dict[str, Any]] = []
    for root in skill_roots:
        lst, lstatus = safe_lstat(root)
        if lstatus != "missing" or lst is not None:
            skills.append(scan_skills_root(root, restricted=restricted))

    memories = scan_auto_memories(home, restricted)
    projects = [scan_project_dir(p, restricted, home) for p in (extra_projects or [])]
    backup_scan_dirs = [
        home / ".local" / "bin",
        home / ".claude",
        home / ".claude" / "rules",
        home / ".codex",
        home / ".codex" / "rules",
        home / ".gemini",
        home / ".gemini" / "config",
        *linked_repos,
        *(repo / "rules" for repo in linked_repos),
        *(repo / "hooks" for repo in linked_repos),
    ]
    leftover_backups = discover_leftover_backups(home, backup_scan_dirs, restricted)

    warnings: list[str] = []

    for r in rules:
        if r["status"] != "ok" and r["status"] != "permission_restricted":
            warnings.append(f"规则文件异常 ({r['status']}): {r['path']}")
        if Path(r["path"]).name == "GEMINI.md" and r["status"] == "ok":
            if r["has_frontmatter"]:
                warnings.append(f"GEMINI.md 含 frontmatter（独立规则文件不支持）: {r['path']}")
            if r["effective_bytes"] > GEMINI_RULE_BYTE_LIMIT:
                warnings.append(
                    f"GEMINI.md 超出 {GEMINI_RULE_BYTE_LIMIT} 字节上限 ({r['effective_bytes']} 字节): {r['path']}"
                )

    seen_verbose_targets: set[str] = set()
    skill_targets_by_name: dict[str, set[str]] = {}

    for group in skills:
        if group["status"] != "ok":
            continue
        for item in group["items"]:
            if item["status"] in ("broken_symlink", "symlink_loop", "missing"):
                warnings.append(f"技能缺失或断链 ({item['status']}): {group['path']}/{item['name']}")
            elif item["status"] == "ok":
                canonical = item.get("resolved_target") or f"{group['path']}/{item['name']}"
                skill_targets_by_name.setdefault(item["name"], set()).add(canonical)
                if item["verbose"] and canonical not in seen_verbose_targets:
                    seen_verbose_targets.add(canonical)
                    warnings.append(
                        f"技能篇幅偏长 ({item['skill_md_lines']} 行 > {SKILL_VERBOSE_LINES} 行): {item['name']} ({canonical})"
                    )

    for sname, targets in sorted(skill_targets_by_name.items()):
        if len(targets) > 1:
            warnings.append(
                f"同名技能存在多份非同源独立拷贝（违背唯一权威来源）: {sname} -> {', '.join(sorted(targets))}"
            )

    if leftover_backups:
        sample = ", ".join(leftover_backups[:3])
        more = f" 等共 {len(leftover_backups)} 个" if len(leftover_backups) > 3 else f" 共 {len(leftover_backups)} 个"
        warnings.append(f"检测到历史残留备份文件 ({sample}{more})")

    for mem in memories["claude_projects"]:
        if mem["needs_review"]:
            warnings.append(
                f"Claude 项目自动记忆超出 {CLAUDE_MEMORY_WARN_LINES} 行截断线 ({mem['lines']} 行): {mem['project']}"
            )
    csum = memories["codex_summary"]
    if csum and csum["needs_review"]:
        warnings.append(
            f"Codex 启动摘要 memory_summary.md 超过 {CODEX_SUMMARY_WARN_LINES} 行 ({csum['lines']} 行): {csum['path']}"
        )

    restricted_sorted = sorted(restricted)
    if restricted_sorted:
        sample = ", ".join(restricted_sorted[:4])
        more = f" 等共 {len(restricted_sorted)} 处" if len(restricted_sorted) > 4 else ""
        warnings.append(
            f"permission_restricted: 沙盒拦截读取部分外部路径 ({sample}{more})"
        )

    return {
        "linked_rule_repos": [str(p) for p in linked_repos],
        "rules": rules,
        "config_models": config_models,
        "plugins": plugins,
        "cli_wrappers": wrappers,
        "hooks": hooks,
        "skills": skills,
        "auto_memories": memories,
        "leftover_backups": leftover_backups,
        "restricted_paths": restricted_sorted,
        "inspected_projects": projects,
        "warnings": warnings,
    }


def format_markdown(snapshot: dict[str, Any]) -> str:
    lines: list[str] = ["# 本机多智能体环境底账快照", ""]

    lines.append("## 1. 规则与策略文件（含作用域与引用展开体积）")
    for r in snapshot["rules"]:
        target = f" -> `{r['target']}`" if r["is_symlink"] and r["target"] else ""
        if r["status"] == "ok":
            if r["imports"]:
                imp_names = ", ".join(f"@{i['ref']}" for i in r["imports"])
                detail = (
                    f"本体 {r['lines']} 行/{r['bytes']} 字节, 含 {imp_names} 共 "
                    f"{r['effective_lines']} 行/{r['effective_bytes']} 字节"
                )
            else:
                detail = f"{r['lines']} 行 / {r['bytes']} 字节"
        else:
            detail = r["status"]
        lines.append(f"- [{r['scope']}] `{r['path']}` ({detail}){target}")

    lines.append("")
    lines.append("## 2. 配置文件、定时任务与封装脚本中的模型档位")
    for cfg in snapshot["config_models"]:
        pairs = ", ".join(f"`{k}={v}`" for k, v in cfg["settings"].items())
        lines.append(f"- `{cfg['source']}`: {pairs}")
    for w in snapshot["cli_wrappers"]:
        var_str = ", ".join(f"`{k}={v}`" for k, v in w["pinned_vars"].items()) or "无固定模型变量"
        flag_str = f" | flags: {', '.join(f'`{f}`' for f in w['cli_flags'])}" if w["cli_flags"] else ""
        lines.append(f"- 脚本 `{w['name']}` ({w['lines']} 行): {var_str}{flag_str}")

    lines.append("")
    lines.append("## 3. 钩子状态（命令已脱敏）")
    hk = snapshot["hooks"]
    lines.append(f"- 已启用钩子总数: {hk['active_count']}")
    for h in hk["active"]:
        src_p = Path(h["source"])
        src_label = f"{src_p.parent.name}/{src_p.name}"
        lines.append(f"  - [{h['event']}] (`{src_label}`) matcher=`{h['matcher']}` -> `{h['command']}`")
    if hk["unwired_repo_scripts"]:
        unwired = ", ".join(f"`{p}`" for p in hk["unwired_repo_scripts"])
        lines.append(f"- 源仓库尚未接入配置的钩子脚本: {unwired}")

    lines.append("")
    lines.append("## 4. 插件与已安装技能目录")
    plg = snapshot["plugins"]
    if plg["claude_enabled_plugins"]:
        c_str = ", ".join(f"`{k}`={'开启' if v else '关闭'}" for k, v in plg["claude_enabled_plugins"].items())
        lines.append(f"- Claude 全局插件开关: {c_str}")
    if plg["codex_plugins"]:
        on_cnt = sum(1 for v in plg["codex_plugins"].values() if v)
        lines.append(f"- Codex 插件配置: 共 {len(plg['codex_plugins'])} 个（开启 {on_cnt} 个）")
    if plg.get("gemini_plugins_status") == "permission_restricted":
        lines.append("- Antigravity 插件目录: `permission_restricted`")
    elif plg["gemini_plugins"]:
        gp_str = ", ".join(f"`{p['name']}`({p['skill_count']}技能)" for p in plg["gemini_plugins"])
        lines.append(f"- Antigravity 已装插件 ({len(plg['gemini_plugins'])} 个): {gp_str}")

    for group in snapshot["skills"]:
        if group["status"] != "ok":
            lines.append(f"- `{group['path']}`: `{group['status']}`")
            continue
        parts: list[str] = []
        for i in group["items"]:
            label = f"{i['skill_md_lines']}行" if i["status"] == "ok" else i["status"]
            parts.append(f"`{i['name']}`({label})")
        summary = ", ".join(parts) or "无"
        lines.append(f"- `{group['path']}` ({len(group['items'])} 个): {summary}")

    if snapshot["inspected_projects"]:
        lines.append("")
        lines.append("## 5. 指定项目局部配置")
        for proj in snapshot["inspected_projects"]:
            lines.append(f"- 项目 `{proj['project']}`:")
            for r in proj["rules"]:
                detail = f"{r['effective_lines']} 行 / {r['effective_bytes']} 字节" if r["status"] == "ok" else r["status"]
                lines.append(f"  - 规则 `{r['path']}`: {detail}")
            for rel, sinfo in proj["skills"].items():
                lines.append(f"  - 技能 `{rel}`: {len(sinfo['items'])} 个 ({sinfo['status']})")
            if proj["local_configs"]:
                lines.append(f"  - 局部配置: {', '.join(f'`{c}`' for c in proj['local_configs'])}")

    lines.append("")
    lines.append("## 6. 自动记忆、历史备份与巡检信号")
    am = snapshot["auto_memories"]
    lines.append(f"- 非空 Claude 项目自动记忆数: {am['claude_non_empty_count']}（截断提醒线 > {CLAUDE_MEMORY_WARN_LINES} 行）")
    if am["codex_summary"]:
        cs = am["codex_summary"]
        lines.append(f"- Codex 启动摘要: `{cs['file']}` ({cs['lines']} 行 / {cs['bytes']} 字节)")
    if am["codex_generated_files"]:
        cg = ", ".join(f"`{f['file']}`({f['lines']}行)" for f in am["codex_generated_files"])
        lines.append(f"- Codex 后台自动维护库（非全量注入）: {cg}")
    if snapshot["leftover_backups"]:
        lines.append(f"- 历史备份残留文件数: {len(snapshot['leftover_backups'])}")

    if snapshot["warnings"]:
        for w in snapshot["warnings"]:
            lines.append(f"- 提醒: {w}")
    else:
        lines.append("- 结构与阈值检查: 全部正常，无超限或断链提醒")

    return "\n".join(lines)


def format_summary(snapshot: dict) -> str:
    rules = snapshot["rules"]
    ok = sum(row["status"] == "ok" for row in rules)
    # Print only known categories, never the original warning text or paths.
    groups = ("技能篇幅偏长", "检测到历史残留备份文件", "技能缺失或断链", "规则文件异常", "同名技能")
    counts = {label: sum(w.startswith(label) for w in snapshot["warnings"]) for label in groups}
    summary = " · ".join(f"{label} {n}" for label, n in counts.items() if n)
    if summary:
        summary = "\n" + summary
    return (
        f"规则可读 {ok}/{len(rules)} · 模型配置 {len(snapshot['config_models'])} · "
        f"命令包装脚本 {len(snapshot['cli_wrappers'])} · 已启用钩子 {snapshot['hooks']['active_count']}"
        f"\n提示 {len(snapshot['warnings'])} · 受限路径 {len(snapshot['restricted_paths'])}{summary}"
        "\n详细信息可能含本机路径和配置。仅在本机查看时加 --details 或 --json。"
    )


def main(argv=None) -> None:
    parser = argparse.ArgumentParser(description="Dynamically scan local multi-agent harness.")
    parser.add_argument("--home", type=Path, required=True, help="Explicit directory to inspect")
    parser.add_argument("--project", type=Path, action="append", default=[], help="Optional project path to inspect")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--json", action="store_true", help="Detailed local JSON (may contain private data)")
    mode.add_argument("--details", action="store_true", help="Detailed local Markdown (may contain private data)")
    args = parser.parse_args(argv)

    if not args.home.is_dir():
        parser.error("请指定存在的目录。")
    snapshot = collect_snapshot(args.home, args.project)
    if args.json:
        print(json.dumps(snapshot, ensure_ascii=False, indent=2))
    elif args.details:
        print(format_markdown(snapshot))
    else:
        print(format_summary(snapshot))


if __name__ == "__main__":
    main()
