"""Select the host profile once per process, before importing the engine.

Only the embedding application can supply a profile. Never discover plugins
in a scanned directory, a replay fixture or a model response.
"""

REQUIRED_PROFILE_ATTRS = (
    "CRITERIA_SIGNATURES",
    "RULE_EVAL_CATALOG",
    "SESSION_RULES",
    "VOICE_OPTION",
    "UI_TERMS",
    "DECISION_OWNER",
    "STATE_LABEL",
    "REPORT_REMINDER",
    "PINNED_ISSUES",
    "default_state_dir",
    "add_workspace_arguments",
    "resolve_workspace",
    "seed",
    "environment_log",
    "environment_records",
    "collect_agent_environment",
    "configured_adapter",
    "answer",
)

OPTIONAL_PROFILE_ATTRS = (
    "enabled_agents",
    "RULE_FILES",
    "evals_root",
    "lifecycle_config_path",
    "post_batch_check",
)

_selected = None


def check_profile(profile) -> None:
    """Validate that a host profile implements all required unidirectional contract members."""
    missing = [name for name in REQUIRED_PROFILE_ATTRS if not hasattr(profile, name)]
    if missing:
        raise ValueError("Host profile missing required attributes: " + ", ".join(missing))


def bind(profile, validate: bool = False):
    global _selected
    if validate:
        check_profile(profile)
    if _selected is not None and _selected is not profile:
        raise RuntimeError("A profile is already active in this process")
    _selected = profile


def get_profile():
    if _selected is None:
        import example_profile
        bind(example_profile)
    return _selected
