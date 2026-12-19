"""Select the host profile once per process, before importing the engine.

Only the embedding application can supply a profile. Never discover plugins
in a scanned directory, a replay fixture or a model response.
"""

_selected = None


def bind(profile):
    global _selected
    if _selected is not None and _selected is not profile:
        raise RuntimeError("A profile is already active in this process")
    _selected = profile


def get_profile():
    if _selected is None:
        import example_profile
        bind(example_profile)
    return _selected
