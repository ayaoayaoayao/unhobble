"""Create links in test fixtures without assuming capabilities from the OS name."""
import errno
from pathlib import Path
from unittest import SkipTest


def fixture_symlink(link, target, *, target_is_directory=False):
    try:
        # Keep relative targets relative, using native separators even for string inputs.
        link.symlink_to(Path(target), target_is_directory=target_is_directory)
    except NotImplementedError as exc:
        raise SkipTest("Symbolic links are unavailable") from exc
    except OSError as exc:
        # Windows reports missing symlink privilege separately (ERROR_PRIVILEGE_NOT_HELD).
        winerror = getattr(exc, "winerror", None)
        if winerror not in (50, 1314) and exc.errno not in (errno.EPERM, errno.ENOSYS, errno.ENOTSUP):
            raise
        kind = "directory" if target_is_directory else "file"
        raise SkipTest(f"Cannot create {kind} symlink in the test directory: {exc}") from exc
