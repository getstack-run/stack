"""The one way the SDK writes a file that holds a secret (the sign-in, an agent's private key).

The contents go to a new file in the same folder, created readable by its owner only (0600), are flushed to disk,
and the new file is then renamed over the old one. A reader therefore sees either the whole old file or the whole
new one, never an empty or half-written file it would take for "not signed in", and a write that fails part way
leaves the old file as it was.
"""

from __future__ import annotations

import contextlib
import os
import tempfile
from pathlib import Path


def write_text_atomic(path: Path, text: str, mode: int = 0o600) -> None:
    """Write ``text`` to ``path`` through a temporary file in the same folder and a rename.

    The folder is created when it is missing.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    # mkstemp creates the file exclusively and readable by its owner only, in the same folder so the rename stays on
    # one file system.
    fd, pending = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf8") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        # The umask filters a create mode; the chmod makes it exact. Windows has no modes: the default ACL of the
        # user's profile folder already limits the file to its owner.
        with contextlib.suppress(OSError):
            os.chmod(pending, mode)
        os.replace(pending, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(pending)
        raise
    _sync_directory(path.parent)


def _sync_directory(directory: Path) -> None:
    """Flush the folder entry so the rename itself survives a crash. Best effort: Windows cannot open a folder."""
    if os.name == "nt":
        return
    with contextlib.suppress(OSError):
        fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
