"""The secret files under ~/.stack are written whole: through a temporary file in the same folder and a rename."""

from __future__ import annotations

import os
import stat
import sys
from pathlib import Path

import pytest

from getstack import _atomic
from getstack._atomic import write_text_atomic


def test_writes_the_whole_text_creating_the_folder_and_leaves_no_temporary_file(tmp_path: Path) -> None:
    target = tmp_path / "nested" / "credentials.json"
    write_text_atomic(target, '{"a": 1}')
    assert target.read_text(encoding="utf8") == '{"a": 1}'
    assert sorted(p.name for p in target.parent.iterdir()) == ["credentials.json"]


def test_replaces_a_file_that_exists(tmp_path: Path) -> None:
    target = tmp_path / "credentials.json"
    target.write_text("old", encoding="utf8")
    write_text_atomic(target, "new")
    assert target.read_text(encoding="utf8") == "new"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows has no POSIX file modes")
def test_creates_the_file_0600_and_keeps_it_so_when_it_replaces_one_open_to_others(tmp_path: Path) -> None:
    target = tmp_path / "credentials.json"
    write_text_atomic(target, "one")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    target.write_text("two", encoding="utf8")
    os.chmod(target, 0o644)
    write_text_atomic(target, "three")
    assert stat.S_IMODE(target.stat().st_mode) == 0o600


@pytest.mark.parametrize("failing", ["fsync", "replace"])
def test_a_failed_write_leaves_the_old_file_whole(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failing: str
) -> None:
    target = tmp_path / "credentials.json"
    target.write_text('{"refresh_token": "old"}', encoding="utf8")

    def fail(*_args: object, **_kwargs: object) -> None:
        raise OSError(28, "simulated failure")

    monkeypatch.setattr(_atomic.os, failing, fail)
    with pytest.raises(OSError, match="simulated failure"):
        write_text_atomic(target, '{"refresh_token": "new"}')
    monkeypatch.undo()
    assert target.read_text(encoding="utf8") == '{"refresh_token": "old"}'
    assert sorted(p.name for p in tmp_path.iterdir()) == ["credentials.json"]


def test_the_sign_in_writers_all_use_it() -> None:
    # A writer that truncates the file in place would let a reader meet an empty file and take it for no sign-in.
    source = Path(_atomic.__file__).parent
    for name in ("auth.py", "browser_bootstrap.py", "agent_auth.py"):
        text = (source / name).read_text(encoding="utf8")
        assert "write_text_atomic(" in text, name
        assert "O_TRUNC" not in text, name
