"""The secret files under ~/.stack are written whole: through a temporary file in the same folder and a rename."""

from __future__ import annotations

import os
import stat
import sys
import threading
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


def _refused_replace(monkeypatch: pytest.MonkeyPatch, times: int | None, *, windows: bool) -> list[int]:
    tries: list[int] = []
    real_replace = os.replace

    def replace(source: str, target: Path) -> None:
        tries.append(1)
        if times is None or len(tries) <= times:
            raise PermissionError(13, "simulated refusal")
        real_replace(source, target)

    monkeypatch.setattr(_atomic.os, "replace", replace)
    monkeypatch.setattr(_atomic, "_WINDOWS", windows)
    return tries


def test_a_refused_rename_is_tried_again_on_windows(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "credentials.json"
    target.write_text("old", encoding="utf8")
    tries = _refused_replace(monkeypatch, 5, windows=True)
    write_text_atomic(target, "new")
    assert len(tries) == 6
    assert target.read_text(encoding="utf8") == "new"
    assert os.listdir(tmp_path) == ["credentials.json"]


def test_a_rename_that_is_never_allowed_fails_and_leaves_the_old_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "credentials.json"
    target.write_text("old", encoding="utf8")
    monkeypatch.setattr(_atomic, "RENAME_WAIT_S", 0.2)
    for windows in (True, False):
        with monkeypatch.context() as patch:
            tries = _refused_replace(patch, None, windows=windows)
            with pytest.raises(PermissionError):
                write_text_atomic(target, "new")
        assert (1 < len(tries) <= 12) if windows else len(tries) == 1
        assert target.read_text(encoding="utf8") == "old"
        assert os.listdir(tmp_path) == ["credentials.json"]


def test_a_file_another_reader_has_open_is_replaced_once_it_is_closed(tmp_path: Path) -> None:
    target = tmp_path / "credentials.json"
    target.write_text("old", encoding="utf8")
    reader = target.open(encoding="utf8")
    closing = threading.Timer(0.3, reader.close)
    closing.start()
    write_text_atomic(target, "new")
    closing.join()
    assert target.read_text(encoding="utf8") == "new"


def test_the_sign_in_writers_all_use_it() -> None:
    # A writer that truncates the file in place would let a reader meet an empty file and take it for no sign-in.
    source = Path(_atomic.__file__).parent
    for name in ("auth.py", "browser_bootstrap.py", "agent_auth.py"):
        text = (source / name).read_text(encoding="utf8")
        assert "write_text_atomic(" in text, name
        assert "O_TRUNC" not in text, name
