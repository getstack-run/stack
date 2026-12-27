"""The local files of spec/credentials-files: what this client reads, what it writes and with which mode."""

from __future__ import annotations

import json
import os
import stat
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from getstack import agent_auth
from getstack.auth import CredentialsFileAuth, CredentialsLockError, credentials_lock

CREDENTIALS = {
    "client_id": "oclient_example",
    "refresh_token": "refresh-one",
    "issued_at": 1_790_000_000,
    "refresh_expires_at": 1_792_592_000,
    "operator_email": "owner@example.test",
    "scope": "agents:read",
}


def _write(path: Path, data: Any) -> Path:
    path.write_text(json.dumps(data), encoding="utf8")
    return path


def test_a_file_that_cannot_sign_anyone_in_is_no_sign_in(tmp_path: Path) -> None:
    for body in (
        {},
        {"client_id": "x"},
        {"refresh_token": "x"},
        {"client_id": "", "refresh_token": "x"},
        {"client_id": "x", "refresh_token": 5},
        [],
        "text",
    ):
        path = _write(tmp_path / "credentials.json", body)
        with pytest.raises(RuntimeError):
            CredentialsFileAuth(credentials_path=path)


def test_a_file_with_a_client_and_a_refresh_token_is_read(tmp_path: Path) -> None:
    auth = CredentialsFileAuth(credentials_path=_write(tmp_path / "credentials.json", CREDENTIALS))
    assert auth.client_id == "oclient_example"
    assert auth.refresh_token == "refresh-one"


@pytest.mark.skipif(os.name == "nt", reason="POSIX file modes")
def test_the_rotated_refresh_token_is_written_back_for_the_owner_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    path.chmod(0o644)
    auth = CredentialsFileAuth(credentials_path=path, api_base_url="https://api.example.test")

    def fake_post(url: str, data: dict[str, str], timeout: float | None = None) -> httpx.Response:
        assert url == "https://api.example.test/oauth/token"
        key = data.pop("renewal_key")
        assert data == {"grant_type": "refresh_token", "refresh_token": "refresh-one", "client_id": "oclient_example"}
        # On disk before the request was sent, for the owner only.
        assert json.loads(path.read_text(encoding="utf8")) == {**CREDENTIALS, "renewal_key": key}
        assert timeout == 30.0  # a renewal is limited like every other request
        return httpx.Response(
            200,
            json={"access_token": "access", "refresh_token": "refresh-two", "expires_in": 300},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    assert auth.get_headers() == {"Authorization": "Bearer access"}
    stored = json.loads(path.read_text(encoding="utf8"))
    assert stored["refresh_token"] == "refresh-two"
    # What the exchange did not change stays as it was.
    assert (
        stored["client_id"] == "oclient_example"
        and stored["operator_email"] == "owner@example.test"
        and stored["scope"] == "agents:read"
    )
    assert stored["refresh_expires_at"] > stored["issued_at"] >= CREDENTIALS["issued_at"]
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_a_renewal_whose_answer_was_lost_is_finished_with_the_same_key(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    keys: list[str] = []
    answers = iter([None, "refresh-two", "refresh-three"])

    def fake_post(url: str, data: dict[str, str], timeout: float | None = None) -> httpx.Response:
        keys.append(data["renewal_key"])
        answer = next(answers)
        if answer is None:
            raise httpx.ReadTimeout("no answer")
        return httpx.Response(
            200,
            json={"access_token": "access", "refresh_token": answer, "expires_in": 0},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    with pytest.raises(httpx.ReadTimeout):
        CredentialsFileAuth(credentials_path=path).get_headers()
    assert json.loads(path.read_text(encoding="utf8")) == {**CREDENTIALS, "renewal_key": keys[0]}
    # Another process, later: the same token and the same key.
    auth = CredentialsFileAuth(credentials_path=path)
    auth.get_headers()
    stored = json.loads(path.read_text(encoding="utf8"))
    assert keys[1] == keys[0]
    assert stored["refresh_token"] == "refresh-two" and "renewal_key" not in stored
    auth.get_headers()
    assert keys[2] != keys[0]
    assert auth.refresh_token == "refresh-three"


def test_an_answer_that_comes_after_the_file_changed_does_not_overwrite_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)

    def fake_post(url: str, data: dict[str, str], timeout: float | None = None) -> httpx.Response:
        _write(path, {**CREDENTIALS, "refresh_token": "refresh-newer"})
        return httpx.Response(
            200,
            json={"access_token": "access", "refresh_token": "refresh-two", "expires_in": 300},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    assert CredentialsFileAuth(credentials_path=path).get_headers() == {"Authorization": "Bearer access"}
    assert json.loads(path.read_text(encoding="utf8"))["refresh_token"] == "refresh-newer"


def test_nothing_is_sent_after_the_file_is_gone(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    auth = CredentialsFileAuth(credentials_path=path)
    path.unlink()
    monkeypatch.setattr(httpx, "post", lambda *_a, **_k: pytest.fail("the refresh token was sent"))
    with pytest.raises(CredentialsLockError):
        auth.get_headers()
    assert not path.exists()


def test_nothing_is_sent_when_the_key_cannot_be_written(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)

    def no_write(*_args: object, **_kwargs: object) -> None:
        raise PermissionError(13, "denied")

    monkeypatch.setattr("getstack.auth.write_text_atomic", no_write)
    monkeypatch.setattr(httpx, "post", lambda *_a, **_k: pytest.fail("the refresh token was sent"))
    with pytest.raises(CredentialsLockError):
        CredentialsFileAuth(credentials_path=path).get_headers()


def test_enrolment_time_is_kept_as_whole_unix_seconds() -> None:
    assert agent_auth._unix_seconds("2026-10-24T09:30:00.000Z") == 1_792_834_200
    assert agent_auth._unix_seconds("2026-10-24T09:30:00+00:00") == 1_792_834_200
    assert isinstance(agent_auth._unix_seconds(None), int)
    assert isinstance(agent_auth._unix_seconds("not a time"), int)


def test_a_renewal_reads_the_file_again_after_it_holds_the_lock_and_releases_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    auth = CredentialsFileAuth(credentials_path=path, api_base_url="https://api.example.test")
    # Another process rotated the token after this client read the file.
    _write(path, {**CREDENTIALS, "refresh_token": "refresh-from-another-process"})
    seen: list[str] = []

    def fake_post(url: str, data: dict[str, str], timeout: float | None = None) -> httpx.Response:
        seen.append(data["refresh_token"])
        assert (tmp_path / "credentials.lock").read_text(encoding="utf8") == str(os.getpid())
        return httpx.Response(
            200,
            json={"access_token": "a", "refresh_token": "next", "expires_in": 300},
            request=httpx.Request("POST", url),
        )

    monkeypatch.setattr(httpx, "post", fake_post)
    auth.get_headers()
    assert seen == ["refresh-from-another-process"]
    assert not (tmp_path / "credentials.lock").exists()


def test_the_lock_waits_for_a_holder_and_takes_the_lock_of_a_dead_one(tmp_path: Path) -> None:
    lock = tmp_path / "credentials.lock"
    lock.write_text("12345", encoding="utf8")
    old = lock.stat().st_mtime - 60
    os.utime(lock, (old, old))
    with credentials_lock(tmp_path):
        assert lock.read_text(encoding="utf8") == str(os.getpid())
    assert not lock.exists()

    # A live holder: the lock is taken once it lets go.
    lock.write_text("999", encoding="utf8")
    threading.Timer(0.3, lambda: lock.unlink()).start()
    started = time.monotonic()
    with credentials_lock(tmp_path):
        assert time.monotonic() - started >= 0.25
    assert not lock.exists()


def test_the_lock_is_created_for_its_owner_only(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("Windows has no POSIX modes: the user profile's own permissions apply")
    with credentials_lock(tmp_path):
        assert stat.S_IMODE((tmp_path / "credentials.lock").stat().st_mode) == 0o600


def test_no_renewal_is_made_when_the_lock_stays_held_and_the_file_is_left_as_it_is(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    before = path.read_bytes()
    lock = tmp_path / "credentials.lock"
    lock.write_text("999", encoding="utf8")
    posted: list[str] = []

    def fake_post(url: str, data: dict[str, str], timeout: float | None = None) -> httpx.Response:
        posted.append(data["refresh_token"])
        raise AssertionError("a renewal was made without the lock")

    monkeypatch.setattr(httpx, "post", fake_post)
    monkeypatch.setattr("getstack.auth.LOCK_ACQUIRE_TIMEOUT_S", 0.3)
    auth = CredentialsFileAuth(credentials_path=path, api_base_url="https://api.example.test")
    with pytest.raises(CredentialsLockError, match="Another STACK command is renewing the sign-in"):
        auth.get_headers()
    assert posted == []
    assert path.read_bytes() == before
    assert lock.read_text(encoding="utf8") == "999"


def test_the_lock_is_taken_a_second_time_when_another_process_renewed_meanwhile(tmp_path: Path) -> None:
    path = _write(tmp_path / "credentials.json", CREDENTIALS)
    lock = tmp_path / "credentials.lock"
    lock.write_text("999", encoding="utf8")

    def other_process() -> None:
        _write(path, {**CREDENTIALS, "refresh_token": "refresh-two"})
        time.sleep(0.2)
        lock.unlink()

    threading.Timer(0.15, other_process).start()
    with credentials_lock(tmp_path, refresh_token_seen="refresh-one", timeout_s=0.3, retake_timeout_s=2.0):
        assert lock.read_text(encoding="utf8") == str(os.getpid())

    # With the file unchanged there is no second chance.
    lock.write_text("999", encoding="utf8")
    with (
        pytest.raises(CredentialsLockError),
        credentials_lock(tmp_path, refresh_token_seen="refresh-two", timeout_s=0.2, retake_timeout_s=2.0),
    ):
        pass


def _failing_create(monkeypatch: pytest.MonkeyPatch, error: OSError) -> list[int]:
    attempts: list[int] = []
    real_open = os.open

    def fake_open(path: Any, flags: int, mode: int = 0o777) -> int:
        if str(path).endswith("credentials.lock"):
            attempts.append(1)
            raise error
        return real_open(path, flags, mode)

    monkeypatch.setattr(os, "open", fake_open)
    return attempts


def test_a_lock_that_cannot_be_created_fails_at_once_when_the_folder_cannot_be_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts = _failing_create(monkeypatch, OSError(30, "Read-only file system"))
    started = time.monotonic()
    with pytest.raises(CredentialsLockError) as raised, credentials_lock(tmp_path):
        pass
    assert raised.value.code == "SIGN_IN_LOCK_UNAVAILABLE"
    assert time.monotonic() - started < 1.0
    assert len(attempts) == 1


def test_a_permission_error_with_no_lock_file_fails_within_a_moment_after_a_few_paused_tries(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    attempts = _failing_create(monkeypatch, PermissionError(13, "Permission denied"))
    started = time.monotonic()
    with pytest.raises(CredentialsLockError) as raised, credentials_lock(tmp_path):
        pass
    assert raised.value.code == "SIGN_IN_LOCK_UNAVAILABLE"
    assert time.monotonic() - started < 2.0
    assert len(attempts) == 4


def test_a_permission_error_while_a_lock_file_is_there_is_waited_out_as_contention(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "credentials.lock").write_text("4242", encoding="utf8")
    attempts = _failing_create(monkeypatch, PermissionError(13, "Permission denied"))
    started = time.monotonic()
    with pytest.raises(CredentialsLockError) as raised, credentials_lock(tmp_path, timeout_s=0.4):
        pass
    assert raised.value.code == "SIGN_IN_RENEWAL_BUSY"
    assert time.monotonic() - started >= 0.35
    # About one try every 50 ms, not a spin.
    assert 4 <= len(attempts) <= 12
