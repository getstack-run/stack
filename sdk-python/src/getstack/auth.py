"""Authentication strategies for the STACK SDK."""

from __future__ import annotations

import contextlib
import json
import os
import re
import secrets
import time
from abc import ABC, abstractmethod
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import httpx

from ._atomic import write_text_atomic

# How long a sign-in renewal may take before it is abandoned, the same limit as every other request.
REQUEST_TIMEOUT_S = 30.0
LOCK_ACQUIRE_TIMEOUT_S = 5.0
LOCK_RETRY_INTERVAL_S = 0.05
LOCK_STALE_S = 30.0
# The short wait for the lock a second time, once the file shows another process has renewed the sign-in.
LOCK_RETAKE_TIMEOUT_S = 2.0
# How many creates in a row may fail with no lock file in sight before the folder is taken to be unwritable.
LOCK_UNWRITABLE_TRIES = 4
_RENEWAL_KEY = re.compile(r"[A-Za-z0-9_-]{43}")


class CredentialsLockError(RuntimeError):
    """The sign-in could not be renewed because the credentials lock could not be taken.

    Nothing was renewed and the credentials file was not touched. ``code`` is ``SIGN_IN_RENEWAL_BUSY`` (another command
    holds the lock: run the command again) or ``SIGN_IN_LOCK_UNAVAILABLE`` (the lock file could not be created at all).
    """

    def __init__(self, reason: str, detail: str | None = None) -> None:
        if reason == "busy":
            message = "Another STACK command is renewing the sign-in. Run the command again."
            self.code = "SIGN_IN_RENEWAL_BUSY"
        else:
            message = (
                f"STACK could not take the lock it needs to renew the sign-in ({detail or 'unknown error'}). "
                "Check that you can write to the .stack folder in your home folder, then run the command again."
            )
            self.code = "SIGN_IN_LOCK_UNAVAILABLE"
        super().__init__(message)
        self.reason = reason


def _take_lock(lock: Path, timeout_s: float) -> bool:
    """An exclusive create of the lock file (mode 0600) with the process id; False when it stays taken."""
    deadline = time.monotonic() + timeout_s
    without_holder = 0
    while time.monotonic() < deadline:
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except PermissionError as error:
            # On Windows a create that meets a lock being made or deleted fails with PermissionError: contention
            # while the lock file is there to wait for.
            # A folder that cannot be written has none, and says so after a few tries, not a long wait.
            if lock.exists():
                without_holder = 0
            else:
                without_holder += 1
                if without_holder >= LOCK_UNWRITABLE_TRIES:
                    raise CredentialsLockError("unavailable", error.__class__.__name__) from error
            time.sleep(LOCK_RETRY_INTERVAL_S)
            continue
        except FileExistsError:
            try:
                if time.time() - lock.stat().st_mtime > LOCK_STALE_S:
                    with contextlib.suppress(OSError):
                        lock.unlink()
                    continue
            except FileNotFoundError:
                continue  # it went away between the failed create and the look: take it
            time.sleep(LOCK_RETRY_INTERVAL_S)
            continue
        except OSError as error:
            raise CredentialsLockError("unavailable", error.__class__.__name__) from error
        with os.fdopen(fd, "w", encoding="utf8") as stream:
            stream.write(str(os.getpid()))
        return True
    return False


def _stored_refresh_token(directory: Path) -> str | None:
    try:
        data = json.loads((directory / "credentials.json").read_text(encoding="utf8"))
    except (OSError, ValueError):
        return None
    token = data.get("refresh_token") if isinstance(data, dict) else None
    return token if isinstance(token, str) and token else None


@contextlib.contextmanager
def credentials_lock(
    directory: Path,
    *,
    refresh_token_seen: str | None = None,
    timeout_s: float = LOCK_ACQUIRE_TIMEOUT_S,
    retake_timeout_s: float = LOCK_RETAKE_TIMEOUT_S,
) -> Iterator[None]:
    """Hold `credentials.lock` in `directory` (spec/credentials-files, section 5).

    Renewing the sign-in rotates the refresh token, so two processes must not post the same one. The lock is an
    exclusive create (mode 0600) holding the process id; one older than 30 seconds is a dead holder's. A renewal is
    never made without it: when it is not free within ``timeout_s``, the credentials file is read once more, and if the
    refresh token there is not ``refresh_token_seen`` another process has renewed, so the lock is tried again for a
    short wait. Otherwise this raises ``CredentialsLockError`` and the file is left as it is. The caller reads the
    credentials file again once it holds the lock.
    """
    lock = directory / "credentials.lock"
    directory.mkdir(parents=True, exist_ok=True)
    held = _take_lock(lock, timeout_s)
    if not held and refresh_token_seen is not None:
        current = _stored_refresh_token(directory)
        if current is not None and current != refresh_token_seen:
            held = _take_lock(lock, retake_timeout_s)
    if not held:
        raise CredentialsLockError("busy")
    try:
        yield
    finally:
        with contextlib.suppress(OSError):
            lock.unlink()


class AuthStrategy(ABC):
    """Base class for auth strategies."""

    @abstractmethod
    def get_headers(self) -> dict[str, str]:
        """Return auth headers for API requests."""
        ...


class ApiKeyAuth(AuthStrategy):
    """Authenticate with a STACK API key (sk_live_...)."""

    def __init__(self, api_key: str):
        self.api_key = api_key

    def get_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.api_key}"}


class SessionAuth(AuthStrategy):
    """Authenticate with a session JWT (dashboard integrations)."""

    def __init__(self, session_token: str):
        self.session_token = session_token

    def get_headers(self) -> dict[str, str]:
        return {"Authorization": f"Bearer {self.session_token}"}


class OAuthAuth(AuthStrategy):
    """Authenticate with OAuth tokens. Auto-refreshes when expired.

    For OAuth 2.1 public PKCE clients (the default), pass
       ``client_secret=""``. The token endpoint accepts public clients with
       no secret.
    """

    def __init__(
        self,
        client_id: str,
        client_secret: str,
        access_token: str,
        refresh_token: str,
        token_endpoint: str = "https://api.getstack.run/oauth/token",
    ):
        self.client_id = client_id
        self.client_secret = client_secret
        self.access_token = access_token
        self.refresh_token = refresh_token
        self.token_endpoint = token_endpoint
        self.expires_at: float | None = None

    def get_headers(self) -> dict[str, str]:
        if self.expires_at and time.time() > self.expires_at - 30:
            self._refresh()
        return {"Authorization": f"Bearer {self.access_token}"}

    def _refresh(self) -> None:
        """Exchange refresh_token for a new access_token."""
        body: dict[str, str] = {
            "grant_type": "refresh_token",
            "refresh_token": self.refresh_token,
            "client_id": self.client_id,
        }
        if self.client_secret:
            body["client_secret"] = self.client_secret
        resp = httpx.post(self.token_endpoint, data=body, timeout=REQUEST_TIMEOUT_S)
        resp.raise_for_status()
        data = resp.json()
        self.access_token = data["access_token"]
        self.refresh_token = data.get("refresh_token", self.refresh_token)
        self.expires_at = time.time() + data.get("expires_in", 300)


class CredentialsFileAuth(AuthStrategy):
    """Read OAuth credentials from ~/.stack/credentials.json.

    Mirror of the TS SDK's lazy refresh-from-file path. The CLI's
    ``stack-cli auth login`` (Device flow) writes this file; both SDKs
    read it. On every request we exchange the stored refresh for a fresh
    access token (5-minute TTL, rotation-on-use), then cache it in
    memory until 30 seconds before expiry.

    Raises ``FileNotFoundError`` (re-raised as ``RuntimeError``) on
    construction if the file is missing — callers should fall back to
    ``ApiKeyAuth`` from ``STACK_API_KEY`` first.
    """

    def __init__(
        self,
        credentials_path: Path | None = None,
        api_base_url: str = "https://api.getstack.run",
    ):
        self.path = credentials_path or (Path(os.path.expanduser("~")) / ".stack" / "credentials.json")
        self.token_endpoint = f"{api_base_url.rstrip('/')}/oauth/token"
        if not self.path.exists():
            raise RuntimeError(f"No STACK credentials at {self.path}. Run `npx @getstackrun/cli auth login`.")
        self._load()
        self._access_token: str | None = None
        self._access_expires_at: float = 0.0

    def _load(self) -> None:
        with self.path.open("r", encoding="utf8") as f:
            data = json.load(f)
        # A file that cannot sign anyone in is no sign-in at all (spec/credentials-files).
        if (
            not isinstance(data, dict)
            or not isinstance(data.get("client_id"), str)
            or not data["client_id"]
            or not isinstance(data.get("refresh_token"), str)
            or not data["refresh_token"]
        ):
            raise RuntimeError(
                f"STACK credentials at {self.path} have no client_id and refresh_token. Run `stack-cli auth login`."
            )
        self.client_id: str = data["client_id"]
        self.refresh_token: str = data["refresh_token"]
        self.scope: str = data.get("scope", "")

    def _refresh(self) -> None:
        with credentials_lock(self.path.parent, refresh_token_seen=self.refresh_token):
            self._refresh_locked()

    def _refresh_locked(self) -> None:
        # Another process may have rotated the token while this one waited for the lock: read the file again.
        with contextlib.suppress(OSError, ValueError, RuntimeError):
            self._load()
        sent = self.refresh_token
        renewal_key = self._begin_renewal(sent)
        resp = httpx.post(
            self.token_endpoint,
            data={
                "grant_type": "refresh_token",
                "refresh_token": sent,
                "client_id": self.client_id,
                "renewal_key": renewal_key,
            },
            timeout=REQUEST_TIMEOUT_S,
        )
        resp.raise_for_status()
        data = resp.json()
        self._access_token = data["access_token"]
        self._access_expires_at = time.time() + data.get("expires_in", 300)
        self.refresh_token = data.get("refresh_token", self.refresh_token)
        # Persist the rotated refresh and drop the key, in one write. A file that no longer holds the token that was
        # sent is newer than this answer (the sign-in was ended, replaced or renewed elsewhere), and is left alone.
        try:
            current = self._stored()
            if current is None or current.get("refresh_token") != sent:
                return
            current.pop("renewal_key", None)
            current["refresh_token"] = self.refresh_token
            current["issued_at"] = int(time.time())
            current["refresh_expires_at"] = int(time.time()) + 90 * 24 * 60 * 60
            # Readable by the owner only (the refresh token is a bearer secret) and written whole through a
            # rename: a reader that met half a file would take it for no sign-in; a failed write keeps the old one.
            write_text_atomic(self.path, json.dumps(current, indent=2))
        except OSError:
            pass

    def _stored(self) -> dict[str, Any] | None:
        try:
            data = json.loads(self.path.read_text(encoding="utf8"))
        except (OSError, ValueError):
            return None
        return data if isinstance(data, dict) else None

    def _begin_renewal(self, refresh_token: str) -> str:
        """The one-time key to send with ``refresh_token``, on disk before anything is sent.

        The server spends the refresh token when it answers, so a process stopped between that answer and the write that
        stores the next token leaves a spent one in the file. The key in the same file lets the next renewal finish it
        instead of looking like a thief with an old copy (spec/credentials-files, section 4). A key already there
        belongs to a renewal that never finished, and is sent again. A file that is gone, or holds another sign-in by
        now, stops the renewal: the answer would have nowhere to go.
        """
        current = self._stored()
        if current is None:
            raise CredentialsLockError("unavailable", "the sign-in file is gone or cannot be read")
        if current.get("refresh_token") != refresh_token:
            raise CredentialsLockError("busy")
        pending = current.get("renewal_key")
        if isinstance(pending, str) and _RENEWAL_KEY.fullmatch(pending):
            return pending
        key = secrets.token_urlsafe(32)
        try:
            write_text_atomic(self.path, json.dumps({**current, "renewal_key": key}, indent=2))
        except OSError as error:
            # The refresh token in the file still works: stop here, before it is spent with nowhere to put the next one.
            raise CredentialsLockError("unavailable", error.strerror or "error") from error
        return key

    def get_headers(self) -> dict[str, str]:
        if not self._access_token or time.time() > self._access_expires_at - 30:
            self._refresh()
        assert self._access_token is not None
        return {"Authorization": f"Bearer {self._access_token}"}
