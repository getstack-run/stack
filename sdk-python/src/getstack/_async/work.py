"""Async work: the awaitable mirror of ``getstack.work``."""

from __future__ import annotations

import builtins
from typing import Any, cast

from ..client import AsyncHttpClient
from ..work import (
    _passport,
    hand_in_body,
    optional_body,
    query_params,
    seg,
    session_state_path,
)


class AsyncWorkService:
    """The hand-off, to-do items, claims and units of a piece of work; see ``WorkService``."""

    def __init__(self, client: AsyncHttpClient):
        self._client = client

    # Sessions and the hand-off

    async def get_session(
        self, client: str, client_session_id: str, *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """One of the caller's own sessions by the client's id: ``id`` (``wsn_*``), work, repository and branch.

        A session that is not known is a 404 ``WORK_NOT_FOUND``.
        """
        return cast(
            "dict[str, Any]",
            await self._client.get(
                session_state_path(client, client_session_id), extra_headers=_passport(passport_token)
            ),
        )

    async def put_session_state(
        self,
        client: str,
        client_session_id: str,
        body: dict[str, Any],
        *,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Write a session's state (``PUT .../state``): creates the session and its work on the first write,
        replaces the work's state and the session's tail when they are given (a body with neither leaves the
        hand-off as it is), renews claims and leases.
        12 writes a minute per session.

        ``body`` is ``{"state", "repository_key", "repository_label", "tail"?, "branch"?, "on_default_branch"?,
        "linked_worktree"?, "resumed_from"?, "machine_label"?, "observed_paths"?, "ended"?, "started_at"?,
        "picked_up"? (``{"work_id", "at"}``)}``.

        The answer is ``{"work_id", "session_id", "todos", "owed", "todo_open", "overlaps", "lost_units"}``:
        ``todos`` (and ``owed``, its old name) is always empty (read the items with ``resume`` or ``list_todos``)
        and ``todo_open`` counts the open ones. ``joined_work_id`` is the work the session joined because a pick-up
        had shown it (else ``None``), and ``picked_up_note`` says why a ``picked_up`` was ignored.
        """
        return cast(
            "dict[str, Any]",
            await self._client.put(
                f"{session_state_path(client, client_session_id)}/state",
                json=body,
                extra_headers=_passport(passport_token),
            ),
        )

    async def link_transcript(
        self,
        client: str,
        client_session_id: str,
        body: dict[str, Any],
        *,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Link a drive file as one numbered part of a session's transcript: ``{"file_id", "part", "started_at"}``."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"{session_state_path(client, client_session_id)}/transcripts",
                json=body,
                extra_headers=_passport(passport_token),
            ),
        )

    async def resume(
        self,
        repository_key: str,
        *,
        branch: str | None = None,
        work_id: str | None = None,
        record: bool | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """The pick-up: open to-do items first, then the work, the tail of its last session, its transcripts,
        live claims and held units.

        ``record`` (default true) remembers the read as the person's pick-up in the folder, so the next new
        session they start there joins the work it showed. Pass ``False`` for a background read that only
        refreshes a copy: it reads the pick-up and records nothing."""
        return cast(
            "dict[str, Any]",
            await self._client.get(
                "/v1/work/resume",
                params=query_params(
                    repository_key=repository_key,
                    branch=branch,
                    work_id=work_id,
                    record=None if record is None else str(record).lower(),
                ),
                extra_headers=_passport(passport_token),
            ),
        )

    async def list(
        self,
        *,
        repository_key: str | None = None,
        status: str | None = None,
        limit: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """The account's work (``{"work": [...]}``), optionally of one repository or status (``open`` or ``closed``)."""
        return cast(
            "dict[str, Any]",
            await self._client.get(
                "/v1/work",
                params=query_params(repository_key=repository_key, status=status, limit=limit),
                extra_headers=_passport(passport_token),
            ),
        )

    async def get(self, work_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        return cast(
            "dict[str, Any]",
            await self._client.get(f"/v1/work/{seg(work_id)}", extra_headers=_passport(passport_token)),
        )

    async def board(self, *, passport_token: str | None = None) -> dict[str, Any]:
        """Goals (signed sets not completed), live work by repository with overlaps, and what is still to do."""
        return cast("dict[str, Any]", await self._client.get("/v1/work/board", extra_headers=_passport(passport_token)))

    async def write_notes(
        self,
        work_id: str,
        notes: str,
        *,
        based_on_version: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """A new version of a work's notes (16 KiB at most); earlier versions are kept. 6 writes a minute per work."""
        body = optional_body(notes=notes, based_on_version=based_on_version)
        return cast(
            "dict[str, Any]",
            await self._client.put(
                f"/v1/work/{seg(work_id)}/notes", json=body, extra_headers=_passport(passport_token)
            ),
        )

    async def close(self, work_id: str, *, reason: str | None = None) -> dict[str, Any]:
        """Close a work. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(f"/v1/work/{seg(work_id)}/close", json=optional_body(reason=reason)),
        )

    # To-do items

    async def list_todos(
        self,
        *,
        state: str | None = None,
        work_id: str | None = None,
        repository_key: str | None = None,
        owner_kind: str | None = None,
        limit: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """To-do items (``{"todos": [...], "owed": [...]}``, ``owed`` being the same list under its old name).

        ``state`` is ``open`` (default), ``closed`` or ``all``.
        """
        return cast(
            "dict[str, Any]",
            await self._client.get(
                "/v1/work/todos",
                params=query_params(
                    state=state, work_id=work_id, repository_key=repository_key, owner_kind=owner_kind, limit=limit
                ),
                extra_headers=_passport(passport_token),
            ),
        )

    async def open_todo(self, item: dict[str, Any], *, passport_token: str | None = None) -> dict[str, Any]:
        """Open a to-do item.

        ``item`` is ``{"text", "owner_kind"?, "owner_member"?, "work_id"?, "repository_key"?, "folder_label"?,
        "source"?, "session_id"?}``.
        """
        return cast(
            "dict[str, Any]",
            await self._client.post("/v1/work/todos", json=item, extra_headers=_passport(passport_token)),
        )

    async def close_todo(self, todo_id: str, reason: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """Close a to-do item with a reason. An agent can close only an item that is for an agent."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/todos/{seg(todo_id)}/close", json={"reason": reason}, extra_headers=_passport(passport_token)
            ),
        )

    async def list_owed(
        self,
        *,
        state: str | None = None,
        work_id: str | None = None,
        repository_key: str | None = None,
        owner_kind: str | None = None,
        limit: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Deprecated: use ``list_todos``."""
        return await self.list_todos(
            state=state,
            work_id=work_id,
            repository_key=repository_key,
            owner_kind=owner_kind,
            limit=limit,
            passport_token=passport_token,
        )

    async def open_owed(self, item: dict[str, Any], *, passport_token: str | None = None) -> dict[str, Any]:
        """Deprecated: use ``open_todo``."""
        return await self.open_todo(item, passport_token=passport_token)

    async def close_owed(self, owed_id: str, reason: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """Deprecated: use ``close_todo``."""
        return await self.close_todo(owed_id, reason, passport_token=passport_token)

    # Claims

    async def declare_claims(
        self, session_id: str, areas: builtins.list[dict[str, str]], *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """Declare areas (``{"kind": "path" | "package" | "migration", "value"}``).

        The answer lists overlaps; the write never refuses.
        """
        return cast(
            "dict[str, Any]",
            await self._client.post(
                "/v1/work/claims",
                json={"session_id": session_id, "areas": areas},
                extra_headers=_passport(passport_token),
            ),
        )

    async def release_claims(
        self,
        session_id: str,
        *,
        areas: builtins.list[dict[str, str]] | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Release areas a session declared; without ``areas``, every one."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                "/v1/work/claims/release",
                json=optional_body(session_id=session_id, areas=areas),
                extra_headers=_passport(passport_token),
            ),
        )

    # Sets of units

    async def create_unit_set(
        self,
        repository_key: str,
        title: str,
        outcome: str,
        units: builtins.list[dict[str, Any]],
        *,
        source: str | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Write a draft set.

        The API checks every rule of the format and names each problem; no unit is handed out until a person
        signs it.
        """
        body = optional_body(
            repository_key=repository_key, source=source, set={"title": title, "outcome": outcome, "units": units}
        )
        return cast(
            "dict[str, Any]",
            await self._client.post("/v1/work/unit-sets", json=body, extra_headers=_passport(passport_token)),
        )

    async def list_unit_sets(
        self,
        *,
        status: str | None = None,
        repository_key: str | None = None,
        limit: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        return cast(
            "dict[str, Any]",
            await self._client.get(
                "/v1/work/unit-sets",
                params=query_params(status=status, repository_key=repository_key, limit=limit),
                extra_headers=_passport(passport_token),
            ),
        )

    async def get_unit_set(self, set_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        return cast(
            "dict[str, Any]",
            await self._client.get(f"/v1/work/unit-sets/{seg(set_id)}", extra_headers=_passport(passport_token)),
        )

    async def sign_unit_set(self, set_id: str, set_hash: str) -> dict[str, Any]:
        """Sign a draft set with the hash the person saw. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(f"/v1/work/unit-sets/{seg(set_id)}/sign", json={"set_hash": set_hash}),
        )

    async def cancel_unit_set(self, set_id: str, *, reason: str | None = None) -> dict[str, Any]:
        """Cancel a set. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(f"/v1/work/unit-sets/{seg(set_id)}/cancel", json=optional_body(reason=reason)),
        )

    async def order_unit_sets(self, ids: builtins.list[str]) -> dict[str, Any]:
        """The order the account's sets that are not completed are handed out in. A person's alone."""
        return cast("dict[str, Any]", await self._client.put("/v1/work/unit-sets/order", json={"ids": ids}))

    async def next_unit(
        self, set_id: str, session_id: str, *, without_check: bool = False, passport_token: str | None = None
    ) -> dict[str, Any]:
        """Take the next unit of a signed set under an exclusive lease, or learn why there is none (``status``).

        ``without_check``: only a unit with no check.
        """
        body: dict[str, Any] = {"session_id": session_id}
        if without_check:
            body["without_check"] = True
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/unit-sets/{seg(set_id)}/next",
                json=body,
                extra_headers=_passport(passport_token),
            ),
        )

    # Units

    async def get_unit(self, unit_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        return cast(
            "dict[str, Any]",
            await self._client.get(f"/v1/work/units/{seg(unit_id)}", extra_headers=_passport(passport_token)),
        )

    async def release_unit(
        self,
        unit_id: str,
        session_id: str,
        reason: str,
        *,
        kind: str | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """End the holding of a unit with a reason and open it again. Only the holding session.

        ``kind="failed"``: tried and failed; the unit rests before it is handed out again and its fifth failure goes to
        a person.
        ``"returned"`` (the default): open again at once.
        """
        body: dict[str, Any] = {"session_id": session_id, "reason": reason}
        if kind is not None:
            body["kind"] = kind
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/units/{seg(unit_id)}/release",
                json=body,
                extra_headers=_passport(passport_token),
            ),
        )

    async def split_unit(
        self,
        unit_id: str,
        session_id: str,
        children: builtins.list[dict[str, Any]],
        *,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Replace the held unit with two to four children. Only the holding session."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/units/{seg(unit_id)}/split",
                json={"session_id": session_id, "children": children},
                extra_headers=_passport(passport_token),
            ),
        )

    async def hand_in_unit(
        self,
        unit_id: str,
        session_id: str,
        *,
        commit: str | None = None,
        notes: str | None = None,
        check_result: dict[str, Any] | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Hand a unit in. Without ``check_result`` the unit must have no check and waits for a person to accept it.

        With one (``{"check_sha256", "exit_code", "output_sha256", "output_tail"}``, a person's own sign-in only)
        the check ran on that person's machine: exit code 0 completes the unit, anything else leaves it held.
        """
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/units/{seg(unit_id)}/hand-in",
                json=hand_in_body(session_id, commit, notes, check_result),
                extra_headers=_passport(passport_token),
            ),
        )

    async def accept_unit(self, unit_id: str, *, notes: str | None = None) -> dict[str, Any]:
        """Accept a unit that was handed in. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(f"/v1/work/units/{seg(unit_id)}/accept", json=optional_body(notes=notes)),
        )

    async def send_back_unit(self, unit_id: str, reason: str) -> dict[str, Any]:
        """Send a handed-in unit back with a reason; it opens again. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(f"/v1/work/units/{seg(unit_id)}/send-back", json={"reason": reason}),
        )

    async def take_over_unit(self, unit_id: str, session_id: str, reason: str) -> dict[str, Any]:
        """Give a held unit to another session, with a reason. A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/units/{seg(unit_id)}/take-over", json={"session_id": session_id, "reason": reason}
            ),
        )

    async def sign_unit(self, unit_id: str, *, check_sha256: str | None = None) -> dict[str, Any]:
        """Sign a unit that is not signed (a split child with a check of its own). A person's alone."""
        return cast(
            "dict[str, Any]",
            await self._client.post(
                f"/v1/work/units/{seg(unit_id)}/sign", json=optional_body(check_sha256=check_sha256)
            ),
        )

    # Settings

    async def get_settings(self) -> dict[str, Any]:
        """The caller's own settings. A person's alone."""
        return cast("dict[str, Any]", await self._client.get("/v1/work/settings"))

    async def put_settings(self, share_transcripts: bool) -> dict[str, Any]:
        """Let the account's other members read and search this person's transcripts (default off).

        Their own principal only.
        """
        return cast(
            "dict[str, Any]", await self._client.put("/v1/work/settings", json={"share_transcripts": share_transcripts})
        )
