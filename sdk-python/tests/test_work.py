"""Work calls: request shapes, sync and async alike, and the refusals made before any request."""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from getstack import AsyncWorkService, WorkService

KEY = "sha256:" + "a" * 64
WORK = "wrk_0123456789abcdef"
SESSION = "wsn_0123456789abcdef"
SET = "wst_0123456789abcdef"
UNIT = "wun_0123456789abcdef"
PASSPORT = {"X-Passport-Token": "ppt"}

Call = tuple[str, str, Any, Any, Any]


class Capture:
    """Records (method, path, json, params, headers) of every call."""

    def __init__(self) -> None:
        self.calls: list[Call] = []

    def _record(self, method: str, path: str, json: Any, params: Any, headers: Any) -> Any:
        self.calls.append((method, path, json, params, headers))
        return {"ok": True}

    def get(self, path: str, params: Any = None, extra_headers: Any = None) -> Any:
        return self._record("GET", path, None, params, extra_headers)

    def post(self, path: str, json: Any = None, extra_headers: Any = None) -> Any:
        return self._record("POST", path, json, None, extra_headers)

    def put(self, path: str, json: Any = None, extra_headers: Any = None) -> Any:
        return self._record("PUT", path, json, None, extra_headers)


class AsyncCapture(Capture):
    async def get(self, *a: Any, **k: Any) -> Any:  # type: ignore[override]
        return super().get(*a, **k)

    async def post(self, *a: Any, **k: Any) -> Any:  # type: ignore[override]
        return super().post(*a, **k)

    async def put(self, *a: Any, **k: Any) -> Any:  # type: ignore[override]
        return super().put(*a, **k)


async def _await_all(*coros: Any) -> None:
    for coro in coros:
        await coro


def both(use: Any) -> list[Call]:
    """The calls each client makes for the same use; sync and async must be identical."""
    sync = Capture()
    use(WorkService(sync))  # type: ignore[arg-type]
    asynchronous = AsyncCapture()
    asyncio.run(_await_all(*use(AsyncWorkService(asynchronous))))  # type: ignore[arg-type]
    assert sync.calls == asynchronous.calls
    return sync.calls


def test_the_pick_up_and_the_reads_send_only_what_was_given() -> None:
    calls = both(
        lambda w: [
            w.resume(KEY, branch="feat/x", work_id=WORK),
            w.resume(KEY, passport_token="ppt"),
            w.list(status="open", limit=5),
            w.list_todos(state="all", owner_kind="agent"),
            w.list_unit_sets(status="signed"),
            w.board(),
            w.get(WORK),
            w.get_unit_set(SET),
            w.get_unit(UNIT),
        ]
    )
    assert calls[0] == (
        "GET",
        "/v1/work/resume",
        None,
        {"repository_key": KEY, "branch": "feat/x", "work_id": WORK},
        None,
    )
    assert calls[1] == ("GET", "/v1/work/resume", None, {"repository_key": KEY}, PASSPORT)
    assert calls[2] == ("GET", "/v1/work", None, {"status": "open", "limit": 5}, None)
    assert calls[3] == ("GET", "/v1/work/todos", None, {"state": "all", "owner_kind": "agent"}, None)
    assert calls[4] == ("GET", "/v1/work/unit-sets", None, {"status": "signed"}, None)
    assert calls[5] == ("GET", "/v1/work/board", None, None, None)
    assert calls[6][1] == f"/v1/work/{WORK}"
    assert calls[7][1] == f"/v1/work/unit-sets/{SET}"
    assert calls[8][1] == f"/v1/work/units/{UNIT}"


def test_the_state_write_names_the_session_in_the_path_and_encodes_its_id() -> None:
    body = {
        "state": {"client": "codex", "at": "2026-12-01T10:00:00.000Z"},
        "repository_key": KEY,
        "repository_label": "a/b",
    }
    calls = both(lambda w: [w.put_session_state("codex", "a/b", body)])
    assert calls[0] == ("PUT", "/v1/work/sessions/codex/a%2Fb/state", body, None, None)


def test_a_session_is_read_by_the_client_and_its_id_and_a_write_may_carry_no_state() -> None:
    body = {"repository_key": KEY, "repository_label": "a/b"}
    calls = both(
        lambda w: [
            w.get_session("claude_code", "sess/1"),
            w.get_session("codex", "s", passport_token="ppt"),
            w.put_session_state("claude_code", "sess/1", body),
        ]
    )
    assert calls[0] == ("GET", "/v1/work/sessions/claude_code/sess%2F1", None, None, None)
    assert calls[1] == ("GET", "/v1/work/sessions/codex/s", None, None, PASSPORT)
    assert calls[2] == ("PUT", "/v1/work/sessions/claude_code/sess%2F1/state", body, None, None)


def test_a_client_that_is_not_known_is_refused_before_any_request() -> None:
    capture = Capture()
    service = WorkService(capture)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="claude_code, codex or other"):
        service.put_session_state("vim", "s1", {})
    with pytest.raises(ValueError, match="client_session_id"):
        service.link_transcript("codex", "", {})
    assert capture.calls == []


def test_notes_todo_items_and_claims() -> None:
    calls = both(
        lambda w: [
            w.write_notes(WORK, "n", based_on_version=3),
            w.close(WORK, reason="done"),
            w.open_todo({"text": "x", "owner_kind": "agent"}),
            w.close_todo("owe_0123456789abcdef", "r", passport_token="ppt"),
            w.declare_claims(SESSION, [{"kind": "path", "value": "a/**"}]),
            w.release_claims(SESSION),
        ]
    )
    assert calls[0] == ("PUT", f"/v1/work/{WORK}/notes", {"notes": "n", "based_on_version": 3}, None, None)
    assert calls[1] == ("POST", f"/v1/work/{WORK}/close", {"reason": "done"}, None, None)
    assert calls[2] == ("POST", "/v1/work/todos", {"text": "x", "owner_kind": "agent"}, None, None)
    assert calls[3] == ("POST", "/v1/work/todos/owe_0123456789abcdef/close", {"reason": "r"}, None, PASSPORT)
    assert calls[4][2] == {"session_id": SESSION, "areas": [{"kind": "path", "value": "a/**"}]}
    assert calls[5] == ("POST", "/v1/work/claims/release", {"session_id": SESSION}, None, None)


def test_a_body_with_nothing_in_it_is_an_empty_object_not_no_body() -> None:
    calls = both(lambda w: [w.close(WORK), w.cancel_unit_set(SET), w.accept_unit(UNIT), w.sign_unit(UNIT)])
    assert [call[2] for call in calls] == [{}, {}, {}, {}]


def test_sets_and_units() -> None:
    units = [{"key": "a", "task": "do a", "proves_goal": True}]
    children = [{"key": "a1", "task": "x"}, {"key": "a2", "task": "y"}]
    calls = both(
        lambda w: [
            w.create_unit_set(KEY, "T", "O", units, source="plan"),
            w.sign_unit_set(SET, "b" * 64),
            w.order_unit_sets([SET]),
            w.next_unit(SET, SESSION),
            w.release_unit(UNIT, SESSION, "stuck"),
            w.split_unit(UNIT, SESSION, children),
            w.send_back_unit(UNIT, "no"),
            w.take_over_unit(UNIT, SESSION, "gone"),
            w.sign_unit(UNIT, check_sha256="c" * 64),
        ]
    )
    assert calls[0] == (
        "POST",
        "/v1/work/unit-sets",
        {"repository_key": KEY, "source": "plan", "set": {"title": "T", "outcome": "O", "units": units}},
        None,
        None,
    )
    assert calls[1] == ("POST", f"/v1/work/unit-sets/{SET}/sign", {"set_hash": "b" * 64}, None, None)
    assert calls[2] == ("PUT", "/v1/work/unit-sets/order", {"ids": [SET]}, None, None)
    assert calls[3] == ("POST", f"/v1/work/unit-sets/{SET}/next", {"session_id": SESSION}, None, None)
    assert calls[4][2] == {"session_id": SESSION, "reason": "stuck"}
    assert calls[5][2] == {"session_id": SESSION, "children": children}
    assert calls[6][1] == f"/v1/work/units/{UNIT}/send-back"
    assert calls[7][1] == f"/v1/work/units/{UNIT}/take-over"
    assert calls[8][2] == {"check_sha256": "c" * 64}


def test_a_hand_in_carries_a_check_result_only_when_given() -> None:
    result = {"check_sha256": "d" * 64, "exit_code": 0, "output_sha256": "e" * 64, "output_tail": "ok"}
    calls = both(
        lambda w: [
            w.hand_in_unit(UNIT, SESSION, commit="abc1234", notes="ready", passport_token="ppt"),
            w.hand_in_unit(UNIT, SESSION, check_result=result),
        ]
    )
    assert calls[0] == (
        "POST",
        f"/v1/work/units/{UNIT}/hand-in",
        {"session_id": SESSION, "commit": "abc1234", "notes": "ready"},
        None,
        PASSPORT,
    )
    assert calls[1][2] == {"session_id": SESSION, "check_result": result}


def test_settings() -> None:
    calls = both(lambda w: [w.get_settings(), w.put_settings(True)])
    assert calls[0] == ("GET", "/v1/work/settings", None, None, None)
    assert calls[1] == ("PUT", "/v1/work/settings", {"share_transcripts": True}, None, None)


def test_every_call_is_a_route_the_api_has() -> None:
    routes_dir = Path(__file__).resolve().parents[2] / "apps" / "api" / "src" / "hosted" / "routes"
    files = [routes_dir / "work.ts", routes_dir / "work-units.ts", routes_dir / "work-settings.ts"]
    if not all(path.exists() for path in files):
        pytest.skip("the monorepo is not present")
    declared = set()
    for path in files:
        text = path.read_text(encoding="utf8")
        for verb, route in re.findall(r"app\.(get|post|put)\(\s*'(/v1/work[^']*)'", text):
            if route.startswith("/v1/work/owed"):
                continue  # old names of the to-do routes, reached by the new paths
            declared.add(f"{verb.upper()} {re.sub(r':[A-Za-z]+', ':p', route)}")

    sent = Capture()
    service = WorkService(sent)  # type: ignore[arg-type]
    state = {"state": {}, "repository_key": KEY, "repository_label": "a"}
    service.get_session("codex", "s")
    service.put_session_state("codex", "s", state)
    service.link_transcript("codex", "s", {})
    service.resume(KEY)
    service.list()
    service.get(WORK)
    service.board()
    service.write_notes(WORK, "n")
    service.close(WORK)
    service.list_todos()
    service.open_todo({"text": "t"})
    service.close_todo("owe_0123456789abcdef", "r")
    service.list_owed()
    service.open_owed({"text": "t"})
    service.close_owed("owe_0123456789abcdef", "r")
    service.declare_claims(SESSION, [])
    service.release_claims(SESSION)
    service.create_unit_set(KEY, "t", "o", [])
    service.list_unit_sets()
    service.get_unit_set(SET)
    service.sign_unit_set(SET, "h")
    service.cancel_unit_set(SET)
    service.order_unit_sets([])
    service.next_unit(SET, SESSION)
    service.get_unit(UNIT)
    service.release_unit(UNIT, SESSION, "r")
    service.split_unit(UNIT, SESSION, [])
    service.hand_in_unit(UNIT, SESSION)
    service.accept_unit(UNIT)
    service.send_back_unit(UNIT, "r")
    service.take_over_unit(UNIT, SESSION, "r")
    service.sign_unit(UNIT)
    service.get_settings()
    service.put_settings(False)
    ids = re.compile(r"(wrk|wsn|wst|wun|owe)_[0-9a-f]+")
    session = re.compile(r"/sessions/codex/s(?=/|$)")
    made = {f"{method} {session.sub('/sessions/:p/:p', ids.sub(':p', path))}" for method, path, *_ in sent.calls}
    assert made == declared


def test_the_pick_up_sends_record_only_when_given() -> None:
    calls = both(lambda w: [w.resume(KEY), w.resume(KEY, record=False), w.resume(KEY, record=True)])
    assert calls[0] == ("GET", "/v1/work/resume", None, {"repository_key": KEY}, None)
    assert calls[1] == ("GET", "/v1/work/resume", None, {"repository_key": KEY, "record": "false"}, None)
    assert calls[2] == ("GET", "/v1/work/resume", None, {"repository_key": KEY, "record": "true"}, None)
