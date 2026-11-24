"""Replacing a connection's key, the agents that lose access and the paged lists: sync and async requests."""

from __future__ import annotations

import asyncio
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from getstack._async.agents import AsyncAgentService
from getstack._async.passports import AsyncPassportService
from getstack._async.security_events import AsyncSecurityEventService
from getstack._async.services import AsyncServiceService
from getstack.agents import AgentService
from getstack.passports import PassportService
from getstack.security_events import SecurityEventService
from getstack.services import ServiceService

NEW_KEY = "sk_new_value_that_must_stay_in_the_body"


class Capture:
    def __init__(self, reply: Any = None) -> None:
        self.reply = {} if reply is None else reply
        self.calls: list[tuple[str, str, dict[str, Any]]] = []

    def _record(self, method: str, path: str, kwargs: dict[str, Any]) -> Any:
        self.calls.append((method, path, kwargs))
        return self.reply

    def get(self, path: str, **kwargs: Any) -> Any:
        return self._record("GET", path, kwargs)

    def post(self, path: str, **kwargs: Any) -> Any:
        return self._record("POST", path, kwargs)

    def delete(self, path: str, **kwargs: Any) -> Any:
        return self._record("DELETE", path, kwargs)


class AsyncCapture(Capture):
    async def get(self, path: str, **kwargs: Any) -> Any:  # type: ignore[override]
        return super().get(path, **kwargs)

    async def post(self, path: str, **kwargs: Any) -> Any:  # type: ignore[override]
        return super().post(path, **kwargs)

    async def delete(self, path: str, **kwargs: Any) -> Any:  # type: ignore[override]
        return super().delete(path, **kwargs)


def test_replace_credential_posts_the_key_in_the_body_only() -> None:
    client = Capture({"id": "scon_a", "credential_present": True})
    answer = ServiceService(client).replace_credential("scon_a", {"api_key": NEW_KEY})  # type: ignore[arg-type]
    assert answer == {"id": "scon_a", "credential_present": True}
    assert client.calls == [
        ("POST", "/v1/services/scon_a/replace-credential", {"json": {"credential": {"api_key": NEW_KEY}}})
    ]
    assert NEW_KEY not in client.calls[0][1]


def test_replace_credential_escapes_the_connection_id_sync_and_async() -> None:
    credential = {"client_id": "id", "client_secret": "secret"}
    expected = [
        ("POST", "/v1/services/scon_a%2Fb/replace-credential", {"json": {"credential": credential}}),
    ]
    sync_client = Capture()
    ServiceService(sync_client).replace_credential("scon_a/b", credential)  # type: ignore[arg-type]
    assert sync_client.calls == expected

    async_client = AsyncCapture()
    asyncio.run(AsyncServiceService(async_client).replace_credential("scon_a/b", credential))  # type: ignore[arg-type]
    assert async_client.calls == expected


def test_connect_link_with_a_connection_id_posts_only_that_id_sync_and_async() -> None:
    link = {"link_id": "cnl_abc", "replaces_connection_id": "scon_a", "url": "https://getstack.run/app/connect/link/t"}
    expected = [("POST", "/v1/services/connect-links", {"json": {"connection_id": "scon_a"}})]
    sync_client = Capture(link)
    assert ServiceService(sync_client).create_connect_link(connection_id="scon_a") == link  # type: ignore[arg-type]
    assert sync_client.calls == expected

    async_client = AsyncCapture(link)
    asyncio.run(AsyncServiceService(async_client).create_connect_link(connection_id="scon_a"))  # type: ignore[arg-type]
    assert async_client.calls == expected


@pytest.mark.parametrize(
    "kwargs",
    [
        {"connection_id": "scon_a", "service_id": "github"},
        {"connection_id": "scon_a", "connection_name": "Work"},
        {"connection_id": "scon_a", "scopes": ["repo"]},
        {},
    ],
)
def test_connect_link_refuses_a_connection_id_beside_anything_else(kwargs: dict[str, Any]) -> None:
    client = Capture()
    with pytest.raises(ValueError):
        ServiceService(client).create_connect_link(**kwargs)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        asyncio.run(AsyncServiceService(client).create_connect_link(**kwargs))  # type: ignore[arg-type]
    assert client.calls == []


def test_disconnect_answers_the_agents_losing_access_and_the_list_is_readable_before() -> None:
    losing = [{"agent_id": "agt_1", "agent_name": "Scout"}, {"agent_id": "agt_2", "agent_name": None}]
    client = Capture({"id": "scon_a", "status": "revoked", "agents_losing_access": losing})
    assert ServiceService(client).disconnect("scon_a")["agents_losing_access"] == losing  # type: ignore[arg-type]
    assert client.calls == [("DELETE", "/v1/services/scon_a/disconnect", {})]

    held = Capture({"agents": losing})
    assert ServiceService(held).agents_holding_grants("scon_a") == losing  # type: ignore[arg-type]
    assert held.calls == [("GET", "/v1/services/scon_a/agents", {})]

    async_held = AsyncCapture({"agents": losing})
    assert asyncio.run(AsyncServiceService(async_held).agents_holding_grants("scon_a")) == losing  # type: ignore[arg-type]
    assert async_held.calls == [("GET", "/v1/services/scon_a/agents", {})]


def test_the_whole_lists_are_asked_with_no_paging_parameters() -> None:
    client = Capture([])
    ServiceService(client).list_available()  # type: ignore[arg-type]
    AgentService(client).list()  # type: ignore[arg-type]
    PassportService(client).list_active()  # type: ignore[arg-type]
    assert [(path, kwargs.get("params")) for _, path, kwargs in client.calls] == [
        ("/v1/services", None),
        ("/v1/agents", None),
        ("/v1/passports/active", None),
    ]


def test_list_pages_send_the_page_the_cursor_and_the_view_as_the_api_names_them() -> None:
    client = Capture({"agents": [], "next_cursor": None})
    AgentService(client).list_page(limit=20, after="c1", view="full")  # type: ignore[arg-type]
    AgentService(client).list_page()  # type: ignore[arg-type]
    ServiceService(client).list_available_page(limit=5, q="git")  # type: ignore[arg-type]
    PassportService(client).list_active_page("agt_1", "ses_1", limit=10, after="c", view="summary")  # type: ignore[arg-type]
    assert client.calls == [
        ("GET", "/v1/agents", {"params": {"limit": 20, "after": "c1", "view": "full"}}),
        ("GET", "/v1/agents", {"params": {}}),
        ("GET", "/v1/services", {"params": {"limit": 5, "q": "git"}}),
        (
            "GET",
            "/v1/passports/active",
            {"params": {"agent_id": "agt_1", "session_id": "ses_1", "limit": 10, "after": "c", "view": "summary"}},
        ),
    ]


def test_async_list_pages_send_the_same_requests() -> None:
    client = AsyncCapture({"agents": [], "next_cursor": None})

    async def drive() -> None:
        await AsyncAgentService(client).list_page(limit=20, after="c1", view="full")  # type: ignore[arg-type]
        await AsyncServiceService(client).list_available_page(limit=5, q="git")  # type: ignore[arg-type]
        await AsyncPassportService(client).list_active_page(limit=10, view="summary")  # type: ignore[arg-type]

    asyncio.run(drive())
    assert client.calls == [
        ("GET", "/v1/agents", {"params": {"limit": 20, "after": "c1", "view": "full"}}),
        ("GET", "/v1/services", {"params": {"limit": 5, "q": "git"}}),
        ("GET", "/v1/passports/active", {"params": {"limit": 10, "view": "summary"}}),
    ]


def test_security_events_ask_for_summaries_only_when_told_to() -> None:
    client = Capture({"events": []})
    SecurityEventService(client).list()  # type: ignore[arg-type]
    SecurityEventService(client).list(view="summary")  # type: ignore[arg-type]
    assert [kwargs["params"] for _, _, kwargs in client.calls] == [
        {"page": "1", "limit": "50"},
        {"page": "1", "limit": "50", "view": "summary"},
    ]
    async_client = AsyncCapture({"events": []})
    asyncio.run(AsyncSecurityEventService(async_client).list(view="summary"))  # type: ignore[arg-type]
    assert async_client.calls[0][2]["params"]["view"] == "summary"
