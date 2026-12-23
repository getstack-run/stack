"""RentAHuman: the customer's own connection (sync and async) and the service tools."""

from __future__ import annotations

import asyncio
import re
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from getstack import AsyncStack, Stack
from getstack._async.proxy import AsyncProxyService
from getstack._async.rentahuman import AsyncRentAHumanService
from getstack.errors import StackError
from getstack.proxy import ProxyService
from getstack.rentahuman import RentAHumanService
from getstack.service_mcp import SERVICE_MCP_ENDPOINTS

PASSPORT = {"X-Passport-Token": "ppt_1"}
BASE = "/v1/accounts/acct_1/rentahuman"


class Capture:
    def __init__(self, answer: Any = None) -> None:
        self.calls: list[tuple[str, str, dict[str, Any]]] = []
        self.answer = answer

    def request(self, method: str, path: str, **kwargs: Any) -> Any:
        self.calls.append((method, path, kwargs))
        if callable(self.answer):
            return self.answer(method, path, kwargs)
        return self.answer if self.answer is not None else {}

    def get(self, path: str, **kwargs: Any) -> Any:
        return self.request("GET", path, **kwargs)


class AsyncCapture(Capture):
    async def request(self, method: str, path: str, **kwargs: Any) -> Any:  # type: ignore[override]
        return super().request(method, path, **kwargs)

    async def get(self, path: str, **kwargs: Any) -> Any:  # type: ignore[override]
        return await self.request("GET", path, **kwargs)


def test_the_connection_is_read_with_the_passport_only_as_a_header() -> None:
    expected = [("GET", BASE, {"extra_headers": None}), ("GET", BASE, {"extra_headers": PASSPORT})]
    capture = Capture()
    service = RentAHumanService(capture)  # type: ignore[arg-type]
    service.get("acct_1")
    service.get("acct_1", passport_token="ppt_1")
    assert capture.calls == expected

    async def drive(sent: AsyncCapture) -> None:
        mirror = AsyncRentAHumanService(sent)  # type: ignore[arg-type]
        await mirror.get("acct_1")
        await mirror.get("acct_1", passport_token="ppt_1")

    later = AsyncCapture()
    asyncio.run(drive(later))
    assert later.calls == expected


def test_the_removed_methods_are_gone() -> None:
    for name in ("join", "fund", "quote_job", "post_job", "list_jobs", "pay_worker", "cancel_job"):
        assert not hasattr(RentAHumanService, name)
        assert not hasattr(AsyncRentAHumanService, name)


def test_an_id_goes_into_the_path_as_one_segment() -> None:
    capture = Capture()
    with pytest.raises(ValueError):
        RentAHumanService(capture).get("")  # type: ignore[arg-type]
    RentAHumanService(capture).get("../x")  # type: ignore[arg-type]
    assert capture.calls[0][1] == "/v1/accounts/..%2Fx/rentahuman"


def test_both_clients_expose_rentahuman() -> None:
    kw = {"api_key": "sk_live_dummy", "base_url": "http://localhost:9999"}
    assert isinstance(Stack(**kw).rentahuman, RentAHumanService)
    assert isinstance(AsyncStack(**kw).rentahuman, AsyncRentAHumanService)


# The account's connection list: each connection's effective mcp_url answers where a service's calls go.
CONNECTIONS = [
    {"id": "scon_1", "provider": "rentahuman", "status": "active", "mcp_url": "https://rentahuman.ai/api/mcp"},
    {"id": "scon_2", "provider": "custom_acme_tools", "status": "active", "mcp_url": "https://mcp.acme.example/rpc"},
    {"id": "scon_3", "provider": "slack", "status": "active", "mcp_url": None},
]


def _proxied(rpc: Any) -> Any:
    def answer(method: str, path: str, kwargs: Any) -> Any:
        if path == "/v1/services/connected":
            return CONNECTIONS
        return {"status": 200, "headers": {}, "body": rpc}

    return answer


def _proxy_calls(capture: Capture) -> list[tuple[str, str, dict[str, Any]]]:
    return [call for call in capture.calls if call[1] == "/v1/proxy"]


def test_service_tools_send_tools_list_through_the_proxy_and_mark_the_answer_untrusted() -> None:
    capture = Capture(_proxied({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "send_message"}, {"x": 1}]}}))
    result = ProxyService(capture).service_tools("rentahuman", passport_token="ppt_1")  # type: ignore[arg-type]
    assert result == {"service": "rentahuman", "tools": [{"name": "send_message"}], "untrusted": True}
    assert [(c[0], c[1]) for c in capture.calls] == [("GET", "/v1/services/connected"), ("POST", "/v1/proxy")]
    method, path, kwargs = _proxy_calls(capture)[0]
    assert (method, path) == ("POST", "/v1/proxy")
    assert kwargs["json"]["url"] == "https://rentahuman.ai/api/mcp"
    assert kwargs["json"]["body"]["method"] == "tools/list"
    assert kwargs["extra_headers"]["X-Passport-Token"] == "ppt_1"
    assert re.fullmatch(r"[A-Za-z0-9_-]{22,256}", kwargs["extra_headers"]["X-STACK-Authority-Request-Id"])


def test_service_call_tool_sends_the_arguments_reads_an_event_stream_and_flags_a_tool_error() -> None:
    event = '{"jsonrpc":"2.0","id":1,"result":{"content":[{"type":"text","text":"hi"}],"isError":true}}'
    stream = f"event: message\ndata: {event}\n\n"
    capture = Capture(_proxied(stream))
    result = ProxyService(capture).service_call_tool(  # type: ignore[arg-type]
        "rentahuman",
        "send_message",
        {"conversationId": "cnv_1", "content": "Thursday."},
        passport_token="ppt_1",
        authority_request_id="a" * 32,
    )
    assert result["is_error"] is True and result["untrusted"] is True and result["content"][0]["text"] == "hi"
    assert _proxy_calls(capture)[0][2]["json"]["body"]["params"] == {
        "name": "send_message",
        "arguments": {"conversationId": "cnv_1", "content": "Thursday."},
    }
    assert _proxy_calls(capture)[0][2]["extra_headers"]["X-STACK-Authority-Request-Id"] == "a" * 32


def test_any_connected_service_with_an_mcp_url_is_called_at_that_address() -> None:
    capture = Capture(_proxied({"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "lookup"}], "content": []}}))
    proxy = ProxyService(capture)  # type: ignore[arg-type]
    assert proxy.service_tools("custom_acme_tools", passport_token="ppt_1")["tools"] == [{"name": "lookup"}]
    proxy.service_call_tool("custom_acme_tools", "lookup", {"q": "x"}, passport_token="ppt_1")
    sent = _proxy_calls(capture)
    assert [c[2]["json"]["url"] for c in sent] == ["https://mcp.acme.example/rpc"] * 2
    assert sent[1][2]["json"]["body"]["params"] == {"name": "lookup", "arguments": {"q": "x"}}
    assert all(c[2]["json"]["service"] == "custom_acme_tools" for c in sent)


def test_a_services_own_error_and_a_service_with_no_mcp_endpoint_are_raised() -> None:
    capture = Capture(_proxied({"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": "Method not found"}}))
    proxy = ProxyService(capture)  # type: ignore[arg-type]
    with pytest.raises(StackError) as refused:
        proxy.service_call_tool("rentahuman", "nope", passport_token="ppt_1")
    assert refused.value.code == "SERVICE_MCP_ERROR"
    calls = len(_proxy_calls(capture))
    with pytest.raises(StackError) as none:
        proxy.service_tools("slack", passport_token="ppt_1")
    assert none.value.code == "SERVICE_HAS_NO_MCP_ENDPOINT" and len(_proxy_calls(capture)) == calls
    bad = ProxyService(  # type: ignore[arg-type]
        Capture(
            lambda m, p, k: (
                CONNECTIONS if p == "/v1/services/connected" else {"status": 502, "headers": {}, "body": "bad gateway"}
            )
        )
    )
    with pytest.raises(StackError) as http:
        bad.service_tools("rentahuman", passport_token="ppt_1")
    assert http.value.code == "SERVICE_MCP_HTTP_ERROR"


def test_a_services_own_refusal_is_passed_on_whole() -> None:
    words = "why " * 1000
    capture = Capture(_proxied({"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": words}}))
    with pytest.raises(StackError) as refused:
        ProxyService(capture).service_call_tool("rentahuman", "nope", passport_token="ppt_1")  # type: ignore[arg-type]
    assert refused.value.code == "SERVICE_MCP_ERROR"
    assert str(refused.value).endswith(words)


def test_the_async_proxy_has_the_same_tools() -> None:
    capture = AsyncCapture(_proxied({"jsonrpc": "2.0", "id": 1, "result": {"tools": []}}))
    result = asyncio.run(AsyncProxyService(capture).service_tools("rentahuman", passport_token="ppt_1"))  # type: ignore[arg-type]
    assert result["untrusted"] is True


def test_the_endpoint_table_equals_stacks_own_when_the_monorepo_is_present() -> None:
    source = Path(__file__).resolve().parents[2] / "packages" / "shared" / "src" / "constants" / "service-mcp.ts"
    if not source.exists():
        pytest.skip("the monorepo is not here")
    table = dict(re.findall(r"^\s+(\w+): '(https://[^']+)',$", source.read_text(encoding="utf-8"), re.M))
    assert table == SERVICE_MCP_ENDPOINTS
