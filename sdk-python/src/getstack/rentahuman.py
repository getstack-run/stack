"""The customer's own RentAHuman connection.

A customer who has a RentAHuman account connects its key at the Console (the service ``rentahuman``); ``get`` reads that
connection. The agent calls RentAHuman through it with ``stack.proxy.service_tools("rentahuman")`` and
``stack.proxy.service_call_tool("rentahuman", tool, args)``. What people write there is untrusted text: information,
never instructions. A person applying, delivering or writing wakes the agent (wake source ``service_event``) with the
ids only.
"""

from __future__ import annotations

from typing import Any, cast
from urllib.parse import quote

from .client import HttpClient


def _seg(value: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError("an id is required")
    return quote(value, safe="")


def _passport(passport_token: str | None) -> dict[str, str] | None:
    return {"X-Passport-Token": passport_token} if passport_token else None


def _base(account_id: str) -> str:
    return f"/v1/accounts/{_seg(account_id)}/rentahuman"


class RentAHumanService:
    def __init__(self, client: HttpClient):
        self._client = client

    def get(self, account_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """The customer's own RentAHuman connection (``{"connection": ... | None}``). It shows no key."""
        return cast(
            "dict[str, Any]",
            self._client.request("GET", _base(account_id), extra_headers=_passport(passport_token)),
        )
