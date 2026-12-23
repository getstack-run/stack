"""Async mirror of RentAHumanService."""

from __future__ import annotations

from typing import Any, cast

from ..client import AsyncHttpClient
from ..rentahuman import _base, _passport


class AsyncRentAHumanService:
    def __init__(self, client: AsyncHttpClient):
        self._client = client

    async def get(self, account_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """The customer's own RentAHuman connection. It shows no key."""
        return cast(
            "dict[str, Any]",
            await self._client.request("GET", _base(account_id), extra_headers=_passport(passport_token)),
        )
