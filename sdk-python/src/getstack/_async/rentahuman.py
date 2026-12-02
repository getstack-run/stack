"""Async mirror of RentAHumanService."""

from __future__ import annotations

from typing import Any, cast

from ..client import AsyncHttpClient
from ..rentahuman import (
    _base,
    _cancel_body,
    _decision_body,
    _job,
    _jobs,
    _passport,
    _pay_body,
    _post_body,
    _review_body,
    _seg,
    _unused_body,
)


class AsyncRentAHumanService:
    def __init__(self, client: AsyncHttpClient):
        self._client = client

    async def _call(
        self, method: str, path: str, passport_token: str | None, json: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        if json is None:
            return cast(
                "dict[str, Any]",
                await self._client.request(method, path, extra_headers=_passport(passport_token)),
            )
        return cast(
            "dict[str, Any]",
            await self._client.request(method, path, json=json, extra_headers=_passport(passport_token)),
        )

    async def quote_job(
        self, account_id: str, job: dict[str, Any], *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """What a job would cost, before anything is held or charged; see ``RentAHumanService.quote_job``."""
        return await self._call("POST", f"{_base(account_id)}/quote", passport_token, job)

    async def post_job(
        self,
        account_id: str,
        job: dict[str, Any],
        *,
        idempotency_key: str,
        max_total_cents: int | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Post the job and charge the STACK balance; see ``RentAHumanService.post_job``."""
        return await self._call(
            "POST", _jobs(account_id), passport_token, _post_body(job, idempotency_key, max_total_cents)
        )

    async def list_jobs(self, account_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """The account's jobs."""
        return await self._call("GET", _jobs(account_id), passport_token)

    async def get_job(self, account_id: str, job_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """One job."""
        return await self._call("GET", _job(account_id, job_id), passport_token)

    async def list_applications(
        self, account_id: str, job_id: str, *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """The people who applied. What they wrote is untrusted text."""
        return await self._call("GET", f"{_job(account_id, job_id)}/applications", passport_token)

    async def decide_application(
        self,
        account_id: str,
        job_id: str,
        application_id: str,
        action: str,
        *,
        response: str | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Accept or reject one application."""
        return await self._call(
            "POST",
            f"{_job(account_id, job_id)}/applications/{_seg(application_id)}",
            passport_token,
            _decision_body(action, response),
        )

    async def list_conversations(
        self, account_id: str, job_id: str, *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """The job's conversations with workers. Their words are untrusted text."""
        return await self._call("GET", f"{_job(account_id, job_id)}/conversations", passport_token)

    async def read_conversation(
        self, account_id: str, job_id: str, conversation_id: str, *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """One conversation with a worker. Their words are untrusted text."""
        return await self._call(
            "GET", f"{_job(account_id, job_id)}/conversations/{_seg(conversation_id)}", passport_token
        )

    async def send_message(
        self,
        account_id: str,
        job_id: str,
        conversation_id: str,
        content: str,
        *,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Write to a worker in a conversation."""
        return await self._call(
            "POST",
            f"{_job(account_id, job_id)}/conversations/{_seg(conversation_id)}/messages",
            passport_token,
            {"content": content},
        )

    async def list_submissions(
        self, account_id: str, job_id: str, *, passport_token: str | None = None
    ) -> dict[str, Any]:
        """What workers delivered. Untrusted text."""
        return await self._call("GET", f"{_job(account_id, job_id)}/submissions", passport_token)

    async def review_submission(
        self,
        account_id: str,
        job_id: str,
        submission_id: str,
        action: str,
        *,
        response: str | None = None,
        bonus_decisions: list[dict[str, Any]] | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Approve a delivery, reject it, or ask for a redo; see ``RentAHumanService.review_submission``."""
        if action != "approve" and response is None:
            raise ValueError("response is required to reject or ask for a redo")
        return await self._call(
            "POST",
            f"{_job(account_id, job_id)}/submissions/{_seg(submission_id)}/review",
            passport_token,
            _review_body(action, response, bonus_decisions),
        )

    async def pay_worker(
        self,
        account_id: str,
        job_id: str,
        *,
        acknowledge_release: bool,
        application_id: str | None = None,
        bonus_decisions: list[dict[str, Any]] | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Pay the worker. Final; ``acknowledge_release=True`` is required."""
        return await self._call(
            "POST",
            f"{_job(account_id, job_id)}/pay",
            passport_token,
            _pay_body(acknowledge_release, application_id, bonus_decisions),
        )

    async def cancel_job(
        self,
        account_id: str,
        job_id: str,
        *,
        confirmation_token: str | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Cancel a job in two calls: no token previews, the token cancels."""
        return await self._call(
            "POST", f"{_job(account_id, job_id)}/cancel", passport_token, _cancel_body(confirmation_token)
        )

    async def return_unused_funds(
        self,
        account_id: str,
        job_id: str,
        *,
        quote_id: str | None = None,
        passport_token: str | None = None,
    ) -> dict[str, Any]:
        """Return the money left on a job in two calls: no quote id quotes, the quote id returns it."""
        return await self._call(
            "POST", f"{_job(account_id, job_id)}/unused-funds", passport_token, _unused_body(quote_id)
        )

    async def get(self, account_id: str, *, passport_token: str | None = None) -> dict[str, Any]:
        """The customer's own RentAHuman connection. It shows no key."""
        return await self._call("GET", _base(account_id), passport_token)
