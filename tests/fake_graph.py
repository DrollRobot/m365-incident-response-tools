"""A stand-in for the signed-in session, with a small tenant behind it."""

from __future__ import annotations

import asyncio
import json
import re
from datetime import datetime, timedelta
from typing import Any
from urllib.parse import unquote

from m365_incident_response_tools.case.evidence_store import RawResponse
from m365_incident_response_tools.collector.fetching import Refused
from m365_incident_response_tools.collector.session import CONDITIONAL_ACCESS_SCOPE, SignedIn
from m365_incident_response_tools.times import from_text, to_text, utc_now

BASE = "https://graph.microsoft.com/beta"
ACCOUNT = "admin@contoso.com"
NO_LICENSE = "Authentication_RequestFromNonPremiumTenantOrB2CTenant"


def user(object_id: str, username: str, **properties: Any) -> dict[str, Any]:
    """Return a user object."""
    name = username.partition("@")[0]
    return {"id": object_id, "userPrincipalName": username, "displayName": name, **properties}


def sign_in(record_id: str, user_id: str, time: datetime, **properties: Any) -> dict[str, Any]:
    """Return a successful interactive sign-in."""
    return {
        "id": record_id,
        "createdDateTime": to_text(time),
        "userId": user_id,
        "userPrincipalName": "a@contoso.com",
        "ipAddress": "203.0.113.10",
        "status": {"errorCode": 0, "failureReason": "Other."},
        **properties,
    }


def many_sign_ins(count: int, user_id: str, newest: datetime) -> list[dict[str, Any]]:
    """Return sign-ins one minute apart, the newest first."""
    return [
        sign_in(f"s{number}", user_id, newest - timedelta(minutes=number))
        for number in range(count)
    ]


def refused(status: int, code: str, message: str, headers: dict[str, str] | None = None) -> Refused:
    """Return the error for a response with an error status."""
    body = json.dumps({"error": {"code": code, "message": message}}).encode()
    response = RawResponse(
        BASE, to_text(utc_now()), status, headers or {}, body, ACCOUNT, exact=False
    )
    return Refused(status, code, message, response)


def _selected(record: dict[str, Any], query: str) -> dict[str, Any]:
    """Return the properties of a user that Graph sends for a query.

    Without ``$select``, Graph leaves out the time of the last password change.
    """
    if match := re.search(r"\$select=([^&]+)", query):
        return {name: record.get(name) for name in match[1].split(",")}
    return {name: value for name, value in record.items() if name != "lastPasswordChangeDateTime"}


class FakeSession:
    """Answers the requests the collector makes, from lists the test can change."""

    def __init__(
        self,
        users: list[dict[str, Any]] | None = None,
        sign_ins: list[dict[str, Any]] | None = None,
        *,
        page_size: int = 1000,
    ) -> None:
        """Hold the tenant's users and sign-ins."""
        self.users = users or []
        self.sign_ins = sign_ins or []
        self.page_size = page_size
        self.urls: list[str] = []
        self.failures: list[tuple[str, Exception]] = []
        self.sign_in_error: Exception | None = None
        self.signed_in = SignedIn(ACCOUNT, None, frozenset({CONDITIONAL_ACCESS_SCOPE}))
        self.sign_ins_made: list[bool] = []
        self.hold: asyncio.Event | None = None
        self.closed = False
        self._lists: dict[str, list[dict[str, Any]]] = {}

    def fail_once(self, part_of_url: str, error: Exception) -> None:
        """Raise *error* for the next request whose decoded URL holds *part_of_url*."""
        self.failures.append((part_of_url, error))

    async def sign_in(self, *, consent: bool = False) -> SignedIn:
        """Sign in, or raise ``sign_in_error``."""
        self.sign_ins_made.append(consent)
        if self.sign_in_error is not None:
            raise self.sign_in_error
        return self.signed_in

    async def flush(self) -> None:
        """Do nothing: there is no cache."""

    async def aclose(self) -> None:
        """Record that the session was closed."""
        self.closed = True

    async def get(self, url: str) -> RawResponse:
        """Answer one request, once ``hold`` is set if there is one."""
        decoded = unquote(url)
        self.urls.append(decoded)
        if self.hold is not None:
            await self.hold.wait()
        for failure in self.failures:
            if failure[0] in decoded:
                self.failures.remove(failure)
                raise failure[1]
        return RawResponse(
            url=url if url.startswith("https:") else BASE + url,
            received_at=to_text(utc_now()),
            status=200,
            headers={"content-type": "application/json"},
            body=json.dumps(self._answer(decoded)).encode(),
            account=ACCOUNT,
        )

    def _answer(self, url: str) -> dict[str, Any]:
        """Return the JSON object for a decoded URL."""
        if match := re.search(r"\$skiptoken=(\d+)-(\d+)$", url):
            return self._page(match[1], int(match[2]))
        path, _, query = url.partition("?")
        if path.startswith("/users/"):
            return _selected(self._user(path.removeprefix("/users/")), query)
        if path == "/users":
            found = [_selected(record, query) for record in self.users]
        else:
            found = self._matching_sign_ins(url)
        name = str(len(self._lists))
        self._lists[name] = found
        return self._page(name, 0)

    def _page(self, name: str, start: int) -> dict[str, Any]:
        """Return one page of a list, with a link to the next one if there is more."""
        found = self._lists[name]
        end = start + self.page_size
        page: dict[str, Any] = {"value": found[start:end]}
        if end < len(found):
            page["@odata.nextLink"] = f"{BASE}/next?$skiptoken={name}-{end}"
        return page

    def _user(self, wanted: str) -> dict[str, Any]:
        """Return one user by username or object ID."""
        for record in self.users:
            if wanted.lower() in (record["id"].lower(), record["userPrincipalName"].lower()):
                return record
        raise refused(404, "Request_ResourceNotFound", f"Resource '{wanted}' does not exist.")

    def _matching_sign_ins(self, url: str) -> list[dict[str, Any]]:
        """Return the sign-ins a filter asks for, newest first, as Graph does."""
        match = re.fullmatch(
            r"/auditLogs/signIns\?\$filter=userId eq '([^']+)' and createdDateTime ge (\S+) "
            r"and signInEventTypes/any\(t: t eq 'interactiveUser'\)",
            url,
        )
        assert match is not None, url
        since = from_text(match[2])
        found = [
            record
            for record in self.sign_ins
            if record["userId"] == match[1] and from_text(record["createdDateTime"]) >= since
        ]
        return sorted(found, key=lambda record: str(record["createdDateTime"]), reverse=True)
