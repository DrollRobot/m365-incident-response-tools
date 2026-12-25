"""Tests for signing in, and for requests that must never open a window."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Awaitable, Callable
from typing import Any

import httpx2
import pytest
import requests
from azure_auth import Tenant
from azure_auth.clouds import COMMERCIAL, US_GOV

from m365_incident_response_tools.case.store import SignInOptions
from m365_incident_response_tools.collector.fetching import Refused, SignInNeeded, Unreachable
from m365_incident_response_tools.collector.session import (
    CONDITIONAL_ACCESS_SCOPE,
    GraphSession,
    WindowGate,
    WindowNotAllowed,
)
from m365_incident_response_tools.errors import CaseError
from tests.case_support import TENANT_ID
from tests.fake_entra import (
    ADMIN,
    PARTNER,
    PARTNER_TENANT_ID,
    FakeEntra,
    entra,
)

__all__ = ["entra"]

pytestmark = pytest.mark.integration

DIRECT = SignInOptions(username=ADMIN, partner=None, cache="memory")
PARTNER_ONLY = SignInOptions(username=None, partner=PARTNER, cache="memory")
BOTH = SignInOptions(username=ADMIN, partner=PARTNER, cache="memory")
TOO_OLD = 50078
NO_RELATIONSHIP = 50020
PASSWORD_CHANGED = 50173


class Graph:
    """Answers every request with one response, and records the requests."""

    def __init__(self) -> None:
        self.status = 200
        self.body = b'{"value": []}'
        self.headers = {"Request-Id": "r1"}
        self.error: Exception | None = None
        self.requests: list[httpx2.Request] = []

    def __call__(self, request: httpx2.Request) -> httpx2.Response:
        self.requests.append(request)
        if self.error is not None:
            raise self.error
        return httpx2.Response(self.status, content=self.body, headers=self.headers)


@pytest.fixture
def graph() -> Graph:
    return Graph()


def run(
    options: SignInOptions,
    graph: Graph,
    use: Callable[[GraphSession], Awaitable[Any]],
    tenant: Tenant | None = None,
) -> Any:
    """Run *use* with a session, and close the session."""

    async def main() -> Any:
        session = GraphSession(
            tenant or Tenant(TENANT_ID, COMMERCIAL),
            options,
            transport=httpx2.MockTransport(graph),
        )
        try:
            return await use(session)
        finally:
            await session.aclose()

    return asyncio.run(main())


async def sign_in(session: GraphSession) -> Any:
    return await session.sign_in()


def test_gate_is_shut_by_default() -> None:
    with pytest.raises(WindowNotAllowed):
        WindowGate()()


def test_open_gate_lets_a_window_open() -> None:
    gate = WindowGate()
    gate.allowed = True
    gate()


def test_direct_sign_in_opens_one_window(entra: FakeEntra, graph: Graph) -> None:
    signed_in = run(DIRECT, graph, sign_in)
    assert (signed_in.account, signed_in.partner_error) == (ADMIN, None)
    assert CONDITIONAL_ACCESS_SCOPE in signed_in.granted
    assert entra.windows == [(ADMIN, TENANT_ID, None)]


def test_get_returns_the_unmodified_body(entra: FakeEntra, graph: Graph) -> None:
    graph.body = b'{"value": [ {"id":"1",  "x":1.0} ]}\r\n'

    async def use(session: GraphSession) -> Any:
        await session.sign_in()
        return await session.get("/users?$top=999")

    response = run(DIRECT, graph, use)
    assert response.body == graph.body
    assert (response.status, response.account, response.exact) == (200, ADMIN, True)
    assert response.url == "https://graph.microsoft.com/beta/users?$top=999"
    assert response.headers["request-id"] == "r1"


def test_next_page_link_is_requested_as_it_is(entra: FakeEntra, graph: Graph) -> None:
    link = "https://graph.microsoft.com/beta/users?$top=999&$skiptoken=ab%2Bc"

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        await session.get(link)

    run(DIRECT, graph, use)
    assert str(graph.requests[-1].url) == link


def test_link_to_another_host_gets_no_token(entra: FakeEntra, graph: Graph) -> None:
    async def use(session: GraphSession) -> None:
        await session.sign_in()
        await session.get("https://graph.example/beta/users")

    with pytest.raises(Unreachable, match="Refusing"):
        run(DIRECT, graph, use)
    assert graph.requests == []


@pytest.mark.parametrize("options", [DIRECT, PARTNER_ONLY, BOTH])
def test_expired_sign_in_during_get_opens_no_window(
    entra: FakeEntra, graph: Graph, options: SignInOptions
) -> None:
    entra.expires_in = 0

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        entra.windows.clear()
        for username in (ADMIN, PARTNER):
            for tenant_id in (TENANT_ID, PARTNER_TENANT_ID):
                entra.refusals[username, tenant_id] = PASSWORD_CHANGED
        await session.get("/users")

    with pytest.raises(SignInNeeded):
        run(options, graph, use)
    assert entra.windows == []
    assert graph.requests == []


def test_customer_account_opens_no_window_during_get(entra: FakeEntra, graph: Graph) -> None:
    entra.expires_in = 0
    entra.refusals[PARTNER, TENANT_ID] = NO_RELATIONSHIP

    async def use(session: GraphSession) -> None:
        assert (await session.sign_in()).account == ADMIN
        entra.windows.clear()
        entra.refusals[ADMIN, TENANT_ID] = PASSWORD_CHANGED
        await session.get("/users")

    with pytest.raises(SignInNeeded):
        run(BOTH, graph, use)
    assert entra.windows == []


def test_get_before_sign_in_needs_one(entra: FakeEntra, graph: Graph) -> None:
    with pytest.raises(SignInNeeded):
        run(DIRECT, graph, lambda session: session.get("/users"))


def test_failed_sign_in_is_reported_and_leaves_no_window_open(
    entra: FakeEntra, graph: Graph
) -> None:
    entra.on_window = lambda: {"error": "access_denied", "error_description": "cancelled"}

    async def use(session: GraphSession) -> None:
        with pytest.raises(SignInNeeded, match="cancelled"):
            await session.sign_in()
        entra.windows.clear()
        with pytest.raises(SignInNeeded):
            await session.get("/users")

    run(DIRECT, graph, use)
    assert entra.windows == []


def test_failed_second_sign_in_keeps_the_first(entra: FakeEntra, graph: Graph) -> None:
    async def use(session: GraphSession) -> Any:
        await session.sign_in()
        entra.on_window = lambda: {"error": "access_denied", "error_description": "cancelled"}
        with pytest.raises(SignInNeeded):
            await session.sign_in()
        return await session.get("/users")

    assert run(DIRECT, graph, use).status == 200


def test_missing_optional_scope_is_reported_not_raised(entra: FakeEntra, graph: Graph) -> None:
    entra.granted[TENANT_ID] = "User.Read.All AuditLog.Read.All"
    signed_in = run(DIRECT, graph, sign_in)
    assert signed_in.granted == {"User.Read.All", "AuditLog.Read.All"}


def test_partner_signs_in_at_home_only(entra: FakeEntra, graph: Graph) -> None:
    signed_in = run(PARTNER_ONLY, graph, sign_in)
    assert (signed_in.account, signed_in.partner_error) == (PARTNER, None)
    assert entra.windows == [(PARTNER, PARTNER_TENANT_ID, None)]


def test_partner_enters_the_password_when_the_customer_finds_the_sign_in_too_old(
    entra: FakeEntra, graph: Graph
) -> None:
    entra.refusals[PARTNER, TENANT_ID] = TOO_OLD

    def window() -> None:
        if len(entra.windows) == 2:
            entra.refusals.clear()

    entra.on_window = window
    assert run(PARTNER_ONLY, graph, sign_in).account == PARTNER
    assert [prompt for _, _, prompt in entra.windows] == [None, "login"]


def test_partner_without_the_required_scopes_names_them(entra: FakeEntra, graph: Graph) -> None:
    entra.granted[TENANT_ID] = "User.Read.All"
    with pytest.raises(SignInNeeded, match=r"AuditLog\.Read\.All"):
        run(PARTNER_ONLY, graph, sign_in)


def test_refused_partner_reports_the_customer_account_and_the_reason(
    entra: FakeEntra, graph: Graph
) -> None:
    entra.refusals[PARTNER, TENANT_ID] = NO_RELATIONSHIP
    signed_in = run(BOTH, graph, sign_in)
    assert signed_in.account == ADMIN
    assert "AADSTS50020" in signed_in.partner_error


def test_partner_in_another_cloud_is_an_error(entra: FakeEntra, graph: Graph) -> None:
    with pytest.raises(CaseError, match="--username"):
        run(PARTNER_ONLY, graph, sign_in, Tenant(TENANT_ID, US_GOV))


def test_consent_is_asked_for_all_scopes(entra: FakeEntra, graph: Graph) -> None:
    entra.granted[TENANT_ID] = "User.Read.All AuditLog.Read.All"

    def consent() -> None:
        entra.granted[TENANT_ID] += f" {CONDITIONAL_ACCESS_SCOPE}"

    entra.on_window = consent
    signed_in = run(DIRECT, graph, lambda session: session.sign_in(consent=True))
    assert CONDITIONAL_ACCESS_SCOPE in signed_in.granted
    assert entra.windows == [(ADMIN, TENANT_ID, "consent")]


def test_consent_for_a_partner_uses_the_customer_account(entra: FakeEntra, graph: Graph) -> None:
    signed_in = run(BOTH, graph, lambda session: session.sign_in(consent=True))
    assert signed_in.account == PARTNER
    assert entra.windows[0] == (ADMIN, TENANT_ID, "consent")


def test_consent_needs_an_account_of_the_customer(entra: FakeEntra, graph: Graph) -> None:
    with pytest.raises(CaseError, match="--username"):
        run(PARTNER_ONLY, graph, lambda session: session.sign_in(consent=True))
    assert entra.windows == []


def test_error_status_becomes_refused(entra: FakeEntra, graph: Graph) -> None:
    graph.status = 403
    graph.body = b'{"error": {"code": "Forbidden", "message": "Not in a role"}}'

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        await session.get("/users")

    with pytest.raises(Refused) as caught:
        run(DIRECT, graph, use)
    error = caught.value
    assert (error.status, error.code, error.message) == (403, "Forbidden", "Not in a role")
    assert error.response is not None
    assert (error.response.exact, error.response.account) == (False, ADMIN)
    assert error.response.url == "https://graph.microsoft.com/beta/users"
    assert error.response.headers["request-id"] == "r1"
    assert json.loads(error.response.body) == json.loads(graph.body)


@pytest.mark.parametrize("retry_after", ["17", None])
def test_every_throttled_answer_is_recorded_with_its_headers(
    entra: FakeEntra,
    graph: Graph,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    retry_after: str | None,
) -> None:
    monkeypatch.setattr("azure_auth.clients.base.retry_delay", lambda *_: 0.0)
    graph.status = 429
    graph.headers = {"X-Ms-Throttle-Scope": "Tenant"}
    if retry_after is not None:
        graph.headers["Retry-After"] = retry_after

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        await session.get("/auditLogs/signIns?$top=1")

    with pytest.raises(Refused) as caught:
        run(DIRECT, graph, use)
    response = caught.value.response
    assert response is not None
    assert response.headers.get("retry-after") == retry_after
    assert response.headers["x-ms-throttle-scope"] == "Tenant"

    logged = [message for message in caplog.messages if "answered 429" in message]
    assert len(logged) == len(graph.requests) == 4
    expected = "Retry-After: 17" if retry_after else "no Retry-After header"
    assert all(expected in message for message in logged)
    assert all("x-ms-throttle-scope" in message for message in logged)
    assert all("/beta/auditLogs/signIns" in message for message in logged)


def test_lost_connection_becomes_unreachable(entra: FakeEntra, graph: Graph) -> None:
    graph.error = httpx2.ConnectError("no route")

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        await session.get("/users")

    with pytest.raises(Unreachable, match="no route"):
        run(DIRECT, graph, use)


@pytest.mark.parametrize(
    "error", [requests.HTTPError("503 Service Unavailable"), requests.ConnectionError("no route")]
)
def test_entra_outage_during_get_does_not_ask_for_a_sign_in(
    entra: FakeEntra, graph: Graph, monkeypatch: pytest.MonkeyPatch, error: Exception
) -> None:
    entra.expires_in = 0

    def fail(*_: Any) -> Any:
        raise error

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        monkeypatch.setattr(entra, "answer", fail)
        await session.get("/users")

    with pytest.raises(Unreachable, match=str(error)):
        run(DIRECT, graph, use)


def test_unreadable_disk_cache_during_get_does_not_stop_the_collector(
    entra: FakeEntra, graph: Graph, monkeypatch: pytest.MonkeyPatch
) -> None:
    entra.expires_in = 0

    def fail(*_: Any) -> Any:
        raise PermissionError(13, "The cache file is in use")

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        monkeypatch.setattr(entra, "answer", fail)
        await session.get("/users")

    with pytest.raises(Unreachable, match="in use"):
        run(DIRECT, graph, use)


def test_locked_disk_cache_does_not_fail_the_flush(
    entra: FakeEntra, graph: Graph, caplog: pytest.LogCaptureFixture
) -> None:
    async def fail() -> None:
        raise RuntimeError("LockError")  # what msal-extensions raises is a RuntimeError

    async def use(session: GraphSession) -> None:
        await session.sign_in()
        assert session._client is not None
        with pytest.MonkeyPatch.context() as patch:
            patch.setattr(type(session._client.auth.aio), "flush_cache", lambda _: fail())
            await session.flush()

    run(DIRECT, graph, use)
    assert "LockError" in caplog.text


def test_nothing_but_get_is_sent(entra: FakeEntra, graph: Graph) -> None:
    async def use(session: GraphSession) -> None:
        await session.sign_in(consent=True)
        await session.get("/users")
        await session.flush()

    run(DIRECT, graph, use)
    assert {request.method for request in graph.requests} == {"GET"}
