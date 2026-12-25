"""Tests for one fetch: its period, its pages, and how it ends."""

from __future__ import annotations

import asyncio
import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from m365_incident_response_tools.case.evidence_store import EvidenceStore, Fetch, RawResponse
from m365_incident_response_tools.case.store import CaseStore, Target
from m365_incident_response_tools.collector.fetching import (
    RateLimiter,
    SignInNeeded,
    Unreachable,
    fetch_period,
    run_fetch,
)
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import ALL_USERS, TARGET_USER
from m365_incident_response_tools.times import to_text
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, make_case
from tests.fake_graph import NO_LICENSE, FakeSession, many_sign_ins, refused, sign_in, user

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


class Clock:
    """A clock the test moves."""

    def __init__(self) -> None:
        self.now = NOW

    def __call__(self) -> datetime:
        return self.now


@pytest.fixture
def clock() -> Clock:
    return Clock()


@pytest.fixture
def case(tmp_path: Path) -> Iterator[CaseStore]:
    with make_case(tmp_path) as store:
        yield store


@pytest.fixture
def evidence(case: CaseStore, clock: Clock) -> EvidenceStore:
    return EvidenceStore(case, now=clock)


@pytest.fixture
def target(case: CaseStore) -> Target:
    return case.add_target("user", OBJECT_ID, "a@contoso.com", "A")[0]


def fetch(
    store: EvidenceStore,
    session: FakeSession,
    kind: EvidenceType,
    target: Target | None,
    clock: Clock,
) -> Fetch:
    done, _ = asyncio.run(run_fetch(store, session, kind, target, limiter=RateLimiter(), now=clock))
    return done


def count(store: EvidenceStore, table: str) -> int:
    row = store.case.connection.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608
    return int(row[0])


def success(started: datetime) -> Fetch:
    text = to_text(started)
    return Fetch(1, "interactive_sign_ins", 1, None, text, text, text, "succeeded", None)


def test_first_fetch_covers_30_days() -> None:
    assert fetch_period(INTERACTIVE_SIGN_INS, None, NOW) == NOW - timedelta(days=30)


def test_later_fetch_starts_24_hours_before_the_last_success() -> None:
    last = success(NOW - timedelta(hours=1))
    assert fetch_period(INTERACTIVE_SIGN_INS, last, NOW) == NOW - timedelta(hours=25)


def test_period_is_never_longer_than_30_days() -> None:
    last = success(NOW - timedelta(days=60))
    assert fetch_period(INTERACTIVE_SIGN_INS, last, NOW) == NOW - timedelta(days=30)


def test_users_have_no_period() -> None:
    assert fetch_period(ALL_USERS, None, NOW) is None


def test_all_pages_are_saved(evidence: EvidenceStore, target: Target, clock: Clock) -> None:
    session = FakeSession(sign_ins=many_sign_ins(2500, OBJECT_ID, NOW))
    session.sign_ins.append(sign_in("other", OTHER_OBJECT_ID, NOW))
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert (done.outcome, done.reason) == ("succeeded", None)
    assert (done.period_start, done.period_end) == ("2026-11-24T12:00:00Z", "2026-12-24T12:00:00Z")
    assert (count(evidence, "responses"), count(evidence, "sign_ins")) == (3, 2500)


def test_all_users_are_saved(evidence: EvidenceStore, clock: Clock) -> None:
    session = FakeSession([user(OBJECT_ID, "a@contoso.com"), user("2", "b@contoso.com")])
    assert fetch(evidence, session, ALL_USERS, None, clock).outcome == "succeeded"
    assert count(evidence, "users") == 2


def test_no_sign_ins_is_a_success(evidence: EvidenceStore, target: Target, clock: Clock) -> None:
    done = fetch(evidence, FakeSession(), INTERACTIVE_SIGN_INS, target, clock)
    assert done.outcome == "succeeded"
    assert (count(evidence, "responses"), count(evidence, "sign_ins")) == (1, 0)


def test_sign_in_published_late_is_found(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession(sign_ins=[sign_in("s1", OBJECT_ID, NOW)])
    fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    session.sign_ins.append(sign_in("late", OBJECT_ID, NOW - timedelta(hours=3)))
    clock.now += timedelta(minutes=5)
    fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    rows = evidence.case.connection.execute("SELECT record_id FROM sign_ins ORDER BY row_id")
    assert [row["record_id"] for row in rows] == ["s1", "late"]


def test_interrupted_download_starts_over(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession(sign_ins=many_sign_ins(2500, OBJECT_ID, NOW))
    session.fail_once("skiptoken", Unreachable("The network is down"))
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert (done.outcome, done.reason) == ("failed", "The network is down")
    assert count(evidence, "sign_ins") == 1000
    assert evidence.last_success(INTERACTIVE_SIGN_INS, target.id) is None

    clock.now += timedelta(minutes=5)
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert (done.outcome, done.period_start) == ("succeeded", "2026-11-24T12:05:00Z")
    assert count(evidence, "sign_ins") == 2500


def test_missing_license_is_unavailable(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession()
    session.fail_once("signIns", refused(403, NO_LICENSE, "Tenant is not premium"))
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert done.outcome == "unavailable"
    assert done.reason == (
        "The tenant has no Entra ID P1 or P2 license, which Microsoft requires to read sign-in "
        "logs: Tenant is not premium"
    )
    row = evidence.case.connection.execute("SELECT status, exact FROM responses").fetchone()
    assert tuple(row) == (403, 0)


def test_missing_role_names_the_command_to_run(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession()
    session.fail_once("signIns", refused(403, "Forbidden", "Not in a role"))
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert done.outcome == "unavailable"
    assert done.reason is not None
    assert "m365-incident-response-tools sign-in" in done.reason
    assert done.reason.endswith("Not in a role")


def test_expired_sign_in_pauses(evidence: EvidenceStore, target: Target, clock: Clock) -> None:
    session = FakeSession()
    session.fail_once("signIns", SignInNeeded("The sign-in expired"))
    with pytest.raises(SignInNeeded):
        fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    last = evidence.last_fetch(INTERACTIVE_SIGN_INS, target.id)
    assert last is not None
    assert (last.outcome, last.reason) == ("paused", "The sign-in expired")


def test_deleted_target_keeps_its_last_object(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession([user(OBJECT_ID, "a@contoso.com")])
    fetch(evidence, session, TARGET_USER, target, clock)
    session.users.clear()
    done = fetch(evidence, session, TARGET_USER, target, clock)
    assert (done.outcome, done.reason) == ("failed", "The user was not found in the tenant")
    assert count(evidence, "users") == 1


def test_other_error_status_is_a_failure(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    session = FakeSession()
    session.fail_once("signIns", refused(500, "InternalServerError", "Try later"))
    done = fetch(evidence, session, INTERACTIVE_SIGN_INS, target, clock)
    assert (done.outcome, done.reason) == ("failed", "Microsoft answered 500: Try later")


@pytest.mark.parametrize("body", [b"<html>", b"[]", b'{"value": 1}', b'{"value": [{"x": 1}]}'])
def test_answer_that_makes_no_sense_is_kept_and_fails(
    evidence: EvidenceStore, target: Target, clock: Clock, body: bytes
) -> None:
    class Odd(FakeSession):
        async def get(self, url: str) -> RawResponse:
            return RawResponse(url, to_text(NOW), 200, {}, body, None)

    done = fetch(evidence, Odd(), INTERACTIVE_SIGN_INS, target, clock)
    assert done.outcome == "failed"
    assert done.reason is not None
    assert done.reason.startswith("Microsoft's answer could not be read")
    row = evidence.case.connection.execute("SELECT id FROM responses").fetchone()
    assert evidence.body(row["id"]) == body
    assert count(evidence, "sign_ins") == 0


def test_limiter_allows_five_requests_in_ten_seconds() -> None:
    time = 0.0
    sleeps: list[float] = []

    async def sleep(seconds: float) -> None:
        nonlocal time
        sleeps.append(seconds)
        time += seconds

    async def take(count: int) -> None:
        nonlocal time
        limiter = RateLimiter(clock=lambda: time, sleep=sleep)
        for _ in range(count):
            await limiter.wait()
            time += 1.0

    asyncio.run(take(11))
    assert sleeps == [5.0, 5.0]


def test_only_sign_in_logs_wait_for_the_limiter(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    class Counting(RateLimiter):
        waits = 0

        async def wait(self) -> None:
            self.waits += 1

    session = FakeSession([user(OBJECT_ID, "a@contoso.com")])
    session.sign_ins = many_sign_ins(1500, OBJECT_ID, NOW)
    limiter = Counting()

    async def run() -> None:
        for kind, wanted in ((ALL_USERS, None), (INTERACTIVE_SIGN_INS, target)):
            await run_fetch(evidence, session, kind, wanted, limiter=limiter, now=clock)

    asyncio.run(run())
    assert limiter.waits == 2


def test_saved_request_is_the_one_that_was_sent(
    evidence: EvidenceStore, target: Target, clock: Clock
) -> None:
    fetch(evidence, FakeSession(), INTERACTIVE_SIGN_INS, target, clock)
    row = evidence.case.connection.execute("SELECT url, headers FROM responses").fetchone()
    assert row["url"].startswith("https://graph.microsoft.com/beta/auditLogs/signIns?$filter=")
    assert json.loads(row["headers"]) == {"content-type": "application/json"}
