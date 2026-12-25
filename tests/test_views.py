"""Tests for the status of a case and the lists of evidence, from prepared databases."""

from __future__ import annotations

import json
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from m365_incident_response_tools import views
from m365_incident_response_tools.case.evidence_store import EvidenceStore, RawResponse
from m365_incident_response_tools.case.store import Target
from m365_incident_response_tools.collector.process import collector_lock
from m365_incident_response_tools.config import Settings
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import (
    ALL_USERS,
    PASSWORD_CHANGES,
    TARGET_PASSWORD_CHANGE,
    TARGET_USER,
)
from m365_incident_response_tools.times import to_text
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, make_case
from tests.fake_graph import sign_in, user

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)


class Prepared:
    """A case database that a test fills as a collector would."""

    def __init__(self, root: Path) -> None:
        self.settings = Settings(cases_dir=str(root))
        self.case = make_case(root, "case")
        self.now = NOW
        self.evidence = EvidenceStore(self.case, now=lambda: self.now)

    def target(self, object_id: str = OBJECT_ID, username: str = "a@contoso.com") -> Target:
        return self.case.add_target("user", object_id, username, "A")[0]

    def fetch(
        self,
        kind: EvidenceType,
        target: Target | None,
        outcome: str | None,
        *records: dict[str, Any],
        reason: str | None = None,
    ) -> None:
        """Record a fetch that brought *records*. Without an outcome, it still runs."""
        start = None if kind.lookback is None else self.now - kind.lookback
        number = self.evidence.start_fetch(
            kind, None if target is None else target.id, start, start and self.now
        )
        if records:
            body = json.dumps(records).encode()
            response = RawResponse("https://x", to_text(self.now), 200, {}, body, None)
            self.evidence.save_page(number, kind, response, list(records))
        if outcome is not None:
            self.evidence.finish_fetch(number, outcome, reason)

    def status(self, kind: EvidenceType) -> views.EvidenceStatus:
        """Return the only status of a kind of evidence."""
        (found,) = [
            status
            for status in views.case_status(self.settings, None).evidence
            if status.evidence == kind.key
        ]
        return found

    def sign_ins(self, **filters: Any) -> list[str]:
        """Return the IDs of the listed sign-ins."""
        listing = views.show_sign_ins(self.settings, None, **filters)
        return [record["id"] for record in listing.records]


@pytest.fixture
def prepared(tmp_path: Path) -> Iterator[Prepared]:
    made = Prepared(tmp_path)
    yield made
    made.case.close()


def test_status_of_a_new_case(prepared: Prepared) -> None:
    status = views.case_status(prepared.settings, None)
    assert (status.case, status.tenant_domain, status.open, status.collector_running) == (
        "case",
        "contoso.com",
        True,
        False,
    )
    assert status.evidence == [
        views.EvidenceStatus("users", "users", None, "queued", 0, None, None),
        views.EvidenceStatus(
            "password_changes", "password change dates", None, "queued", 0, None, None
        ),
    ]


def test_status_reports_the_sign_in(prepared: Prepared) -> None:
    prepared.case.set_collector_state(
        account="admin@contoso.com", partner_error="refused", missing_details="policies"
    )
    with collector_lock(prepared.case.folder):
        status = views.case_status(prepared.settings, "case")
    assert (status.account, status.partner_error, status.missing_details) == (
        "admin@contoso.com",
        "refused",
        "policies",
    )
    assert status.collector_running is True


def test_first_download_is_downloading(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(INTERACTIVE_SIGN_INS, target, None, sign_in("s1", OBJECT_ID, NOW))
    with collector_lock(prepared.case.folder):
        status = prepared.status(INTERACTIVE_SIGN_INS)
    assert (status.target, status.state, status.records) == ("a@contoso.com", "downloading", 1)
    assert status.current_as_of is None


def test_download_of_a_dead_collector_is_not_downloading(prepared: Prepared) -> None:
    prepared.fetch(ALL_USERS, None, None)
    status = prepared.status(ALL_USERS)
    assert (status.state, status.reason) == ("queued", "The collector stopped")


def test_success_is_up_to_date_since_its_start(prepared: Prepared) -> None:
    prepared.fetch(ALL_USERS, None, "succeeded", user("1", "a@x"), user("2", "b@x"))
    status = prepared.status(ALL_USERS)
    assert (status.state, status.records, status.current_as_of) == (
        "up to date",
        2,
        "2026-12-24T12:00:00Z",
    )


@pytest.mark.parametrize("outcome", ["failed", "unavailable", "paused"])
@pytest.mark.parametrize("after_success", [False, True])
def test_problem_is_shown_with_its_reason(
    prepared: Prepared, outcome: str, after_success: bool
) -> None:
    target = prepared.target()
    if after_success:
        prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    prepared.now += timedelta(minutes=5)
    prepared.fetch(INTERACTIVE_SIGN_INS, target, outcome, reason="because")
    status = prepared.status(INTERACTIVE_SIGN_INS)
    assert (status.state, status.reason) == (outcome, "because")
    assert status.current_as_of == ("2026-12-24T12:00:00Z" if after_success else None)


def test_retry_does_not_hide_the_last_problem(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "failed", reason="No network")
    prepared.fetch(INTERACTIVE_SIGN_INS, target, None)
    with collector_lock(prepared.case.folder):
        status = prepared.status(INTERACTIVE_SIGN_INS)
    assert (status.state, status.reason) == ("failed", "No network")


def test_interrupted_refresh_stays_up_to_date(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "interrupted", reason="The case was closed")
    assert prepared.status(INTERACTIVE_SIGN_INS).state == "up to date"


def test_pause_covers_everything_that_is_still_fetched(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(ALL_USERS, None, "succeeded")
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    prepared.case.set_collector_state(paused_reason="The sign-in expired")
    assert prepared.status(ALL_USERS).state == "up to date"
    for kind in (TARGET_USER, INTERACTIVE_SIGN_INS):
        status = prepared.status(kind)
        assert (status.state, status.reason) == ("paused", "The sign-in expired")


def test_records_are_counted_per_target(prepared: Prepared) -> None:
    first, second = prepared.target(), prepared.target(OTHER_OBJECT_ID, "b@contoso.com")
    records = [sign_in(name, OBJECT_ID, NOW) for name in ("s1", "s2")]
    prepared.fetch(INTERACTIVE_SIGN_INS, first, "succeeded", *records)
    prepared.fetch(
        INTERACTIVE_SIGN_INS, first, "succeeded", sign_in("s1", OBJECT_ID, NOW, riskState="atRisk")
    )
    prepared.fetch(INTERACTIVE_SIGN_INS, second, "succeeded", sign_in("s3", OTHER_OBJECT_ID, NOW))
    status = views.case_status(prepared.settings, None)
    counts = {e.target: e.records for e in status.evidence if e.evidence == "interactive_sign_ins"}
    assert counts == {"a@contoso.com": 2, "b@contoso.com": 1}


def test_cases_are_listed_with_damaged_ones(prepared: Prepared, tmp_path: Path) -> None:
    with make_case(tmp_path, "closed") as closed:
        closed.set_closed("2026-12-24T13:00:00Z")
    (tmp_path / "damaged").mkdir()
    (tmp_path / "damaged" / "case.db").write_text("not a database, but long enough", "utf-8")
    found = {case.name: case for case in views.list_cases(prepared.settings)}
    assert found["case"] == views.CaseSummary(
        "case", "contoso.com", True, False, "2026-12-24T08:00:00Z", None
    )
    assert found["closed"].open is False
    assert found["damaged"].error is not None
    assert "cannot be read" in found["damaged"].error


def test_users_are_listed_by_username(prepared: Prepared) -> None:
    prepared.fetch(ALL_USERS, None, "succeeded", user("2", "b@x"), user("1", "A@x", mail="m@x"))
    prepared.fetch(PASSWORD_CHANGES, None, "succeeded")
    listing = views.show_users(prepared.settings, None)
    assert [record["username"] for record in listing.records] == ["A@x", "b@x"]
    first = listing.records[0]
    assert (first["id"], first["mail"], first["versions"]) == ("1", "m@x", 1)
    assert first["raw"] == user("1", "A@x", mail="m@x")
    assert listing.complete is True


def test_users_are_listed_with_their_password_change(prepared: Prepared) -> None:
    changed = "2026-12-01T00:00:00Z"
    prepared.fetch(ALL_USERS, None, "succeeded", user("1", "a@x"), user("2", "b@x"))
    prepared.fetch(
        PASSWORD_CHANGES, None, "succeeded", user("1", "a@x", lastPasswordChangeDateTime=changed)
    )
    listing = views.show_users(prepared.settings, None)
    assert [record["last_password_change"] for record in listing.records] == [changed, None]
    assert listing.records[0]["raw"] == user("1", "a@x")


@pytest.mark.parametrize("kind", [PASSWORD_CHANGES, TARGET_PASSWORD_CHANGE])
def test_missing_password_changes_make_the_user_list_incomplete(
    prepared: Prepared, kind: EvidenceType
) -> None:
    target = prepared.target()
    for wanted in (ALL_USERS, PASSWORD_CHANGES, TARGET_USER, TARGET_PASSWORD_CHANGE):
        outcome, reason = ("failed", "No network") if wanted is kind else ("succeeded", None)
        prepared.fetch(wanted, target if wanted.target_type else None, outcome, reason=reason)
    listing = views.show_users(prepared.settings, None)
    assert listing.complete is False
    (missing,) = listing.missing
    assert missing.startswith(kind.title)
    assert missing.endswith("No network")


def test_newest_version_is_listed_with_the_number_of_versions(prepared: Prepared) -> None:
    target = prepared.target()
    for risk in ("none", "atRisk"):
        record = sign_in("s1", OBJECT_ID, NOW, riskLevelDuringSignIn=risk)
        prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded", record)
    (record,) = views.show_sign_ins(prepared.settings, None).records
    assert (record["risk_level"], record["versions"]) == ("atRisk", 2)
    assert record["raw"]["riskLevelDuringSignIn"] == "atRisk"


@pytest.fixture
def filled(prepared: Prepared) -> Prepared:
    """Four sign-ins of two targets, one hour apart."""
    failed = {"errorCode": 50126, "failureReason": "Invalid username or password."}
    first, second = prepared.target(), prepared.target(OTHER_OBJECT_ID, "b@contoso.com")
    prepared.fetch(
        INTERACTIVE_SIGN_INS,
        first,
        "succeeded",
        sign_in("s1", OBJECT_ID, NOW - timedelta(hours=3)),
        sign_in("s2", OBJECT_ID, NOW - timedelta(hours=1), status=failed),
    )
    prepared.fetch(
        INTERACTIVE_SIGN_INS,
        second,
        "succeeded",
        sign_in("s3", OTHER_OBJECT_ID, NOW - timedelta(hours=2), ipAddress="2001:DB8::1"),
        sign_in("s4", OTHER_OBJECT_ID, NOW, status=failed)
        | {"createdDateTime": "2026-12-24T12:00:00.5Z"},
    )
    return prepared


@pytest.mark.parametrize(
    ("filters", "expected"),
    [
        ({}, ["s4", "s2", "s3", "s1"]),
        ({"user": "A@contoso.com"}, ["s2", "s1"]),
        ({"user": f" {OBJECT_ID.upper()} "}, ["s2", "s1"]),
        ({"ip": "2001:db8::1"}, ["s3"]),
        ({"failed": True}, ["s4", "s2"]),
        ({"user": "a@contoso.com", "failed": True}, ["s2"]),
        ({"since": NOW - timedelta(hours=1)}, ["s4", "s2"]),
        ({"since": NOW}, ["s4"]),
        ({"until": NOW}, ["s4", "s2", "s3", "s1"]),
        ({"until": NOW - timedelta(seconds=1)}, ["s2", "s3", "s1"]),
        ({"since": NOW - timedelta(hours=2), "until": NOW - timedelta(hours=1)}, ["s2", "s3"]),
    ],
)
def test_filters(filled: Prepared, filters: dict[str, Any], expected: list[str]) -> None:
    assert filled.sign_ins(**filters) == expected


def test_listing_says_which_evidence_is_behind_it(filled: Prepared) -> None:
    with collector_lock(filled.case.folder):
        listing = views.show_sign_ins(filled.settings, None, user="a@contoso.com")
    assert [status.target for status in listing.evidence] == ["a@contoso.com"]
    assert (listing.complete, listing.missing) == (True, [])


def test_stopped_collector_makes_the_list_incomplete(filled: Prepared) -> None:
    listing = views.show_sign_ins(filled.settings, None)
    assert listing.complete is False
    (text,) = listing.missing
    assert "collector is not running" in text
    assert "2026-12-24 12:00" in text
    assert "m365-incident-response-tools open --case case" in text


FIRST = NOW - timedelta(days=30)


@pytest.mark.parametrize(
    ("filters", "missing"),
    [
        ({}, None),
        ({"since": FIRST, "until": NOW}, None),
        ({"since": FIRST - timedelta(days=1)}, "before 2026-11-24 12:00"),
        ({"until": FIRST - timedelta(days=1)}, "before 2026-11-24 12:00"),
        ({"since": NOW + timedelta(hours=1)}, "after 2026-12-24 12:00"),
        ({"until": NOW + timedelta(hours=1)}, "after 2026-12-24 12:00"),
    ],
)
def test_period_that_was_not_collected_is_reported(
    prepared: Prepared, filters: dict[str, Any], missing: str | None
) -> None:
    prepared.fetch(INTERACTIVE_SIGN_INS, prepared.target(), "succeeded")
    prepared.case.set_closed("2026-12-24T12:30:00Z")
    listing = views.show_sign_ins(prepared.settings, "case", **filters)
    assert listing.complete is (missing is None)
    assert len(listing.missing) == (missing is not None)
    if missing is not None:
        assert missing in listing.missing[0]


def test_end_in_the_future_is_no_gap_while_the_collector_runs(prepared: Prepared) -> None:
    prepared.fetch(INTERACTIVE_SIGN_INS, prepared.target(), "succeeded")
    with collector_lock(prepared.case.folder):
        listing = views.show_sign_ins(prepared.settings, None, until=NOW + timedelta(hours=9))
    assert listing.complete is True


def test_gap_between_fetches_is_reported(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    prepared.now += timedelta(days=60)
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
    gap = views.Gap("2026-12-24T12:00:00Z", "2027-01-23T12:00:00Z")
    assert prepared.status(INTERACTIVE_SIGN_INS).gaps == [gap]
    expected: list[tuple[dict[str, Any], bool]] = [
        ({}, False),
        ({"since": NOW + timedelta(days=5), "until": NOW + timedelta(days=6)}, False),
        ({"until": NOW - timedelta(days=1)}, True),
        ({"since": NOW + timedelta(days=31)}, True),
    ]
    with collector_lock(prepared.case.folder):
        for filters, complete in expected:
            listing = views.show_sign_ins(prepared.settings, None, **filters)
            assert listing.complete is complete, filters


def test_overlapping_fetches_leave_no_gap(prepared: Prepared) -> None:
    target = prepared.target()
    for _ in range(3):
        prepared.fetch(INTERACTIVE_SIGN_INS, target, "succeeded")
        prepared.now += timedelta(minutes=5)
    assert prepared.status(INTERACTIVE_SIGN_INS).gaps == []


def test_missing_license_is_not_an_empty_list(prepared: Prepared) -> None:
    target = prepared.target()
    prepared.fetch(INTERACTIVE_SIGN_INS, target, "unavailable", reason="no license")
    listing = views.show_sign_ins(prepared.settings, None)
    assert (listing.records, listing.complete) == ([], False)
    assert [status.reason for status in listing.evidence] == ["no license"]


@pytest.mark.parametrize("outcome", [None, "failed"])
def test_unfinished_or_failed_evidence_is_incomplete(
    prepared: Prepared, outcome: str | None
) -> None:
    prepared.fetch(ALL_USERS, None, outcome, user("1", "a@x"))
    listing = views.show_users(prepared.settings, None)
    assert (len(listing.records), listing.complete) == (1, False)


def test_user_that_is_not_a_target_is_an_error(filled: Prepared) -> None:
    with pytest.raises(CaseError, match=r"m365-incident-response-tools add user c@contoso\.com"):
        filled.sign_ins(user="c@contoso.com")


def test_sign_ins_of_a_case_without_targets_are_an_error(prepared: Prepared) -> None:
    with pytest.raises(CaseError, match="no user"):
        prepared.sign_ins()


def test_views_change_nothing(filled: Prepared) -> None:
    before = filled.case.connection.execute("PRAGMA data_version").fetchone()[0]
    views.case_status(filled.settings, None)
    views.show_users(filled.settings, None)
    views.show_sign_ins(filled.settings, None)
    views.list_cases(filled.settings)
    assert filled.case.connection.execute("PRAGMA data_version").fetchone()[0] == before


def test_closed_case_can_still_be_read(filled: Prepared) -> None:
    filled.case.set_closed("2026-12-24T13:00:00Z")
    assert views.case_status(filled.settings, "case").open is False
    assert len(views.show_sign_ins(filled.settings, "case").records) == 4
