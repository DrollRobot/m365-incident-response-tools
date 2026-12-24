"""Tests for the case database: its settings, the case, targets, requests and collector state."""

from __future__ import annotations

import sqlite3
from collections.abc import Iterator
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from m365_incident_response_tools import times
from m365_incident_response_tools.case.store import (
    CaseStore,
    CollectorState,
    SignInOptions,
    check_sqlite_version,
)
from m365_incident_response_tools.errors import CaseError
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, case_info, make_case

pytestmark = pytest.mark.integration


@pytest.fixture
def case(tmp_path: Path) -> Iterator[CaseStore]:
    with make_case(tmp_path) as store:
        yield store


@pytest.mark.parametrize("version", [(3, 51, 3), (3, 53, 1), (3, 50, 7), (3, 44, 6), (4, 0, 0)])
def test_fixed_sqlite_is_accepted(version: tuple[int, int, int]) -> None:
    check_sqlite_version(version)


@pytest.mark.parametrize("version", [(3, 46, 1), (3, 51, 2), (3, 50, 6), (3, 44, 5), (3, 45, 0)])
def test_affected_sqlite_is_refused(version: tuple[int, int, int]) -> None:
    with pytest.raises(CaseError, match="uv python install"):
        check_sqlite_version(version)


def test_database_can_be_read_while_it_is_written(case: CaseStore) -> None:
    assert case.connection.execute("PRAGMA journal_mode").fetchone()[0] == "wal"


def test_case_details_are_kept(case: CaseStore) -> None:
    with CaseStore.open(case.folder) as again:
        assert again.info() == case_info()


def test_closing_and_opening_again_is_recorded(case: CaseStore) -> None:
    case.set_closed("2026-12-24T12:00:00Z")
    assert case.info().closed_at == "2026-12-24T12:00:00Z"
    case.set_closed(None)
    assert case.info().closed_at is None


def test_sign_in_options_can_be_replaced(case: CaseStore) -> None:
    options = SignInOptions(username="b@contoso.com", partner="p@partner.com", cache="disk")
    case.set_options(options)
    assert case.info() == replace(case_info(), options=options)


def test_same_object_id_is_one_target(case: CaseStore) -> None:
    first, added = case.add_target("user", OBJECT_ID, "a@contoso.com", "A")
    again, added_again = case.add_target("user", OBJECT_ID.upper(), "A@contoso.com", "A")
    assert (added, added_again, again.id) == (True, False, first.id)
    assert case.targets() == [first]


def test_targets_are_listed_in_the_order_they_were_added(case: CaseStore) -> None:
    case.add_target("user", OBJECT_ID, "z@contoso.com", "Z")
    case.add_target("user", OTHER_OBJECT_ID, None, None, note="Not found")
    assert [(t.username, t.note) for t in case.targets()] == [
        ("z@contoso.com", None),
        (None, "Not found"),
    ]


def test_finished_request_keeps_its_result(case: CaseStore) -> None:
    number = case.add_request("add_user", {"user": "a@contoso.com"})
    assert [r.id for r in case.open_requests()] == [number]
    case.finish_request(number, result={"added": True})
    request = case.request(number)
    assert (request.kind, request.payload) == ("add_user", {"user": "a@contoso.com"})
    assert (request.result, request.error) == ({"added": True}, None)
    assert request.finished_at is not None
    assert case.open_requests() == []


def test_failed_request_keeps_its_error(case: CaseStore) -> None:
    number = case.add_request("sign_in", {"consent": False})
    case.finish_request(number, error="The window was closed")
    assert case.request(number).error == "The window was closed"


def test_request_from_another_connection_is_seen(case: CaseStore) -> None:
    with CaseStore.open(case.folder) as other:
        other.add_request("close", {})
    assert [r.kind for r in case.open_requests()] == ["close"]


def test_collector_state_changes_one_field_at_a_time(case: CaseStore) -> None:
    assert case.collector_state() == CollectorState(None, None, None, None)
    case.set_collector_state(account="admin@contoso.com")
    case.set_collector_state(paused_reason="Sign in again")
    assert case.collector_state() == CollectorState(
        account="admin@contoso.com",
        partner_error=None,
        missing_details=None,
        paused_reason="Sign in again",
    )


def test_read_only_case_cannot_be_changed(case: CaseStore) -> None:
    with (
        CaseStore.open(case.folder, read_only=True) as reader,
        pytest.raises(sqlite3.OperationalError, match="readonly"),
    ):
        reader.add_request("close", {})


def test_newer_schema_is_refused(case: CaseStore) -> None:
    case.connection.execute("PRAGMA user_version = 999")
    with pytest.raises(CaseError, match="newer version"):
        CaseStore.open(case.folder)


def test_folder_without_a_database_is_refused(tmp_path: Path) -> None:
    with pytest.raises(CaseError, match="no case"):
        CaseStore.open(tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_file_that_is_not_a_database_is_refused(tmp_path: Path) -> None:
    (tmp_path / "case.db").write_text("not a database, but long enough to be looked at", "utf-8")
    with pytest.raises(CaseError, match="cannot be read"):
        CaseStore.open(tmp_path)


def test_times_are_utc_text_without_fractions() -> None:
    moment = datetime(2026, 12, 24, 8, 5, 9, 999999, tzinfo=UTC)
    assert times.to_text(moment) == "2026-12-24T08:05:09Z"
    assert times.from_text("2026-12-24T08:05:09Z") == datetime(2026, 12, 24, 8, 5, 9, tzinfo=UTC)
    assert times.utc_now().tzinfo is UTC


def test_full_disk_is_reported_as_such(tmp_path: Path) -> None:
    with make_case(tmp_path) as case:
        pages = case.connection.execute("PRAGMA page_count").fetchone()[0]
        case.connection.execute(f"PRAGMA max_page_count = {pages}")

        def fill() -> None:
            with case.transaction() as change:
                for _ in range(1000):
                    change.execute(
                        "INSERT INTO requests (kind, payload, created_at) VALUES ('', ?, '')",
                        ("x" * 1000,),
                    )

        with pytest.raises(sqlite3.OperationalError, match="full"):
            fill()
        assert case.open_requests() == []
        assert not case.connection.in_transaction


def test_half_made_case_is_an_error_for_the_user(tmp_path: Path) -> None:
    (tmp_path / "case.db").touch()
    with pytest.raises(CaseError, match="not complete"):
        CaseStore.open(tmp_path)
