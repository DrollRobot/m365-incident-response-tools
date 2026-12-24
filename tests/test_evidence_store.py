"""Tests for saving fetches, responses and records."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import sqlite3
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from m365_incident_response_tools.case.evidence_store import (
    EvidenceStore,
    RawResponse,
    create_evidence_table,
)
from m365_incident_response_tools.case.store import CaseStore, Target
from m365_incident_response_tools.evidence.definitions import Column, EvidenceType
from tests.case_support import OBJECT_ID, make_case

pytestmark = pytest.mark.integration

LOG = EvidenceType(
    key="test_log",
    title="test log",
    target_type="user",
    table="test_log",
    keep_versions=True,
    repeats=True,
    columns=(Column("risk", ("riskState",)), Column("city", ("location", "city"))),
    first_url=lambda target, start: "/log",
)
ALL = EvidenceType(
    key="test_all",
    title="test all",
    target_type=None,
    table="test_state",
    keep_versions=False,
    repeats=False,
    columns=(Column("name", ("name",)),),
    first_url=lambda target, start: "/all",
)
ONE = EvidenceType(
    key="test_one",
    title="test one",
    target_type="user",
    table="test_state",
    keep_versions=False,
    repeats=True,
    columns=ALL.columns,
    first_url=lambda target, start: "/one",
    single_object=True,
)


@pytest.fixture
def case(tmp_path: Path) -> Iterator[CaseStore]:
    with make_case(tmp_path) as store:
        create_evidence_table(store.connection, LOG)
        create_evidence_table(store.connection, ALL)
        yield store


@pytest.fixture
def target(case: CaseStore) -> Target:
    return case.add_target("user", OBJECT_ID, "a@contoso.com", "A")[0]


@pytest.fixture
def evidence(case: CaseStore) -> EvidenceStore:
    return EvidenceStore(case)


def response(body: bytes, url: str = "https://graph.microsoft.com/beta/log") -> RawResponse:
    return RawResponse(
        url=url,
        received_at="2026-12-24T09:00:00Z",
        status=200,
        headers={"request-id": "r1"},
        body=body,
        account="admin@contoso.com",
    )


def page(*records: dict[str, Any]) -> tuple[RawResponse, list[dict[str, Any]]]:
    return response(json.dumps({"value": records}).encode()), list(records)


def count(evidence: EvidenceStore, table: str) -> int:
    row = evidence.case.connection.execute(f"SELECT count(*) FROM {table}").fetchone()  # noqa: S608
    return int(row[0])


def test_body_is_kept_byte_for_byte(evidence: EvidenceStore, target: Target) -> None:
    body = b'{"value": [ {"id":"1",  "x":1.0} ]}\r\n'
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    evidence.save_page(fetch, LOG, response(body), [{"id": "1", "x": 1.0}])
    row = evidence.case.connection.execute("SELECT * FROM responses").fetchone()
    assert evidence.body(row["id"]) == body
    assert row["sha256"] == hashlib.sha256(body).hexdigest()
    assert (row["url"], row["status"], row["account"], row["exact"]) == (
        "https://graph.microsoft.com/beta/log",
        200,
        "admin@contoso.com",
        1,
    )
    assert json.loads(row["headers"]) == {"request-id": "r1"}


def test_record_is_linked_to_its_response(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    record = {"id": "1", "riskState": "none", "location": {"city": "Oslo"}}
    assert evidence.save_page(fetch, LOG, *page(record)) == 1
    row = evidence.case.connection.execute("SELECT * FROM test_log").fetchone()
    assert (row["record_id"], row["risk"], row["city"]) == ("1", "none", "Oslo")
    assert row["collected_at"] == "2026-12-24T09:00:00Z"
    assert json.loads(row["json"]) == record
    assert json.loads(evidence.body(row["response_id"]))["value"] == [record]


def test_repeated_record_is_skipped(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    assert evidence.save_page(fetch, LOG, *page({"id": "1", "a": 1, "b": 2})) == 1
    assert evidence.save_page(fetch, LOG, *page({"b": 2, "a": 1, "id": "1"})) == 0
    assert count(evidence, "test_log") == 1
    assert count(evidence, "responses") == 2


def test_every_version_of_a_log_record_is_kept(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    for risk in ("none", "atRisk", "none"):
        assert evidence.save_page(fetch, LOG, *page({"id": "1", "riskState": risk})) == 1
    rows = evidence.case.connection.execute("SELECT version, risk FROM test_log ORDER BY row_id")
    assert [tuple(row) for row in rows] == [(1, "none"), (2, "atRisk"), (3, "none")]


def test_equal_bodies_are_stored_once(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    for _ in range(2):
        evidence.save_page(fetch, LOG, *page({"id": "1"}))
    assert (count(evidence, "responses"), count(evidence, "bodies")) == (2, 1)


def test_only_the_current_state_is_kept(evidence: EvidenceStore, target: Target) -> None:
    listing = evidence.start_fetch(ALL, None, None, None)
    evidence.save_page(listing, ALL, *page({"id": "1", "name": "old"}, {"id": "2", "name": "b"}))
    fetch = evidence.start_fetch(ONE, target.id, None, None)
    changed = {"id": "1", "name": "new"}
    evidence.save_page(fetch, ONE, response(json.dumps(changed).encode()), [changed])
    rows = evidence.case.connection.execute("SELECT name FROM test_state ORDER BY record_id")
    assert [row["name"] for row in rows] == ["new", "b"]


def test_new_target_response_replaces_the_previous_one(
    evidence: EvidenceStore, target: Target
) -> None:
    listing = evidence.start_fetch(ALL, None, None, None)
    evidence.save_page(listing, ALL, *page({"id": "1", "name": "listed"}))
    for name in ("first", "second", "second"):
        fetch = evidence.start_fetch(ONE, target.id, None, None)
        body = json.dumps({"id": "1", "name": name}).encode()
        evidence.save_page(fetch, ONE, response(body), [{"id": "1", "name": name}])
    ids = [row["id"] for row in evidence.case.connection.execute("SELECT id FROM responses")]
    assert [json.loads(evidence.body(number)) for number in ids] == [
        {"value": [{"id": "1", "name": "listed"}]},
        {"id": "1", "name": "second"},
    ]
    assert count(evidence, "bodies") == 2


def test_page_is_saved_whole_or_not_at_all(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    with pytest.raises(KeyError):
        evidence.save_page(fetch, LOG, *page({"id": "1"}, {"no id": True}))
    assert [count(evidence, t) for t in ("test_log", "responses", "bodies")] == [0, 0, 0]


def test_error_response_is_kept_without_records(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    refused = RawResponse(
        url="https://graph.microsoft.com/beta/log",
        received_at="2026-12-24T09:00:00Z",
        status=403,
        headers={},
        body=b'{"error": {}}',
        account=None,
        exact=False,
    )
    evidence.save_error_response(fetch, refused)
    row = evidence.case.connection.execute("SELECT status, exact FROM responses").fetchone()
    assert tuple(row) == (403, 0)


def test_last_success_is_not_the_last_fetch(evidence: EvidenceStore, target: Target) -> None:
    start = datetime(2026, 11, 24, 8, 0, tzinfo=UTC)
    good = evidence.start_fetch(LOG, target.id, start, None)
    evidence.finish_fetch(good, "succeeded")
    bad = evidence.start_fetch(LOG, target.id, start, None)
    evidence.finish_fetch(bad, "failed", "No network")
    success, last = evidence.last_success(LOG, target.id), evidence.last_fetch(LOG, target.id)
    assert success is not None
    assert last is not None
    assert (success.id, success.outcome, success.period_start) == (
        good,
        "succeeded",
        "2026-11-24T08:00:00Z",
    )
    assert (last.id, last.outcome, last.reason) == (bad, "failed", "No network")
    assert evidence.last_fetch(LOG, target.id + 1) is None
    assert evidence.last_fetch(ALL, None) is None


def test_fetch_of_a_dead_collector_is_marked_interrupted(
    evidence: EvidenceStore, target: Target
) -> None:
    done = evidence.start_fetch(LOG, target.id, None, None)
    evidence.finish_fetch(done, "succeeded")
    evidence.start_fetch(LOG, target.id, None, None)
    evidence.interrupt_running()
    last = evidence.last_fetch(LOG, target.id)
    assert last is not None
    assert (last.outcome, last.reason) == ("interrupted", "The collector stopped")
    success = evidence.last_success(LOG, target.id)
    assert success is not None
    assert success.id == done


def test_text_that_is_not_valid_unicode_is_kept(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    body = b'{"value": [{"id": "1", "riskState": "\\ud800"}]}'
    evidence.save_page(fetch, LOG, response(body), json.loads(body)["value"])
    row = evidence.case.connection.execute("SELECT risk, json FROM test_log").fetchone()
    assert row["risk"] == "\\ud800"
    assert json.loads(row["json"])["riskState"] == "\ud800"


def _write_pages(folder: Path, fetch: int, pages: int) -> None:
    with CaseStore.open(folder) as case:
        evidence = EvidenceStore(case)
        for number in range(pages):
            evidence.save_page(fetch, LOG, *page({"id": str(number)}))


def test_two_processes_write_one_database(evidence: EvidenceStore, target: Target) -> None:
    fetch = evidence.start_fetch(LOG, target.id, None, None)
    writer = multiprocessing.get_context("spawn").Process(
        target=_write_pages, args=(evidence.case.folder, fetch, 100)
    )
    writer.start()
    for _ in range(100):
        evidence.case.add_request("fetch", {"target_id": None})
    writer.join(60)
    assert writer.exitcode == 0
    writer.close()
    assert (count(evidence, "test_log"), count(evidence, "requests")) == (100, 100)
    assert evidence.case.connection.execute("PRAGMA integrity_check").fetchone()[0] == "ok"


def test_record_cannot_name_a_missing_fetch(evidence: EvidenceStore) -> None:
    with pytest.raises(sqlite3.IntegrityError):
        evidence.save_page(12345, LOG, *page({"id": "1"}))
