"""Tests for the collector as a process: its lock, its start, and how it ends."""

from __future__ import annotations

import subprocess
import sys
import time
from collections.abc import Callable
from pathlib import Path

import pytest

from m365_incident_response_tools import log
from m365_incident_response_tools.case.evidence_store import EvidenceStore
from m365_incident_response_tools.case.store import CaseStore
from m365_incident_response_tools.collector import __main__ as entry
from m365_incident_response_tools.collector import process
from m365_incident_response_tools.evidence.users import ALL_USERS
from tests.case_support import make_case
from tests.fake_graph import FakeSession

pytestmark = pytest.mark.integration


@pytest.fixture
def folder(tmp_path: Path) -> Path:
    make_case(tmp_path, "case").close()
    return tmp_path / "case"


@pytest.fixture(autouse=True)
def _close_log_files() -> object:
    yield
    log.remove_managed_handlers()


def wait_until(condition: Callable[[], object], seconds: float = 30) -> None:
    end = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.02)


def spawn(folder: Path) -> subprocess.Popen[bytes]:
    return subprocess.Popen(  # noqa: S603 (this Python and the package's own module)
        [sys.executable, "-m", "m365_incident_response_tools.collector", str(folder)]
    )


def test_case_without_a_collector_is_not_running(folder: Path, tmp_path: Path) -> None:
    assert process.is_running(folder) is False
    assert process.is_running(tmp_path / "missing") is False
    assert not (tmp_path / "missing").exists()


def test_second_collector_exits(folder: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(entry, "LOCK_SECONDS", 0.1)
    with process.collector_lock(folder):
        assert process.is_running(folder) is True
        assert entry.main([str(folder)]) == 1
    assert not (folder / "collector.log").exists()


def test_close_request_ends_the_process_without_an_error(folder: Path) -> None:
    with CaseStore.open(folder) as case:
        number = case.add_request("close", {})
        assert entry.main([str(folder)], make_session=lambda _: FakeSession()) == 0
        assert case.request(number).finished_at is not None
    assert process.is_running(folder) is False
    assert "The collector stopped" in (folder / "collector.log").read_text("utf-8")


def test_damaged_database_ends_the_process_with_a_logged_reason(folder: Path) -> None:
    (folder / "case.db").write_bytes(b"not a database, but long enough to be looked at")
    assert entry.main([str(folder)]) == 1
    assert "cannot be read" in (folder / "collector.log").read_text("utf-8")
    assert process.is_running(folder) is False


def test_started_collector_runs_on_its_own_until_closed(folder: Path) -> None:
    process.start(folder)
    wait_until(lambda: process.is_running(folder))
    with CaseStore.open(folder) as case:
        number = case.add_request("close", {})
        wait_until(lambda: case.request(number).finished_at)
    wait_until(lambda: not process.is_running(folder))


def test_killed_collector_is_detected(folder: Path) -> None:
    with CaseStore.open(folder) as case:
        evidence = EvidenceStore(case)
        with spawn(folder) as collector:
            wait_until(lambda: process.is_running(folder))
            log_file = folder / "collector.log"
            wait_until(lambda: "started" in log_file.read_text("utf-8"))
            number = evidence.start_fetch(ALL_USERS, None, None, None)
            collector.kill()
        assert process.is_running(folder) is False
        assert evidence.fetch(number).outcome == "running"
        case.add_request("close", {})
        assert entry.main([str(folder)], make_session=lambda _: FakeSession()) == 0
        assert evidence.fetch(number).outcome == "interrupted"


@pytest.mark.skipif(sys.platform == "win32", reason="Windows does not delete an open file")
def test_deleted_database_ends_the_process(folder: Path) -> None:
    with spawn(folder) as collector:
        log_file = folder / "collector.log"
        wait_until(lambda: log_file.exists() and "started" in log_file.read_text("utf-8"))
        (folder / "case.db").unlink()
        assert collector.wait(30) == 1
    assert "is gone" in log_file.read_text("utf-8")
