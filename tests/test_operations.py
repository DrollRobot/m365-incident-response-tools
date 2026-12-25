"""Tests for opening, extending and closing cases, with collectors in threads."""

from __future__ import annotations

import asyncio
import dataclasses
import time
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import pytest
from azure_auth import NetworkError, Tenant
from azure_auth.clouds import COMMERCIAL

from m365_incident_response_tools import operations, views
from m365_incident_response_tools.case.evidence_store import EvidenceStore
from m365_incident_response_tools.case.store import CaseStore, SignInOptions
from m365_incident_response_tools.collector.fetching import SignInNeeded, Unreachable
from m365_incident_response_tools.collector.process import is_running
from m365_incident_response_tools.config import Settings
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.evidence.users import ALL_USERS
from m365_incident_response_tools.times import utc_now
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, TENANT_ID
from tests.collector_thread import CollectorThreads
from tests.fake_graph import FakeSession, user

pytestmark = pytest.mark.integration

ADMIN = "admin@contoso.com"


class Desk:
    """What a person at the command line has: settings, and collectors that start."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.settings = Settings(cases_dir=str(root))
        self.session = FakeSession(
            [user(OBJECT_ID, "a@contoso.com"), user(OTHER_OBJECT_ID, "b@contoso.com")]
        )
        self.launch = CollectorThreads(self.session)
        self.looked_up: list[tuple[str | None, str | None]] = []

    def look_up(self, tenant: str | None, username: str | None) -> Tenant:
        self.looked_up.append((tenant, username))
        domain = tenant or str(username).partition("@")[2]
        guid = TENANT_ID if domain == "contoso.com" else TENANT_ID.replace("1", "2")
        return Tenant(guid, COMMERCIAL, domain=domain)

    def open(self, tenant: str | None = "contoso.com", **options: Any) -> operations.Opened:
        options.setdefault("username", None if "partner" in options else ADMIN)
        return operations.open_case(
            self.settings, tenant, launch=self.launch, look_up=self.look_up, **options
        )

    def reopen(self, case: str, **options: Any) -> operations.Opened:
        return operations.reopen_case(self.settings, case, launch=self.launch, **options)

    def case(self, name: str) -> CaseStore:
        return CaseStore.open(self.root / name)

    def folders(self) -> list[str]:
        return sorted(path.name for path in self.root.iterdir()) if self.root.exists() else []

    def kill(self, name: str) -> None:
        """Stop a case's collector as if it had died: the case stays open."""
        with self.case(name) as case:
            case.add_request("close", {})
        wait_until(lambda: not is_running(self.root / name))


def wait_until(condition: Callable[[], object]) -> None:
    end = time.monotonic() + 15
    while not condition():
        assert time.monotonic() < end, "timed out"
        time.sleep(0.005)


@pytest.fixture
def desk(tmp_path: Path) -> Iterator[Desk]:
    made = Desk(tmp_path / "cases")
    yield made
    made.launch.stop()


def today(domain: str = "contoso.com") -> str:
    return f"{utc_now():%Y-%m-%d}-{domain}"


def test_open_creates_a_case_and_signs_in(desk: Desk) -> None:
    opened = desk.open()
    assert opened == operations.Opened(
        case=today(),
        folder=str(desk.root / today()),
        account=ADMIN,
        partner_error=None,
        missing_details=None,
        cache_kept=False,
    )
    with desk.case(opened.case) as case:
        info = case.info()
        assert (info.tenant_id, info.tenant_domain, info.cloud) == (
            TENANT_ID,
            "contoso.com",
            "Commercial",
        )
        assert info.options == SignInOptions(ADMIN, None, "memory")
        assert (info.fetch_minutes, info.closed_at) == (5, None)
        wait_until(lambda: EvidenceStore(case).last_success(ALL_USERS, None))


def test_tenant_is_found_from_the_username(desk: Desk) -> None:
    assert desk.open(None).case == today()
    assert desk.looked_up == [(None, ADMIN)]


def test_name_can_be_chosen(desk: Desk) -> None:
    assert desk.open(name="ticket-42").case == "ticket-42"


def test_open_same_tenant_twice_names_the_open_case(desk: Desk) -> None:
    opened = desk.open()
    with pytest.raises(CaseError, match=opened.case):
        desk.open()
    assert desk.folders() == [opened.case]


def test_new_opens_a_second_case(desk: Desk) -> None:
    desk.open()
    assert desk.open(new=True).case == f"{today()}-2"


def test_failed_first_sign_in_leaves_no_folder(desk: Desk) -> None:
    desk.session.sign_in_error = SignInNeeded("The window was closed")
    with pytest.raises(CaseError, match="The window was closed"):
        desk.open()
    assert desk.folders() == []


def test_collector_that_does_not_start_leaves_no_folder(
    desk: Desk, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(operations, "START_SECONDS", 0.05)
    with pytest.raises(CaseError, match="did not start"):
        operations.open_case(
            desk.settings,
            "contoso.com",
            username=ADMIN,
            launch=lambda folder: None,
            look_up=desk.look_up,
        )
    assert desk.folders() == []


def test_network_drive_is_refused(desk: Desk, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(operations, "on_network_drive", lambda path: True)
    with pytest.raises(CaseError, match="network drive"):
        desk.open()
    assert desk.looked_up == []


@pytest.mark.parametrize(
    ("settings", "options", "message"),
    [
        ({}, {"username": None}, "--username"),
        ({}, {"tenant": None, "partner": "tech@partner.example"}, "tenant"),
        ({}, {"partner": ""}, "partner_username"),
        ({}, {"cache": "file"}, "memory or disk"),
        ({"cache": "file"}, {}, "memory or disk"),
        ({"fetch_minutes": 0}, {}, "fetch_minutes"),
    ],
)
def test_wrong_options_are_refused(
    desk: Desk, settings: dict[str, Any], options: dict[str, Any], message: str
) -> None:
    desk.settings = dataclasses.replace(desk.settings, **settings)
    with pytest.raises(CaseError, match=message):
        desk.open(**{"tenant": "contoso.com", **options})
    assert desk.folders() == []


def test_partner_comes_from_the_settings(desk: Desk) -> None:
    desk.settings = dataclasses.replace(
        desk.settings, partner_username="tech@partner.example", cache="disk"
    )
    opened = desk.open(partner="")
    assert opened.cache_kept is True
    assert desk.launch.infos[0].options == SignInOptions(None, "tech@partner.example", "disk")


def test_failed_lookup_is_an_error_for_the_user(desk: Desk) -> None:
    def fail(tenant: str | None, username: str | None) -> Tenant:
        raise NetworkError("no route")

    with pytest.raises(CaseError, match="no route"):
        operations.open_case(
            desk.settings, "contoso.com", username=ADMIN, launch=desk.launch, look_up=fail
        )


def test_case_may_be_left_out_only_when_one_is_open(desk: Desk) -> None:
    with pytest.raises(CaseError, match="No case is open"):
        operations.resolve_case(desk.settings, None)
    first = desk.open().case
    assert operations.resolve_case(desk.settings, None) == desk.root / first
    second = desk.open("fabrikam.com").case
    with pytest.raises(CaseError, match=f"(?s){first}.*{second}"):
        operations.resolve_case(desk.settings, None)
    assert operations.resolve_case(desk.settings, second) == desk.root / second
    operations.close_case(desk.settings, first)
    assert operations.resolve_case(desk.settings, None) == desk.root / second


@pytest.mark.parametrize("name", ["missing", "..", "../cases"])
def test_unknown_case_is_an_error(desk: Desk, name: str) -> None:
    desk.open()
    with pytest.raises(CaseError, match="no case"):
        operations.resolve_case(desk.settings, name)


def test_same_user_by_name_case_spaces_and_id_is_one_target(desk: Desk) -> None:
    name = desk.open().case
    first = operations.add_user(desk.settings, None, "a@contoso.com")
    assert first == operations.Added(name, "a@contoso.com", "a", "added", None)
    for same in ("A@Contoso.com", "  a@contoso.com ", OBJECT_ID, OBJECT_ID.upper()):
        again = operations.add_user(desk.settings, None, same)
        assert (again.user, again.state) == ("a@contoso.com", "already_added")
    with desk.case(name) as case:
        assert len(case.targets()) == 1


@pytest.mark.parametrize(("name", "message"), [("x@contoso.com", "no user"), ("  ", "empty")])
def test_user_that_cannot_be_added_is_an_error(desk: Desk, name: str, message: str) -> None:
    desk.open()
    with pytest.raises(CaseError, match=message):
        operations.add_user(desk.settings, None, name)


def test_slow_lookup_is_queued(desk: Desk) -> None:
    desk.open()
    desk.session.hold = asyncio.Event()
    added = operations.add_user(desk.settings, None, "a@contoso.com", wait=0.05)
    assert (added.user, added.state) == ("a@contoso.com", "queued")
    desk.session.hold.set()


def test_status_shows_what_came_of_a_queued_user(desk: Desk) -> None:
    desk.open()

    def not_added() -> list[views.UserNotAdded]:
        return views.case_status(desk.settings, None).users_not_added

    desk.session.hold = asyncio.Event()
    desk.session.fail_once("/users/a@", Unreachable("The network is down"))
    operations.add_user(desk.settings, None, "a@contoso.com", wait=0.05)
    assert not_added() == [views.UserNotAdded("a@contoso.com", "queued", None)]
    desk.session.hold.set()
    failed = views.UserNotAdded("a@contoso.com", "failed", "The network is down")
    wait_until(lambda: not_added() == [failed])
    operations.add_user(desk.settings, None, "A@contoso.com")
    assert not_added() == []


def test_failure_that_the_command_reported_is_not_repeated_by_status(desk: Desk) -> None:
    desk.open()
    with pytest.raises(CaseError, match="no user"):
        operations.add_user(desk.settings, None, "x@contoso.com")
    assert views.case_status(desk.settings, None).users_not_added == []


def test_fetch_one_or_every_target(desk: Desk) -> None:
    name = desk.open().case
    operations.add_user(desk.settings, None, "a@contoso.com")
    operations.add_user(desk.settings, None, "b@contoso.com")
    assert operations.fetch_now(desk.settings, None, None) == operations.FetchQueued(name, 2)
    assert operations.fetch_now(desk.settings, None, "A@contoso.com").targets == 1
    assert operations.fetch_now(desk.settings, None, OTHER_OBJECT_ID.upper()).targets == 1
    with pytest.raises(CaseError, match=r"m365-incident-response-tools add user c@contoso\.com"):
        operations.fetch_now(desk.settings, None, "c@contoso.com")


def test_failed_sign_in_keeps_the_old_options(desk: Desk) -> None:
    name = desk.open().case
    desk.session.sign_in_error = SignInNeeded("Cancelled")
    with pytest.raises(CaseError, match="Cancelled"):
        operations.sign_in(desk.settings, None, username="other@contoso.com")
    with desk.case(name) as case:
        assert case.info().options.username == ADMIN
    assert is_running(desk.root / name)


def test_sign_in_with_another_account_replaces_the_accounts(desk: Desk) -> None:
    name = desk.open().case
    operations.sign_in(desk.settings, None, partner="tech@partner.example", consent=False)
    operations.sign_in(desk.settings, None, username="other@contoso.com", consent=True)
    with desk.case(name) as case:
        assert case.info().options == SignInOptions("other@contoso.com", None, "memory")
    operations.sign_in(desk.settings, None)
    assert desk.launch.infos[-1].options.username == "other@contoso.com"
    assert desk.session.sign_ins_made == [False, False, True, False]


def test_commands_need_a_running_collector(desk: Desk) -> None:
    name = desk.open().case
    desk.kill(name)
    for command in (
        lambda: operations.add_user(desk.settings, None, "a@contoso.com"),
        lambda: operations.fetch_now(desk.settings, None, None),
        lambda: operations.sign_in(desk.settings, None),
    ):
        with pytest.raises(CaseError, match=f"m365-incident-response-tools open --case {name}"):
            command()


def test_reopened_case_continues(desk: Desk) -> None:
    name = desk.open().case
    with desk.case(name) as case:
        wait_until(lambda: EvidenceStore(case).last_success(ALL_USERS, None))
        operations.close_case(desk.settings, None)
        assert case.info().closed_at is not None
        assert desk.reopen(name).account == ADMIN
        assert case.info().closed_at is None
    operations.add_user(desk.settings, None, "a@contoso.com")
    assert desk.session.urls.count("/users?$top=999") == 1


def test_reopening_forgets_old_requests_but_not_added_users(desk: Desk) -> None:
    name = desk.open().case
    desk.kill(name)
    with desk.case(name) as case:
        close = case.add_request("close", {})
        add = case.add_request("add_user", {"user": "a@contoso.com"})
        desk.reopen(name)
        wait_until(lambda: case.request(add).finished_at)
        assert case.request(close).error is not None
        assert len(case.targets()) == 1
    assert is_running(desk.root / name)


def test_failed_reopen_leaves_the_case_as_it_was(desk: Desk) -> None:
    name = desk.open().case
    operations.close_case(desk.settings, None)
    desk.session.sign_in_error = SignInNeeded("Cancelled")
    with pytest.raises(CaseError, match="Cancelled"):
        desk.reopen(name)
    assert not is_running(desk.root / name)
    with desk.case(name) as case:
        assert case.info().closed_at is not None


def test_running_case_is_not_reopened(desk: Desk) -> None:
    name = desk.open().case
    with pytest.raises(CaseError, match="m365-incident-response-tools sign-in"):
        desk.reopen(name)


def test_close_stops_the_collector(desk: Desk) -> None:
    name = desk.open(cache="disk").case
    assert operations.close_case(desk.settings, None) == operations.Closed(name, cache_kept=True)
    assert not is_running(desk.root / name)
    with pytest.raises(CaseError, match="already closed"):
        operations.close_case(desk.settings, name)


def test_case_whose_collector_died_can_be_closed(desk: Desk) -> None:
    name = desk.open().case
    desk.kill(name)
    operations.close_case(desk.settings, None)
    with desk.case(name) as case:
        assert case.info().closed_at is not None


def test_collector_that_dies_ends_the_wait(desk: Desk) -> None:
    name = desk.open().case
    desk.kill(name)
    with desk.case(name) as case:
        number = case.add_request("fetch", {"target_id": None})
        with pytest.raises(CaseError, match=r"collector\.log"):
            operations.wait_for_answer(case, number)


def test_delete_cache_refuses_while_in_use(desk: Desk) -> None:
    deleted: list[bool] = []
    name = desk.open(cache="disk").case
    with pytest.raises(CaseError, match=name):
        operations.delete_disk_cache(desk.settings, delete=lambda: deleted.append(True))
    assert deleted == []
    operations.close_case(desk.settings, None)
    desk.open(cache="memory", new=True)
    operations.delete_disk_cache(desk.settings, delete=lambda: deleted.append(True))
    assert deleted == [True]


def test_cache_that_cannot_be_deleted_is_an_error_for_the_user(desk: Desk) -> None:
    def fail() -> None:
        raise OSError("in use")

    with pytest.raises(CaseError, match="in use"):
        operations.delete_disk_cache(desk.settings, delete=fail)
