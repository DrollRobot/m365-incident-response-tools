"""Tests for the collector's loop: requests, the schedule, and pausing."""

from __future__ import annotations

import asyncio
import contextlib
import shutil
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from m365_incident_response_tools.case.evidence_store import EvidenceStore
from m365_incident_response_tools.case.store import CaseInfo, CaseStore, Request, SignInOptions
from m365_incident_response_tools.collector.fetching import SignInNeeded, Unreachable
from m365_incident_response_tools.collector.service import Collector
from m365_incident_response_tools.collector.session import SignedIn
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import ALL_USERS, TARGET_USER
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, make_case
from tests.fake_graph import NO_LICENSE, FakeSession, many_sign_ins, refused, sign_in, user

pytestmark = pytest.mark.integration

NOW = datetime(2026, 12, 24, 12, 0, tzinfo=UTC)
OPTIONS = SignInOptions("admin@contoso.com", None, "memory")


class World:
    """A case, its running collector, the fake tenant, and a clock the test moves."""

    def __init__(self, folder: Path) -> None:
        self.now = NOW
        self.session = FakeSession(
            [user(OBJECT_ID, "a@contoso.com"), user(OTHER_OBJECT_ID, "b@contoso.com")]
        )
        self.infos: list[CaseInfo] = []
        self.case = CaseStore.open(folder)
        self.evidence = EvidenceStore(self.case)
        self.collector_case = CaseStore.open(folder)
        self.task: asyncio.Task[None] | None = None

    def close(self) -> None:
        self.case.close()
        self.collector_case.close()

    def make_session(self, info: CaseInfo) -> FakeSession:
        self.infos.append(info)
        return self.session

    @contextlib.asynccontextmanager
    async def running(self) -> AsyncIterator[World]:
        """Run a collector, and close it at the end."""
        collector = Collector(
            self.collector_case, self.make_session, now=lambda: self.now, poll_seconds=0.001
        )
        self.task = asyncio.create_task(collector.run())
        try:
            yield self
            if not self.task.done():
                self.case.add_request("close", {})
            await asyncio.wait_for(self.task, 10)
        finally:
            self.task.cancel()

    async def until(self, condition: Callable[[], object]) -> None:
        """Wait until *condition* holds."""
        async with asyncio.timeout(10):
            while not condition():
                assert self.task is not None
                if self.task.done():
                    self.task.result()
                await asyncio.sleep(0.001)

    async def idle(self) -> None:
        """Give the collector time for several rounds."""
        await asyncio.sleep(0.05)

    async def ask(self, kind: str, **payload: Any) -> Request:
        """Make a request and wait for its result."""
        number = self.case.add_request(kind, payload)
        await self.until(lambda: self.case.request(number).finished_at)
        return self.case.request(number)

    async def sign_in(self, options: SignInOptions = OPTIONS, *, consent: bool = False) -> Request:
        return await self.ask("sign_in", options=asdict(options), consent=consent)

    async def start(self, *users: str) -> None:
        """Sign in, add targets, and wait until everything was fetched once."""
        assert (await self.sign_in()).error is None
        await self.until(lambda: self.evidence.last_success(ALL_USERS, None))
        for name in users:
            assert (await self.ask("add_user", user=name)).error is None
        await self.quiet()

    async def quiet(self) -> None:
        """Wait until no fetch runs or is about to."""
        await self.idle()
        await self.until(lambda: not self.count("outcome = 'running'"))

    def count(self, where: str) -> int:
        query = f"SELECT count(*) FROM fetches WHERE {where}"  # noqa: S608
        return int(self.case.connection.execute(query).fetchone()[0])

    def requested(self, part: str) -> int:
        return sum(part in url for url in self.session.urls)


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    make_case(tmp_path, "case").close()
    made = World(tmp_path / "case")
    yield made
    made.close()


def play(world: World, scene: Callable[[], Awaitable[None]]) -> None:
    """Run *scene* while a collector runs."""

    async def main() -> None:
        async with world.running():
            await scene()

    asyncio.run(main())


def test_nothing_is_fetched_before_the_sign_in(world: World) -> None:
    async def scene() -> None:
        world.case.add_request("add_user", {"user": "a@contoso.com"})
        await world.idle()
        assert world.session.urls == []

    play(world, scene)


def test_sign_in_reports_the_account_and_starts_with_all_users(world: World) -> None:
    async def scene() -> None:
        done = await world.sign_in()
        assert done.result == {
            "account": "admin@contoso.com",
            "partner_error": None,
            "missing_details": None,
        }
        await world.until(lambda: world.evidence.last_success(ALL_USERS, None))

    play(world, scene)
    assert world.case.collector_state().account == "admin@contoso.com"


def test_missing_permission_is_reported(world: World) -> None:
    world.session.signed_in = SignedIn("admin@contoso.com", None, frozenset())

    async def scene() -> None:
        await world.sign_in()

    play(world, scene)
    details = world.case.collector_state().missing_details
    assert details is not None
    assert "Conditional Access" in details
    assert "m365-incident-response-tools sign-in --consent" in details


def test_users_are_downloaded_once(world: World) -> None:
    async def scene() -> None:
        await world.start()
        for _ in range(3):
            world.now += timedelta(minutes=5)
            await world.quiet()

    play(world, scene)
    assert world.requested("/users?") == 2  # the user objects, and the password change dates


def test_target_is_fetched_every_five_minutes(world: World) -> None:
    async def scene() -> None:
        await world.start("a@contoso.com")
        assert world.requested("signIns") == 1
        world.now += timedelta(minutes=4, seconds=59)
        await world.quiet()
        assert world.requested("signIns") == 1
        world.now += timedelta(seconds=1)
        await world.until(lambda: world.requested("signIns") == 2)
        await world.until(lambda: world.session.urls.count(f"/users/{OBJECT_ID}") == 1)
        await world.until(lambda: world.requested(f"/users/{OBJECT_ID}?$select=") == 2)

    play(world, scene)


def test_added_user_is_saved_and_collected(world: World) -> None:
    world.session.sign_ins = [sign_in("s1", OBJECT_ID, NOW)]

    async def scene() -> None:
        await world.start()
        done = await world.ask("add_user", user="A@contoso.com")
        assert done.result == {
            "target_id": 1,
            "username": "a@contoso.com",
            "display_name": "a",
            "object_id": OBJECT_ID,
            "added": True,
            "warning": None,
        }
        again = await world.ask("add_user", user=OBJECT_ID.upper())
        assert again.result is not None
        assert (again.result["target_id"], again.result["added"]) == (1, False)
        await world.until(lambda: world.evidence.last_success(INTERACTIVE_SIGN_INS, 1))

    play(world, scene)
    assert world.evidence.last_success(TARGET_USER, 1) is not None
    row = world.case.connection.execute("SELECT record_id FROM sign_ins").fetchone()
    assert row["record_id"] == "s1"


def test_unknown_username_is_an_error(world: World) -> None:
    async def scene() -> None:
        await world.start()
        done = await world.ask("add_user", user="nobody@contoso.com")
        assert done.error == "There is no user nobody@contoso.com in the tenant."

    play(world, scene)
    assert world.case.targets() == []


def test_unknown_object_id_is_a_target_with_a_note(world: World) -> None:
    gone = "12345678-bbbb-cccc-dddd-eeeeeeeeeeee"

    async def scene() -> None:
        await world.start()
        done = await world.ask("add_user", user=gone)
        assert done.error is None
        assert done.result is not None
        assert "not found" in done.result["warning"]
        await world.until(lambda: world.evidence.last_success(INTERACTIVE_SIGN_INS, 1))

    play(world, scene)
    (target,) = world.case.targets()
    assert (target.object_id, target.note) == (gone, "Not found in the tenant when it was added")


def test_expired_sign_in_pauses_until_the_next_sign_in(world: World) -> None:
    async def scene() -> None:
        await world.start("a@contoso.com")
        world.now += timedelta(minutes=5)
        world.session.fail_once("signIns", SignInNeeded("The sign-in expired"))
        await world.until(lambda: world.case.collector_state().paused_reason)
        assert world.case.collector_state().paused_reason == "The sign-in expired"
        world.session.urls.clear()
        world.now += timedelta(hours=1)
        await world.quiet()
        assert world.session.urls == []

        assert (await world.ask("fetch", target_id=None)).error is not None
        assert (await world.sign_in()).error is None
        assert world.case.collector_state().paused_reason is None
        await world.until(lambda: world.requested("signIns") == 1)
        (url,) = [url for url in world.session.urls if "signIns" in url]
        assert "createdDateTime ge 2026-12-23T12:00:00Z" in url

    play(world, scene)


def test_failed_sign_in_keeps_the_pause_and_the_options(world: World) -> None:
    async def scene() -> None:
        await world.start("a@contoso.com")
        world.now += timedelta(minutes=5)
        world.session.fail_once("signIns", SignInNeeded("The sign-in expired"))
        await world.until(lambda: world.case.collector_state().paused_reason)
        world.session.sign_in_error = SignInNeeded("Cancelled")
        done = await world.sign_in(SignInOptions("other@contoso.com", None, "memory"))
        assert done.error == "Cancelled"
        assert world.case.collector_state().paused_reason == "The sign-in expired"

    play(world, scene)
    assert world.case.info().options == OPTIONS


def test_new_sign_in_options_are_used_and_saved(world: World) -> None:
    other = SignInOptions("other@contoso.com", "tech@partner.example", "disk")

    async def scene() -> None:
        assert (await world.sign_in(other, consent=True)).error is None

    play(world, scene)
    assert world.infos[-1].options == other
    assert world.session.sign_ins_made == [True]
    assert world.case.info().options == other


def test_network_loss_recovers_by_itself(world: World) -> None:
    async def scene() -> None:
        await world.start("a@contoso.com")
        for _ in range(3):
            world.session.fail_once("signIns", Unreachable("The network is down"))
            world.now += timedelta(minutes=5)
            await world.until(lambda: not world.session.failures)
            await world.quiet()
        assert world.count("outcome = 'failed'") == 3
        world.session.urls.clear()
        world.now += timedelta(hours=1)
        await world.until(lambda: world.requested("signIns") == 1)
        (url,) = [url for url in world.session.urls if "signIns" in url]
        assert "createdDateTime ge 2026-12-23T12:00:00Z" in url

    play(world, scene)


def throttle_first_sign_ins(world: World, headers: dict[str, str]) -> None:
    """Refuse the next request for sign-ins the way Microsoft does when there are too many."""
    error = refused(429, "TooManyRequests", "Too many requests", headers)
    world.session.fail_once("signIns", error)


@pytest.mark.parametrize("seconds", [22, 400])
def test_throttled_fetch_is_retried_when_microsoft_says(world: World, seconds: int) -> None:
    async def scene() -> None:
        await world.start()
        throttle_first_sign_ins(world, {"retry-after": str(seconds)})
        await world.ask("add_user", user="a@contoso.com")
        await world.until(lambda: world.count("outcome = 'failed'"))
        await world.quiet()
        world.now += timedelta(seconds=seconds - 1)
        await world.quiet()
        assert world.requested("signIns") == 1
        world.now += timedelta(seconds=1)
        await world.until(lambda: world.requested("signIns") == 2)
        await world.until(lambda: world.evidence.last_success(INTERACTIVE_SIGN_INS, 1))
        # From then on, the interval counts again.
        world.now += timedelta(seconds=299)
        await world.quiet()
        assert world.requested("signIns") == 2
        world.now += timedelta(seconds=1)
        await world.until(lambda: world.requested("signIns") == 3)

    play(world, scene)


@pytest.mark.parametrize("headers", [{}, {"retry-after": "0"}, {"retry-after": "soon"}])
def test_throttled_fetch_without_a_usable_wait_is_retried_by_the_clock(
    world: World, headers: dict[str, str]
) -> None:
    async def scene() -> None:
        await world.start()
        throttle_first_sign_ins(world, headers)
        await world.ask("add_user", user="a@contoso.com")
        await world.until(lambda: world.count("outcome = 'failed'"))
        world.now += timedelta(seconds=299)
        await world.quiet()
        assert world.requested("signIns") == 1
        world.now += timedelta(seconds=1)
        await world.until(lambda: world.requested("signIns") == 2)

    play(world, scene)


def test_fetch_request_does_not_wait_for_a_throttled_fetch(world: World) -> None:
    async def scene() -> None:
        await world.start()
        throttle_first_sign_ins(world, {"retry-after": "400"})
        await world.ask("add_user", user="a@contoso.com")
        await world.until(lambda: world.count("outcome = 'failed'"))
        await world.quiet()
        assert (await world.ask("fetch", target_id=1)).error is None
        await world.until(lambda: world.requested("signIns") == 2)

    play(world, scene)


def test_unavailable_is_not_retried_by_the_clock(world: World) -> None:
    async def scene() -> None:
        await world.start()
        world.session.fail_once("signIns", refused(403, NO_LICENSE, "Tenant is not premium"))
        await world.ask("add_user", user="a@contoso.com")
        await world.until(lambda: world.count("outcome = 'unavailable'"))
        for _ in range(3):
            world.now += timedelta(minutes=5)
            await world.quiet()
        assert world.requested("signIns") == 1
        assert (await world.ask("fetch", target_id=1)).error is None
        await world.until(lambda: world.requested("signIns") == 2)

    play(world, scene)


def test_fetch_request_fetches_one_or_every_target(world: World) -> None:
    async def scene() -> None:
        await world.start("a@contoso.com", "b@contoso.com")
        world.session.urls.clear()
        assert (await world.ask("fetch", target_id=2)).result == {"targets": 1}
        await world.quiet()
        assert world.requested("signIns") == 1
        assert (await world.ask("fetch", target_id=None)).result == {"targets": 2}
        await world.quiet()
        assert world.requested("signIns") == 3
        assert world.requested("/users?") == 0

    play(world, scene)


def test_fetch_request_retries_a_failed_user_list(world: World) -> None:
    async def scene() -> None:
        world.session.fail_once("/users?", Unreachable("The network is down"))
        await world.sign_in()
        await world.until(lambda: world.count("outcome = 'failed'"))
        await world.ask("fetch", target_id=None)
        await world.until(lambda: world.evidence.last_success(ALL_USERS, None))

    play(world, scene)


def test_one_failed_target_does_not_stop_another(world: World) -> None:
    async def scene() -> None:
        await world.start()
        world.session.fail_once(f"signIns?$filter=userId eq '{OBJECT_ID}'", KeyError("a bug"))
        await world.ask("add_user", user="a@contoso.com")
        await world.ask("add_user", user="b@contoso.com")
        await world.until(lambda: world.evidence.last_success(INTERACTIVE_SIGN_INS, 2))

    play(world, scene)
    last = world.evidence.last_fetch(INTERACTIVE_SIGN_INS, 1)
    assert last is not None
    assert (last.outcome, last.reason) == ("failed", "Unexpected error: KeyError('a bug')")


def test_close_saves_the_running_page_and_no_more(world: World) -> None:
    world.session.sign_ins = many_sign_ins(2500, OBJECT_ID, NOW)

    async def scene() -> None:
        await world.start()
        world.session.hold = asyncio.Event()
        world.case.add_request("add_user", {"user": "a@contoso.com"})
        await world.until(lambda: world.requested("/users/a@contoso.com"))
        world.session.hold.set()
        world.session.hold = asyncio.Event()
        await world.until(lambda: world.requested("signIns"))
        number = world.case.add_request("close", {})
        await world.idle()
        assert world.case.request(number).finished_at is None
        world.session.hold.set()
        await world.until(lambda: world.case.request(number).finished_at)

    play(world, scene)
    saved = world.case.connection.execute("SELECT count(*) FROM sign_ins").fetchone()[0]
    assert saved == 1000
    last = world.evidence.last_fetch(INTERACTIVE_SIGN_INS, 1)
    assert last is not None
    assert (last.outcome, last.reason) == ("interrupted", "The case was closed")
    assert world.session.closed


def test_close_does_not_wait_for_the_rate_limit(world: World) -> None:
    world.session.sign_ins = many_sign_ins(20, OBJECT_ID, NOW)
    world.session.page_size = 1

    async def scene() -> None:
        await world.start()
        await world.ask("add_user", user="a@contoso.com")
        await world.until(lambda: len(world.session.urls) >= 7)
        await world.idle()
        async with asyncio.timeout(2):
            await world.ask("close")

    play(world, scene)
    last = world.evidence.last_fetch(INTERACTIVE_SIGN_INS, 1)
    assert last is not None
    assert (last.outcome, last.reason) == ("interrupted", "The case was closed")


def test_close_does_not_wait_for_an_open_sign_in_window(world: World) -> None:
    class Waiting(FakeSession):
        async def sign_in(self, *, consent: bool = False) -> SignedIn:
            await asyncio.Event().wait()
            raise AssertionError

    world.session = Waiting()

    async def scene() -> None:
        number = world.case.add_request("sign_in", {"options": asdict(OPTIONS), "consent": False})
        await world.idle()
        assert (await world.ask("close")).error is None
        assert world.case.request(number).error == "The case was closed"

    play(world, scene)


def test_fetch_of_a_dead_collector_is_marked(world: World) -> None:
    number = world.evidence.start_fetch(ALL_USERS, None, None, None)

    async def scene() -> None:
        await world.until(lambda: world.evidence.fetch(number).outcome == "interrupted")

    play(world, scene)


def test_collector_ends_when_the_case_folder_is_gone(world: World) -> None:
    async def main() -> None:
        collector = Collector(world.collector_case, world.make_session, poll_seconds=0.001)
        task = asyncio.create_task(collector.run())
        await asyncio.sleep(0.02)
        shutil.rmtree(world.case.folder)
        with pytest.raises(FileNotFoundError):
            await asyncio.wait_for(task, 10)

    asyncio.run(main())
