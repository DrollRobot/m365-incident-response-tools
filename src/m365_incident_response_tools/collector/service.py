"""The collector's loop: it answers requests, keeps evidence up to date, and pauses.

Commands write requests to the case database. The loop picks them up and starts a task for
each fetch, so that a long download holds up nothing else. Everything runs in one thread, and
no task waits inside a database transaction, so the tasks can share one connection.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import sqlite3
from collections.abc import Callable, Coroutine
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from typing import Any, Protocol

from m365_incident_response_tools.case.evidence_store import EvidenceStore, RawResponse
from m365_incident_response_tools.case.folders import DATABASE_NAME
from m365_incident_response_tools.case.store import (
    CaseInfo,
    CaseStore,
    Request,
    SignInOptions,
    Target,
)
from m365_incident_response_tools.collector.fetching import (
    FetchStopped,
    RateLimiter,
    Refused,
    Session,
    SignInNeeded,
    Unreachable,
    run_fetch,
)
from m365_incident_response_tools.collector.session import CONDITIONAL_ACCESS_SCOPE, SignedIn
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.registry import EVIDENCE, for_target
from m365_incident_response_tools.evidence.users import TARGET_USER, user_url
from m365_incident_response_tools.times import utc_now

_LOGGER = logging.getLogger(__name__)

_CLOSED = "The case was closed"

_STOP_SECONDS = 30.0
"""How long a closing collector waits for the requests that are under way."""

_GUID = re.compile(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", re.IGNORECASE)


class CollectorSession(Session, Protocol):
    """What the collector needs from a session, besides requests."""

    async def sign_in(self, *, consent: bool = False) -> SignedIn:
        """Sign in, opening a window where that is needed."""
        ...

    async def flush(self) -> None:
        """Save the sign-in, if it is kept on disk."""
        ...

    async def aclose(self) -> None:
        """Close the connections."""
        ...


@dataclass(frozen=True)
class _Pair:
    """A kind of evidence and what it is fetched for. At most one fetch of it runs."""

    evidence: EvidenceType
    target: Target | None


class _StoppableSession:
    """A session that sends nothing more once the collector stops."""

    def __init__(self, session: Session, stopping: asyncio.Event) -> None:
        """Wrap *session*."""
        self._session = session
        self._stopping = stopping

    async def get(self, url: str) -> RawResponse:
        """Send a request, unless the collector stops."""
        if self._stopping.is_set():
            raise FetchStopped(_CLOSED)
        return await self._session.get(url)


class Collector:
    """Collects one case until it is asked to close."""

    def __init__(
        self,
        case: CaseStore,
        make_session: Callable[[CaseInfo], CollectorSession],
        *,
        now: Callable[[], datetime] = utc_now,
        poll_seconds: float = 0.25,
    ) -> None:
        """Prepare the collector.

        Args:
            case: The open case. It stays the caller's to close.
            make_session: Creates the session for the sign-in options in the case's details.
            now: Returns the current time.
            poll_seconds: How often to look for requests and due fetches.
        """
        self._case = case
        self._evidence = EvidenceStore(case, now=now)
        self._make_session = make_session
        self._now = now
        self._poll_seconds = poll_seconds
        self._interval = timedelta(minutes=case.info().fetch_minutes)
        self._stopping = asyncio.Event()
        self._limiter = RateLimiter(sleep=self._sleep_until_stopping)

        self._session: CollectorSession | None = None
        self._old_sessions: list[CollectorSession] = []
        self._paused = False
        self._requests: dict[int, asyncio.Task[None]] = {}
        self._sign_in_task: asyncio.Task[None] | None = None
        self._fetches: dict[_Pair, asyncio.Task[None]] = {}
        # When each pair is due, and the pairs to fetch at once, whatever the time.
        self._due_at: dict[_Pair, datetime] = {}
        self._wanted: set[_Pair] = set()

    async def run(self) -> None:
        """Work until a ``close`` request, then save what is under way and return.

        Raises:
            OSError, sqlite3.Error: If the case folder or its database cannot be used.
        """
        self._evidence.interrupt_running()
        self._case.set_collector_state(paused_reason=None)
        _LOGGER.info("The collector started")
        try:
            while not self._stopping.is_set():
                self._check_folder()
                self._take_requests()
                self._start_fetches()
                await self._wait()
            await self._finish_work()
        finally:
            await self._stop()
        _LOGGER.info("The collector stopped")

    # ---------------------------------------------------------------- the loop

    async def _sleep_until_stopping(self, seconds: float) -> None:
        """Sleep, but raise :class:`FetchStopped` as soon as the collector stops."""
        try:
            await asyncio.wait_for(self._stopping.wait(), seconds)
        except TimeoutError:
            return
        raise FetchStopped(_CLOSED)

    def _check_folder(self) -> None:
        """Raise when the database file is gone, which an open connection does not notice."""
        path = self._case.folder / DATABASE_NAME
        if not path.exists():
            raise FileNotFoundError(f"The case database {path} is gone")

    async def _wait(self) -> None:
        """Wait for a task to end or for the next round, and raise what a task raised."""
        tasks = {*self._requests.values(), *self._fetches.values()}
        if not tasks:
            await asyncio.sleep(self._poll_seconds)
            return
        done, _ = await asyncio.wait(
            tasks, timeout=self._poll_seconds, return_when=asyncio.FIRST_COMPLETED
        )
        self._requests = {n: task for n, task in self._requests.items() if task not in done}
        self._fetches = {pair: task for pair, task in self._fetches.items() if task not in done}
        for task in done:
            task.result()

    async def _finish_work(self) -> None:
        """Let the requests to Graph that are under way end, and save them."""
        if self._sign_in_task is not None:
            self._sign_in_task.cancel()  # nobody has to answer the window first
        tasks = {*self._requests.values(), *self._fetches.values()}
        if tasks:
            done, _ = await asyncio.wait(tasks, timeout=_STOP_SECONDS)
            for task in done:
                if not task.cancelled():
                    task.result()

    async def _stop(self) -> None:
        """Stop every task, answer every request, and close the sessions."""
        tasks = {*self._requests.values(), *self._fetches.values()}
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)
        sessions = [*self._old_sessions, *([self._session] if self._session else [])]
        for session in sessions:
            await session.aclose()
        try:
            self._evidence.interrupt_running()
            for request in self._case.open_requests():
                if request.kind == "close":
                    self._case.finish_request(request.id)
                elif self._stopping.is_set():
                    self._case.finish_request(request.id, error=_CLOSED)
        except sqlite3.Error:
            # Without a usable database, the error that stopped the collector matters more.
            _LOGGER.warning("The end of the collection could not be recorded", exc_info=True)

    # ---------------------------------------------------------------- requests

    def _take_requests(self) -> None:
        """Start working on the requests that can be answered now, oldest first."""
        for request in self._case.open_requests():
            if request.id in self._requests:
                continue
            if request.kind == "close":
                self._stopping.set()
                return
            if request.kind == "sign_in":
                if self._sign_in_task is None or self._sign_in_task.done():
                    self._sign_in_task = self._answer(request, self._sign_in(request))
            elif self._session is None:
                continue  # answered after the first sign-in
            elif request.kind == "add_user":
                self._answer(request, self._add_user(str(request.payload["user"])))
            elif request.kind == "fetch":
                self._answer(request, self._fetch_now(request.payload.get("target_id")))
            else:
                self._case.finish_request(request.id, error=f"Unknown request {request.kind}")

    def _answer(
        self, request: Request, work: Coroutine[Any, Any, dict[str, Any]]
    ) -> asyncio.Task[None]:
        """Start *work* and record its result, or its error, as the request's answer."""

        async def answer() -> None:
            try:
                result = await work
            except (CaseError, SignInNeeded, Unreachable) as error:
                self._refuse(request, str(error))
            except Refused as error:
                self._refuse(request, f"Microsoft answered {error.status}: {error.message}")
            except OSError, sqlite3.Error:
                raise
            except Exception as error:
                _LOGGER.exception("The request %s failed", request.kind)
                self._refuse(request, f"Unexpected error: {error!r}")
            else:
                self._case.finish_request(request.id, result=result)

        task = asyncio.create_task(answer())
        self._requests[request.id] = task
        return task

    def _refuse(self, request: Request, error: str) -> None:
        """Answer a request with an error."""
        _LOGGER.warning("The request %s was not carried out: %s", request.kind, error)
        self._case.finish_request(request.id, error=error)

    async def _sign_in(self, request: Request) -> dict[str, Any]:
        """Sign in with the request's options, and use and save them if that succeeds."""
        options = SignInOptions(**request.payload["options"])
        session = self._make_session(replace(self._case.info(), options=options))
        try:
            signed_in = await session.sign_in(consent=bool(request.payload.get("consent")))
        except BaseException:
            await session.aclose()
            raise
        if self._session is not None:
            self._old_sessions.append(self._session)  # a fetch may still use it
        self._session = session
        self._paused = False
        details = {
            "account": signed_in.account,
            "partner_error": signed_in.partner_error,
            "missing_details": _missing_details(signed_in),
        }
        self._case.set_options(options)
        self._case.set_collector_state(**details, paused_reason=None)
        self._wanted.update(pair for pair in self._pairs() if self._is_kept_current(pair))
        _LOGGER.info("Signed in as %s", signed_in.account)
        return details

    async def _add_user(self, user: str) -> dict[str, Any]:
        """Look a user up, and add it as a target."""
        session = self._usable_session()
        note = None
        try:
            response = await session.get(user_url(user))
        except SignInNeeded as error:
            self._pause(session, str(error))
            raise
        except Refused as error:
            if error.status != 404:
                raise
            if not _GUID.fullmatch(user):
                raise CaseError(f"There is no user {user} in the tenant.") from error
            note = "Not found in the tenant when it was added"
            target, added = self._case.add_target("user", user, None, None, note=note)
        else:
            record = _user_object(response)
            target, added = self._case.add_target(
                "user", record["id"], record.get("userPrincipalName"), record.get("displayName")
            )
            if added:
                fetch = self._evidence.start_fetch(TARGET_USER, target.id, None, None)
                self._evidence.save_page(fetch, TARGET_USER, response, [record])
                self._evidence.finish_fetch(fetch, "succeeded")
                self._due_at[_Pair(TARGET_USER, target)] = self._now() + self._interval
        if added:
            _LOGGER.info("Added the user %s (%s)", target.username, target.object_id)
            self._wanted.update(
                pair for pair in self._pairs() if pair.target == target and pair not in self._due_at
            )
        return {
            "target_id": target.id,
            "username": target.username,
            "display_name": target.display_name,
            "object_id": target.object_id,
            "added": added,
            "warning": None
            if note is None
            else "The user was not found in the tenant. Its sign-ins may still be available.",
        }

    async def _fetch_now(self, target_id: int | None) -> dict[str, Any]:
        """Make one target, or everything, due at once."""
        self._usable_session()
        pairs = [
            pair
            for pair in self._pairs()
            if self._is_kept_current(pair)
            and (target_id is None or (pair.target is not None and pair.target.id == target_id))
        ]
        self._wanted.update(pairs)
        return {"targets": len({pair.target.id for pair in pairs if pair.target is not None})}

    def _usable_session(self) -> CollectorSession:
        """Return the session, or raise when somebody has to sign in first."""
        if self._session is None or self._paused:
            raise SignInNeeded(
                "Collection is paused until somebody signs in. "
                "Run 'm365-incident-response-tools sign-in'."
            )
        return self._session

    # ---------------------------------------------------------------- fetches

    def _pairs(self) -> list[_Pair]:
        """Return everything the case collects."""
        pairs = [_Pair(evidence, None) for evidence in EVIDENCE if evidence.target_type is None]
        for target in self._case.targets():
            pairs.extend(_Pair(evidence, target) for evidence in for_target(target.type))
        return pairs

    def _is_kept_current(self, pair: _Pair) -> bool:
        """Tell whether evidence is still to be fetched: again and again, or the first time."""
        return pair.evidence.repeats or self._last_success(pair) is None

    def _last_success(self, pair: _Pair) -> object | None:
        """Return the pair's last good fetch, if there is one."""
        return self._evidence.last_success(
            pair.evidence, None if pair.target is None else pair.target.id
        )

    def _start_fetches(self) -> None:
        """Start every fetch that is due and not running."""
        session = self._session
        if session is None or self._paused:
            return
        now = self._now()
        for pair in self._pairs():
            due = pair in self._wanted or (pair in self._due_at and self._due_at[pair] <= now)
            if due and pair not in self._fetches:
                self._wanted.discard(pair)
                self._due_at[pair] = now + self._interval
                self._fetches[pair] = asyncio.create_task(self._fetch(session, pair))

    async def _fetch(self, session: CollectorSession, pair: _Pair) -> None:
        """Run one fetch, and decide whether the clock starts it again."""
        evidence, target = pair.evidence, pair.target
        name = "the tenant" if target is None else target.username or target.object_id
        try:
            fetch, retry_after = await run_fetch(
                self._evidence,
                _StoppableSession(session, self._stopping),
                evidence,
                target,
                limiter=self._limiter,
                now=self._now,
            )
        except SignInNeeded as error:
            self._wanted.add(pair)
            self._pause(session, str(error))
            return
        except OSError, sqlite3.Error:
            raise
        except Exception as error:
            _LOGGER.exception("Fetching %s of %s failed", evidence.title, name)
            last = self._evidence.last_fetch(evidence, None if target is None else target.id)
            if last is not None and last.outcome == "running":
                self._evidence.finish_fetch(last.id, "failed", f"Unexpected error: {error!r}")
            return
        _LOGGER.info(
            "Fetched %s of %s: %s%s",
            evidence.title,
            name,
            fetch.outcome,
            "" if fetch.reason is None else f" ({fetch.reason})",
        )
        if fetch.outcome == "unavailable" or not self._is_kept_current(pair):
            self._due_at.pop(pair, None)
        elif retry_after is not None:
            # azure-auth has given up by now. Its retries waited as long as Microsoft asked, too.
            self._due_at[pair] = self._now() + retry_after
            _LOGGER.info(
                "Trying %s of %s again in %d seconds, as Microsoft asks",
                evidence.title,
                name,
                retry_after.total_seconds(),
            )
        await session.flush()

    def _pause(self, session: CollectorSession, reason: str) -> None:
        """Stop fetching until the next sign-in.

        Args:
            session: The session that needs it. One that was replaced meanwhile is ignored.
            reason: Why.
        """
        if session is self._session and not self._paused:
            self._paused = True
            self._case.set_collector_state(paused_reason=reason)
            _LOGGER.warning("Paused until somebody signs in: %s", reason)


def _missing_details(signed_in: SignedIn) -> str | None:
    """Say which details the evidence lacks because the optional permission is missing."""
    if signed_in.granted is None:
        return (
            "It is not known whether sign-ins include their Conditional Access policies: Entra "
            "did not say which permissions are granted."
        )
    if CONDITIONAL_ACCESS_SCOPE in signed_in.granted:
        return None
    return (
        "Sign-ins do not include their Conditional Access policies: the permission "
        f"{CONDITIONAL_ACCESS_SCOPE} is not granted. "
        "'m365-incident-response-tools sign-in --consent' asks for it."
    )


def _user_object(response: RawResponse) -> dict[str, Any]:
    """Return the user object in a response.

    Raises:
        CaseError: If the response holds something else.
    """
    try:
        record = json.loads(response.body)
    except ValueError:
        record = None
    if not isinstance(record, dict) or not isinstance(record.get("id"), str):
        raise CaseError("Microsoft's answer could not be read: it is not a user object.")
    return record
