"""One fetch: asking for a kind of evidence, saving every page, and recording how it ended."""

from __future__ import annotations

import asyncio
import json
import time
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import datetime, timedelta
from typing import Any, Protocol

from m365_incident_response_tools.case.evidence_store import EvidenceStore, Fetch, RawResponse
from m365_incident_response_tools.case.store import Target
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.times import from_text, utc_now

OVERLAP = timedelta(hours=24)
"""How far a fetch goes back before the last good one, for records Microsoft published late."""

_NO_LICENSE = "Authentication_RequestFromNonPremiumTenantOrB2CTenant"
"""Graph's error code for sign-in logs in a tenant without Entra ID P1 or P2."""


class SignInNeeded(Exception):
    """Nothing can be read until somebody signs in."""


class Unreachable(Exception):
    """Microsoft could not be reached, or did not answer."""


class FetchStopped(Exception):
    """The collector stops, so no further page is requested."""


class Refused(Exception):
    """Microsoft answered with an error status.

    Attributes:
        status: The HTTP status.
        code: Graph's error code, if the answer has one.
        message: Graph's error message.
        response: The answer, to be saved, or None when it is not known.
    """

    def __init__(
        self, status: int, code: str | None, message: str, response: RawResponse | None
    ) -> None:
        """Hold what is known about the answer."""
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.response = response

    @property
    def retry_after(self) -> timedelta | None:
        """How long Microsoft asks to wait, or None when it gives no number of seconds above 0."""
        value = "" if self.response is None else self.response.headers.get("retry-after", "")
        seconds = int(value) if value.isdecimal() else 0
        return timedelta(seconds=seconds) if seconds else None


class Session(Protocol):
    """A signed-in connection to one tenant."""

    async def get(self, url: str) -> RawResponse:
        """Send one GET request.

        Args:
            url: A URL relative to Graph's beta endpoint, or the link to a next page.

        Returns:
            The response, which has a success status.

        Raises:
            SignInNeeded: If somebody must sign in first.
            Refused: If Microsoft answered with an error status.
            Unreachable: If there was no answer.
            FetchStopped: If the collector stops.
        """
        ...


class RateLimiter:
    """Keeps requests below a number in any period of some seconds."""

    def __init__(
        self,
        count: int = 5,
        seconds: float = 10.0,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
    ) -> None:
        """Set the limit. The defaults are Microsoft's limit for sign-in logs."""
        self._seconds = seconds
        self._clock = clock
        self._sleep = sleep
        self._sent: deque[float] = deque(maxlen=count)
        self._lock = asyncio.Lock()

    async def wait(self) -> None:
        """Wait until one more request is allowed, and count it."""
        async with self._lock:
            if len(self._sent) == self._sent.maxlen:
                while (left := self._sent[0] + self._seconds - self._clock()) > 0:
                    await self._sleep(left)
            self._sent.append(self._clock())


def fetch_period(
    evidence: EvidenceType, last_success: Fetch | None, now: datetime
) -> datetime | None:
    """Return the start of the period that a fetch asks for.

    Args:
        evidence: The kind of evidence.
        last_success: The newest fetch of it that succeeded, if there is one.
        now: The current time.

    Returns:
        The start, or None when this evidence has no period.
    """
    if evidence.lookback is None:
        return None
    earliest = now - evidence.lookback
    if last_success is None:
        return earliest
    return max(earliest, from_text(last_success.started_at) - OVERLAP)


async def run_fetch(
    store: EvidenceStore,
    session: Session,
    evidence: EvidenceType,
    target: Target | None,
    *,
    limiter: RateLimiter,
    now: Callable[[], datetime] = utc_now,
) -> tuple[Fetch, timedelta | None]:
    """Bring one kind of evidence up to date.

    Every page is saved as it arrives. A fetch that fails keeps its pages, and the next one
    asks for the same period again.

    Args:
        store: Where the evidence is saved.
        session: The connection to the tenant.
        evidence: The kind of evidence.
        target: The target, or None for evidence of the whole tenant.
        limiter: The case's limit for sign-in log requests.
        now: Returns the current time.

    Returns:
        The finished fetch, whether it succeeded or not, and how long Microsoft asks to wait
        before the next try, if it does.

    Raises:
        SignInNeeded: If somebody must sign in. The fetch is recorded as paused.
    """
    target_id = None if target is None else target.id
    time_now = now()
    start = fetch_period(evidence, store.last_success(evidence, target_id), time_now)
    fetch_id = store.start_fetch(evidence, target_id, start, None if start is None else time_now)
    retry_after = None
    try:
        await _save_pages(
            store, session, evidence, evidence.first_url(target, start), fetch_id, limiter
        )
    except SignInNeeded as error:
        store.finish_fetch(fetch_id, "paused", str(error))
        raise
    except Refused as error:
        if error.response is not None:
            store.save_error_response(fetch_id, error.response)
        store.finish_fetch(fetch_id, *_refusal(evidence, error))
        retry_after = error.retry_after
    except FetchStopped as error:
        store.finish_fetch(fetch_id, "interrupted", str(error))
    except (Unreachable, _UnreadableAnswer) as error:
        store.finish_fetch(fetch_id, "failed", str(error))
    else:
        store.finish_fetch(fetch_id, "succeeded")
    return store.fetch(fetch_id), retry_after


class _UnreadableAnswer(Exception):
    """A response with a success status does not hold what Graph documents."""


async def _save_pages(
    store: EvidenceStore,
    session: Session,
    evidence: EvidenceType,
    first_url: str,
    fetch_id: int,
    limiter: RateLimiter,
) -> None:
    """Request and save the first page and every page after it."""
    url: str | None = first_url
    while url is not None:
        if evidence.limited:
            await limiter.wait()
        response = await session.get(url)
        try:
            records, url = _parse(evidence, response.body)
        except ValueError as error:
            store.save_error_response(fetch_id, response)
            raise _UnreadableAnswer(f"Microsoft's answer could not be read: {error}") from error
        store.save_page(fetch_id, evidence, response, records)


def _parse(evidence: EvidenceType, body: bytes) -> tuple[list[dict[str, Any]], str | None]:
    """Return the records in a body, and the link to the next page if there is one.

    Raises:
        ValueError: If the body is not JSON or does not hold records.
    """
    content = json.loads(body)
    if not isinstance(content, dict):
        raise ValueError("it is not a JSON object")
    records = [content] if evidence.single_object else content.get("value")
    if not isinstance(records, list):
        raise ValueError("it has no list of records")
    if not all(isinstance(record, dict) and record.get("id") for record in records):
        raise ValueError("a record has no ID")
    link = None if evidence.single_object else content.get("@odata.nextLink")
    if link is not None and not isinstance(link, str):
        raise ValueError("the link to the next page is not text")
    return records, link


def _refusal(evidence: EvidenceType, error: Refused) -> tuple[str, str]:
    """Return the outcome and the reason to record for an error status."""
    if error.status == 403 and error.code == _NO_LICENSE:
        return "unavailable", (
            "The tenant has no Entra ID P1 or P2 license, which Microsoft requires to read "
            f"sign-in logs: {error.message}"
        )
    if error.status == 403:
        return "unavailable", (
            "The account is not allowed to read this. Run 'm365-incident-response-tools sign-in' "
            f"with an account that has a role such as Security Reader: {error.message}"
        )
    if error.status == 404 and evidence.single_object:
        return "failed", f"The {evidence.target_type} was not found in the tenant"
    return "failed", f"Microsoft answered {error.status}: {error.message}"
