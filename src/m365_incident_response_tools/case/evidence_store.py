"""Saving evidence: every fetch, every response unchanged, and the records in them."""

from __future__ import annotations

import hashlib
import json
import sqlite3
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from m365_incident_response_tools.case.store import CaseStore
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.times import to_text, utc_now


@dataclass(frozen=True)
class RawResponse:
    """One HTTP response from Microsoft.

    Attributes:
        url: The URL that was requested.
        received_at: When the response had arrived, as UTC text.
        status: The HTTP status.
        headers: The response headers.
        body: The body as received, after HTTP decompression.
        account: The account whose token the request carried, if known.
        exact: Whether *body* is what Microsoft sent. False when only its content was kept, as
            for an error response that azure-auth had already parsed.
    """

    url: str
    received_at: str
    status: int
    headers: dict[str, str]
    body: bytes
    account: str | None
    exact: bool = True


@dataclass(frozen=True)
class Fetch:
    """One attempt to bring one kind of evidence up to date. Times are UTC text.

    Attributes:
        outcome: ``running``, ``succeeded``, ``failed``, ``unavailable``, ``paused`` or
            ``interrupted``.
        reason: Why it did not succeed, or None.
    """

    id: int
    evidence: str
    target_id: int | None
    period_start: str | None
    period_end: str | None
    started_at: str
    finished_at: str | None
    outcome: str
    reason: str | None


class EvidenceStore:
    """The evidence part of a case database."""

    def __init__(self, case: CaseStore, *, now: Callable[[], datetime] = utc_now) -> None:
        """Work in *case*, which stays the caller's to close.

        Args:
            case: The open case.
            now: Returns the current time.
        """
        self.case = case
        self._now = now

    # ---------------------------------------------------------------- fetches

    def start_fetch(
        self,
        evidence: EvidenceType,
        target_id: int | None,
        period_start: datetime | None,
        period_end: datetime | None,
    ) -> int:
        """Record that a fetch starts now.

        Args:
            evidence: The kind of evidence.
            target_id: The target, or None for the whole tenant.
            period_start: Start of the period asked for, if the evidence has one.
            period_end: End of that period.

        Returns:
            The fetch's number.
        """
        cursor = self.case.connection.execute(
            "INSERT INTO fetches (evidence, target_id, period_start, period_end, started_at, "
            "outcome) VALUES (?, ?, ?, ?, ?, 'running')",
            (
                evidence.key,
                target_id,
                None if period_start is None else to_text(period_start),
                None if period_end is None else to_text(period_end),
                to_text(self._now()),
            ),
        )
        assert cursor.lastrowid is not None  # noqa: S101 (an INSERT always sets it)
        return cursor.lastrowid

    def finish_fetch(self, fetch_id: int, outcome: str, reason: str | None = None) -> None:
        """Record how a fetch ended.

        Args:
            fetch_id: The fetch's number.
            outcome: See :class:`Fetch`.
            reason: Why it did not succeed.
        """
        self.case.connection.execute(
            "UPDATE fetches SET finished_at = ?, outcome = ?, reason = ? WHERE id = ?",
            (to_text(self._now()), outcome, reason, fetch_id),
        )

    def interrupt_running(self) -> None:
        """Mark the fetches that a collector left running when it stopped."""
        self.case.connection.execute(
            "UPDATE fetches SET finished_at = ?, outcome = 'interrupted', "
            "reason = 'The collector stopped' WHERE outcome = 'running'",
            (to_text(self._now()),),
        )

    def fetch(self, fetch_id: int) -> Fetch:
        """Return one fetch as it is now."""
        row = self.case.connection.execute(
            "SELECT * FROM fetches WHERE id = ?", (fetch_id,)
        ).fetchone()
        return Fetch(**dict(row))

    def last_fetch(self, evidence: EvidenceType, target_id: int | None) -> Fetch | None:
        """Return the newest fetch of a kind of evidence for a target, if there is one."""
        return self._newest_fetch(evidence, target_id, "true")

    def last_ended(self, evidence: EvidenceType, target_id: int | None) -> Fetch | None:
        """Return the newest fetch that is not running any more, if there is one."""
        return self._newest_fetch(evidence, target_id, "outcome <> 'running'")

    def last_success(self, evidence: EvidenceType, target_id: int | None) -> Fetch | None:
        """Return the newest fetch that succeeded, if there is one."""
        return self._newest_fetch(evidence, target_id, "outcome = 'succeeded'")

    def covered(self, evidence: EvidenceType, target_id: int | None) -> list[tuple[str, str]]:
        """Return the periods whose records were fetched completely, as UTC text.

        Args:
            evidence: The kind of evidence.
            target_id: The target, or None for the whole tenant.

        Returns:
            Start and end of each period, in time order. Periods that touch are joined. Empty
            for evidence without a period.
        """
        rows = self.case.connection.execute(
            "SELECT period_start, period_end FROM fetches WHERE evidence = ? AND target_id IS ? "
            "AND outcome = 'succeeded' AND period_start IS NOT NULL ORDER BY period_start",
            (evidence.key, target_id),
        )
        periods: list[tuple[str, str]] = []
        for start, end in rows:
            if periods and start <= periods[-1][1]:
                periods[-1] = (periods[-1][0], max(periods[-1][1], end))
            else:
                periods.append((start, end))
        return periods

    def _newest_fetch(
        self, evidence: EvidenceType, target_id: int | None, condition: str
    ) -> Fetch | None:
        """Return the newest fetch that meets an SQL condition."""
        row = self.case.connection.execute(
            f"SELECT * FROM fetches WHERE evidence = ? AND target_id IS ? AND {condition} "  # noqa: S608
            "ORDER BY id DESC LIMIT 1",
            (evidence.key, target_id),
        ).fetchone()
        return None if row is None else Fetch(**dict(row))

    # ---------------------------------------------------------------- responses and records

    def save_page(
        self,
        fetch_id: int,
        evidence: EvidenceType,
        response: RawResponse,
        records: list[dict[str, Any]],
    ) -> int:
        """Save a response and its records, all of it or nothing.

        A log record equal to its newest saved version is skipped, and a different one is added
        as a new version. For evidence of which only the current state is kept, the record
        replaces the older one, and a target's response replaces that target's previous one.

        Args:
            fetch_id: The fetch that asked for it.
            evidence: The kind of evidence.
            response: The response.
            records: The JSON objects in it.

        Returns:
            How many records are new or different.

        Raises:
            KeyError: If a record has no ``id``.
        """
        with self.case.transaction() as connection:
            response_id = self._add_response(connection, fetch_id, response)
            changed = sum(
                self._save_record(connection, evidence, response_id, response, record)
                for record in records
            )
            if not evidence.keep_versions and evidence.target_type is not None:
                self._drop_earlier_responses(connection, fetch_id, response_id)
        return changed

    def save_error_response(self, fetch_id: int, response: RawResponse) -> None:
        """Save a response that holds an error and no records."""
        with self.case.transaction() as connection:
            self._add_response(connection, fetch_id, response)

    def body(self, response_id: int) -> bytes:
        """Return the body of a saved response, as it was received."""
        row = self.case.connection.execute(
            "SELECT data FROM bodies JOIN responses USING (sha256) WHERE responses.id = ?",
            (response_id,),
        ).fetchone()
        return zlib.decompress(row["data"])

    @staticmethod
    def _add_response(connection: sqlite3.Connection, fetch_id: int, response: RawResponse) -> int:
        """Add a response, and its body unless an equal one is stored already."""
        digest = hashlib.sha256(response.body).hexdigest()
        connection.execute(
            "INSERT INTO bodies (sha256, data) VALUES (?, ?) ON CONFLICT DO NOTHING",
            (digest, zlib.compress(response.body)),
        )
        cursor = connection.execute(
            "INSERT INTO responses (fetch_id, url, received_at, status, headers, account, sha256, "
            "exact) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                fetch_id,
                response.url,
                response.received_at,
                response.status,
                json.dumps(response.headers),
                response.account,
                digest,
                response.exact,
            ),
        )
        assert cursor.lastrowid is not None  # noqa: S101 (an INSERT always sets it)
        return cursor.lastrowid

    @staticmethod
    def _save_record(
        connection: sqlite3.Connection,
        evidence: EvidenceType,
        response_id: int,
        response: RawResponse,
        record: dict[str, Any],
    ) -> bool:
        """Save one record; see :meth:`save_page`.

        Returns:
            Whether it is new or differs from the newest saved version.
        """
        record_id = str(record["id"])
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":"))
        content_hash = hashlib.sha256(canonical.encode()).hexdigest()
        # The table and column names in these statements come from the evidence definitions.
        newest = connection.execute(
            f'SELECT version, content_hash FROM "{evidence.table}" WHERE record_id = ? '  # noqa: S608
            "ORDER BY version DESC LIMIT 1",
            (record_id,),
        ).fetchone()
        changed = newest is None or newest["content_hash"] != content_hash
        if evidence.keep_versions:
            if not changed:
                return False
            version = 1 if newest is None else newest["version"] + 1
        else:
            # Replaced even when equal, so that the record's link is to the newest response.
            connection.execute(
                f'DELETE FROM "{evidence.table}" WHERE record_id = ?',  # noqa: S608
                (record_id,),
            )
            version = 1
        names = "".join(f', "{column.name}"' for column in evidence.columns)
        connection.execute(
            f'INSERT INTO "{evidence.table}" (record_id, version, response_id, collected_at, '  # noqa: S608
            f"content_hash, json{names}) VALUES (?, ?, ?, ?, ?, ?{', ?' * len(evidence.columns)})",
            (
                record_id,
                version,
                response_id,
                response.received_at,
                content_hash,
                json.dumps(record),
                *(column.value(record) for column in evidence.columns),
            ),
        )
        return changed

    @staticmethod
    def _drop_earlier_responses(
        connection: sqlite3.Connection, fetch_id: int, response_id: int
    ) -> None:
        """Delete the earlier good responses for the same evidence and target as a fetch."""
        connection.execute(
            "DELETE FROM responses WHERE id <> ? AND status < 400 AND fetch_id IN ("
            "SELECT earlier.id FROM fetches AS earlier JOIN fetches AS this "
            "ON earlier.evidence = this.evidence AND earlier.target_id = this.target_id "
            "WHERE this.id = ?)",
            (response_id, fetch_id),
        )
        connection.execute("DELETE FROM bodies WHERE sha256 NOT IN (SELECT sha256 FROM responses)")
