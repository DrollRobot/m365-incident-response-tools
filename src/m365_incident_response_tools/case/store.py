"""The case database: the case itself, its targets, requests to the collector, and its state.

Commands and the collector are separate processes that share this SQLite database. In WAL mode
a process can read while another one writes, and SQLite makes simultaneous writers wait for
each other.
"""

from __future__ import annotations

import json
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Self

from m365_incident_response_tools.case.folders import DATABASE_NAME
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.registry import EVIDENCE
from m365_incident_response_tools.times import to_text, utc_now

SCHEMA_VERSION = 1
"""Version of the tables. A change to them raises it."""

_BUSY_MILLISECONDS = 10_000
"""How long a write waits for another process's write to end."""

_SCHEMA = """
CREATE TABLE case_info (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    name TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    tenant_domain TEXT NOT NULL,
    cloud TEXT NOT NULL,
    created_at TEXT NOT NULL,
    closed_at TEXT,
    package_version TEXT NOT NULL,
    options TEXT NOT NULL,
    fetch_minutes INTEGER NOT NULL
);
CREATE TABLE collector_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    account TEXT,
    partner_error TEXT,
    missing_details TEXT,
    paused_reason TEXT
);
INSERT INTO collector_state (id) VALUES (1);
CREATE TABLE targets (
    id INTEGER PRIMARY KEY,
    type TEXT NOT NULL,
    object_id TEXT NOT NULL,
    username TEXT,
    display_name TEXT,
    added_at TEXT NOT NULL,
    note TEXT,
    UNIQUE (type, object_id)
);
CREATE TABLE requests (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    payload TEXT NOT NULL,
    created_at TEXT NOT NULL,
    finished_at TEXT,
    error TEXT,
    result TEXT,
    seen INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE fetches (
    id INTEGER PRIMARY KEY,
    evidence TEXT NOT NULL,
    target_id INTEGER REFERENCES targets (id),
    period_start TEXT,
    period_end TEXT,
    started_at TEXT NOT NULL,
    finished_at TEXT,
    outcome TEXT NOT NULL,
    reason TEXT
);
CREATE INDEX fetches_newest ON fetches (evidence, target_id, id);
CREATE TABLE bodies (
    sha256 TEXT PRIMARY KEY,
    data BLOB NOT NULL
);
CREATE TABLE responses (
    id INTEGER PRIMARY KEY,
    fetch_id INTEGER NOT NULL REFERENCES fetches (id),
    url TEXT NOT NULL,
    received_at TEXT NOT NULL,
    status INTEGER NOT NULL,
    headers TEXT NOT NULL,
    account TEXT,
    sha256 TEXT NOT NULL REFERENCES bodies (sha256),
    exact INTEGER NOT NULL
);
CREATE INDEX responses_fetch ON responses (fetch_id);
CREATE INDEX responses_body ON responses (sha256);
"""


@dataclass(frozen=True)
class SignInOptions:
    """How the collector signs in to the tenant. It never holds a password or a token.

    Attributes:
        username: An account in the tenant, or None with a partner account alone.
        partner: A partner account that reaches the tenant through GDAP, or None.
        cache: ``memory`` or ``disk``: where azure-auth keeps the sign-in.
    """

    username: str | None
    partner: str | None
    cache: str


@dataclass(frozen=True)
class CaseInfo:
    """What is known about the case itself. Times are UTC text."""

    name: str
    tenant_id: str
    tenant_domain: str
    cloud: str
    created_at: str
    closed_at: str | None
    package_version: str
    options: SignInOptions
    fetch_minutes: int


@dataclass(frozen=True)
class Target:
    """Something in the tenant that the user added to the case.

    Attributes:
        id: Its number in this case.
        type: The kind of target, such as ``user``.
        object_id: Its Entra object ID, in lower case.
        username: Its username when it was added, if known.
        display_name: Its display name when it was added, if known.
        added_at: When it was added.
        note: Something the user should know about it, or None.
    """

    id: int
    type: str
    object_id: str
    username: str | None
    display_name: str | None
    added_at: str
    note: str | None

    def is_named(self, name: str) -> bool:
        """Tell whether *name* is the target's username or object ID, in any letter case."""
        return name.strip().lower() in (self.object_id, (self.username or "").lower())


@dataclass(frozen=True)
class Request:
    """Something a command asked the collector to do, and what came of it."""

    id: int
    kind: str
    payload: dict[str, Any]
    created_at: str
    finished_at: str | None
    error: str | None
    result: dict[str, Any] | None


@dataclass(frozen=True)
class CollectorState:
    """What the collector last reported about its sign-in.

    Attributes:
        account: The account it is signed in with.
        partner_error: Why the partner account was not used, when it was tried and refused.
        missing_details: Details the evidence lacks because a permission is missing.
        paused_reason: Why collection waits for somebody to sign in, or None.
    """

    account: str | None
    partner_error: str | None
    missing_details: str | None
    paused_reason: str | None


def check_sqlite_version(version: tuple[int, int, int] | None = None) -> None:
    """Refuse a SQLite with the bug that can corrupt a database in WAL mode.

    The bug needs two connections that write or checkpoint at the same instant, which a command
    and the collector can do. It is fixed in 3.51.3, 3.50.7 and 3.44.6.

    Args:
        version: The version to check. Defaults to the one this Python uses.

    Raises:
        CaseError: If the version has the bug.
    """
    major, minor, patch = version or sqlite3.sqlite_version_info
    fixed = (
        (major, minor, patch) >= (3, 51, 3)
        or ((major, minor) == (3, 50) and patch >= 7)
        or ((major, minor) == (3, 44) and patch >= 6)
    )
    if not fixed:
        raise CaseError(
            f"This Python uses SQLite {major}.{minor}.{patch}, which has a bug that can corrupt "
            "a case. Install a Python with a fixed one ('uv python install 3.14'), then install "
            "this tool again with 'uv tool install --managed-python --reinstall'."
        )


def create_evidence_table(connection: sqlite3.Connection, evidence: EvidenceType) -> None:
    """Create the table of a kind of evidence, unless another kind made it already.

    Args:
        connection: The case database.
        evidence: The kind of evidence.
    """
    table = evidence.table
    columns = "".join(f', "{column.name}"' for column in evidence.columns)
    connection.execute(
        f'CREATE TABLE IF NOT EXISTS "{table}" ('
        "row_id INTEGER PRIMARY KEY, record_id TEXT NOT NULL, version INTEGER NOT NULL, "
        "response_id INTEGER NOT NULL REFERENCES responses (id), collected_at TEXT NOT NULL, "
        f"content_hash TEXT NOT NULL, json TEXT NOT NULL{columns}, UNIQUE (record_id, version))"
    )
    for column in evidence.columns:
        if column.indexed:
            connection.execute(
                f'CREATE INDEX IF NOT EXISTS "{table}_{column.name}" ON "{table}" ("{column.name}")'
            )


class CaseStore:
    """An open case database. Close it, or use it in a ``with`` block."""

    def __init__(self, folder: Path, connection: sqlite3.Connection) -> None:
        """Wrap an open connection; use :meth:`create` or :meth:`open` instead."""
        self.folder = folder
        self.connection = connection

    @classmethod
    def create(cls, folder: Path, info: CaseInfo) -> Self:
        """Create the database of a new case.

        Args:
            folder: The case's folder, which exists and holds no database.
            info: The case's details.

        Returns:
            The open database.

        Raises:
            CaseError: If this Python's SQLite cannot be used.
        """
        check_sqlite_version()
        store = cls(folder, cls._connect(folder / DATABASE_NAME))
        try:
            store.connection.execute("PRAGMA journal_mode = WAL")
            store.connection.executescript(f"BEGIN IMMEDIATE;{_SCHEMA}")
            for evidence in EVIDENCE:
                create_evidence_table(store.connection, evidence)
            store.connection.execute(
                "INSERT INTO case_info VALUES (1, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    info.name,
                    info.tenant_id,
                    info.tenant_domain,
                    info.cloud,
                    info.created_at,
                    info.closed_at,
                    info.package_version,
                    json.dumps(asdict(info.options)),
                    info.fetch_minutes,
                ),
            )
            store.connection.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")
            store.connection.execute("COMMIT")
        except BaseException:
            store.close()
            raise
        return store

    @classmethod
    def open(cls, folder: Path, *, read_only: bool = False) -> Self:
        """Open the database of an existing case.

        Args:
            folder: The case's folder.
            read_only: Refuse every change through this connection.

        Returns:
            The open database.

        Raises:
            CaseError: If there is no case in the folder, its database cannot be read or was
                made by a newer version, or this Python's SQLite cannot be used.
        """
        check_sqlite_version()
        path = folder / DATABASE_NAME
        if not path.is_file():
            raise CaseError(f"There is no case in {folder}.")
        store = cls(folder, cls._connect(path))
        try:
            version = store.connection.execute("PRAGMA user_version").fetchone()[0]
            if version == 0:  # set in the same transaction that creates the tables
                raise CaseError(f"The case in {folder} is not complete: creating it did not end.")
            if version > SCHEMA_VERSION:
                raise CaseError(
                    f"The case in {folder} was made by a newer version of this tool. "
                    "Update the tool to open it."
                )
            if read_only:
                store.connection.execute("PRAGMA query_only = ON")
        except BaseException:
            store.close()
            raise
        return store

    @staticmethod
    def _connect(path: Path) -> sqlite3.Connection:
        """Open a connection with the settings every connection needs.

        Args:
            path: The database file. SQLite creates it when it does not exist.

        Returns:
            The connection.

        Raises:
            CaseError: If the file cannot be opened or is not a database.
        """
        connection = None
        try:
            # isolation_level=None: transaction() starts transactions, not Python.
            connection = sqlite3.connect(path, isolation_level=None)
            connection.row_factory = sqlite3.Row
            connection.execute(f"PRAGMA busy_timeout = {_BUSY_MILLISECONDS}")
            connection.execute("PRAGMA foreign_keys = ON")
            connection.execute("PRAGMA synchronous = FULL")
        except sqlite3.DatabaseError as error:
            if connection is not None:
                connection.close()
            raise CaseError(f"The case database {path} cannot be read: {error}") from error
        return connection

    def close(self) -> None:
        """Close the connection."""
        self.connection.close()

    def __enter__(self) -> Self:
        """Enter a ``with`` block."""
        return self

    def __exit__(self, *error: object) -> None:
        """Close the connection at the end of the block."""
        self.close()

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Run the block as one change: all of it is saved, or none of it.

        Yields:
            The connection.
        """
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            yield self.connection
            self.connection.execute("COMMIT")
        except BaseException:
            # SQLite rolls back by itself after some errors, such as a full disk.
            if self.connection.in_transaction:
                self.connection.execute("ROLLBACK")
            raise

    # ---------------------------------------------------------------- the case

    def info(self) -> CaseInfo:
        """Return the case's details."""
        row = dict(self.connection.execute("SELECT * FROM case_info").fetchone())
        del row["id"]
        return CaseInfo(**{**row, "options": SignInOptions(**json.loads(row["options"]))})

    def set_options(self, options: SignInOptions) -> None:
        """Replace the sign-in options the case is opened with."""
        self.connection.execute("UPDATE case_info SET options = ?", (json.dumps(asdict(options)),))

    def set_closed(self, at: str | None) -> None:
        """Mark the case closed at a time, or open again with None."""
        self.connection.execute("UPDATE case_info SET closed_at = ?", (at,))

    # ---------------------------------------------------------------- targets

    def targets(self) -> list[Target]:
        """Return every target, in the order they were added."""
        rows = self.connection.execute("SELECT * FROM targets ORDER BY id")
        return [Target(**dict(row)) for row in rows]

    def add_target(
        self,
        target_type: str,
        object_id: str,
        username: str | None,
        display_name: str | None,
        *,
        note: str | None = None,
    ) -> tuple[Target, bool]:
        """Add a target, unless the case already has it.

        Args:
            target_type: The kind of target, such as ``user``.
            object_id: Its Entra object ID, in any letter case.
            username: Its username, if known.
            display_name: Its display name, if known.
            note: Something the user should know about it.

        Returns:
            The target, and whether it is new.
        """
        key = (target_type, object_id.lower())
        with self.transaction() as connection:
            added = connection.execute(
                "INSERT INTO targets (type, object_id, username, display_name, added_at, note) "
                "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO NOTHING",
                (*key, username, display_name, to_text(utc_now()), note),
            ).rowcount
            row = connection.execute(
                "SELECT * FROM targets WHERE type = ? AND object_id = ?", key
            ).fetchone()
        return Target(**dict(row)), added == 1

    # ---------------------------------------------------------------- requests

    def add_request(self, kind: str, payload: dict[str, Any]) -> int:
        """Ask the collector to do something.

        Args:
            kind: ``sign_in``, ``add_user``, ``fetch`` or ``close``.
            payload: What the request needs, as JSON values.

        Returns:
            The request's number, for :meth:`request`.
        """
        cursor = self.connection.execute(
            "INSERT INTO requests (kind, payload, created_at) VALUES (?, ?, ?)",
            (kind, json.dumps(payload), to_text(utc_now())),
        )
        assert cursor.lastrowid is not None  # noqa: S101 (an INSERT always sets it)
        return cursor.lastrowid

    def request(self, number: int) -> Request:
        """Return one request as it is now."""
        row = self.connection.execute("SELECT * FROM requests WHERE id = ?", (number,)).fetchone()
        return _request(row)

    def open_requests(self) -> list[Request]:
        """Return the requests that are not finished, oldest first."""
        rows = self.connection.execute(
            "SELECT * FROM requests WHERE finished_at IS NULL ORDER BY id"
        )
        return [_request(row) for row in rows]

    def unanswered_users(self) -> list[Request]:
        """Return the requests to add a user whose outcome no command has shown.

        Those are the ones that are still open, and the ones that failed after the command had
        stopped waiting. The oldest comes first.
        """
        rows = self.connection.execute(
            "SELECT * FROM requests WHERE kind = 'add_user' AND NOT seen "
            "AND (finished_at IS NULL OR error IS NOT NULL) ORDER BY id"
        )
        return [_request(row) for row in rows]

    def set_seen(self, number: int) -> None:
        """Record that a command has the answer to a request."""
        self.connection.execute("UPDATE requests SET seen = 1 WHERE id = ?", (number,))

    def finish_request(
        self, number: int, *, error: str | None = None, result: dict[str, Any] | None = None
    ) -> None:
        """Record what came of a request.

        Args:
            number: The request's number.
            error: Why it failed, or None when it succeeded.
            result: What it returned, as JSON values.
        """
        self.connection.execute(
            "UPDATE requests SET finished_at = ?, error = ?, result = ? WHERE id = ?",
            (
                to_text(utc_now()),
                error,
                None if result is None else json.dumps(result),
                number,
            ),
        )

    # ---------------------------------------------------------------- the collector's state

    def collector_state(self) -> CollectorState:
        """Return what the collector last reported about its sign-in."""
        row = dict(self.connection.execute("SELECT * FROM collector_state").fetchone())
        del row["id"]
        return CollectorState(**row)

    def set_collector_state(self, **changes: str | None) -> None:
        """Change some fields of :class:`CollectorState` and leave the others.

        Args:
            **changes: The new value of each field to change.
        """
        fields = asdict(self.collector_state())
        unknown = changes.keys() - fields.keys()
        if unknown:
            raise TypeError(f"Unknown collector state: {', '.join(sorted(unknown))}")
        fields.update(changes)
        self.connection.execute(
            "UPDATE collector_state SET account = :account, partner_error = :partner_error, "
            "missing_details = :missing_details, paused_reason = :paused_reason",
            fields,
        )


def _request(row: sqlite3.Row) -> Request:
    """Build a request from its row."""
    fields = dict(row)
    del fields["seen"]
    result = fields["result"]
    return Request(
        **{
            **fields,
            "payload": json.loads(fields["payload"]),
            "result": None if result is None else json.loads(result),
        }
    )
