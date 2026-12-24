"""The functions behind the commands that read a case.

They change nothing and need no collector. Like those in ``operations.py``, they return data
and raise :class:`CaseError` with a message for the user.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Literal

from m365_incident_response_tools.case.evidence_store import EvidenceStore
from m365_incident_response_tools.case.folders import case_folders, cases_dir
from m365_incident_response_tools.case.store import CaseStore, Target, check_sqlite_version
from m365_incident_response_tools.collector.process import is_running
from m365_incident_response_tools.config.schema import Settings
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.registry import EVIDENCE, for_target
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import ALL_USERS, TARGET_USER
from m365_incident_response_tools.operations import resolve_case
from m365_incident_response_tools.times import to_text

State = Literal["queued", "downloading", "up to date", "paused", "failed", "unavailable"]


@dataclass(frozen=True)
class EvidenceStatus:
    """How far the collection of one kind of evidence is.

    Attributes:
        evidence: The kind of evidence.
        title: Its name for the screen.
        target: The target's username or object ID, or None for the whole tenant.
        state: What is going on with it.
        records: How many records there are.
        current_as_of: When the last good fetch started, as UTC text, or None.
        reason: Why there is a problem, or None.
    """

    evidence: str
    title: str
    target: str | None
    state: State
    records: int
    current_as_of: str | None
    reason: str | None


@dataclass(frozen=True)
class CaseStatus:
    """The state of a case, its collector and its evidence.

    Attributes:
        case: The case's name.
        tenant_id: The tenant's ID.
        tenant_domain: The tenant's domain name.
        open: Whether the case is open.
        collector_running: Whether its collector runs.
        account: The account of the last sign-in.
        partner_error: Why the partner account is not used, when it was tried and refused.
        missing_details: Details the evidence lacks because a permission is missing.
        paused_reason: Why collection waits for somebody to sign in, or None.
        evidence: The state of each kind of evidence.
    """

    case: str
    tenant_id: str
    tenant_domain: str
    open: bool
    collector_running: bool
    account: str | None
    partner_error: str | None
    missing_details: str | None
    paused_reason: str | None
    evidence: list[EvidenceStatus]


@dataclass(frozen=True)
class CaseSummary:
    """One line in the list of cases. A case that cannot be read has only a name and an error."""

    name: str
    tenant_domain: str | None
    open: bool
    collector_running: bool
    created_at: str | None
    error: str | None


@dataclass(frozen=True)
class Listing:
    """Collected records, and whether they are all there is.

    Attributes:
        records: The newest version of each record: its ``id``, its search columns, the number
            of ``versions``, and the whole object in ``raw``.
        evidence: The state of the evidence the records come from.
        complete: False when records may be missing. ``evidence`` says why.
    """

    records: list[dict[str, Any]]
    evidence: list[EvidenceStatus]
    complete: bool


# -------------------------------------------------------------------- status


def case_status(settings: Settings, case: str | None) -> CaseStatus:
    """Return the state of a case.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.

    Returns:
        The state.

    Raises:
        CaseError: If the case cannot be found or read.
    """
    with CaseStore.open(resolve_case(settings, case), read_only=True) as store:
        info, state = store.info(), store.collector_state()
        evidence = [
            _evidence_status(store, kind, None) for kind in EVIDENCE if kind.target_type is None
        ]
        for target in store.targets():
            evidence.extend(
                _evidence_status(store, kind, target) for kind in for_target(target.type)
            )
        return CaseStatus(
            case=store.folder.name,
            tenant_id=info.tenant_id,
            tenant_domain=info.tenant_domain,
            open=info.closed_at is None,
            collector_running=is_running(store.folder),
            account=state.account,
            partner_error=state.partner_error,
            missing_details=state.missing_details,
            paused_reason=state.paused_reason,
            evidence=evidence,
        )


def list_cases(settings: Settings) -> list[CaseSummary]:
    """Return every case, sorted by name."""
    check_sqlite_version()
    found = []
    for folder in case_folders(cases_dir(settings)):
        running = is_running(folder)
        try:
            with CaseStore.open(folder, read_only=True) as store:
                info = store.info()
        except CaseError as error:
            found.append(CaseSummary(folder.name, None, False, running, None, str(error)))
        else:
            found.append(
                CaseSummary(
                    name=folder.name,
                    tenant_domain=info.tenant_domain,
                    open=info.closed_at is None,
                    collector_running=running,
                    created_at=info.created_at,
                    error=None,
                )
            )
    return found


def _evidence_status(
    store: CaseStore, evidence: EvidenceType, target: Target | None
) -> EvidenceStatus:
    """Work out the state of one kind of evidence for one target."""
    fetches = EvidenceStore(store)
    target_id = None if target is None else target.id
    success = fetches.last_success(evidence, target_id)
    last = fetches.last_fetch(evidence, target_id)
    ended = fetches.last_ended(evidence, target_id)
    paused = store.collector_state().paused_reason

    state: State = "queued" if success is None else "up to date"
    reason = None
    if paused is not None and (evidence.repeats or success is None):
        state, reason = "paused", paused
    elif last is not None and last.outcome == "running" and success is None:
        if is_running(store.folder):
            state = "downloading"
        else:
            reason = "The collector stopped"
    elif ended is not None:
        # While a fetch is repeated, this is still the outcome of the one before it.
        if ended.outcome == "failed":
            state = "failed"
        elif ended.outcome == "unavailable":
            state = "unavailable"
        elif ended.outcome == "paused":
            state = "paused"
        if state != "up to date":
            reason = ended.reason
    return EvidenceStatus(
        evidence=evidence.key,
        title=evidence.title,
        target=None if target is None else target.username or target.object_id,
        state=state,
        records=_count(store, evidence, target),
        current_as_of=None if success is None else success.started_at,
        reason=reason,
    )


def _count(store: CaseStore, evidence: EvidenceType, target: Target | None) -> int:
    """Count the records of a kind of evidence, for a target if there is one."""
    # Table and column names in this module come from the evidence definitions.
    query = f'SELECT count(DISTINCT record_id) FROM "{evidence.table}"'  # noqa: S608
    values: tuple[str, ...] = ()
    if target is not None:
        query += f' WHERE lower("{evidence.target_column}") = ?'
        values = (target.object_id,)
    return int(store.connection.execute(query, values).fetchone()[0])


# -------------------------------------------------------------------- lists


def show_users(settings: Settings, case: str | None) -> Listing:
    """List the collected users by username.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.

    Returns:
        The users.

    Raises:
        CaseError: If the case cannot be found or read.
    """
    with CaseStore.open(resolve_case(settings, case), read_only=True) as store:
        behind = [_evidence_status(store, ALL_USERS, None)]
        behind.extend(
            _evidence_status(store, TARGET_USER, target)
            for target in store.targets()
            if target.type == TARGET_USER.target_type
        )
        return _listing(store, ALL_USERS, behind, [], "lower(username), record_id")


def show_sign_ins(
    settings: Settings,
    case: str | None,
    *,
    user: str | None = None,
    ip: str | None = None,
    since: datetime | None = None,
    until: datetime | None = None,
    failed: bool = False,
) -> Listing:
    """List the collected interactive sign-ins, newest first.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.
        user: Only those of this target, by username or object ID.
        ip: Only those from this IP address.
        since: Only those at this time or later.
        until: Only those before the end of this second.
        failed: Only those that did not succeed.

    Returns:
        The sign-ins.

    Raises:
        CaseError: If the case cannot be found or read, or sign-ins are not collected for
            *user*, or for anybody.
    """
    evidence = INTERACTIVE_SIGN_INS
    with CaseStore.open(resolve_case(settings, case), read_only=True) as store:
        targets = [target for target in store.targets() if target.type == evidence.target_type]
        if not targets:
            raise CaseError(
                "Sign-ins are collected for chosen users, and this case has no user yet. "
                "To add one: m365irt add user USER"
            )
        conditions: list[tuple[str, str | int]] = []
        if user is not None:
            targets = [target for target in targets if target.is_named(user)]
            if not targets:
                raise CaseError(
                    f"Sign-ins of {user.strip()} are not collected in this case. To add the "
                    f"user: m365irt add user {user.strip()}"
                )
            conditions.append((f'lower("{evidence.target_column}") = ?', targets[0].object_id))
        if ip is not None:
            conditions.append(("lower(ip_address) = ?", ip.strip().lower()))
        # Microsoft's times can have fractions of a second. Without the final "Z", a time in
        # whole seconds sorts before every time in that second.
        if since is not None:
            conditions.append(("time >= ?", to_text(since).rstrip("Z")))
        if until is not None:
            end = until + timedelta(seconds=1)
            conditions.append(("time < ?", to_text(end).rstrip("Z")))
        if failed:
            conditions.append(("error_code IS NOT ?", 0))
        behind = [_evidence_status(store, evidence, target) for target in targets]
        return _listing(store, evidence, behind, conditions, "time DESC, record_id")


def _listing(
    store: CaseStore,
    evidence: EvidenceType,
    behind: list[EvidenceStatus],
    conditions: list[tuple[str, str | int]],
    order: str,
) -> Listing:
    """Read the newest version of every record that meets the conditions.

    Args:
        store: The open case.
        evidence: The kind of evidence, for its table and columns.
        behind: The state of the evidence the records come from.
        conditions: SQL conditions with one value each.
        order: The SQL order.

    Returns:
        The records.
    """
    where = " AND ".join(["newer = 1", *(condition for condition, _ in conditions)])
    rows = store.connection.execute(
        "SELECT * FROM (SELECT *, "  # noqa: S608
        "row_number() OVER (PARTITION BY record_id ORDER BY version DESC) AS newer, "
        "count(*) OVER (PARTITION BY record_id) AS versions "
        f'FROM "{evidence.table}") WHERE {where} ORDER BY {order}',
        [value for _, value in conditions],
    )
    records = [
        {
            "id": row["record_id"],
            **{column.name: row[column.name] for column in evidence.columns},
            "versions": row["versions"],
            "raw": json.loads(row["json"]),
        }
        for row in rows
    ]
    return Listing(records, behind, all(status.state == "up to date" for status in behind))
