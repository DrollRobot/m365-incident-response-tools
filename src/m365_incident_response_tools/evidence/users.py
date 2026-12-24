"""User objects and password change dates: of all users once, and of the targets repeatedly.

Only the current state is kept. Changes to users are in the audit logs, not here.

The dates need a request of their own. Graph sends ``lastPasswordChangeDateTime`` only when
``$select`` names it. With ``$select=*`` as well, it leaves the property out without an error
(measured 2026-12-24). A ``$select`` that names every known property would leave out the ones
Microsoft adds later, and the user objects would no longer be complete.
"""

from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from urllib.parse import quote

from m365_incident_response_tools.evidence.definitions import Column, EvidenceType

if TYPE_CHECKING:
    from m365_incident_response_tools.case.store import Target

_COLUMNS = (
    Column("username", ("userPrincipalName",), indexed=True),
    Column("display_name", ("displayName",)),
    Column("mail", ("mail",)),
    Column("enabled", ("accountEnabled",)),
    Column("user_type", ("userType",)),
    Column("created", ("createdDateTime",)),
    Column("on_premises_sync", ("onPremisesSyncEnabled",)),
)

_PASSWORD_COLUMNS = (
    Column("username", ("userPrincipalName",)),
    Column("last_password_change", ("lastPasswordChangeDateTime",)),
)

_PASSWORD_SELECT = "$select=id,userPrincipalName,lastPasswordChangeDateTime"  # noqa: S105  (a query)


def user_url(user: str) -> str:
    """Return the URL of one user object.

    Args:
        user: A username or an object ID.

    Returns:
        The URL, relative to Graph's beta endpoint.
    """
    return f"/users/{quote(user, safe='@')}"


def _all_users_url(target: Target | None, start: datetime | None) -> str:
    """Return the URL of the first page of all users."""
    return "/users?$top=999"


def _target_url(target: Target | None, start: datetime | None) -> str:
    """Return the URL of a target's user object."""
    assert target is not None  # noqa: S101 (this evidence is only fetched for targets)
    return user_url(target.object_id)


def _all_password_changes_url(target: Target | None, start: datetime | None) -> str:
    """Return the URL of the first page of all users' password change dates."""
    return f"{_all_users_url(target, start)}&{_PASSWORD_SELECT}"


def _target_password_change_url(target: Target | None, start: datetime | None) -> str:
    """Return the URL of a target's password change date."""
    return f"{_target_url(target, start)}?{_PASSWORD_SELECT}"


ALL_USERS = EvidenceType(
    key="users",
    title="users",
    target_type=None,
    table="users",
    keep_versions=False,
    repeats=False,
    columns=_COLUMNS,
    first_url=_all_users_url,
)

TARGET_USER = EvidenceType(
    key="user",
    title="user object",
    target_type="user",
    table="users",
    keep_versions=False,
    repeats=True,
    columns=_COLUMNS,
    first_url=_target_url,
    target_column="record_id",
    single_object=True,
)

PASSWORD_CHANGES = EvidenceType(
    key="password_changes",
    title="password change dates",
    target_type=None,
    table="password_changes",
    keep_versions=False,
    repeats=False,
    columns=_PASSWORD_COLUMNS,
    first_url=_all_password_changes_url,
)

TARGET_PASSWORD_CHANGE = EvidenceType(
    key="password_change",
    title="password change date",
    target_type="user",
    table="password_changes",
    keep_versions=False,
    repeats=True,
    columns=_PASSWORD_COLUMNS,
    first_url=_target_password_change_url,
    target_column="record_id",
    single_object=True,
)
