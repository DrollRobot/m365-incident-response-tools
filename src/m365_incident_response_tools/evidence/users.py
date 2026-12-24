"""User objects: all of them once, and those of the targets again and again.

Only the current state is kept. Changes to users are in the audit logs, not here.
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
    Column("last_password_change", ("lastPasswordChangeDateTime",)),
)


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
