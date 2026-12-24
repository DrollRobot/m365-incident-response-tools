"""Interactive Entra sign-ins of one user.

They come from Graph's beta endpoint. Its v1.0 endpoint leaves out properties such as the user
agent.
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import TYPE_CHECKING
from urllib.parse import quote

from m365_incident_response_tools.evidence.definitions import Column, EvidenceType
from m365_incident_response_tools.times import to_text

if TYPE_CHECKING:
    from m365_incident_response_tools.case.store import Target


def _first_url(target: Target | None, start: datetime | None) -> str:
    """Return the URL of the first page of a user's interactive sign-ins since *start*.

    Graph returns interactive sign-ins when no type is asked for. The filter names the type
    anyway, so that the saved request says what was asked.
    """
    assert target is not None  # noqa: S101 (this evidence is only fetched for targets)
    assert start is not None  # noqa: S101 (it has a lookback, so every fetch has a start)
    query = (
        f"userId eq '{target.object_id}' and createdDateTime ge {to_text(start)} "
        "and signInEventTypes/any(t: t eq 'interactiveUser')"
    )
    return f"/auditLogs/signIns?$filter={quote(query, safe='')}"


INTERACTIVE_SIGN_INS = EvidenceType(
    key="interactive_sign_ins",
    title="interactive sign-ins",
    target_type="user",
    table="sign_ins",
    keep_versions=True,
    repeats=True,
    columns=(
        Column("time", ("createdDateTime",), indexed=True),
        Column("user_id", ("userId",), indexed=True),
        Column("username", ("userPrincipalName",)),
        Column("ip_address", ("ipAddress",), indexed=True),
        Column("city", ("location", "city")),
        Column("state", ("location", "state")),
        Column("country", ("location", "countryOrRegion")),
        Column("app", ("appDisplayName",)),
        Column("resource", ("resourceDisplayName",)),
        Column("client_app", ("clientAppUsed",)),
        Column("user_agent", ("userAgent",)),
        Column("error_code", ("status", "errorCode")),
        Column("failure_reason", ("status", "failureReason")),
        Column("conditional_access", ("conditionalAccessStatus",)),
        Column("authentication_requirement", ("authenticationRequirement",)),
        Column("risk_level", ("riskLevelDuringSignIn",)),
        Column("device_id", ("deviceDetail", "deviceId")),
        Column("operating_system", ("deviceDetail", "operatingSystem")),
        Column("browser", ("deviceDetail", "browser")),
        Column("session_id", ("sessionId",)),
    ),
    first_url=_first_url,
    target_column="user_id",
    limited=True,
    lookback=timedelta(days=30),
)
