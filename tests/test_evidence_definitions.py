"""Tests for the definitions of users and interactive sign-ins."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import pytest

from m365_incident_response_tools.case.store import Target
from m365_incident_response_tools.evidence.registry import EVIDENCE, for_target
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import (
    ALL_USERS,
    PASSWORD_CHANGES,
    TARGET_PASSWORD_CHANGE,
    TARGET_USER,
)
from tests.case_support import OBJECT_ID, make_case

pytestmark = pytest.mark.unit

TARGET = Target(1, "user", OBJECT_ID, "a@contoso.com", "A", "2026-12-24T08:00:00Z", None)

SIGN_IN: dict[str, Any] = {
    "id": "s1",
    "createdDateTime": "2026-12-24T07:59:58Z",
    "userId": OBJECT_ID,
    "userPrincipalName": "a@contoso.com",
    "ipAddress": "203.0.113.10",
    "location": {"city": "Austin", "state": "Texas", "countryOrRegion": "US"},
    "appDisplayName": "Office 365 Exchange Online",
    "resourceDisplayName": "Office 365 Exchange Online",
    "clientAppUsed": "Browser",
    "userAgent": "Mozilla/5.0",
    "status": {"errorCode": 50126, "failureReason": "Invalid username or password."},
    "conditionalAccessStatus": "notApplied",
    "authenticationRequirement": "singleFactorAuthentication",
    "riskLevelDuringSignIn": "none",
    "deviceDetail": {"deviceId": "", "operatingSystem": "Windows10", "browser": "Edge 143"},
    "sessionId": "session-1",
}


def values(record: dict[str, Any]) -> dict[str, Any]:
    return {column.name: column.value(record) for column in INTERACTIVE_SIGN_INS.columns}


def test_sign_in_request_names_user_period_and_type() -> None:
    url = INTERACTIVE_SIGN_INS.first_url(TARGET, datetime(2026, 11, 24, 8, 0, tzinfo=UTC))
    assert unquote(url) == (
        f"/auditLogs/signIns?$filter=userId eq '{OBJECT_ID}' and createdDateTime ge "
        "2026-11-24T08:00:00Z and signInEventTypes/any(t: t eq 'interactiveUser')"
    )
    assert " " not in url


def test_user_requests() -> None:
    assert ALL_USERS.first_url(None, None) == "/users?$top=999"
    assert TARGET_USER.first_url(TARGET, None) == f"/users/{OBJECT_ID}"


def test_password_changes_are_asked_for_by_name() -> None:
    select = "$select=id,userPrincipalName,lastPasswordChangeDateTime"
    assert PASSWORD_CHANGES.first_url(None, None) == f"/users?$top=999&{select}"
    assert TARGET_PASSWORD_CHANGE.first_url(TARGET, None) == f"/users/{OBJECT_ID}?{select}"


def test_columns_of_a_full_sign_in() -> None:
    assert values(SIGN_IN) == {
        "time": "2026-12-24T07:59:58Z",
        "user_id": OBJECT_ID,
        "username": "a@contoso.com",
        "ip_address": "203.0.113.10",
        "city": "Austin",
        "state": "Texas",
        "country": "US",
        "app": "Office 365 Exchange Online",
        "resource": "Office 365 Exchange Online",
        "client_app": "Browser",
        "user_agent": "Mozilla/5.0",
        "error_code": 50126,
        "failure_reason": "Invalid username or password.",
        "conditional_access": "notApplied",
        "authentication_requirement": "singleFactorAuthentication",
        "risk_level": "none",
        "device_id": "",
        "operating_system": "Windows10",
        "browser": "Edge 143",
        "session_id": "session-1",
    }


@pytest.mark.parametrize(
    "record",
    [
        {"id": "1"},
        {"id": "1", "location": None, "status": None, "deviceDetail": None},
        {"id": "1", "location": "?", "status": [], "deviceDetail": 0},
    ],
)
def test_missing_nested_objects_give_empty_columns(record: dict[str, Any]) -> None:
    assert set(values(record).values()) == {None}


def test_columns_of_a_user() -> None:
    record = {
        "id": OBJECT_ID,
        "userPrincipalName": "a@contoso.com",
        "displayName": "A",
        "mail": None,
        "accountEnabled": True,
        "userType": "Member",
        "createdDateTime": "2020-01-01T00:00:00Z",
        "onPremisesSyncEnabled": None,
    }
    assert {column.name: column.value(record) for column in TARGET_USER.columns} == {
        "username": "a@contoso.com",
        "display_name": "A",
        "mail": None,
        "enabled": 1,
        "user_type": "Member",
        "created": "2020-01-01T00:00:00Z",
        "on_premises_sync": None,
    }


def test_columns_of_a_password_change() -> None:
    record = {
        "id": OBJECT_ID,
        "userPrincipalName": "a@contoso.com",
        "lastPasswordChangeDateTime": "2026-12-01T00:00:00Z",
    }
    assert {column.name: column.value(record) for column in PASSWORD_CHANGES.columns} == {
        "username": "a@contoso.com",
        "last_password_change": "2026-12-01T00:00:00Z",
    }


def test_how_each_kind_is_kept_and_repeated() -> None:
    kept = {e.key: (e.target_type, e.table, e.keep_versions, e.repeats) for e in EVIDENCE}
    assert kept == {
        "users": (None, "users", False, False),
        "password_changes": (None, "password_changes", False, False),
        "user": ("user", "users", False, True),
        "password_change": ("user", "password_changes", False, True),
        "interactive_sign_ins": ("user", "sign_ins", True, True),
    }
    assert INTERACTIVE_SIGN_INS.lookback == timedelta(days=30)
    assert INTERACTIVE_SIGN_INS.limited is True
    assert TARGET_USER.single_object is True
    assert TARGET_PASSWORD_CHANGE.single_object is True


def test_kinds_that_share_a_table_have_the_same_columns() -> None:
    tables: dict[str, Any] = {}
    for evidence in EVIDENCE:
        assert tables.setdefault(evidence.table, evidence.columns) == evidence.columns


def test_evidence_of_a_target_type() -> None:
    assert for_target("user") == (TARGET_USER, TARGET_PASSWORD_CHANGE, INTERACTIVE_SIGN_INS)
    assert for_target("group") == ()


def test_new_case_has_a_table_for_every_kind(tmp_path: Path) -> None:
    with make_case(tmp_path) as case:
        rows = case.connection.execute("SELECT name FROM sqlite_schema WHERE type = 'table'")
        assert {evidence.table for evidence in EVIDENCE} <= {row["name"] for row in rows}
