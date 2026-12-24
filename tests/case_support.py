"""Builders shared by the tests that need a case."""

from __future__ import annotations

from pathlib import Path

from m365_incident_response_tools.case.store import CaseInfo, CaseStore, SignInOptions

TENANT_ID = "11111111-2222-3333-4444-555555555555"
OBJECT_ID = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"
OTHER_OBJECT_ID = "99999999-bbbb-cccc-dddd-eeeeeeeeeeee"


def case_info(name: str = "2026-12-24-contoso.com", *, fetch_minutes: int = 5) -> CaseInfo:
    """Return the details of a case in the contoso.com tenant."""
    return CaseInfo(
        name=name,
        tenant_id=TENANT_ID,
        tenant_domain="contoso.com",
        cloud="Commercial",
        created_at="2026-12-24T08:00:00Z",
        closed_at=None,
        package_version="0.1.0",
        options=SignInOptions(username="admin@contoso.com", partner=None, cache="memory"),
        fetch_minutes=fetch_minutes,
    )


def make_case(root: Path, name: str = "2026-12-24-contoso.com") -> CaseStore:
    """Create a case in a new folder under *root*."""
    folder = root / name
    folder.mkdir()
    return CaseStore.create(folder, case_info(name))
