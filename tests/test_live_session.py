"""Read-only checks against a real tenant.

Set ``M365IRT_TEST_USERNAME`` to an account in a test tenant with Entra ID P1 or P2. The first
run opens a sign-in window. The disk cache keeps the sign-in for later runs.
"""

from __future__ import annotations

import asyncio
import json
import os

import pytest
from azure_auth import Tenant

from m365_incident_response_tools.case.evidence_store import RawResponse
from m365_incident_response_tools.case.store import SignInOptions
from m365_incident_response_tools.collector.session import GraphSession

USERNAME = os.environ.get("M365IRT_TEST_USERNAME", "")

pytestmark = [
    pytest.mark.integration,
    pytest.mark.live,
    pytest.mark.skipif(not USERNAME, reason="M365IRT_TEST_USERNAME is not set"),
]


def get(url: str) -> RawResponse:
    async def main() -> RawResponse:
        options = SignInOptions(username=USERNAME, partner=None, cache="disk")
        session = GraphSession(await asyncio.to_thread(Tenant.lookup_user, USERNAME), options)
        try:
            await session.sign_in()
            return await session.get(url)
        finally:
            await session.aclose()

    return asyncio.run(main())


def test_user_list_has_the_searchable_properties() -> None:
    user = json.loads(get("/users?$top=1").body)["value"][0]
    assert {
        "id",
        "userPrincipalName",
        "displayName",
        "accountEnabled",
        "userType",
        "createdDateTime",
        "lastPasswordChangeDateTime",
    } <= user.keys()
