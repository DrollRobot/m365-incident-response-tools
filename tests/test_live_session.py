"""Read-only checks against a real tenant.

``.env.example`` lists the variables that name the accounts. The first run opens a sign-in
window for each account. azure-auth's default disk cache keeps the sign-ins for later runs.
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
from m365_incident_response_tools.evidence.users import PASSWORD_CHANGES

USERNAME = os.environ.get("M365IRT_TEST_USERNAME", "")
PARTNER_USERNAME = os.environ.get("M365IRT_TEST_PARTNER_USERNAME", "")
CUSTOMER_TENANT = os.environ.get("M365IRT_TEST_CUSTOMER_TENANT", "")

pytestmark = [pytest.mark.integration, pytest.mark.live]


def get(tenant: Tenant, options: SignInOptions, url: str) -> RawResponse:
    async def main() -> RawResponse:
        session = GraphSession(tenant, options)
        try:
            await session.sign_in()
            return await session.get(url)
        finally:
            await session.aclose()

    return asyncio.run(main())


@pytest.mark.skipif(not USERNAME, reason="M365IRT_TEST_USERNAME is not set")
def test_user_list_has_the_searchable_properties() -> None:
    options = SignInOptions(username=USERNAME, partner=None, cache="disk")
    response = get(Tenant.lookup_user(USERNAME), options, "/users?$top=1")
    user = json.loads(response.body)["value"][0]
    assert {
        "id",
        "userPrincipalName",
        "displayName",
        "accountEnabled",
        "userType",
        "createdDateTime",
    } <= user.keys()


@pytest.mark.skipif(not USERNAME, reason="M365IRT_TEST_USERNAME is not set")
def test_password_change_dates_are_returned() -> None:
    options = SignInOptions(username=USERNAME, partner=None, cache="disk")
    url = PASSWORD_CHANGES.first_url(None, None)
    users = json.loads(get(Tenant.lookup_user(USERNAME), options, url).body)["value"]
    (changed,) = [
        user["lastPasswordChangeDateTime"]
        for user in users
        if user["userPrincipalName"].lower() == USERNAME.lower()
    ]
    assert changed is not None


@pytest.mark.skipif(
    not (PARTNER_USERNAME and CUSTOMER_TENANT),
    reason="M365IRT_TEST_PARTNER_USERNAME and M365IRT_TEST_CUSTOMER_TENANT are not both set",
)
def test_partner_account_reads_the_users_of_a_customer() -> None:
    options = SignInOptions(username=None, partner=PARTNER_USERNAME, cache="disk")
    response = get(Tenant.lookup(CUSTOMER_TENANT), options, "/users?$top=1")
    assert json.loads(response.body)["value"]
    assert response.account is not None
    assert response.account.lower() == PARTNER_USERNAME.lower()
