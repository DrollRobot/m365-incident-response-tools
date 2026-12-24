"""A stand-in for ``msal`` with a small Entra ID behind it, for tests of real azure-auth contexts.

Install it over ``azure_auth.auth.context.msal``. No request leaves the computer and no browser
opens; every window that would have opened is in ``windows``.
"""

from __future__ import annotations

import base64
import json
from collections.abc import Callable
from typing import Any

import pytest
from azure_auth import Tenant
from azure_auth.clouds import COMMERCIAL

from tests.case_support import TENANT_ID

ADMIN = "admin@contoso.com"
PARTNER = "tech@partner.example"
PARTNER_TENANT_ID = "77777777-2222-3333-4444-555555555555"
ALL_SCOPES = "User.Read User.Read.All AuditLog.Read.All Policy.Read.ConditionalAccess"

Result = dict[str, Any]


def jwt(**claims: Any) -> str:
    """Return an unsigned token that carries *claims*."""

    def encode(value: dict[str, Any]) -> str:
        return base64.urlsafe_b64encode(json.dumps(value).encode()).rstrip(b"=").decode()

    return f"{encode({'alg': 'none'})}.{encode(claims)}.signature"


class FakeEntra:
    """Replaces the ``msal`` module. A test changes the attributes to change the answers.

    Attributes:
        granted: The scopes each tenant has granted, as in a token's ``scp`` claim.
        refusals: The AADSTS code that answers an account in a tenant.
        expires_in: How long tokens last. 0 makes every request ask again.
        on_window: Runs when a window opens. What it returns, if anything, is the answer.
        windows: The username, tenant and prompt of every window, in order.
        signed_in: The accounts signed in through each token cache.
    """

    def __init__(self) -> None:
        self.granted = {TENANT_ID: ALL_SCOPES, PARTNER_TENANT_ID: ALL_SCOPES}
        self.refusals: dict[tuple[str, str], int] = {}
        self.expires_in = 3600
        self.on_window: Callable[[], Result | None] = lambda: None
        self.windows: list[tuple[str, str, str | None]] = []
        self.signed_in: dict[object, set[str]] = {}

    def PublicClientApplication(self, client_id: str, **kwargs: Any) -> _App:
        return _App(self, kwargs["authority"].rstrip("/").rpartition("/")[2], kwargs["token_cache"])

    def answer(self, username: str, tenant_id: str, source: str) -> Result:
        code = self.refusals.get((username, tenant_id))
        if code is not None:
            return {
                "error": "invalid_grant",
                "error_description": f"AADSTS{code}: refused",
                "error_codes": [code],
            }
        return {
            "access_token": jwt(scp=self.granted[tenant_id], upn=username),
            "expires_in": self.expires_in,
            "token_type": "Bearer",
            "token_source": source,
            "id_token_claims": {"preferred_username": username},
        }


class _App:
    """An MSAL application for one tenant."""

    def __init__(self, entra: FakeEntra, tenant_id: str, cache: object) -> None:
        self.entra = entra
        self.tenant_id = tenant_id
        self.usernames = entra.signed_in.setdefault(cache, set())

    def get_accounts(self, username: str | None = None) -> list[dict[str, Any]]:
        return [
            {"username": name, "home_account_id": name, "environment": "login.microsoftonline.com"}
            for name in self.usernames
            if username is None or name == username
        ]

    def acquire_token_silent_with_error(
        self, scopes: list[str], account: dict[str, Any], force_refresh: bool = False, **_: Any
    ) -> Result:
        source = "identity_provider" if force_refresh else "cache"
        return self.entra.answer(account["username"], self.tenant_id, source)

    def acquire_token_interactive(
        self, scopes: list[str], login_hint: str, prompt: str | None = None, **_: Any
    ) -> Result:
        self.entra.windows.append((login_hint, self.tenant_id, prompt))
        result = self.entra.on_window() or self.entra.answer(
            login_hint, self.tenant_id, "identity_provider"
        )
        if "access_token" in result:
            self.usernames.add(login_hint)
        return result


@pytest.fixture
def entra(monkeypatch: pytest.MonkeyPatch) -> FakeEntra:
    """Entra ID with the contoso.com tenant and a partner's tenant."""
    fake = FakeEntra()
    monkeypatch.setattr("azure_auth.auth.context.msal", fake)
    partner_tenant = Tenant(PARTNER_TENANT_ID, COMMERCIAL, domain="partner.example")
    monkeypatch.setattr(Tenant, "lookup_user", lambda username, **_: partner_tenant)
    return fake
