"""Signing in to a tenant and sending requests to it. Only this module uses azure-auth clients.

azure-auth opens the browser by itself whenever a token cannot be renewed, also in the middle
of a request. Nobody may be at the screen then, so every context gets a :class:`WindowGate`,
which is open only while :meth:`GraphSession.sign_in` runs.
"""

from __future__ import annotations

import asyncio
import json
import logging
from contextvars import ContextVar
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Literal, cast

from azure_auth import (
    AuthContext,
    AuthError,
    ConsentRequired,
    GraphClient,
    GraphError,
    InteractionRequired,
    KeyringLocked,
    NetworkError,
    Tenant,
)

from m365_incident_response_tools.case.evidence_store import RawResponse
from m365_incident_response_tools.case.store import SignInOptions
from m365_incident_response_tools.collector.fetching import Refused, SignInNeeded, Unreachable
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.times import to_text, utc_now

if TYPE_CHECKING:
    import httpx2

_LOGGER = logging.getLogger(__name__)

REQUIRED_SCOPES = ("User.Read.All", "AuditLog.Read.All")
"""The Graph permissions without which nothing can be collected."""

CONDITIONAL_ACCESS_SCOPE = "Policy.Read.ConditionalAccess"
"""Without it, Graph leaves the Conditional Access policies out of sign-ins, and says nothing."""

_TOO_OLD_CODES = frozenset({50078, 70043})
"""Entra's codes for a customer's policy that finds the partner's sign-in too old."""

_THROTTLED = frozenset({429, 503})
"""The statuses after which azure-auth waits and sends the request again."""

_last_headers: ContextVar[dict[str, str] | None] = ContextVar("last_headers", default=None)
"""The headers of the newest answer in this task. azure-auth's errors do not have them."""


class WindowNotAllowed(AuthError):
    """A sign-in window was about to open while nobody had asked for one."""


class WindowGate:
    """Decides whether a sign-in window may open. azure-auth calls it right before each one."""

    def __init__(self) -> None:
        """Start shut."""
        self.allowed = False

    def __call__(self) -> None:
        """Let the window open, or raise.

        Raises:
            WindowNotAllowed: If the gate is shut. The window then stays closed.
        """
        if not self.allowed:
            raise WindowNotAllowed("Somebody has to sign in")


@dataclass(frozen=True)
class SignedIn:
    """The outcome of a sign-in.

    Attributes:
        account: The account that requests are sent with.
        partner_error: Why the partner account is not used, when it was tried and refused.
        granted: The Graph permissions the tenant has granted, or None when Entra did not say.
    """

    account: str
    partner_error: str | None
    granted: frozenset[str] | None


class GraphSession:
    """A connection to one tenant's Microsoft Graph, with a user or a partner account."""

    def __init__(
        self,
        tenant: Tenant,
        options: SignInOptions,
        *,
        transport: httpx2.AsyncBaseTransport | None = None,
    ) -> None:
        """Prepare the session. Nothing is sent before :meth:`sign_in`.

        Args:
            tenant: The tenant, with its ID and cloud.
            options: The accounts and the cache to use.
            transport: Replaces the network for Graph requests, in tests.
        """
        self._tenant = tenant
        self._options = options
        self._transport = transport
        self._client: GraphClient | None = None
        self._opened: list[GraphClient] = []

    # ---------------------------------------------------------------- signing in

    async def sign_in(self, *, consent: bool = False) -> SignedIn:
        """Sign in, opening a window where that is needed.

        Each call starts over, so it can also change the account in use. If it fails, the
        previous sign-in stays in use.

        Args:
            consent: Show Entra's consent screen for every permission, also the optional one.

        Returns:
            The account in use and what the tenant has granted.

        Raises:
            CaseError: If the sign-in options do not allow what was asked.
            SignInNeeded: If the sign-in failed.
            Unreachable: If Entra could not be reached.
        """
        if consent and self._options.username is None:
            raise CaseError(
                "A partner account cannot consent for a customer. Give an account of the "
                "customer with --username."
            )
        gate = WindowGate()
        gate.allowed = True
        try:
            client = await self._signed_in_client(gate, consent=consent)
            granted = await self._granted(client)
        except NetworkError as error:
            raise Unreachable(str(error)) from error
        except (AuthError, ValueError, OSError) as error:  # OSError: the disk cache's file
            raise SignInNeeded(_explain(error)) from error
        finally:
            gate.allowed = False
        self._client = client
        await self.flush()
        partner_error = client.auth.partner_error_for(client)
        return SignedIn(
            account=str(client.auth.username_for(client)),
            partner_error=None if partner_error is None else str(partner_error),
            granted=granted,
        )

    async def _signed_in_client(self, gate: WindowGate, *, consent: bool) -> GraphClient:
        """Sign in the way the options say, and return the client to use."""
        username, partner = self._options.username, self._options.partner
        if partner is None:
            if username is None:
                raise CaseError("The case has no account to sign in with.")
            direct = await self._context(self._tenant, username, gate)
            client = self._new_client(direct)
            if consent:
                await self._consent(direct)
                # Entra can refuse to renew a token right after a consent, so no fresh=True.
                await client.login()
            else:
                await client.login(fresh=True)
            return client

        if consent and username is not None:
            await self._consent(await self._context(self._tenant, username, gate))
        home = await self._context(None, partner, gate)
        if username is not None:
            both = home.get_tenant_context(
                self._tenant.guid,
                username=username,
                cloud=self._tenant.cloud,
                before_browser_opens=gate,
            )
            client = self._new_client(both)
            await both.aio.login_all(client)
            return client

        if home.tenant.cloud != self._tenant.cloud:
            raise CaseError(
                f"The partner account is in the {home.tenant.cloud.name} cloud and the tenant in "
                f"the {self._tenant.cloud.name} cloud, where it cannot be used. Give an account "
                "of the customer with --username."
            )
        home_client = self._new_client(home, scopes=("User.Read",))
        await home_client.login(fresh=True)
        client = self._new_client(home.get_tenant_context(self._tenant.guid))
        try:
            await client.login(fresh=True)
        except InteractionRequired as error:
            if not error.error_codes & _TOO_OLD_CODES:
                raise
            await home_client.login(reauthenticate=True)
            await client.login(fresh=True)
        return client

    async def _context(self, tenant: Tenant | None, username: str, gate: WindowGate) -> AuthContext:
        """Create a context. It may read the disk cache or look a tenant up, so in a thread."""
        return await asyncio.to_thread(
            AuthContext,
            tenant,
            username=username,
            cache=cast(Literal["memory", "disk"], self._options.cache),
            # One process must use one value for its disk cache, and a fetch may not prompt.
            keyring_unlock_prompt=False,
            before_browser_opens=gate,
        )

    def _new_client(
        self, auth: AuthContext, scopes: tuple[str, ...] = REQUIRED_SCOPES
    ) -> GraphClient:
        """Create a client that :meth:`aclose` closes."""
        client = GraphClient(auth, scopes=scopes, api_version="beta", transport=self._transport)
        # azure-auth has no public way to see an error's headers or the answers it retries.
        client._http.event_hooks["response"].append(_note_answer)
        self._opened.append(client)
        return client

    async def _consent(self, auth: AuthContext) -> None:
        """Show the consent screen for every permission this package can use."""
        client = self._new_client(auth, scopes=(*REQUIRED_SCOPES, CONDITIONAL_ACCESS_SCOPE))
        await client.login(consent=True)

    @staticmethod
    async def _granted(client: GraphClient) -> frozenset[str] | None:
        """Return the granted permissions, or None when Entra does not answer that now."""
        try:
            return await client.granted_scopes()
        except AuthError as error:
            _LOGGER.warning("The granted permissions could not be read: %s", error)
            return None

    # ---------------------------------------------------------------- requests

    async def get(self, url: str) -> RawResponse:
        """Send one GET request. It never opens a window.

        Args:
            url: A URL relative to Graph's beta endpoint, or the link to a next page.

        Returns:
            The response, with its body as it was received.

        Raises:
            SignInNeeded: If somebody must sign in first.
            Refused: If Graph answered with an error status.
            Unreachable: If there was no usable answer.
        """
        client = self._client
        if client is None:
            raise SignInNeeded("Nobody has signed in yet")
        try:
            response = await client.request("GET", url)
            account = client.auth.username_for(client)
        except GraphError as error:
            raise self._refused(client, url, error) from error
        except AuthError as error:
            if _entra_failed(error):
                raise Unreachable(str(error)) from error
            raise SignInNeeded(_explain(error)) from error
        except (NetworkError, OSError, ValueError) as error:
            # OSError: the disk cache's file. ValueError: a link to another host.
            raise Unreachable(str(error)) from error
        return RawResponse(
            url=str(response.request.url),
            received_at=to_text(utc_now()),
            status=response.status_code,
            headers=_headers(response),
            body=response.content,
            account=account,
        )

    @staticmethod
    def _refused(client: GraphClient, url: str, error: GraphError) -> Refused:
        """Return what is left of an error response. azure-auth keeps its content, not its bytes.

        It must run in the task that sent the request, because the headers are kept per task.
        """
        content: Any = error.body
        details = content.get("error") if isinstance(content, dict) else None
        message = details.get("message") if isinstance(details, dict) else None
        response = RawResponse(
            url=url if "://" in url else f"{client.base_url}/{url.lstrip('/')}",
            received_at=to_text(utc_now()),
            status=error.status,
            headers=_last_headers.get() or {},
            body=json.dumps(content).encode(),
            account=client.auth.username_for(client),
            exact=False,
        )
        return Refused(error.status, error.code, str(message or error), response)

    # ---------------------------------------------------------------- lifecycle

    async def flush(self) -> None:
        """Write the disk cache, so that a killed process does not lose the sign-in.

        A failure is logged only: collection does not depend on it.
        """
        if self._client is None:
            return
        try:
            await self._client.auth.aio.flush_cache()
        except Exception as error:  # the cache's lock raises a RuntimeError
            _LOGGER.warning("The sign-in could not be written to the disk cache: %r", error)

    async def aclose(self) -> None:
        """Write the disk cache and close every connection."""
        await self.flush()
        for client in self._opened:
            await client.aclose()
        self._opened.clear()
        self._client = None


def _headers(response: httpx2.Response) -> dict[str, str]:
    """Return a response's headers, with their names in lower case."""
    return {name.lower(): value for name, value in response.headers.items()}


async def _note_answer(response: httpx2.Response) -> None:
    """Keep an answer's headers, and log a throttled one. The HTTP client calls it for each."""
    headers = _headers(response)
    _last_headers.set(headers)
    if response.status_code not in _THROTTLED:
        return
    wait = headers.get("retry-after")
    _LOGGER.warning(
        "Microsoft answered %d to %s, with %s. All headers: %s",
        response.status_code,
        response.request.url.path,
        "no Retry-After header" if wait is None else f"Retry-After: {wait}",
        json.dumps(headers),
    )


def _entra_failed(error: AuthError) -> bool:
    """Tell whether Entra failed, instead of refusing the sign-in.

    azure-auth raises a plain :class:`AuthError` for both. For an error status without an
    answer, such as 503, it chains the HTTP library's error and has no OAuth error.
    """
    if error.error in {"server_error", "temporarily_unavailable"}:
        return True
    return type(error) is AuthError and error.error is None and error.__cause__ is not None


def _explain(error: Exception) -> str:
    """Return an error's text, with what to do about it where that is known."""
    if isinstance(error, KeyringLocked):
        return f"The keyring that holds the saved sign-ins is locked. Unlock it first. ({error})"
    if isinstance(error, ConsentRequired) and error.missing:
        return f"The tenant has not granted {', '.join(error.missing)}. {error}"
    return str(error)
