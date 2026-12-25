"""The functions behind the commands that change a case.

They return data, and raise :class:`CaseError` with a message for the user. They never print,
ask or exit, so that other programs than the command line can use them.
"""

from __future__ import annotations

import shutil
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, replace
from importlib.metadata import version
from pathlib import Path
from typing import Any, Literal

import azure_auth
from azure_auth import AuthError, NetworkError, Tenant

from m365_incident_response_tools.case.folders import (
    case_folders,
    cases_dir,
    new_case_folder,
    on_network_drive,
)
from m365_incident_response_tools.case.store import (
    CaseInfo,
    CaseStore,
    Request,
    SignInOptions,
    check_sqlite_version,
)
from m365_incident_response_tools.collector import process
from m365_incident_response_tools.collector.process import LOG_NAME, Launcher, is_running
from m365_incident_response_tools.config.schema import Settings
from m365_incident_response_tools.errors import CaseError
from m365_incident_response_tools.times import to_text, utc_now

START_SECONDS = 20.0
"""How long a started collector may take before it counts as failed."""

STOP_SECONDS = 60.0
"""How long a collector may take to finish its work when the case is closed."""

_POLL_SECONDS = 0.05

LookUp = Callable[[str | None, str | None], Tenant]
"""Finds a tenant from its ID or domain name, or without one from a username in it."""


@dataclass(frozen=True)
class Opened:
    """A case that somebody has just signed in to.

    Attributes:
        case: The case's name.
        folder: Its folder.
        account: The account that evidence is collected with.
        partner_error: Why the partner account is not used, when it was tried and refused.
        missing_details: Details the evidence lacks because a permission is missing.
        cache_kept: Whether the sign-in is kept on disk.
    """

    case: str
    folder: str
    account: str
    partner_error: str | None
    missing_details: str | None
    cache_kept: bool


@dataclass(frozen=True)
class Added:
    """What came of adding a user.

    Attributes:
        case: The case's name.
        user: The username, or the object ID when no username is known.
        display_name: The display name, if known.
        state: ``queued`` when the collector had not answered in time.
        warning: Something the user should know, or None.
    """

    case: str
    user: str
    display_name: str | None
    state: Literal["added", "already_added", "queued"]
    warning: str | None


@dataclass(frozen=True)
class FetchQueued:
    """A fetch that was asked for, and how many targets it covers."""

    case: str
    targets: int


@dataclass(frozen=True)
class Closed:
    """A closed case, and whether its sign-in is still kept on disk."""

    case: str
    cache_kept: bool


# -------------------------------------------------------------------- finding a case


def open_cases(settings: Settings) -> list[tuple[Path, CaseInfo]]:
    """Return the cases that are not closed. A case that cannot be read is left out."""
    found = []
    for folder in case_folders(cases_dir(settings)):
        try:
            with CaseStore.open(folder, read_only=True) as case:
                info = case.info()
        except CaseError:
            continue
        if info.closed_at is None:
            found.append((folder, info))
    return found


def resolve_case(settings: Settings, case: str | None) -> Path:
    """Return the folder of the case a command is about.

    Args:
        settings: The settings.
        case: The case's name. It may be None when exactly one case is open.

    Returns:
        The case folder.

    Raises:
        CaseError: If there is no such case, or None does not say which one is meant.
    """
    check_sqlite_version()
    root = cases_dir(settings)
    if case is not None:
        for folder in case_folders(root):
            if folder.name == case:
                return folder
        raise CaseError(f"There is no case {case} in {root}.")
    folders = [folder for folder, _ in open_cases(settings)]
    if not folders:
        raise CaseError(
            "No case is open. Open one with 'm365-incident-response-tools open TENANT'."
        )
    if len(folders) > 1:
        names = "\n".join(f"  {folder.name}" for folder in folders)
        raise CaseError(f"Several cases are open. Choose one with --case:\n{names}")
    return folders[0]


# -------------------------------------------------------------------- talking to the collector


def wait_for_answer(case: CaseStore, number: int, *, seconds: float | None = None) -> Request:
    """Wait until the collector has answered a request.

    Args:
        case: The open case.
        number: The request's number.
        seconds: How long to wait at most, or None to wait as long as the collector runs.

    Returns:
        The request. Without an answer in time, it is not finished.

    Raises:
        CaseError: If the answer is an error, or the collector has stopped.
    """
    end = None if seconds is None else time.monotonic() + seconds
    while True:
        # Asked before the request is read, so that a last answer is not missed.
        running = is_running(case.folder)
        request = case.request(number)
        if request.finished_at is not None:
            case.set_seen(number)
            if request.error is not None:
                raise CaseError(request.error)
            return request
        if not running:
            raise CaseError(
                f"The collector has stopped. The reason is in {case.folder / LOG_NAME}."
            )
        if end is not None and time.monotonic() >= end:
            return request
        time.sleep(_POLL_SECONDS)


def _start_collector(case: CaseStore, launch: Launcher) -> None:
    """Start a case's collector and wait until it runs.

    Raises:
        CaseError: If it does not start.
    """
    for request in case.open_requests():
        # A user that was added while the collector stopped is still wanted. The rest is not:
        # an old close request would close the case again.
        if request.kind != "add_user":
            case.finish_request(request.id, error="The collector stopped")
    launch(case.folder)
    if not _wait_until_running(case.folder, running=True, seconds=START_SECONDS):
        raise CaseError(f"The collector did not start. See {case.folder / LOG_NAME}.")


def _wait_until_running(folder: Path, *, running: bool, seconds: float) -> bool:
    """Wait until a collector runs, or until it has stopped. Return whether that happened."""
    end = time.monotonic() + seconds
    while is_running(folder) is not running:
        if time.monotonic() >= end:
            return False
        time.sleep(_POLL_SECONDS)
    return True


def _stop_collector(case: CaseStore) -> bool:
    """Close a collector if it runs. Return whether it has stopped."""
    if is_running(case.folder):
        case.add_request("close", {})
    return _wait_until_running(case.folder, running=False, seconds=STOP_SECONDS)


@contextmanager
def _running_case(settings: Settings, name: str | None) -> Iterator[CaseStore]:
    """Open a case whose collector has to run.

    Raises:
        CaseError: If it does not run, or the case cannot be found or opened.
    """
    folder = resolve_case(settings, name)
    if not is_running(folder):
        raise CaseError(
            f"The collector of {folder.name} is not running. Start it with "
            f"'m365-incident-response-tools open --case {folder.name}'."
        )
    with CaseStore.open(folder) as case:
        yield case


def _sign_in(case: CaseStore, options: SignInOptions, *, consent: bool = False) -> Opened:
    """Have the collector sign in, and wait until somebody has done so or it has failed."""
    number = case.add_request("sign_in", {"options": asdict(options), "consent": consent})
    result = wait_for_answer(case, number).result or {}
    return Opened(
        case=case.folder.name,
        folder=str(case.folder),
        cache_kept=options.cache == "disk",
        **result,
    )


# -------------------------------------------------------------------- opening and closing


def default_look_up(tenant: str | None, username: str | None) -> Tenant:
    """Ask Microsoft for a tenant's ID and cloud; see :data:`LookUp`."""
    if tenant is not None:
        return Tenant.lookup(tenant)
    return Tenant.lookup_user(str(username))


def _partner(settings: Settings, partner: str | None) -> str | None:
    """Return the partner account: the given one, or for an empty one the setting's.

    Raises:
        CaseError: If the setting is needed and empty.
    """
    if partner != "":
        return partner
    if not settings.partner_username:
        raise CaseError("--partner needs an account, because partner_username is not set.")
    return settings.partner_username


def open_case(
    settings: Settings,
    tenant: str | None,
    *,
    username: str | None = None,
    partner: str | None = None,
    cache: str | None = None,
    name: str | None = None,
    new: bool = False,
    launch: Launcher = process.start,
    look_up: LookUp = default_look_up,
) -> Opened:
    """Create a case, start its collector, and sign in.

    Args:
        settings: The settings.
        tenant: The tenant's ID or a domain name. None finds it from the username.
        username: An account in the tenant.
        partner: A partner account, or an empty text for the one in the settings.
        cache: ``memory`` or ``disk``, or None for the setting.
        name: The case's name, or None for the date and the tenant.
        new: Allow a second open case for the same tenant.
        launch: Starts the collector.
        look_up: Finds the tenant.

    Returns:
        The new case. Its evidence is being collected.

    Raises:
        CaseError: If the case cannot be opened. No case is left behind.
    """
    check_sqlite_version()
    options = SignInOptions(username, _partner(settings, partner), cache or settings.cache)
    if options.username is None and options.partner is None:
        raise CaseError("Give the account to sign in with: --username or --partner.")
    if options.partner is not None and tenant is None:
        raise CaseError(
            "A partner account needs the tenant to open: "
            "m365-incident-response-tools open TENANT --partner"
        )
    if options.cache not in ("memory", "disk"):
        raise CaseError(f"The cache must be memory or disk, not {options.cache!r}.")
    if settings.fetch_minutes < 1:
        raise CaseError("The setting fetch_minutes must be at least 1.")
    root = cases_dir(settings)
    if on_network_drive(root):
        raise CaseError(
            f"{root} is on a network drive, where the case database does not work. Choose a "
            "folder on a local disk with the setting cases_dir."
        )
    try:
        found = look_up(tenant, username)
    except (AuthError, NetworkError, ValueError) as error:
        raise CaseError(str(error)) from error
    if not new:
        for folder, other in open_cases(settings):
            if other.tenant_id == found.guid:
                raise CaseError(
                    f"The case {folder.name} is already open for this tenant. Use it, close it, "
                    "or open another one with --new."
                )

    domain = found.domain or found.guid
    folder = new_case_folder(root, name or f"{utc_now():%Y-%m-%d}-{domain}")
    try:
        info = CaseInfo(
            name=folder.name,
            tenant_id=found.guid,
            tenant_domain=domain,
            cloud=found.cloud.name,
            created_at=to_text(utc_now()),
            closed_at=None,
            package_version=version("m365-incident-response-tools"),
            options=options,
            fetch_minutes=settings.fetch_minutes,
        )
        with CaseStore.create(folder, info) as case:
            try:
                _start_collector(case, launch)
                return _sign_in(case, options)
            except BaseException:
                _stop_collector(case)
                raise
    except BaseException:
        # This call created the folder, and nothing has been collected in it.
        shutil.rmtree(folder, ignore_errors=True)
        raise


def _new_options(
    settings: Settings, saved: SignInOptions, username: str | None, partner: str | None
) -> SignInOptions:
    """Return the sign-in options for a case: the saved accounts, or the given ones instead."""
    if username is None and partner is None:
        return saved
    return replace(saved, username=username, partner=_partner(settings, partner))


def reopen_case(
    settings: Settings,
    case: str,
    *,
    username: str | None = None,
    partner: str | None = None,
    launch: Launcher = process.start,
) -> Opened:
    """Start the collector of a closed or stopped case again, and sign in.

    Args:
        settings: The settings.
        case: The case's name.
        username: See :func:`open_case`. An account given here replaces the saved accounts.
        partner: See :func:`open_case`.
        launch: Starts the collector.

    Returns:
        The case. Collection continues where it ended.

    Raises:
        CaseError: If it cannot be opened. The case then stays as it was.
    """
    folder = resolve_case(settings, case)
    if is_running(folder):
        raise CaseError(
            f"The case {case} is already open. To sign in again: "
            "m365-incident-response-tools sign-in"
        )
    with CaseStore.open(folder) as store:
        options = _new_options(settings, store.info().options, username, partner)
        try:
            _start_collector(store, launch)
            opened = _sign_in(store, options)
        except BaseException:
            _stop_collector(store)
            raise
        store.set_closed(None)
    return opened


def close_case(settings: Settings, case: str | None) -> Closed:
    """Stop a case's collector and mark the case closed. The evidence stays.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.

    Returns:
        The closed case.

    Raises:
        CaseError: If the case is closed already, or its collector does not stop.
    """
    folder = resolve_case(settings, case)
    with CaseStore.open(folder) as store:
        info = store.info()
        if info.closed_at is not None and not is_running(folder):
            raise CaseError(f"The case {folder.name} is already closed.")
        if not _stop_collector(store):
            raise CaseError(f"The collector does not stop. See {folder / LOG_NAME}.")
        store.set_closed(to_text(utc_now()))
    return Closed(folder.name, cache_kept=info.options.cache == "disk")


# -------------------------------------------------------------------- working on an open case


def sign_in(
    settings: Settings,
    case: str | None,
    *,
    username: str | None = None,
    partner: str | None = None,
    consent: bool = False,
) -> Opened:
    """Sign in to an open case again, with the same account or another one.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.
        username: See :func:`open_case`. An account given here replaces the saved accounts.
        partner: See :func:`open_case`.
        consent: Show Entra's consent screen.

    Returns:
        The case.

    Raises:
        CaseError: If the sign-in failed. The saved accounts then stay as they were.
    """
    with _running_case(settings, case) as store:
        options = _new_options(settings, store.info().options, username, partner)
        return _sign_in(store, options, consent=consent)


def add_user(settings: Settings, case: str | None, user: str, *, wait: float = 15.0) -> Added:
    """Add a user as a target, which starts the download of its evidence.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.
        user: The username or the object ID.
        wait: How many seconds to wait for the collector to look the user up.

    Returns:
        The target, or the user as given while the lookup has not ended.

    Raises:
        CaseError: If the user cannot be added.
    """
    user = user.strip()
    if not user:
        raise CaseError("The username is empty.")
    with _running_case(settings, case) as store:
        number = store.add_request("add_user", {"user": user})
        result: dict[str, Any] | None = wait_for_answer(store, number, seconds=wait).result
        name = store.folder.name
    if result is None:
        return Added(name, user, None, "queued", None)
    return Added(
        case=name,
        user=result["username"] or result["object_id"],
        display_name=result["display_name"],
        state="added" if result["added"] else "already_added",
        warning=result["warning"],
    )


def fetch_now(settings: Settings, case: str | None, user: str | None) -> FetchQueued:
    """Fetch now, without waiting for the next fetch by the clock.

    Args:
        settings: The settings.
        case: The case's name, or None for the only open one.
        user: The username or object ID of a target, or None for every target.

    Returns:
        How many targets are fetched.

    Raises:
        CaseError: If the user is not a target, or nothing can be fetched now.
    """
    with _running_case(settings, case) as store:
        target_id = None
        targets = store.targets()
        if user is not None:
            targets = [target for target in targets if target.is_named(user)]
            if not targets:
                raise CaseError(
                    f"{user.strip()} is not a target of this case. To add it: "
                    f"m365-incident-response-tools add user {user.strip()}"
                )
            target_id = targets[0].id
        number = store.add_request("fetch", {"target_id": target_id})
        wait_for_answer(store, number, seconds=15.0)
        return FetchQueued(store.folder.name, len(targets))


def delete_disk_cache(
    settings: Settings, *, delete: Callable[[], None] = azure_auth.delete_cache
) -> None:
    """Delete the disk cache: the saved sign-ins of every case and of any other tool using it.

    Args:
        settings: The settings.
        delete: Deletes the cache.

    Raises:
        CaseError: If a running collector uses the cache and would write its sign-in back, or
            the cache cannot be deleted.
    """
    using = [
        folder.name
        for folder, info in open_cases(settings)
        if info.options.cache == "disk" and is_running(folder)
    ]
    if using:
        names = "\n".join(f"  {name}" for name in using)
        raise CaseError(f"The disk cache is in use. Close these cases first:\n{names}")
    try:
        delete()
    except (AuthError, NotImplementedError, OSError, ValueError) as error:
        raise CaseError(f"The disk cache could not be deleted: {error}") from error
