"""The collector's entry point: ``python -m m365_incident_response_tools.collector FOLDER``."""

from __future__ import annotations

import asyncio
import logging
import sqlite3
import sys
from collections.abc import Callable
from pathlib import Path

from azure_auth import Tenant
from azure_auth.clouds import get_cloud
from filelock import Timeout

from m365_incident_response_tools import log
from m365_incident_response_tools.case.store import CaseInfo, CaseStore
from m365_incident_response_tools.collector.process import LOG_NAME, collector_lock
from m365_incident_response_tools.collector.service import Collector, CollectorSession
from m365_incident_response_tools.collector.session import GraphSession
from m365_incident_response_tools.errors import CaseError

_LOGGER = logging.getLogger(__name__)

LOCK_SECONDS = 5.0
"""How long to wait for the lock, which a command holds for an instant to look at it."""


def graph_session(info: CaseInfo) -> CollectorSession:
    """Create the session for a case's tenant and sign-in options."""
    tenant = Tenant(info.tenant_id, get_cloud(info.cloud), domain=info.tenant_domain)
    return GraphSession(tenant, info.options)


def main(
    arguments: list[str] | None = None,
    *,
    make_session: Callable[[CaseInfo], CollectorSession] = graph_session,
) -> int:
    """Collect one case until it is closed.

    Args:
        arguments: The case folder, or None to use ``sys.argv``.
        make_session: Creates the session. Tests replace it.

    Returns:
        The exit code: 0 after a close request, else 1.
    """
    (name,) = sys.argv[1:] if arguments is None else arguments
    return asyncio.run(_collect(Path(name), make_session))


async def _collect(folder: Path, make_session: Callable[[CaseInfo], CollectorSession]) -> int:
    """Run the collector while holding the case's lock.

    The lock is released here and not after ``asyncio.run``, which waits for a sign-in window
    that nobody has answered yet.
    """
    lock = collector_lock(folder)
    try:
        lock.acquire(timeout=LOCK_SECONDS)
    except Timeout, OSError:
        return 1  # another collector runs, and its log file is not this one's to write
    try:
        log.configure_logging(
            terminal=None, file=log.FileOutput(path=folder / LOG_NAME, level=logging.INFO)
        )
        with CaseStore.open(folder) as case:
            await Collector(case, make_session).run()
    except (CaseError, OSError, sqlite3.Error) as error:
        _LOGGER.critical("The collector cannot go on: %s", error)
        return 1
    finally:
        lock.release()
    return 0


if __name__ == "__main__":
    sys.exit(main())
