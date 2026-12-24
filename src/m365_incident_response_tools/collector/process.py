"""Starting a case's collector as a process of its own, and telling whether one runs."""

from __future__ import annotations

import subprocess
import sys
from collections.abc import Callable
from pathlib import Path

from filelock import FileLock, Timeout

Launcher = Callable[[Path], None]
"""Starts the collector for a case folder, and returns without waiting for it."""

LOG_NAME = "collector.log"
"""The collector's log file, in the case folder."""

_started: list[subprocess.Popen[bytes]] = []
"""The collectors this process started. Asking for their state removes ended ones."""


def collector_lock(folder: Path) -> FileLock:
    """Return the lock that a case's collector holds while it runs.

    The operating system releases it when the process ends, whatever ended it.

    Args:
        folder: The case folder.

    Returns:
        The lock, not taken.
    """
    return FileLock(folder / "collector.lock")


def is_running(folder: Path) -> bool:
    """Tell whether a case's collector runs.

    Args:
        folder: The case folder.

    Returns:
        True when some process holds the collector's lock.
    """
    _started[:] = [process for process in _started if process.poll() is None]
    if not folder.is_dir():
        return False
    try:
        with collector_lock(folder).acquire(timeout=0):
            return False
    except Timeout:
        return True


def start(folder: Path) -> None:
    """Start a case's collector. It keeps running when this process or its terminal ends.

    Args:
        folder: The case folder.
    """
    # -P: do not import modules from the current directory. The collector works from the home
    # folder, so that it does not keep any other folder in use.
    command = [sys.executable, "-P", "-m", "m365_incident_response_tools.collector", str(folder)]
    if sys.platform == "win32":
        flags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        new_session = False
    else:
        flags, new_session = 0, True
    _started.append(
        subprocess.Popen(  # noqa: S603 (this Python and the package's own module)
            command,
            cwd=Path.home(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            creationflags=flags,
            start_new_session=new_session,
        )
    )
