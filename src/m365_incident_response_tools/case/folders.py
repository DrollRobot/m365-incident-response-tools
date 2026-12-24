"""Where cases are kept: one folder per case, on a local disk."""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path, PurePosixPath

import platformdirs

from m365_incident_response_tools.config.schema import APP_NAME, Settings
from m365_incident_response_tools.errors import CaseError

DATABASE_NAME = "case.db"
"""The database's file name. A folder that holds one is a case."""

_NOT_IN_A_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
"""Characters that Windows or Linux does not allow in a folder name."""

_NETWORK_FILE_SYSTEMS = frozenset(
    {"9p", "afs", "ceph", "cifs", "glusterfs", "nfs", "nfs4", "smb3", "smbfs", "virtiofs"}
)
"""Linux file systems whose files another computer, or a virtual machine's host, can hold."""

_NETWORK_FUSE = frozenset({"fuse.glusterfs", "fuse.rclone", "fuse.s3fs", "fuse.sshfs"})


def cases_dir(settings: Settings) -> Path:
    """Return the folder that holds the cases. It may not exist yet.

    Args:
        settings: The settings; ``cases_dir`` replaces the default folder.

    Returns:
        The folder.

    Raises:
        CaseError: If the setting is not a full path. The collector works in another folder
            than the command, and would look for the case somewhere else.
    """
    if settings.cases_dir:
        folder = Path(settings.cases_dir).expanduser()
        if not folder.is_absolute():
            raise CaseError(f"The setting cases_dir must be a full path, not {folder}.")
        return folder
    return Path(platformdirs.user_data_dir(APP_NAME, appauthor=False)) / "cases"


def new_case_folder(root: Path, name: str) -> Path:
    """Create the folder of a new case, which only the current user can read.

    On Windows, the user's local data folder already belongs to the user alone.

    Args:
        root: The folder that holds the cases.
        name: The case's name. When it is taken, ``-2``, ``-3`` and so on is added.

    Returns:
        The new folder.

    Raises:
        CaseError: If *name* cannot be a folder name.
    """
    if not name.strip(" .") or _NOT_IN_A_NAME.search(name):
        raise CaseError(f"{name!r} cannot be a case name: it must be usable as a folder name.")
    root.mkdir(parents=True, exist_ok=True)
    folder = root / name
    number = 1
    while True:
        try:
            folder.mkdir(mode=0o700)
        except FileExistsError:
            number += 1
            folder = root / f"{name}-{number}"
        else:
            return folder


def case_folders(root: Path) -> list[Path]:
    """Return the folder of every case, sorted by name.

    Args:
        root: The folder that holds the cases.

    Returns:
        The folders that hold a case database.
    """
    if not root.is_dir():
        return []
    return sorted(path for path in root.iterdir() if (path / DATABASE_NAME).is_file())


def _mounted_from_network(path: str, mounts: str) -> bool:
    """Tell whether a Linux path is on a network file system.

    Args:
        path: An absolute path.
        mounts: The text of ``/proc/mounts``.

    Returns:
        True when the deepest mount that holds *path* is a network one.
    """
    wanted = PurePosixPath(path)
    deepest, file_system = -1, ""
    for line in mounts.splitlines():
        fields = line.split()
        if len(fields) < 3:
            continue
        # The kernel writes a space in a mount point as \040, and so on.
        point = PurePosixPath(
            re.sub(r"\\([0-7]{3})", lambda match: chr(int(match[1], 8)), fields[1])
        )
        depth = len(point.parts)
        if wanted.is_relative_to(point) and depth >= deepest:
            deepest, file_system = depth, fields[2]
    return file_system in _NETWORK_FILE_SYSTEMS or file_system in _NETWORK_FUSE


def on_network_drive(path: Path) -> bool:
    """Tell whether a folder is on a network drive, as far as the system says.

    Args:
        path: The folder. It may not exist yet.

    Returns:
        True when it is on one. False also when that cannot be found out.
    """
    resolved = path.expanduser().resolve()
    if sys.platform == "win32":
        import ctypes

        drive = resolved.drive
        if drive.startswith("\\\\"):
            return True
        drive_remote = 4
        return bool(ctypes.windll.kernel32.GetDriveTypeW(f"{drive}\\") == drive_remote)
    try:
        mounts = Path("/proc/mounts").read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return _mounted_from_network(os.fspath(resolved), mounts)
