"""Tests for where cases are kept and how they are named."""

from __future__ import annotations

import os
import stat
from pathlib import Path

import pytest

from m365_incident_response_tools.case import folders
from m365_incident_response_tools.config import Settings
from m365_incident_response_tools.errors import CaseError
from tests.case_support import make_case

pytestmark = pytest.mark.unit

MOUNTS = """\
/dev/sda1 / ext4 rw 0 0
server:/export /mnt/nfs nfs4 rw 0 0
//server/share /mnt/smb cifs rw 0 0
me@host: /mnt/ssh fuse.sshfs rw 0 0
share /mnt/plan9 9p rw 0 0
host /mnt/vm virtiofs rw 0 0
/dev/sdb1 /mnt/nfs/local ext4 rw 0 0
server:/x /mnt/with\\040space nfs rw 0 0
"""


def test_default_folder_is_in_the_user_data_folder() -> None:
    folder = folders.cases_dir(Settings())
    assert folder.name == "cases"
    assert folder.parent.name == "m365_incident_response_tools"


def test_setting_replaces_the_default_folder(tmp_path: Path) -> None:
    assert folders.cases_dir(Settings(cases_dir=str(tmp_path))) == tmp_path


def test_home_shortcut_in_the_setting_is_expanded() -> None:
    assert folders.cases_dir(Settings(cases_dir="~/cases")) == Path.home() / "cases"


def test_relative_folder_in_the_setting_is_refused() -> None:
    with pytest.raises(CaseError, match="cases_dir"):
        folders.cases_dir(Settings(cases_dir="cases"))


def test_taken_name_gets_a_number(tmp_path: Path) -> None:
    names = [folders.new_case_folder(tmp_path / "root", "c").name for _ in range(3)]
    assert names == ["c", "c-2", "c-3"]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_only_the_user_can_read_a_case_folder(tmp_path: Path) -> None:
    folder = folders.new_case_folder(tmp_path, "c")
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\\b", "a:b", "../up", " "])
def test_name_that_is_not_one_folder_name_is_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(CaseError, match="case name"):
        folders.new_case_folder(tmp_path, name)


def test_only_folders_with_a_database_are_cases(tmp_path: Path) -> None:
    make_case(tmp_path, "b").close()
    make_case(tmp_path, "a").close()
    (tmp_path / "not-a-case").mkdir()
    assert [folder.name for folder in folders.case_folders(tmp_path)] == ["a", "b"]


def test_no_cases_folder_means_no_cases(tmp_path: Path) -> None:
    assert folders.case_folders(tmp_path / "missing") == []


@pytest.mark.parametrize(
    ("path", "network"),
    [
        ("/home/me/cases", False),
        ("/mnt/nfs/cases", True),
        ("/mnt/smb", True),
        ("/mnt/ssh/a/b", True),
        ("/mnt/plan9/a", True),
        ("/mnt/vm/a", True),
        ("/mnt/nfs/local/cases", False),
        ("/mnt/nfs-but-not-really", False),
        ("/mnt/with space/a", True),
    ],
)
def test_network_mounts_are_recognized(path: str, network: bool) -> None:
    assert folders._mounted_from_network(path, MOUNTS) is network


@pytest.mark.skipif(os.name != "nt", reason="Windows paths")
def test_windows_network_path_is_recognized() -> None:
    assert folders.on_network_drive(Path(r"\\server\share\cases")) is True


def test_folder_that_does_not_exist_yet_can_be_checked(tmp_path: Path) -> None:
    assert folders.on_network_drive(tmp_path / "a" / "b") is folders.on_network_drive(tmp_path)
