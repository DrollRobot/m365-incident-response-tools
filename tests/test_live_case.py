"""A whole case in a real tenant, read-only.

``.env.example`` lists the variables that name the accounts. The first run opens a sign-in
window. azure-auth's default disk cache keeps the sign-in for later runs. The test deletes the
case, which holds the tenant's users and the account's own sign-ins.
"""

from __future__ import annotations

import os
import shutil
import time
from collections.abc import Iterator
from pathlib import Path

import pytest

from m365_incident_response_tools import log
from m365_incident_response_tools.case.store import CaseStore
from m365_incident_response_tools.collector.process import is_running
from m365_incident_response_tools.config.paths import CONFIG_DIR_ENV
from m365_incident_response_tools.config.schema import ENV_PREFIX
from tests.command_line import CommandLine

USERNAME = os.environ.get("M365IRT_TEST_USERNAME", "")

pytestmark = [
    pytest.mark.e2e,
    pytest.mark.live,
    pytest.mark.skipif(not USERNAME, reason="M365IRT_TEST_USERNAME is not set"),
]


@pytest.fixture
def cases(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    folder = tmp_path / "cases"
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path / "config"))
    monkeypatch.setenv(f"{ENV_PREFIX}CASES_DIR", str(folder))
    # Microsoft sometimes answers 429 for longer than azure-auth retries. The next fetch then
    # has to succeed, and this makes it start within the time the test waits.
    monkeypatch.setenv(f"{ENV_PREFIX}FETCH_MINUTES", "1")
    yield folder
    log.remove_managed_handlers()
    # After a failure, the collector still runs.
    for case_folder in folder.glob("*"):
        if is_running(case_folder):
            with CaseStore.open(case_folder) as case:
                case.add_request("close", {})
        end = time.monotonic() + 60
        while is_running(case_folder) and time.monotonic() < end:
            time.sleep(0.1)
    if folder.exists():
        shutil.rmtree(folder)


def test_whole_case(cases: Path, capsys: pytest.CaptureFixture[str]) -> None:
    command = CommandLine(capsys)
    opened = command.run("open", "--username", USERNAME, "--cache", "disk")
    assert opened["account"].lower() == USERNAME.lower()
    assert command.wait_for("users", 300)["records"] > 0
    assert command.run("add", "user", USERNAME)["state"] == "added"
    command.wait_for("password_changes", 300)
    command.wait_for("password_change", 300)
    users = command.run("show", "users")
    assert users["complete"] is True
    (account,) = [
        record for record in users["records"] if record["username"].lower() == USERNAME.lower()
    ]
    assert account["last_password_change"] is not None
    command.wait_for("interactive_sign_ins", 300)
    listing = command.run("show", "sign-ins", "--user", USERNAME)
    assert listing["complete"] is True
    for record in listing["records"]:
        assert record["raw"]["userPrincipalName"].lower() == USERNAME.lower()
        assert record["raw"]["signInEventTypes"] == ["interactiveUser"]
        assert record["time"] == record["raw"]["createdDateTime"]
    assert command.run("fetch")["targets"] == 1
    assert command.run("close")["cache_kept"] is True
    assert not is_running(Path(opened["folder"]))
