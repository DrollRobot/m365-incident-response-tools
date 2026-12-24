"""A whole case from the command line, with a real collector process and a fake tenant."""

from __future__ import annotations

import json
import subprocess
import sys
import time
from collections.abc import Iterator
from datetime import timedelta
from functools import partial
from pathlib import Path
from typing import Any

import pytest
from azure_auth import Tenant
from azure_auth.clouds import COMMERCIAL

from m365_incident_response_tools import log, operations
from m365_incident_response_tools.collector.process import is_running
from m365_incident_response_tools.config.paths import CONFIG_DIR_ENV
from m365_incident_response_tools.config.schema import ENV_PREFIX
from m365_incident_response_tools.times import utc_now
from tests.case_support import OBJECT_ID, OTHER_OBJECT_ID, TENANT_ID
from tests.command_line import CommandLine
from tests.fake_graph import ACCOUNT, many_sign_ins, sign_in, user

pytestmark = pytest.mark.e2e

REPOSITORY = Path(__file__).parents[1]


class Launcher:
    """Starts the collector with the fake tenant, as a process of its own."""

    def __init__(self) -> None:
        self.processes: list[subprocess.Popen[bytes]] = []

    def __call__(self, folder: Path) -> None:
        """Start a collector for a case folder."""
        command = [sys.executable, "-m", "tests.collector_with_fake_graph", str(folder)]
        self.processes.append(
            subprocess.Popen(command, cwd=REPOSITORY)  # noqa: S603 (this Python and a test module)
        )

    def stop(self) -> None:
        """Kill every collector that still runs."""
        for process in self.processes:
            process.kill()
            process.wait(30)


@pytest.fixture
def launcher(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Iterator[Launcher]:
    made = Launcher()
    tenant = Tenant(TENANT_ID, COMMERCIAL, domain="contoso.com")
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path / "config"))
    monkeypatch.setenv(f"{ENV_PREFIX}CASES_DIR", str(tmp_path / "cases"))
    monkeypatch.setattr(
        operations,
        "open_case",
        partial(operations.open_case, launch=made, look_up=lambda *_: tenant),
    )
    monkeypatch.setattr(operations, "reopen_case", partial(operations.reopen_case, launch=made))
    yield made
    made.stop()
    log.remove_managed_handlers()


def test_whole_case(launcher: Launcher, capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    command = CommandLine(capsys)
    now = utc_now()
    tenant: dict[str, Any] = {
        "users": [
            user(OBJECT_ID, "a@contoso.com", lastPasswordChangeDateTime="2026-12-01T00:00:00Z"),
            user(OTHER_OBJECT_ID, "b@contoso.com", lastPasswordChangeDateTime=None),
        ],
        "sign_ins": [*many_sign_ins(25, OBJECT_ID, now), sign_in("other", OTHER_OBJECT_ID, now)],
        "page_size": 10,
    }
    (tmp_path / "tenant.json").write_text(json.dumps(tenant), "utf-8")

    opened = command.run("open", "contoso.com", "--username", ACCOUNT)
    assert opened["account"] == ACCOUNT
    folder = Path(opened["folder"])
    assert command.wait_for("users")["records"] == 2
    assert command.wait_for("password_changes")["records"] == 2
    users = command.run("show", "users")
    assert users["complete"] is True
    assert [record["raw"] for record in users["records"]] == [
        user(OBJECT_ID, "a@contoso.com"),
        user(OTHER_OBJECT_ID, "b@contoso.com"),
    ]
    dates = [record["last_password_change"] for record in users["records"]]
    assert dates == ["2026-12-01T00:00:00Z", None]

    assert command.run("add", "user", "A@contoso.com")["state"] == "added"
    assert command.wait_for("interactive_sign_ins")["records"] == 25
    sign_ins = command.run("show", "sign-ins")
    assert sign_ins["complete"] is True
    assert [record["raw"] for record in sign_ins["records"]] == tenant["sign_ins"][:25]

    launcher.processes[0].kill()
    launcher.processes[0].wait(30)
    status = command.run("status")
    assert (status["open"], status["collector_running"]) == (True, False)
    assert len(command.run("show", "sign-ins")["records"]) == 25

    tenant["sign_ins"].append(sign_in("new", OBJECT_ID, now + timedelta(minutes=1)))
    (tmp_path / "tenant.json").write_text(json.dumps(tenant), "utf-8")
    command.run("open", "--case", folder.name)
    assert command.run("fetch")["targets"] == 1
    # Closing lets a fetch that has begun end, or records it as interrupted.
    assert command.run("close")["case"] == folder.name
    assert launcher.processes[1].wait(30) == 0
    assert not is_running(folder)
    status = command.run("status", "--case", folder.name)
    assert (status["open"], status["collector_running"]) == (False, False)
    assert command.run("cases")[0]["open"] is False

    command.run("open", "--case", folder.name)
    command.wait_for("interactive_sign_ins")
    end = time.monotonic() + 30
    while command.run("show", "sign-ins")["records"][0]["id"] != "new":
        assert time.monotonic() < end, "timed out"
        time.sleep(0.05)
    command.run("close")
    assert not (tmp_path / "config").exists()
