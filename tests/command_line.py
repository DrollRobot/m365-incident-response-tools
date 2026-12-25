"""Runs m365-incident-response-tools commands as a user would, for the tests of whole cases."""

from __future__ import annotations

import json
import time
from typing import Any

import pytest

from m365_incident_response_tools import cli


class CommandLine:
    """Runs commands with ``--json``."""

    def __init__(self, capsys: pytest.CaptureFixture[str]) -> None:
        """Read what the commands print from *capsys*."""
        self._capsys = capsys

    def run(self, *arguments: str) -> Any:
        """Run a command that has to succeed, and return its result."""
        code = cli.main([*arguments, "--json"])
        out, err = self._capsys.readouterr()
        assert code == 0, out + err
        return json.loads(out)

    def wait_for(self, evidence: str, seconds: float = 60) -> dict[str, Any]:
        """Wait until a kind of evidence is up to date, and return its status."""
        end = time.monotonic() + seconds
        while True:
            status = self.run("status")
            for found in status["evidence"]:
                if found["evidence"] == evidence and found["state"] == "up to date":
                    return dict(found)
            assert time.monotonic() < end, status
            time.sleep(0.1)
