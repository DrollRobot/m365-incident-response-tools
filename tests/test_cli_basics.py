"""Tests for the m365irt command itself: its name, wrong usage, and the config command."""

from __future__ import annotations

from pathlib import Path

import pytest

from m365_incident_response_tools import cli
from m365_incident_response_tools.config.paths import CONFIG_DIR_ENV

pytestmark = pytest.mark.integration


def test_config_runs_the_config_command(
    capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path))
    assert cli.main(["config", "path"]) == 0
    assert capsys.readouterr().out.strip() == str(tmp_path / "config.toml")


def test_config_help_names_the_command_to_type(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["config", "--help"])
    assert caught.value.code == 0
    assert "usage: m365irt config" in capsys.readouterr().out


def test_no_command_is_wrong_usage(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main([])
    assert caught.value.code == 2
    assert "usage: m365irt" in capsys.readouterr().err


def test_help_lists_the_config_command(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as caught:
        cli.main(["--help"])
    assert caught.value.code == 0
    assert "config" in capsys.readouterr().out
