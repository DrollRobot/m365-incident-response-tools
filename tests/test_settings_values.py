"""Tests for this project's own settings."""

from __future__ import annotations

import pytest

from m365_incident_response_tools.config import Settings

pytestmark = pytest.mark.unit


def test_every_setting_has_a_default() -> None:
    settings = Settings()
    assert settings.cases_dir == ""
    assert settings.partner_username == ""
    assert settings.cache == "memory"
    assert settings.fetch_minutes == 5
