"""Times as this package stores them: UTC text such as ``2026-12-24T08:00:00Z``."""

from __future__ import annotations

from datetime import UTC, datetime


def utc_now() -> datetime:
    """Return the current time in UTC."""
    return datetime.now(UTC)


def to_text(value: datetime) -> str:
    """Return a time as UTC text, without fractions of a second.

    Args:
        value: A time with a time zone.

    Returns:
        The text, such as ``2026-12-24T08:00:00Z``. It sorts in time order.
    """
    return value.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_text(value: str) -> datetime:
    """Return the time that :func:`to_text` wrote as *value*."""
    return datetime.fromisoformat(value).astimezone(UTC)
