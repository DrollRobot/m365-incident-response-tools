"""The error whose message is written for the person running the command."""

from __future__ import annotations


class CaseError(Exception):
    """A command cannot do what was asked. The message says why, and what to do about it."""
