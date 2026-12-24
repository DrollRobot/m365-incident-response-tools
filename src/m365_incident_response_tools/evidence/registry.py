"""Every kind of evidence this version collects."""

from __future__ import annotations

from m365_incident_response_tools.evidence.definitions import EvidenceType
from m365_incident_response_tools.evidence.sign_ins import INTERACTIVE_SIGN_INS
from m365_incident_response_tools.evidence.users import (
    ALL_USERS,
    PASSWORD_CHANGES,
    TARGET_PASSWORD_CHANGE,
    TARGET_USER,
)

EVIDENCE: tuple[EvidenceType, ...] = (
    ALL_USERS,
    PASSWORD_CHANGES,
    TARGET_USER,
    TARGET_PASSWORD_CHANGE,
    INTERACTIVE_SIGN_INS,
)
"""The kinds, in the order they are fetched and listed."""


def for_target(target_type: str) -> tuple[EvidenceType, ...]:
    """Return the kinds of evidence that are collected for a kind of target.

    Args:
        target_type: The kind of target, such as ``user``.

    Returns:
        The kinds of evidence.
    """
    return tuple(evidence for evidence in EVIDENCE if evidence.target_type == target_type)
