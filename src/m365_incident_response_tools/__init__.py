"""Collect and review Microsoft 365 evidence during an incident.

The ``m365-incident-response-tools`` command opens a case in a tenant, collects evidence into it
in the background, and lists what was collected.
"""

from __future__ import annotations

from m365_incident_response_tools.main import main

__all__ = ["main"]
