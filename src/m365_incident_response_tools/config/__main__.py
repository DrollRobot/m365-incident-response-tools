"""Module entry point: ``python -m m365_incident_response_tools.config``."""

from __future__ import annotations

import sys

from m365_incident_response_tools.config.cli import main

if __name__ == "__main__":
    sys.exit(main())
