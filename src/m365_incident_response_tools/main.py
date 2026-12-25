"""Entry point of the ``m365-incident-response-tools`` command."""

from __future__ import annotations

import sys

from m365_incident_response_tools import cli


def main() -> None:
    """Run the command line and exit with its exit code."""
    sys.exit(cli.main())


if __name__ == "__main__":
    main()
