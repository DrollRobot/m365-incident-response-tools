"""The ``m365irt`` command line: parses arguments, and prints results."""

from __future__ import annotations

import argparse
import sys

from m365_incident_response_tools import log
from m365_incident_response_tools.config import ConfigError
from m365_incident_response_tools.config import cli as config_cli
from m365_incident_response_tools.errors import CaseError

PROG = "m365irt"


def build_parser() -> argparse.ArgumentParser:
    """Build the parser of every command.

    Returns:
        The parser.
    """
    parser = argparse.ArgumentParser(
        prog=PROG,
        description="Collect and review Microsoft 365 evidence during an incident.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    # main() hands "config" to the config command's own parser. It is here for --help.
    commands.add_parser("config", help="Show and change the settings.", add_help=False)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Run one command.

    Args:
        argv: The arguments, or None to use ``sys.argv``.

    Returns:
        The exit code: 0 for success, 1 when the command failed. Wrong usage exits with 2.
    """
    arguments = sys.argv[1:] if argv is None else argv
    if arguments[:1] == ["config"]:
        return config_cli.main(arguments[1:])
    args = build_parser().parse_args(arguments)
    log.configure_logging(terminal=log.TerminalOutput(level=log.terminal_level(args)))
    try:
        return int(args.func(args))
    except (CaseError, ConfigError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
