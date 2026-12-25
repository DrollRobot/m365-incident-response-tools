"""The ``m365-incident-response-tools`` command line: parses arguments, and prints results.

Results go to stdout, as text or with ``--json`` as one JSON document. Messages and warnings go
to stderr.
"""

from __future__ import annotations

import argparse
import io
import json
import logging
import os
import re
import sqlite3
import sys
from collections.abc import Callable, Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from typing import Any

from m365_incident_response_tools import log, operations, views
from m365_incident_response_tools.config import ConfigError, load_settings
from m365_incident_response_tools.config import cli as config_cli
from m365_incident_response_tools.errors import CaseError

PROG = "m365-incident-response-tools"

_LOGGER = logging.getLogger(__name__)

_CACHE_KEPT = (
    "The sign-in stays saved on this computer after the case is closed. "
    "To delete it: m365-incident-response-tools delete-cache"
)
_DELETE_CACHE = (
    "Deletes the disk cache: the saved sign-ins of every case, and of any other tool that uses "
    "the same cache."
)
_TIME = re.compile(r"\d{4}-\d{2}-\d{2}(T\d{2}:\d{2}(:\d{2})?Z?)?", re.ASCII)

# -------------------------------------------------------------------- printing


def _clean(value: object) -> str:
    r"""Return a value as text that cannot control the terminal.

    Names and user agents are chosen by others, an attacker included. Everything that is not
    printable, such as ESC or a character that reverses the text direction, becomes ``\x1b``.
    """
    return "".join(
        character if character.isprintable() else character.encode("unicode_escape").decode()
        for character in str(value)
    )


def _error_text(message: str) -> str:
    """Return ``ERROR: `` and a message, whose line breaks are kept."""
    return "ERROR: " + "\n".join(_clean(line) for line in message.split("\n"))


def _warn(message: str) -> None:
    """Print a warning to stderr."""
    print(f"WARNING: {_clean(message)}", file=sys.stderr)


def _print_json(value: object) -> None:
    """Print one JSON document. It is ASCII, so that no terminal or pipe can change it."""
    print(json.dumps(value, indent=2))


def _print_table(header: Sequence[str], rows: Iterable[Sequence[object]]) -> None:
    """Print rows below a header, in columns. Empty values are shown as ``-``."""
    lines = [list(header)]
    lines.extend(["-" if cell in (None, "") else _clean(cell) for cell in row] for row in rows)
    widths = [max(len(line[index]) for line in lines) for index in range(len(header))]
    for line in lines:
        cells = (cell.ljust(width) for cell, width in zip(line, widths, strict=True))
        print("  ".join(cells).rstrip())


def _minute(value: str | None) -> str | None:
    """Return stored UTC text as ``YYYY-MM-DD HH:MM``."""
    return None if value is None else value[:16].replace("T", " ")


def _yes_no(value: object) -> str | None:
    """Return a truth value as a word, or None when it is unknown."""
    if value is None:
        return None
    return "yes" if value else "no"


def _detach_stdout() -> None:
    """Send the rest of the output nowhere, so that Python's last flush does not fail."""
    os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())


# -------------------------------------------------------------------- arguments


def _time(text: str) -> tuple[datetime, timedelta]:
    """Parse a time argument as UTC. Return it with the length of the unit it names."""
    if not _TIME.fullmatch(text):
        raise argparse.ArgumentTypeError(
            f"{text!r} is not YYYY-MM-DD or YYYY-MM-DDTHH:MM[:SS], in UTC"
        )
    try:
        value = datetime.fromisoformat(text).replace(tzinfo=UTC)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"{text!r}: {error}") from error
    units = {0: timedelta(days=1), 1: timedelta(minutes=1), 2: timedelta(seconds=1)}
    return value, units[text.count(":")]


def _since(text: str) -> datetime:
    """Parse ``--since``: the start of the day, minute or second that it names."""
    return _time(text)[0]


def _until(text: str) -> datetime:
    """Parse ``--until``: the last second of the day, minute or second that it names."""
    value, unit = _time(text)
    return value + unit - timedelta(seconds=1)


def _add_command(
    commands: Any, name: str, function: Callable[[argparse.Namespace], int], text: str
) -> argparse.ArgumentParser:
    """Add a command with the options that every command has."""
    parser: argparse.ArgumentParser = commands.add_parser(name, help=text, description=text)
    parser.add_argument("--json", action="store_true", help="Print the result as JSON.")
    log.add_verbosity_arguments(parser)
    parser.set_defaults(func=function, usage_error=parser.error)
    return parser


def _add_case(parser: argparse.ArgumentParser) -> None:
    """Add ``--case`` to a command about one case."""
    parser.add_argument(
        "--case", metavar="NAME", help="The case. Not needed when exactly one case is open."
    )


def _add_accounts(parser: argparse.ArgumentParser) -> None:
    """Add the options that choose the account to sign in with."""
    parser.add_argument("--username", metavar="ACCOUNT", help="An account in the tenant.")
    parser.add_argument(
        "--partner",
        metavar="ACCOUNT",
        nargs="?",
        const="",
        help="A partner account with access to the tenant. Without ACCOUNT, the setting "
        "partner_username is used.",
    )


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

    command = _add_command(
        commands, "open", _open, "Open a new case, or an existing one again with --case."
    )
    command.add_argument(
        "tenant",
        metavar="TENANT",
        nargs="?",
        help="The tenant's domain name or ID. Without it, the tenant of --username is used.",
    )
    command.add_argument("--case", metavar="NAME", help="Open this existing case again.")
    _add_accounts(command)
    command.add_argument(
        "--cache",
        choices=("memory", "disk"),
        help="Where the sign-in is kept. The default is the setting cache.",
    )
    command.add_argument("--name", help="The new case's name, instead of the date and tenant.")
    command.add_argument(
        "--new", action="store_true", help="Allow a second open case for the same tenant."
    )

    group = commands.add_parser("add", help="Add a target to a case.")
    kinds = group.add_subparsers(dest="kind", required=True, metavar="KIND")
    command = _add_command(
        kinds, "user", _add_user, "Add a user, and collect the user's interactive sign-ins."
    )
    command.add_argument("user", metavar="USER", help="The username or object ID.")
    _add_case(command)

    command = _add_command(
        commands, "fetch", _fetch, "Fetch new evidence now instead of at the next regular time."
    )
    command.add_argument("user", metavar="USER", nargs="?", help="Only this target.")
    _add_case(command)

    command = _add_command(commands, "status", _status, "Show how far the collection is.")
    _add_case(command)

    command = _add_command(
        commands, "sign-in", _sign_in, "Sign in to an open case again, or with another account."
    )
    _add_accounts(command)
    command.add_argument(
        "--consent", action="store_true", help="Ask for permissions that are not granted yet."
    )
    _add_case(command)

    _add_command(commands, "delete-cache", _delete_cache, _DELETE_CACHE)

    group = commands.add_parser("show", help="List collected evidence.")
    kinds = group.add_subparsers(dest="kind", required=True, metavar="KIND")
    command = _add_command(kinds, "users", _show_users, "List the collected users.")
    _add_case(command)
    command = _add_command(
        kinds, "sign-ins", _show_sign_ins, "List the collected interactive sign-ins, newest first."
    )
    command.add_argument("--user", help="Only this target, by username or object ID.")
    command.add_argument("--ip", metavar="ADDRESS", help="Only this IP address.")
    command.add_argument(
        "--since",
        metavar="TIME",
        type=_since,
        help="Only from this UTC time on: YYYY-MM-DD or YYYY-MM-DDTHH:MM[:SS].",
    )
    command.add_argument(
        "--until",
        metavar="TIME",
        type=_until,
        help="Only up to this UTC time. The day, minute or second that it names is included.",
    )
    command.add_argument("--failed", action="store_true", help="Only failed sign-ins.")
    _add_case(command)

    _add_command(commands, "cases", _cases, "List all cases.")
    command = _add_command(
        commands, "close", _close, "Stop collecting and close the case. The evidence stays."
    )
    _add_case(command)

    # main() hands "config" to the config command's own parser. It is here for --help.
    commands.add_parser("config", help="Show and change the settings.", add_help=False)
    return parser


# -------------------------------------------------------------------- commands


def _announce_sign_in() -> None:
    """Say what the command waits for."""
    _LOGGER.info("Waiting for the sign-in. If a browser window opens, sign in there.")


def _print_signed_in(opened: operations.Opened) -> None:
    """Print what came of a sign-in."""
    print(f"Sign-in complete: {_clean(opened.account)}")
    _print_account_notes(opened.partner_error, opened.missing_details)


def _print_account_notes(partner_error: str | None, missing_details: str | None) -> None:
    """Print what limits the account that evidence is collected with."""
    if partner_error is not None:
        print(f"The partner account was refused: {_clean(partner_error)}")
    if missing_details is not None:
        print(_clean(missing_details))


def _open(args: argparse.Namespace) -> int:
    """Run ``open``."""
    if args.case is not None:
        if args.tenant is not None:
            args.usage_error("TENANT opens a new case and --case an existing one. Give only one.")
        if args.name is not None or args.new or args.cache is not None:
            args.usage_error("--name, --new and --cache are for a new case, not for --case.")
    settings = load_settings()
    _announce_sign_in()
    if args.case is not None:
        opened = operations.reopen_case(
            settings, args.case, username=args.username, partner=args.partner
        )
    else:
        opened = operations.open_case(
            settings,
            args.tenant,
            username=args.username,
            partner=args.partner,
            cache=args.cache,
            name=args.name,
            new=args.new,
        )
    if args.json:
        _print_json(asdict(opened))
        return 0
    _print_signed_in(opened)
    print(f"Case {_clean(opened.case)} opened. Collecting evidence into {_clean(opened.folder)}")
    if opened.cache_kept:
        print(_CACHE_KEPT)
    return 0


def _sign_in(args: argparse.Namespace) -> int:
    """Run ``sign-in``."""
    settings = load_settings()
    _announce_sign_in()
    opened = operations.sign_in(
        settings, args.case, username=args.username, partner=args.partner, consent=args.consent
    )
    if args.json:
        _print_json(asdict(opened))
    else:
        _print_signed_in(opened)
    return 0


def _add_user(args: argparse.Namespace) -> int:
    """Run ``add user``."""
    added = operations.add_user(load_settings(), args.case, args.user)
    if added.warning is not None:
        _warn(added.warning)
    if args.json:
        _print_json(asdict(added))
        return 0
    name = _clean(added.user)
    if added.display_name:
        name += f" ({_clean(added.display_name)})"
    if added.state == "added":
        print(f"Added user {name}. Collecting: interactive sign-ins, 30 days")
    elif added.state == "already_added":
        print(f"{name} is already a target.")
    else:
        print(f"{name} is queued. To see the outcome: m365-incident-response-tools status")
    return 0


def _fetch(args: argparse.Namespace) -> int:
    """Run ``fetch``."""
    queued = operations.fetch_now(load_settings(), args.case, args.user)
    if args.json:
        _print_json(asdict(queued))
    elif queued.targets == 0:
        print("The case has no target yet. To add one: m365-incident-response-tools add user USER")
    else:
        print(f"Fetching {queued.targets} target{'' if queued.targets == 1 else 's'} now.")
    return 0


def _delete_cache(args: argparse.Namespace) -> int:
    """Run ``delete-cache``."""
    operations.delete_disk_cache(load_settings())
    if args.json:
        _print_json({"deleted": True})
    else:
        print("Deleted the disk cache.")
    return 0


def _close(args: argparse.Namespace) -> int:
    """Run ``close``."""
    closed = operations.close_case(load_settings(), args.case)
    if args.json:
        _print_json(asdict(closed))
        return 0
    print(f"Case {_clean(closed.case)} closed.")
    if closed.cache_kept:
        print(_CACHE_KEPT)
    return 0


def _status(args: argparse.Namespace) -> int:
    """Run ``status``."""
    status = views.case_status(load_settings(), args.case)
    if args.json:
        _print_json(asdict(status))
        return 0
    parts = [f"Case {_clean(status.case)}"]
    if not status.open:
        parts.append("closed")
    else:
        parts.append("collector running" if status.collector_running else "collector stopped")
    if status.account is not None:
        parts.append(f"signed in as {_clean(status.account)}")
    print("    ".join(parts))
    if status.open and not status.collector_running:
        print(
            "Nothing is being collected. To go on: "
            f"m365-incident-response-tools open --case {_clean(status.case)}"
        )
    elif status.paused_reason is not None:
        print(f"Collection is paused. {_clean(status.paused_reason)}")
        print("To sign in: m365-incident-response-tools sign-in")
    _print_account_notes(status.partner_error, status.missing_details)
    _print_table(
        ("EVIDENCE", "TARGET", "STATE", "RECORDS", "CURRENT AS OF (UTC)"),
        (
            (
                evidence.title,
                evidence.target or "whole tenant",
                evidence.state,
                f"{evidence.records:,}",
                _minute(evidence.current_as_of),
            )
            for evidence in status.evidence
        ),
    )
    for evidence in status.evidence:
        if evidence.reason is not None and evidence.reason != status.paused_reason:
            print(_clean(f"{evidence.name}: {evidence.state}. {evidence.reason}"))
        for gap in evidence.gaps:
            period = f"from {_minute(gap.start)} to {_minute(gap.end)}"
            print(_clean(f"{evidence.name}: not collected {period}."))
    for user in status.users_not_added:
        if user.state == "queued":
            print(_clean(f"{user.user} is queued: the user has not been looked up yet."))
        else:
            again = f"To try again: m365-incident-response-tools add user {user.user}"
            reason = (user.reason or "").rstrip(".")
            print(_clean(f"{user.user} was not added. {reason}. {again}"))
    return 0


def _cases(args: argparse.Namespace) -> int:
    """Run ``cases``."""
    cases = views.list_cases(load_settings())
    for case in cases:
        if case.error is not None:
            _warn(f"{case.name}: {case.error}")
    if args.json:
        _print_json([asdict(case) for case in cases])
    elif not cases:
        print("There are no cases.")
    else:
        _print_table(
            ("CASE", "TENANT", "STATE", "CREATED (UTC)"),
            (
                (case.name, case.tenant_domain, _case_state(case), _minute(case.created_at))
                for case in cases
            ),
        )
    return 0


def _case_state(case: views.CaseSummary) -> str:
    """Return the state of a case in words."""
    if case.error is not None:
        return "unreadable"
    if not case.open:
        return "closed"
    return "open" if case.collector_running else "open, collector stopped"


def _show_users(args: argparse.Namespace) -> int:
    """Run ``show users``."""
    return _print_listing(
        args,
        views.show_users(load_settings(), args.case),
        ("USERNAME", "NAME", "ENABLED", "TYPE", "CREATED (UTC)", "PASSWORD CHANGED (UTC)", "ID"),
        lambda user: (
            user["username"],
            user["display_name"],
            _yes_no(user["enabled"]),
            user["user_type"],
            _minute(user["created"]),
            _minute(user["last_password_change"]),
            user["id"],
        ),
    )


def _show_sign_ins(args: argparse.Namespace) -> int:
    """Run ``show sign-ins``."""
    listing = views.show_sign_ins(
        load_settings(),
        args.case,
        user=args.user,
        ip=args.ip,
        since=args.since,
        until=args.until,
        failed=args.failed,
    )
    return _print_listing(
        args,
        listing,
        (
            "TIME (UTC)",
            "USERNAME",
            "IP ADDRESS",
            "COUNTRY",
            "APP",
            "RESULT",
            "CLIENT APP",
            "VERSIONS",
        ),
        lambda sign_in: (
            _minute(sign_in["time"]),
            sign_in["username"],
            sign_in["ip_address"],
            sign_in["country"],
            sign_in["app"],
            _result(sign_in),
            sign_in["client_app"],
            sign_in["versions"],
        ),
    )


def _result(sign_in: dict[str, Any]) -> str | None:
    """Return ``ok``, or the error code and reason of a sign-in, or None when it is unknown."""
    if sign_in["error_code"] is None:
        return None
    if sign_in["error_code"] == 0:
        return "ok"
    return f"{sign_in['error_code']} {sign_in['failure_reason'] or ''}".rstrip()


def _print_listing(
    args: argparse.Namespace,
    listing: views.Listing,
    header: Sequence[str],
    cells: Callable[[dict[str, Any]], Sequence[object]],
) -> int:
    """Print records, and warn about evidence that may be missing from them."""
    if not listing.complete:
        for text in listing.missing:
            _warn(f"This list is incomplete. {text}")
    if args.json:
        _print_json(asdict(listing))
    elif listing.records:
        _print_table(header, (cells(record) for record in listing.records))
    else:
        print("No records.")
    return 0


# -------------------------------------------------------------------- entry point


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
    if isinstance(sys.stdout, io.TextIOWrapper):
        # A Windows pipe may use an encoding without the characters of a user's name.
        sys.stdout.reconfigure(errors="backslashreplace")
    log.configure_logging(terminal=log.TerminalOutput(level=log.terminal_level(args)))
    try:
        code = int(args.func(args))
        sys.stdout.flush()
    except BrokenPipeError:
        # Whoever read the output, such as "head", has enough.
        _detach_stdout()
        return 1
    except (CaseError, ConfigError, OSError, sqlite3.Error) as error:
        message = str(error)
    except KeyboardInterrupt:
        message = "Cancelled"
    else:
        return code
    if args.json:
        _print_json({"error": message})
    else:
        print(_error_text(message), file=sys.stderr)
    return 1
