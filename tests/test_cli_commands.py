"""Tests for the case commands: arguments, output and exit codes. The functions are replaced."""

from __future__ import annotations

import io
import json
import sqlite3
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest

from m365_incident_response_tools import cli, log, operations, views
from m365_incident_response_tools.config import Settings
from m365_incident_response_tools.config.paths import CONFIG_DIR_ENV
from m365_incident_response_tools.errors import CaseError

pytestmark = pytest.mark.integration

KEPT = (
    "The sign-in stays saved on this computer after the case is closed. "
    "To delete it: m365-incident-response-tools delete-cache"
)
ESCAPES = "curl\x1b[2J\r\nx\u202e"
OPENED = operations.Opened("case", "/cases/case", "admin@contoso.com", None, None, False)
USERS = views.EvidenceStatus(
    "users", "users", None, "up to date", 1204, "2026-12-24T15:02:33Z", None
)
UNLICENSED = views.EvidenceStatus(
    "interactive_sign_ins", "interactive sign-ins", "a@contoso.com", "unavailable", 0, None, "P1."
)
STATUS = views.CaseStatus(
    case="case",
    tenant_id="1",
    tenant_domain="contoso.com",
    open=True,
    collector_running=True,
    account="admin@contoso.com",
    partner_error=None,
    missing_details=None,
    paused_reason=None,
    evidence=[USERS, UNLICENSED],
    users_not_added=[],
)
SIGN_IN = {
    "id": "s1",
    "time": "2026-12-24T12:00:59.5Z",
    "username": "a@contoso.com",
    "ip_address": "192.0.2.1",
    "country": None,
    "app": "Office",
    "client_app": "Browser",
    "user_agent": ESCAPES,
    "error_code": 50126,
    "failure_reason": f"Invalid password {ESCAPES}",
    "versions": 1,
    "raw": {"userAgent": ESCAPES},
}
USER = {
    "id": "u1",
    "username": "a@contoso.com",
    "display_name": ESCAPES,
    "enabled": 0,
    "user_type": "Member",
    "created": "2026-01-02T03:04:05Z",
    "last_password_change": None,
    "versions": 1,
    "raw": {"displayName": ESCAPES},
}


class Command:
    """Runs commands, and records how they call the functions behind them."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        self.monkeypatch = monkeypatch
        self.capsys = capsys
        self.calls: list[tuple[tuple[Any, ...], dict[str, Any]]] = []

    def answer(self, module: object, name: str, result: object) -> None:
        """Replace a function. An exception as *result* is raised."""

        def function(settings: Settings, *args: Any, **kwargs: Any) -> object:
            assert isinstance(settings, Settings)
            self.calls.append((args, kwargs))
            if isinstance(result, BaseException):
                raise result
            return result

        self.monkeypatch.setattr(module, name, function)

    def run(self, line: str) -> tuple[int, str, str]:
        """Run a command. Return its exit code, stdout and stderr."""
        try:
            code = cli.main(line.split())
        except SystemExit as stop:
            code = int(str(stop.code))
        out, err = self.capsys.readouterr()
        return code, out, err


@pytest.fixture
def command(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> Command:
    monkeypatch.setenv(CONFIG_DIR_ENV, str(tmp_path))
    return Command(monkeypatch, capsys)


@pytest.fixture(autouse=True)
def _remove_log_output() -> object:
    yield
    log.remove_managed_handlers()


def test_open_creates_a_case(command: Command) -> None:
    command.answer(operations, "open_case", OPENED)
    code, out, _ = command.run("open contoso.com --username admin@contoso.com")
    assert code == 0
    assert out == (
        "Sign-in complete: admin@contoso.com\nCase case opened. Collecting evidence into "
        "/cases/case\n"
    )
    defaults = {"partner": None, "cache": None, "name": None, "new": False}
    assert command.calls == [(("contoso.com",), {"username": "admin@contoso.com", **defaults})]


def test_open_passes_every_option(command: Command) -> None:
    command.answer(operations, "open_case", OPENED)
    command.run("open contoso.com --partner --cache disk --name x --new")
    command.run("open contoso.com --partner tech@partner.example")
    first, second = (kwargs for _, kwargs in command.calls)
    assert first == {"username": None, "partner": "", "cache": "disk", "name": "x", "new": True}
    assert second["partner"] == "tech@partner.example"


def test_open_with_case_reopens_it(command: Command) -> None:
    command.answer(operations, "reopen_case", OPENED)
    assert command.run("open --case case --username b@contoso.com")[0] == 0
    assert command.calls == [(("case",), {"username": "b@contoso.com", "partner": None})]


def test_open_reports_a_refused_partner_and_missing_details(command: Command) -> None:
    opened = operations.Opened("case", "/x", "b@contoso.com", "No access", "No policies.", False)
    command.answer(operations, "open_case", opened)
    _, out, _ = command.run("open contoso.com --partner")
    assert "The partner account was refused: No access" in out
    assert "No policies." in out


@pytest.mark.parametrize("kept", [True, False])
def test_kept_sign_in_is_mentioned_on_open_and_close(command: Command, kept: bool) -> None:
    opened = operations.Opened("case", "/x", "a@contoso.com", None, None, kept)
    command.answer(operations, "open_case", opened)
    command.answer(operations, "close_case", operations.Closed("case", kept))
    for line in ("open contoso.com --username a@contoso.com", "close"):
        code, out, _ = command.run(line)
        assert (code, KEPT in out) == (0, kept)


@pytest.mark.parametrize(
    "line",
    [
        "",
        "add",
        "add user",
        "show",
        "open contoso.com --case case",
        "open --case case --name x",
        "open --case case --new",
        "open --case case --cache disk",
        "open contoso.com --cache file",
        "cases --case case",
        "delete-cache --case case",
        "status -v -q",
        "show sign-ins --since yesterday",
        "show sign-ins --since 2026-02-30",
        "show sign-ins --until 2026-12-24T25:00",
        "show sign-ins --until 2026-12-24T10:00+02:00",
    ],
)
def test_wrong_usage_exits_2(command: Command, line: str) -> None:
    code, out, err = command.run(line)
    assert (code, out) == (2, "")
    assert "usage: m365-incident-response-tools" in err


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("added", "Added user a@contoso.com (A). Collecting: interactive sign-ins, 30 days"),
        ("already_added", "a@contoso.com (A) is already a target."),
        (
            "queued",
            "a@contoso.com (A) is queued. To see the outcome: m365-incident-response-tools status",
        ),
    ],
)
def test_add_user(command: Command, state: Any, expected: str) -> None:
    added = operations.Added("case", "a@contoso.com", "A", state, None)
    command.answer(operations, "add_user", added)
    code, out, _ = command.run("add user a@contoso.com --case case")
    assert (code, out) == (0, expected + "\n")
    assert command.calls == [(("case", "a@contoso.com"), {})]


def test_warning_about_an_added_user_goes_to_stderr(command: Command) -> None:
    added = operations.Added("case", "1-2", None, "added", "Not in the tenant.")
    command.answer(operations, "add_user", added)
    _, out, err = command.run("add user 1-2")
    assert "Added user 1-2. " in out
    assert "WARNING: Not in the tenant." in err


@pytest.mark.parametrize(("targets", "text"), [(1, "1 target"), (2, "2 targets")])
def test_fetch(command: Command, targets: int, text: str) -> None:
    command.answer(operations, "fetch_now", operations.FetchQueued("case", targets))
    assert command.run("fetch") == (0, f"Fetching {text} now.\n", "")
    command.run("fetch a@contoso.com --case case")
    assert command.calls == [((None, None), {}), (("case", "a@contoso.com"), {})]


def test_fetch_without_targets_says_so(command: Command) -> None:
    command.answer(operations, "fetch_now", operations.FetchQueued("case", 0))
    _, out, _ = command.run("fetch")
    assert "no target" in out
    assert "m365-incident-response-tools add user" in out


def test_sign_in(command: Command) -> None:
    command.answer(operations, "sign_in", OPENED)
    code, out, _ = command.run("sign-in --partner tech@partner.example --consent")
    assert (code, out) == (0, "Sign-in complete: admin@contoso.com\n")
    expected = {"username": None, "partner": "tech@partner.example", "consent": True}
    assert command.calls == [((None,), expected)]


def test_delete_cache(command: Command) -> None:
    command.answer(operations, "delete_disk_cache", None)
    assert command.run("delete-cache") == (0, "Deleted the disk cache.\n", "")
    code, out, _ = command.run("delete-cache --json")
    assert (code, json.loads(out)) == (0, {"deleted": True})


def test_delete_cache_help_says_what_is_deleted(command: Command) -> None:
    _, out, _ = command.run("delete-cache --help")
    assert (
        "Deletes the disk cache: the saved sign-ins of every case, and of any other tool that "
        "uses the same cache."
    ) in " ".join(out.split())


def test_status(command: Command) -> None:
    command.answer(views, "case_status", STATUS)
    code, out, _ = command.run("status")
    lines = out.splitlines()
    assert code == 0
    assert lines[0] == "Case case    collector running    signed in as admin@contoso.com"
    assert lines[1].split("  ")[0] == "EVIDENCE"
    assert lines[2].split() == [
        "users",
        "whole",
        "tenant",
        "up",
        "to",
        "date",
        "1,204",
        "2026-12-24",
        "15:02",
    ]
    assert lines[3].split() == ["interactive", "sign-ins", "a@contoso.com", "unavailable", "0", "-"]
    assert lines[-1] == "interactive sign-ins, a@contoso.com: unavailable. P1."


def test_status_of_a_stopped_collector_names_the_command(command: Command) -> None:
    values = {**vars(STATUS), "collector_running": False, "paused_reason": "It expired."}
    command.answer(views, "case_status", views.CaseStatus(**values))
    _, out, _ = command.run("status")
    assert "collector stopped" in out
    assert "m365-incident-response-tools open --case case" in out
    command.answer(views, "case_status", views.CaseStatus(**{**values, "open": False}))
    _, out, _ = command.run("status")
    assert out.startswith("Case case    closed")


def test_status_says_why_collection_is_paused(command: Command) -> None:
    paused = views.CaseStatus(**{**vars(STATUS), "paused_reason": "It expired."})
    command.answer(views, "case_status", paused)
    assert "Collection is paused. It expired." in command.run("status")[1]


def test_status_shows_gaps_and_users_that_were_not_added(command: Command) -> None:
    gap = views.Gap("2026-12-24T12:00:00Z", "2027-01-23T12:00:00Z")
    evidence = views.EvidenceStatus(
        "interactive_sign_ins", "interactive sign-ins", "a@x", "up to date", 1, None, None, [gap]
    )
    users = [
        views.UserNotAdded("b@contoso.com", "queued", None),
        views.UserNotAdded("c@contoso.com", "failed", "No network."),
    ]
    values = {**vars(STATUS), "evidence": [evidence], "users_not_added": users}
    command.answer(views, "case_status", views.CaseStatus(**values))
    lines = command.run("status")[1].splitlines()
    assert lines[-3:] == [
        "interactive sign-ins, a@x: not collected from 2026-12-24 12:00 to 2027-01-23 12:00.",
        "b@contoso.com is queued: the user has not been looked up yet.",
        "c@contoso.com was not added. No network. To try again: "
        "m365-incident-response-tools add user c@contoso.com",
    ]


def test_cases(command: Command) -> None:
    summaries = [
        views.CaseSummary("one", "contoso.com", True, True, "2026-12-24T08:00:00Z", None),
        views.CaseSummary("two", "contoso.com", True, False, "2026-12-24T08:00:00Z", None),
        views.CaseSummary("three", "contoso.com", False, False, "2026-12-24T08:00:00Z", None),
        views.CaseSummary("four", None, False, False, None, "It cannot be read"),
    ]
    command.answer(views, "list_cases", summaries)
    _, out, err = command.run("cases")
    rows = [line.split("  ")[0] for line in out.splitlines()]
    assert rows == ["CASE", "one", "two", "three", "four"]
    assert [word in out for word in ("open", "collector stopped", "closed", "unreadable")] == [
        True
    ] * 4
    assert "WARNING: four: It cannot be read" in err
    _, out, _ = command.run("cases --json")
    assert [case["name"] for case in json.loads(out)] == ["one", "two", "three", "four"]


def test_no_cases(command: Command) -> None:
    command.answer(views, "list_cases", [])
    assert command.run("cases")[1] == "There are no cases.\n"


def test_show_sign_ins_table(command: Command) -> None:
    good = {**SIGN_IN, "error_code": 0, "failure_reason": "Other."}
    unknown = {**SIGN_IN, "error_code": None, "failure_reason": None}
    listing = views.Listing([SIGN_IN, good, unknown], [USERS], complete=True, missing=[])
    command.answer(views, "show_sign_ins", listing)
    code, out, err = command.run("show sign-ins")
    header, first, second, third = out.splitlines()
    assert (code, err) == (0, "")
    assert header.split("  ")[0] == "TIME (UTC)"
    assert first.startswith("2026-12-24 12:00  a@contoso.com  192.0.2.1   -        Office  50126 ")
    assert r"Invalid password curl\x1b[2J\r\nx\u202e" in first
    assert " ok " in second
    assert "Other." not in second
    assert " ok " not in third


def test_sign_in_with_older_versions_is_marked(command: Command) -> None:
    records = [{**SIGN_IN, "versions": 2}, SIGN_IN]
    listing = views.Listing(records, [USERS], complete=True, missing=[])
    command.answer(views, "show_sign_ins", listing)
    header, changed, unchanged = command.run("show sign-ins")[1].splitlines()
    assert header.endswith("  VERSIONS")
    assert (changed.split()[-1], unchanged.split()[-1]) == ("2", "1")


def test_escape_codes_stay_unchanged_in_json(command: Command) -> None:
    command.answer(
        views, "show_sign_ins", views.Listing([SIGN_IN], [USERS], complete=True, missing=[])
    )
    command.answer(views, "show_users", views.Listing([USER], [USERS], complete=True, missing=[]))
    for line in ("show sign-ins", "show users"):
        code, out, _ = command.run(f"{line} --json")
        assert code == 0
        assert ESCAPES in json.loads(out)["records"][0]["raw"].values()
        assert "\x1b" not in out
        assert "\x1b" not in command.run(line)[1]


def test_show_users_table(command: Command) -> None:
    command.answer(views, "show_users", views.Listing([USER], [USERS], complete=True, missing=[]))
    _, out, _ = command.run("show users --case case")
    row = out.splitlines()[1]
    assert row.startswith("a@contoso.com  ")
    assert row.split()[-6:] == ["no", "Member", "2026-01-02", "03:04", "-", "u1"]
    assert command.calls == [(("case",), {})]


def test_incomplete_list_warns(command: Command) -> None:
    missing = ["interactive sign-ins, a@contoso.com: unavailable. P1."]
    listing = views.Listing([], [USERS, UNLICENSED], complete=False, missing=missing)
    command.answer(views, "show_sign_ins", listing)
    warning = (
        "WARNING: This list is incomplete. interactive sign-ins, a@contoso.com: unavailable. P1.\n"
    )
    code, out, err = command.run("show sign-ins")
    assert (code, err) == (0, warning)
    assert "No records" in out
    code, out, err = command.run("show sign-ins --json")
    assert err == warning
    assert json.loads(out)["complete"] is False


def time(hour: int = 0, minute: int = 0, second: int = 0) -> datetime:
    return datetime(2026, 12, 24, hour, minute, second, tzinfo=UTC)


@pytest.mark.parametrize(
    ("text", "since", "until"),
    [
        ("2026-12-24", time(), time(23, 59, 59)),
        ("2026-12-24T10:30", time(10, 30), time(10, 30, 59)),
        ("2026-12-24T10:30Z", time(10, 30), time(10, 30, 59)),
        ("2026-12-24T10:30:05", time(10, 30, 5), time(10, 30, 5)),
        ("2026-12-24T10:30:05Z", time(10, 30, 5), time(10, 30, 5)),
    ],
)
def test_filters(command: Command, text: str, since: datetime, until: datetime) -> None:
    command.answer(views, "show_sign_ins", views.Listing([], [], complete=True, missing=[]))
    line = f"show sign-ins --user a --ip 192.0.2.1 --since {text} --until {text} --failed"
    assert command.run(line)[0] == 0
    filters = {"user": "a", "ip": "192.0.2.1", "since": since, "until": until, "failed": True}
    assert command.calls == [((None,), filters)]


JSON_COMMANDS: list[tuple[str, object, str, object]] = [
    ("open contoso.com", operations, "open_case", OPENED),
    ("open --case case", operations, "reopen_case", OPENED),
    ("add user a", operations, "add_user", operations.Added("case", "a", None, "added", "W")),
    ("fetch", operations, "fetch_now", operations.FetchQueued("case", 1)),
    ("sign-in", operations, "sign_in", OPENED),
    ("close", operations, "close_case", operations.Closed("case", cache_kept=True)),
    ("status", views, "case_status", STATUS),
    ("cases", views, "list_cases", []),
    ("show users", views, "show_users", views.Listing([USER], [USERS], complete=True, missing=[])),
    (
        "show sign-ins",
        views,
        "show_sign_ins",
        views.Listing([SIGN_IN], [USERS], complete=True, missing=[]),
    ),
    ("delete-cache", operations, "delete_disk_cache", None),
]


@pytest.mark.parametrize(("line", "module", "name", "result"), JSON_COMMANDS)
def test_stdout_is_one_json_document(
    command: Command, line: str, module: object, name: str, result: object
) -> None:
    command.answer(module, name, result)
    code, out, _ = command.run(f"{line} --json -v")
    assert code == 0
    json.loads(out)
    command.answer(module, name, CaseError("It\nfailed"))
    code, out, _ = command.run(f"{line} --json")
    assert (code, json.loads(out)) == (1, {"error": "It\nfailed"})


@pytest.mark.parametrize(
    ("error", "shown"),
    [
        (CaseError("Choose one:\n  a\x1b"), "ERROR: Choose one:\n  a\\x1b\n"),
        (sqlite3.OperationalError("disk full"), "ERROR: disk full\n"),
        (PermissionError(13, "Denied"), "ERROR: [Errno 13] Denied\n"),
        (KeyboardInterrupt(), "ERROR: Cancelled\n"),
    ],
)
def test_failure_is_shown_without_a_traceback(
    command: Command, error: BaseException, shown: str
) -> None:
    command.answer(views, "case_status", error)
    assert command.run("status") == (1, "", shown)


def test_reader_that_stops_early_is_not_an_error(
    command: Command, monkeypatch: pytest.MonkeyPatch
) -> None:
    def stop(*args: object) -> None:
        raise BrokenPipeError

    detached: list[bool] = []
    monkeypatch.setattr(cli, "_print_table", stop)
    monkeypatch.setattr(cli, "_detach_stdout", lambda: detached.append(True))
    command.answer(views, "show_users", views.Listing([USER], [USERS], complete=True, missing=[]))
    assert command.run("show users") == (1, "", "")
    assert detached == [True]


def test_text_outside_the_terminals_encoding_is_escaped(
    command: Command, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw = io.BytesIO()
    narrow = io.TextIOWrapper(raw, encoding="ascii")
    monkeypatch.setattr(sys, "stdout", narrow)
    user = {**USER, "display_name": "J\u00f6rg"}
    command.answer(views, "show_users", views.Listing([user], [USERS], complete=True, missing=[]))
    assert cli.main(["show", "users"]) == 0
    narrow.flush()
    assert rb"J\xf6rg" in raw.getvalue()


def test_waiting_for_a_sign_in_is_announced(command: Command) -> None:
    command.answer(operations, "sign_in", OPENED)
    assert "browser" in command.run("sign-in")[2]
    assert command.run("sign-in -q")[2] == ""
