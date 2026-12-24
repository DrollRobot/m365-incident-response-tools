# Development

## Set up a development environment

```bash
git clone https://github.com/DrollRobot/m365-incident-response-tools.git
cd m365-incident-response-tools
uv sync                                     # create the venv, install dev/test deps
uv run pre-commit install                   # commit hooks
uv run pre-commit install --hook-type pre-push
```

## Run the tests

[AGENTS.TESTING.md](https://github.com/DrollRobot/m365-incident-response-tools/blob/main/AGENTS.TESTING.md)
lists the commands that run the checks and tests.

The live tests sign in to a real tenant and only read from it. They are skipped unless environment
variables name the accounts to use. Copy `.env.example` to `.env`, which git ignores, and fill it
in. Then run:

```bash
uv run --env-file .env pytest -m live -n 0 tests/test_live_session.py tests/test_live_case.py
```

The first run opens a browser window for each account. The sign-ins are then kept in azure-auth's
default disk cache, the same one that `--cache disk` uses. `-n 0` runs one test at a time, so that
two tests do not open a window for the same account.

## Contribute

[CONTRIBUTING.md](https://github.com/DrollRobot/m365-incident-response-tools/blob/main/CONTRIBUTING.md)
gives the rules for commits and pull requests.
