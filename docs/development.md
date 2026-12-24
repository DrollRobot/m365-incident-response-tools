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

The live tests sign in to a real tenant and only read from it. They are skipped unless the
environment variable `M365IRT_TEST_USERNAME` names an account in a test tenant with Entra ID P1 or
P2. The first run opens a browser window. The sign-in is then kept in the disk cache.

```bash
uv run pytest -m live tests/test_live_session.py tests/test_live_case.py
```

## Contribute

[CONTRIBUTING.md](https://github.com/DrollRobot/m365-incident-response-tools/blob/main/CONTRIBUTING.md)
gives the rules for commits and pull requests.
