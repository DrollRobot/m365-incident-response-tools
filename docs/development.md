# Development

## Set up a development environment

```bash
git clone https://github.com/DrollRobot/m365-incident-response-tools.git
cd m365-incident-response-tools
uv sync                                     # create the venv, install dev/test deps
uv run pre-commit install                   # commit hooks
uv run pre-commit install --hook-type pre-push
```

<!-- FIXME: anything a contributor needs that the commands above don't cover --
     required config options, credentials, external services, test fixtures -->

## Run the tests

[AGENTS.TESTING.md](https://github.com/DrollRobot/m365-incident-response-tools/blob/main/AGENTS.TESTING.md)
lists the commands that run the checks and tests.

## Contribute

[CONTRIBUTING.md](https://github.com/DrollRobot/m365-incident-response-tools/blob/main/CONTRIBUTING.md)
gives the rules for commits and pull requests.
