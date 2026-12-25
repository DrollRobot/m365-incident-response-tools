# Getting started

## Install

`m365-incident-response-tools` runs on Windows and Linux. Install
[uv](https://docs.astral.sh/uv/), and then:

```bash
uv tool install --managed-python git+https://github.com/DrollRobot/m365-incident-response-tools.git
```

`--managed-python` makes uv use its own Python. The Python of some Linux distributions contains a
version of SQLite with a bug that can damage a case, and `m365-incident-response-tools` refuses to
run with it.

This installs the command `m365-incident-response-tools`, and `m365irt` as a short name for it. Both
do the same.

## What you need

- An account in the tenant with a role that can read sign-in logs, such as Security Reader or
  Global Reader.
- For sign-ins: Entra ID P1 or P2 in the tenant. Without it, Microsoft does not provide sign-in
  logs to other programs. Users are collected without it.

The first time somebody uses this command in a tenant, Entra may ask an administrator to consent.
[Usage](usage.md#what-consent-changes-in-the-tenant) explains what this changes.

## First case

Open a case with your account in the tenant. A browser window opens for the sign-in:

```bash
m365-incident-response-tools open --username admin@contoso.com
```

The download of all users starts at once, in the background. Add a user you want to investigate,
and the download of the user's sign-ins of the last 30 days starts too:

```bash
m365-incident-response-tools add user jsmith@contoso.com
```

See how far the downloads are, and list the sign-ins:

```bash
m365-incident-response-tools status
m365-incident-response-tools show sign-ins
```

New sign-ins are fetched every 5 minutes until you close the case:

```bash
m365-incident-response-tools close
```
