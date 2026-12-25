# Usage

## How it works

A **case** is a folder on your computer that holds the evidence from one tenant. While a case is
open, a program called the **collector** runs in the background and downloads evidence into it.
The collector keeps running when you close the terminal, and stops when you close the case or
restart the computer.

A **target** is a user you investigate. All users of the tenant are downloaded once, when the case
is created. For each target, the collector downloads the interactive sign-ins of the last 30 days,
and then looks for new sign-ins every 5 minutes. It also keeps the target's user object current.

## The command's name

The command is `m365-incident-response-tools`. You can also type `m365irt`, which does the same.

## Options of every command

| Option | What it does |
|---|---|
| `--case NAME` | Chooses the case. You can leave it out when exactly one case is open. `cases` and `delete-cache` do not have it. |
| `--json` | Prints the result as JSON, for use by other programs. Warnings and messages are still printed, to stderr. |
| `-v`, `-q` | Show more messages, or only warnings and errors. |
| `--help` | Explains the command. |

The exit code is 0 when the command succeeded, 1 when it failed, and 2 when it was typed wrongly.
All times are in UTC.

## Open a case

```bash
m365-incident-response-tools open contoso.com --username admin@contoso.com
```

This creates a case, opens a browser window for the sign-in, and starts the collector. The tenant
can be a domain name or a tenant ID. If you leave it out, the tenant of the account is used. If
the sign-in fails, no case is created.

| Option | What it does |
|---|---|
| `--username ACCOUNT` | Signs in with an account in the tenant. |
| `--partner [ACCOUNT]` | Signs in with an account of a partner organization that has access to the tenant. This needs the tenant. Without `ACCOUNT`, the setting `partner_username` is used. |
| `--cache memory` or `--cache disk` | Chooses where the sign-in is kept. See [Saved sign-ins](#saved-sign-ins). |
| `--name NAME` | Names the case. The default is the date and the tenant, such as `2026-12-24-contoso.com`. |
| `--new` | Creates a case although another one is open for the same tenant. |

With both `--partner` and `--username`, the partner account is tried first. The other account is
used when Entra refuses it.

### Open a case again

```bash
m365-incident-response-tools open --case 2026-12-24-contoso.com
```

Use this for a closed case, and when the collector has stopped, for example after a restart of the
computer. Collection goes on where it ended. The accounts are saved with the case. To use other
ones, add `--username` or `--partner`.

## Add a user

```bash
m365-incident-response-tools add user jsmith@contoso.com
```

This makes a user a target. You can give the username or the object ID. For a deleted user, give
the object ID: Microsoft may still have the user's sign-ins.

If the user cannot be looked up within 15 seconds, the command says that the user is queued.
`status` then shows whether the user was added.

## See how far the collection is

```bash
m365-incident-response-tools status
```

| State | Meaning |
|---|---|
| queued | The download has not started. |
| downloading | The first download is running. You can already list what has arrived. |
| up to date | The last fetch succeeded. The table shows when it started. |
| paused | Somebody has to sign in, with `m365-incident-response-tools sign-in`. |
| failed | The last fetch failed. The reason is shown. It is tried again automatically. |
| unavailable | Microsoft does not provide this evidence, for example because the tenant has no license for it or your account lacks a role. The reason is shown. It is tried again when you run `fetch` or open the case again. |

Microsoft publishes some sign-ins with a delay. Each fetch therefore also looks for sign-ins of the
24 hours before the last one.

If a case is opened again after more than 30 days, Microsoft no longer has the sign-ins of some of
the time in between. `status` names the period that is missing.

## Fetch now

```bash
m365-incident-response-tools fetch
m365-incident-response-tools fetch jsmith@contoso.com
```

This fetches new evidence for every target, or for one, without waiting for the next regular
fetch.

## List users

```bash
m365-incident-response-tools show users
```

`--json` shows more properties, and the complete object from Microsoft under `raw`. The date of the
last password change is not in `raw`: Microsoft sends it only when it is asked for by name, so it is
collected separately and has its own line in `status`.

## List sign-ins

```bash
m365-incident-response-tools show sign-ins --user jsmith@contoso.com --failed
```

The newest sign-in is listed first.

| Option | Lists only |
|---|---|
| `--user USER` | sign-ins of one target |
| `--ip ADDRESS` | sign-ins from one IP address |
| `--since TIME` | sign-ins from this time on |
| `--until TIME` | sign-ins up to this time. `--until 2026-12-24` includes all of that day. |
| `--failed` | failed sign-ins |

A time is `2026-12-24` or `2026-12-24T15:30`, in UTC.

The table shows a few properties. `--json` shows more, and the complete object from Microsoft under
`raw`.

When sign-ins may be missing from the list, a warning says why: for example because a download has
not finished, the collector has stopped, or you ask for a time that was not collected. With
`--json`, the warnings are in `missing`. An empty list without a warning means that Microsoft had
no such sign-in at the time of the last fetch.

Only interactive sign-ins are collected: those where somebody used a password or another way to
prove who they are. Access with a stolen token may appear only in Microsoft's non-interactive
sign-in logs, which this version does not collect.

Microsoft sometimes changes a sign-in after it was published, for example its risk. The case then
keeps both versions. The list shows the newest, and the column `VERSIONS` shows how many there are.

## Sign in again

```bash
m365-incident-response-tools sign-in
m365-incident-response-tools sign-in --username other-admin@contoso.com
```

Use this when `status` says that collection is paused, or to go on with another account. A browser
window opens for the sign-in only when you run `open` or `sign-in`, never in between.

`--consent` asks for a permission that is not required: `Policy.Read.ConditionalAccess`. Without
it, Microsoft leaves the Conditional Access policies out of each sign-in, and `status` says so.

## List and close cases

```bash
m365-incident-response-tools cases
m365-incident-response-tools close
```

`close` stops the collector. The evidence stays, and you can still list it with `--case NAME`. To
delete a case, close it and delete its folder.

## Saved sign-ins

By default, the sign-in is kept in memory and is gone when the case is closed.

With `--cache disk`, it is saved on this computer, encrypted. You can then open a case again without
a browser window, and one partner sign-in works for every customer. On Linux, it is saved in the
desktop's keyring, such as GNOME Keyring. The keyring must have a password and be unlocked, or `open`
fails. **The sign-in stays saved after the case is closed**, until you delete it:

```bash
m365-incident-response-tools delete-cache
```

This deletes the saved sign-ins of every case, and of any other tool that uses the same cache. Close
the cases that use it first.

## What consent changes in the tenant

`m365-incident-response-tools` never changes anything in the tenant by itself. It signs in as
Microsoft's own application "Microsoft Graph Command Line Tools", and needs the permissions
`User.Read.All` and `AuditLog.Read.All` to read users and sign-in logs.

If nobody has allowed this application to use them in the tenant, Entra shows a consent screen. An
administrator who accepts it creates a consent grant in the tenant, and the application is added to
the tenant's enterprise applications if it was not there. Both stay after the case is closed, and
both appear in the tenant's audit log. Your own sign-ins appear in its sign-in logs.

## What is in a case

Each case is a folder. `m365-incident-response-tools open` prints where it is.

- `case.db` is a SQLite database with the evidence. It holds each response from Microsoft
  unchanged, with its SHA-256 hash, the time it was received, the address it was requested from, and
  the account that was used. It also holds each object from those responses, and a record of every
  fetch. Sign-ins are only ever added. Of a user, only the current state is kept.
- `collector.log` is the collector's log.

No password or token is saved in the case.

**A case is not encrypted.** It holds personal data of the tenant's users. Keep cases on an
encrypted disk, for example with BitLocker or LUKS.
