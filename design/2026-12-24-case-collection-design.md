# Case collection: users and interactive sign-ins

Date: 2026-12-24

Points marked **(designer)** were chosen by the designer, not by the user. The user approved
everything else in conversation.

## Intent

An incident responder investigates a possible compromise in a customer's Microsoft 365 tenant.
Today they wait for each log to download before they can look at it. This package collects
evidence in the background while they work out who is affected.

The user signs in to the tenant, and collection of tenant-wide evidence starts at once. The user
then adds targets as the investigation finds them. Adding a target starts the download of the
evidence for that target.

The whole package will cover many evidence types, analysis tools, a local web page and an MCP
server. This document covers the first version: one tenant-wide evidence type (all users), one
target type (a user), and one evidence type for that target (30 days of interactive Entra
sign-ins). It also sets the parts every later version builds on: the case, the collector, the
database and the command line.

## Terms

- **Case**: one investigation in one tenant. A case has a name, a folder and a database.
- **Collector**: the background process that signs in and downloads evidence. One per open case.
- **Evidence type**: a kind of data that is collected, such as users or interactive sign-ins.
- **Target**: something in the tenant that the user adds to a case. The only target type in this
  version is a user.
- **Response**: the body of one HTTP response from Microsoft, as received.
- **Record**: one object from a response, such as one user or one sign-in.
- **Fetch**: one attempt to bring one evidence type up to date, for the tenant or for one target.

## Goals

- Collection starts without a second command after sign-in, and never holds up the terminal.
- Targets can be added at any time, also while other downloads run.
- What Microsoft returned is kept unchanged and can be verified later.
- Missing evidence is always visible, with the reason. It never looks like "no activity".
- Every function is available as a command that does one thing and exits, with JSON output.
- A new evidence type or target type can be added without changing the collector, the commands
  that exist, or the tables of other evidence types.

## Non-goals for this version

- The web page and the MCP server. The structure must allow both (see "Code structure").
- Application sign-in, with a secret or a certificate. Managed identity.
- Other evidence types: non-interactive and service principal sign-ins, audit logs, mail.
- Analysis beyond listing and filtering the collected records.
- One case that covers several tenants, or one collector that serves several cases.
- Several people working on one case from different computers.

## Anti-goals

- Changing anything in the tenant. The package only reads. In particular it never uses
  azure-auth's `grant_when_possible`. (An administrator who consents on Entra's consent screen
  does create a consent grant in the tenant. The documentation says so.)
- Opening a sign-in window that the user did not ask for.
- Showing zero results when collection failed, has not finished, or was not possible.

## Approaches considered

1. **One background collector per case, with a SQLite database in the case folder (chosen by the
   user).** Commands write requests to the database, and the collector picks them up. Status and
   evidence can be read when the collector is not running. The cost: a stopped collector must be
   detected and restarted.
2. **One background service for all cases, with a local network port.** Suits a web page. The
   port needs its own access control, and there is a service to install, start and update.
3. **No background process.** Each command downloads its own evidence. The least code, but every
   command holds up the terminal or the agent until its download ends, and sign-ins must be
   saved to disk to be shared between commands.

For the database, DuckDB was considered. Its native file allows one process that reads and
writes, or several that only read. Commands could not read the file while the collector has it
open for writing. DuckDB can query a SQLite file directly, so it can be added for analysis later.

## The command line

The command is `m365-incident-response-tools`, the package's own name. `m365irt` is installed as an
alias for it. Documents, messages and commits use the full name. The config command is
`m365-incident-response-tools config`.

```
$ m365-incident-response-tools open contoso.com --username admin@contoso.com
Sign-in complete: admin@contoso.com
Case 2026-12-24-contoso.com opened. Collecting: users

$ m365-incident-response-tools add user jsmith@contoso.com
Added user jsmith@contoso.com (John Smith). Collecting: interactive sign-ins, 30 days

$ m365-incident-response-tools status
Case 2026-12-24-contoso.com    collector running    signed in as admin@contoso.com
EVIDENCE              TARGET              STATE        RECORDS  CURRENT AS OF (UTC)
users                 whole tenant        up to date     1,204  2026-12-24 15:02
interactive sign-ins  jsmith@contoso.com  downloading    3,000  -

$ m365-incident-response-tools show sign-ins --user jsmith@contoso.com --failed
$ m365-incident-response-tools fetch
$ m365-incident-response-tools close
```

| Command | What it does |
|---|---|
| `open [TENANT]` | Creates a case, starts its collector, signs in, and returns when the sign-in has succeeded or failed. With `--case NAME`, opens an existing case again. |
| `add user USER` | Adds a user target, by username or object ID. |
| `fetch [USER]` | Fetches now, without waiting for the next 5-minute fetch: every target, or one. |
| `status` | Shows each evidence type and target: state, record count, how current it is, and the reason for a problem. |
| `sign-in` | Opens the sign-in window again after the sign-in has expired, or signs in with another account. |
| `delete-cache` | Deletes the disk cache, which holds the saved sign-ins. |
| `show users` | Lists collected users. |
| `show sign-ins` | Lists collected sign-ins, newest first. Filters: `--user`, `--ip`, `--since`, `--until`, `--failed`. |
| `cases` | Lists all cases and whether each is open. |
| `close` | Stops the collector and marks the case closed. The evidence stays. |

Rules for all commands **(designer)**:

- `--case NAME` names the case. It may be left out when exactly one case is open. With several
  open cases, a command without `--case` fails and lists them, so that a target is never added in
  the wrong tenant. `cases` and `delete-cache` are not about one case and do not take it.
- `--json` prints one JSON document to stdout. Messages and logs go to stderr.
- Exit code 0 means success, 1 means the command failed, 2 means wrong usage.
- Times are stored and shown in UTC.
- `show` prints a warning on stderr when the evidence it lists is incomplete, and `--json` output
  carries the same state in a field.
- The collector must be running for `add`, `fetch` and `sign-in`. If it has stopped, they fail
  and tell the user to run `open --case NAME`. `status`, `show` and `cases` work without it.

`open` **(designer)**:

- A new case is named `<date>-<tenant domain>`. `--name` sets another name. If the name is taken,
  the next free `-2`, `-3` is used.
- If a case for the same tenant is already open, `open TENANT` fails and names it. `--new`
  creates another case anyway.
- If the first sign-in of a new case fails, no case is left behind.
- `open --case NAME` uses the sign-in options saved with the case. It works for a closed case and
  for a case whose collector has stopped. Collection continues where it ended.
- `open --case NAME` and `sign-in` accept `--username` and `--partner`, which replace the saved
  options. This is needed when the first account can sign in but has no role that can read
  sign-in logs. The tenant of a case never changes: an account that signs in to another tenant is
  refused. Every response records the account it was collected with.

`add user` **(designer)**:

- The collector looks the user up in the tenant, so a user can be added before the list of all
  users has finished. The command waits up to 15 seconds for the lookup. A username that does not
  exist is an error, and no target is added. If there is no answer in that time, the command says
  that the target is queued, and `status` shows the outcome.
- An object ID that does not exist is added with a warning, because the sign-ins of a deleted
  user may still be available.
- Adding a user who is already a target changes nothing and says so.

## Sign-in

All sign-ins use azure-auth with a user account (delegated). There are two ways:

| Way | Options | azure-auth |
|---|---|---|
| Direct | `--username ACCOUNT`, tenant optional | `AuthContext(tenant, username=...)`. Without a tenant, azure-auth finds it from the username. |
| Partner | `--partner ACCOUNT` with a tenant, and optionally `--username CUSTOMER_ACCOUNT` | `AuthContext(username=partner).get_tenant_context(tenant, username=...)`. With a customer account, azure-auth falls back to it when Entra refuses the partner account. |

- The `partner_username` setting supplies the account when `--partner` is given with no value
  **(designer)**. Without `--partner`, the direct way is used.
- Tokens are kept in the collector's memory by default. `--cache disk`, or the `cache` setting,
  uses azure-auth's encrypted disk cache. A restarted collector then signs in without a window.
  Linux needs azure-auth's `disk-cache` extra, so the package depends on
  `azure-auth[disk-cache]`. If the disk cache cannot be encrypted, `open` fails with
  azure-auth's reason. It never falls back to the memory cache silently.
- The disk cache is azure-auth's default cache file, shared by all cases and by any other tool that
  uses the same file. One partner sign-in can then work for every customer. `close` leaves the
  sign-in in the cache. azure-auth supports several processes that use one cache file. The
  collector calls `flush_cache()` after each sign-in and each fetch, so that a killed collector
  does not lose the sign-in.
- `delete-cache` deletes the disk cache with azure-auth's `delete_cache()`. Its help and output
  say that it deletes the saved sign-ins of every case, and of any other tool that uses the same
  file. It refuses while a collector that uses the disk cache is running, because that collector
  would write its tokens back **(designer)**.
- Nothing may depend on the user running `delete-cache`. The design assumes that the cache stays
  on disk. When a case uses the disk cache, `open` and `close` print that the sign-in stays saved
  on this computer, and name the command that deletes it **(designer)**.
- If the Linux keyring is locked during a fetch, collection pauses. The collector does not show
  the unlock prompt, except during `open` and `sign-in`.
- No token or password is ever written to the case folder or the logs.
- The collector opens the browser only during `open` and `sign-in`. At any other time, a request
  that needs somebody to sign in pauses collection. `status` then says that sign-in is needed,
  and `sign-in` opens the window. A partner sign-in that a customer's policy finds too old is
  handled the same way.
- azure-auth does not work like this by itself: any request can open the browser when a token
  cannot be renewed. The collector prevents it with `before_browser_opens`, which runs right
  before each window. When it raises an exception, no window opens and the sign-in fails. It must
  be set on the partner context and on the customer context. The broker is not used.
- With a partner and a customer account, the collector signs in with azure-auth's `login_all()`,
  so that one account is used for the whole case until the next `sign-in` **(designer)**. The
  output of `open` and `status` names that account, and gives the reason if the partner account
  was refused.
- azure-auth does not change accounts when Graph answers 403 because of a missing role. The state
  is then "unavailable", and the reason tells the user to sign in with another account.
- After a new sign-in, every paused fetch runs at once and covers the whole period since the
  last successful fetch.

Graph scopes:

- Required: `User.Read.All` and `AuditLog.Read.All`. Without them, `open` fails and names the
  missing scopes.
- Optional **(designer)**: `Policy.Read.ConditionalAccess`. Without it, Graph leaves the
  Conditional Access policies out of each sign-in and gives no error. azure-auth treats every
  scope given to a client as required, so this one is not given to the client. After sign-in, the
  collector reads which scopes are granted. If this one is missing, collection continues and
  `status` says that these details are missing. It never causes a consent screen or a change of
  account, except when the user runs `sign-in --consent`, which asks for it.

The account also needs an Entra role that can read sign-in logs, such as Security Reader or
Global Reader.

## The collector

- `open` starts it as a separate process that keeps running when the terminal closes. It runs on
  Windows and Linux **(designer)**, the platforms azure-auth supports.
- A lock makes sure that a case never has two collectors. The operating system releases the lock
  when the process ends for any reason, so a crashed collector is detected without a timeout.
- Commands and the collector communicate only through the database. The collector must pick up
  a request within about 2 seconds.
- It runs fetches for different targets at the same time, but stays within Microsoft's limit for
  sign-in logs: 5 requests per 10 seconds for one app in one tenant. azure-auth already retries
  throttled requests. The collector logs every throttled answer with all its headers, also those
  that azure-auth retries, so that the log shows whether Microsoft sent `Retry-After`.
- A failed fetch stays visible in `status` with its reason, and is tried again at the next
  5-minute fetch. One failed fetch does not stop the others.
- When Microsoft still refuses a request after azure-auth's retries, and its last answer has
  `Retry-After` in seconds, the fetch is tried again after that time instead, also when that is
  longer than 5 minutes. `fetch` does not wait for it.
- It writes a log file in the case folder.
- `close` lets the current request finish, saves it, and then stops the collector.

### Fetch states

| State | Meaning |
|---|---|
| queued | Not started yet. |
| downloading | The first fetch is running. The records so far can already be listed. |
| up to date | The last fetch succeeded. `status` shows when it started. |
| paused | Somebody has to sign in. |
| failed | The last fetch failed. The reason is shown, and it is tried again. |
| unavailable | Microsoft does not provide this evidence for this tenant or account, for example because of the license or a missing role. The reason is shown. It is tried again only on `fetch` or when the case is opened again. |

## What is collected

### Users: whole tenant once, then only targets

- All user objects, guests included, with every property that Graph returns in a list with
  `User.Read.All`. `signInActivity` is left out **(designer)**: it needs a license and has a much
  lower request limit.
- The date of the last password change is collected as a separate kind of evidence, at the same
  times as the user objects **(designer)**. Graph sends it only when `$select` names it, and then
  sends no property that is not named. A list of names would leave out properties that Microsoft or
  the tenant adds, so the user objects are still requested without `$select`.
- All users are downloaded once, when the case is created. If that download is interrupted, it
  runs again when the collector is back. Otherwise the list is not downloaded again.
- After that, only the user objects of targets are fetched: when the target is added, with each
  5-minute fetch, and on `fetch`. This also saves a target that was created after the list was
  downloaded.
- Only the current state of a user is kept. A newer user object replaces the older one. Changes
  to users will come from the audit logs, in a later version.
- If a target no longer exists in the tenant, the last saved object is kept and `status` says
  that the user was not found **(designer)**.

### Interactive sign-ins: for each user target

- From Graph's beta endpoint, `/auditLogs/signIns`, for one user by object ID. The
  v1.0 endpoint leaves out properties that matter in an investigation, such as the user agent.
- The request asks explicitly for interactive sign-ins, so the saved request shows what was asked.
- The first fetch covers the last 30 days, which is as long as Entra keeps sign-ins with a P1 or
  P2 license.
- After that, a fetch runs every 5 minutes while the case is open, and on `fetch`.
- Microsoft can publish a sign-in some time after it happened. Each later fetch therefore starts
  24 hours before the start of the last successful fetch **(designer)**. Records that are already
  saved are skipped. Microsoft gives no figure for the delay, so the 24 hours is an estimate. A
  case is open for hours, not days, so the repeated responses stay small.
- A fetch counts as successful only when its last page is saved. If the first fetch is
  interrupted, it runs again for the full 30 days, and skips the records it already has.
- Graph returns sign-in logs only for tenants with Entra ID P1 or P2. For other tenants, the state
  is "unavailable", with the license as the reason.

## The database

One SQLite file per case, in WAL mode, so that commands can read while the collector writes.
SQLite makes simultaneous writers wait for each other. The package adds no locking of its own for
the database.

What must be stored:

- **The case**: name, tenant ID and domain, cloud, sign-in options (never tokens), when it was
  opened and closed, and the package version.
- **Targets and requests**: what was added, when, and what the collector has to do.
- **Fetches**: evidence type, target, period asked for, start, end, outcome and reason. Fetches
  are never deleted, so the case shows when collection ran and when it did not.
- **Responses**: for each one the request URL, the time it was received, the HTTP status, the
  response headers, the account it was collected with, the fetch it belongs to, the body and its
  SHA-256 hash. The body is stored byte for byte, after HTTP decompression. Error responses are
  stored too, with all their headers. Their body is stored as far as azure-auth exposes it.
- **Records**, one table per evidence type: the complete JSON object, a link to the response it
  came from, the time it was first collected, and columns for searching.

Rules:

- Log evidence, such as sign-ins: responses and records are only ever added. No command changes or
  deletes them.
- User objects: only the current state is kept. The newest response for a target replaces that
  target's previous one. The responses of the full user list stay.
- The hash is of the uncompressed body. Bodies are stored compressed. Two responses with the same
  hash may share one stored body, but each response keeps its own entry.
- A log record that is the same as the newest saved version is skipped. If any property differs,
  the new version is added and the old one stays. Lists show the newest version and mark records
  that have older ones.
- A response and its records are saved in one transaction.
- The columns are derived from the JSON object, so a later version of the package can add columns
  and fill them for existing cases.
- The database has a schema version. Opening a case made by a newer package version fails with a
  clear message.

Search columns for sign-ins **(designer)**: ID, time, user ID, username, IP address, city, state,
country, app name, resource name, client app, user agent, error code, failure reason, Conditional
Access result, authentication requirement, risk level, device ID, operating system, browser,
session ID.

Search columns for users **(designer)**: ID, username, display name, mail, account enabled, user
type, created time, on-premises sync.

Search columns for password change dates **(designer)**: ID, username, last password change.

### Where cases are kept

- In the user's local data folder, one folder per case. The `cases_dir` setting changes this.
- WAL mode does not work on a network drive. `open` refuses a folder that it can tell is on one
  **(designer)**.
- A case holds personal data and is not encrypted by the package. The folder is readable only by
  the current user **(designer)**. The documentation recommends disk encryption.

### SQLite version

SQLite before 3.51.3 has a bug that can corrupt a WAL database when two connections write or
checkpoint at the same instant. It is also fixed in 3.44.6 and 3.50.7. Every command that opens a
case checks the version and refuses an affected one, and says how to fix it **(designer)**.

Measured 2026-12-24: Ubuntu's `/usr/bin/python3.14`, which this project's `.venv` uses, has SQLite
3.46.1 and is refused. The uv-managed Python 3.14.10 has 3.53.1. The project must therefore be set
to use a uv-managed Python, for development and for the documented install.

## Code structure

- The functions behind the commands return data and never print, ask or exit. The command line
  only parses arguments and formats results. The web page and the MCP server will call the same
  functions.
- Each evidence type is defined in one place: its name, whether it is for the tenant or for a
  target type, its scopes, its request, its table and search columns, whether it is part of the
  5-minute fetch, and whether it keeps every version or only the current state. The collector, `status` and the database setup read these definitions.
- The collector uses azure-auth's async clients and their `request()` method, which returns the
  unmodified response. `get()` and `get_all()` return parsed JSON only.
- The package's own interval, overlap and retention values are settings only where a user has a
  reason to change them. In this version that is the 5-minute interval **(designer)**.

Settings in this version: `cases_dir`, `partner_username`, `cache`, `fetch_minutes`. They replace
the template's example fields.

## Testing

- Offline tests run the collector, the database and the commands together against a fake Graph
  service. They cover late, changed and repeated records, an interrupted download, an expired
  sign-in, a tenant without a license, throttling, and a collector that is killed.
- A test proves that a stored body, once decompressed, has the stored hash and equals what the
  service sent.
- Tests run two processes that use one case database at the same time.
- Live tests are read-only: open a case in a test tenant, add a user, list the sign-ins.

## Left to the builder

- The table layout, the format of requests, and how response bodies are compressed.
- How the background process is started on each platform.
- The library for the command line, if any.
- How to confirm that a refused request means a missing license, from the error Graph returns.
- Whether "every user property" is best read with an explicit `$select` or from the beta endpoint.
- The exact columns and widths of the `show` tables.
