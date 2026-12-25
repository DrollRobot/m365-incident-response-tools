# Configuration

No setting is required. Each one has a default.

| Setting | Default | What it does |
|---|---|---|
| `cases_dir` | empty | The folder that holds the cases. When it is empty, they are in your user data folder. It must be a full path on a local disk: a case does not work on a network drive. |
| `partner_username` | empty | The partner account that `--partner` uses when you give no account with it. |
| `cache` | `memory` | Where sign-ins are kept. `memory`: until the case is closed. `disk`: encrypted on this computer, also after the case is closed, and shared by all cases. |
| `fetch_minutes` | `5` | How many minutes pass between two fetches while a case is open. |

`cache` and `fetch_minutes` are saved with each case when it is created. A change applies to cases
that you create after it.

## Change a setting

```bash
# every setting, its value, and where the value comes from
m365-incident-response-tools config show
# change a setting
m365-incident-response-tools config set cache disk
# go back to the default
m365-incident-response-tools config unset cache
```

The settings are in a file named `config.toml`. `m365-incident-response-tools config path` prints
where it is, and `m365-incident-response-tools config open` opens it.

## Environment variables

An environment variable replaces the value in the file. Its name is
`M365_INCIDENT_RESPONSE_TOOLS_` and the setting's name in capital letters, for example
`M365_INCIDENT_RESPONSE_TOOLS_CASES_DIR`.
