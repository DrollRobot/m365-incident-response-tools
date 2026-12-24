# Configuration

<!-- FIXME: every setting: what it does, its default, and how to change it.
     Delete this page, and its links, if the package has no settings. -->

Settings live in a per-user `config.toml`, managed with the config command:

```bash
m365-incident-response-tools-config init     # interactive first-time setup
m365-incident-response-tools-config show     # the effective settings and where each comes from
m365-incident-response-tools-config set NAME VALUE
m365-incident-response-tools-config open     # open config.toml in its default program
```

Environment variables override the file. `m365-incident-response-tools-config --help` lists them.
