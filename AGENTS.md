# Agent Rules

## Package Purpose
`m365irt` collects evidence from Microsoft 365 tenants for incident responders.
- It only reads from a tenant: HTTP GET, and never azure-auth's `grant_when_possible`.
- Saved evidence is exactly what Microsoft delivered. Log evidence is only ever added.
- Missing evidence always shows a state and a reason. It never looks like "no activity".
- A sign-in window opens only during `open` and `sign-in`.
- What it does and why: the documents in `design/`. Code structure: CONTRIBUTING.md.

## General rules
- Environment values are stored in the config system. Package config schema
  is defined in src/m365_incident_response_tools/config/schema.py.
- Secrets never go in source, and never in plain text on disk.

## Testing
For instructions on writing and running tests: [AGENTS.TESTING.md](AGENTS.TESTING.md).
ALWAYS READ BEFORE WRITING NEW CODE.

## Build and Release
For build and release procedures, see [AGENTS.RELEASING.md](AGENTS.RELEASING.md).
