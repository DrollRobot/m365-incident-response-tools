# Agent Rules

## Package Purpose
<!-- FIXME: Describe what this package does, who consumes it, and any key
     constraints (e.g. "credentials are always supplied by the caller"). -->

## General rules
- Environment values are stored in the config system. Package config schema
  is defined in src/m365_incident_response_tools/config/schema.py.
- Secrets never go in source, and never in plain text on disk.

## Testing
For instructions on writing and running tests: [AGENTS.TESTING.md](AGENTS.TESTING.md).
ALWAYS READ BEFORE WRITING NEW CODE.

## Build and Release
For build and release procedures, see [AGENTS.RELEASING.md](AGENTS.RELEASING.md).
