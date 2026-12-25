# m365-incident-response-tools

`m365-incident-response-tools` collects evidence from a Microsoft 365 tenant during a security
incident. It downloads the tenant's users and the interactive Entra sign-ins of the users you
choose, and saves every object exactly as Microsoft delivered it, in a case on your computer. It
only reads from the tenant. It is for incident responders and administrators who investigate
compromised accounts.

- [Getting started](getting-started.md): install the command and open the first case
- [Configuration](configuration.md): the settings, their defaults, and how to change them
- [Usage](usage.md): every command, and what is saved in a case
- [Development](development.md): work on the package itself
- [Reference](reference/m365_incident_response_tools.md): the Python API
