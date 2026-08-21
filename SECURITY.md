# Security

## Supported versions

Until the project reaches v1, security fixes are applied to the latest release line.

## Reporting a vulnerability

Please avoid opening a public issue for vulnerabilities that could expose router credentials, session material, or private SMS content. Contact the Nexirum maintainers privately through an available private security-reporting channel on the repository.

## Scope

This library communicates with a router's local management interface and handles sensitive credentials and SMS content. Applications embedding it should protect router passwords, restrict network access to the management interface, and avoid logging request or response payloads.
