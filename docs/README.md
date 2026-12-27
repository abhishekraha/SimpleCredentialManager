# Simple Credential Manager Documentation

Welcome to the Simple Credential Manager (SCM) documentation. These guides are organized by audience so end users, self-hosters, and maintainers can each find the right level of detail.

## Start here

| Audience | Guide | What it covers |
|---|---|---|
| New users | [Getting Started](getting-started.md) | Requirements, installation, first vault setup, launching desktop and CLI, and vault file locations. |
| Everyday users | [User Guide](user-guide.md) | Desktop surfaces, CLI workflows, TOTP, password health, HIBP checks, backups, lockout, and wipe. |
| Server administrators | [Server Guide](server-guide.md) | Running Server Mode natively (no Docker) or with Docker Compose, reverse proxies, logs, and backups. |
| Device onboarding | [Device Registration Guide](device-registration.md) | Step-by-step guide to enrolling web browsers and desktop clients, verifying fingerprints, and approving/revoking devices. |
| AI agents (MCP) | [MCP Server Guide](mcp-server.md) | Bundled `POST /mcp` endpoint, `mcp-allowed` tag scoping, `scm mcp enroll`/`bridge`, and stdio client config examples. |
| Security reviewers | [Security Model](security.md) | Active cryptography, storage format, memory/clipboard handling, server defenses, threat model, and limitations. |
| Anyone debugging | [Troubleshooting](troubleshooting.md) | Common setup, login, enrollment, Docker, reverse-proxy, lockout, and migration problems. |

## Reference

- [CLI Reference](reference/cli.md) — all modern `scm` commands/options, legacy CLI behavior, and desktop launch flags.
- [Server API Reference](reference/server-api.md) — HTTP routes, headers, status codes, encrypted payload format, and device status semantics.
- [Changelog](../CHANGELOG.md) — release history.

## Maintainer and historical documents

These documents are technical or archival and may describe earlier designs or planned features. Treat the code and the audience guides above as the source of truth.

- [Architecture Deep Dive](ARCHITECTURE_DEEP_DIVE.md) — current runtime architecture of services, storage, interfaces, and server mode.
- [v2 → v3 Migration Guide](MIGRATION_V2_TO_V3.md) — what automatic migration does and how to verify or recover it.
- [Internal Documentation Index](internal/README.md) — archived plans, specs, and historical blueprints.

## Product summary

SCM is distributed under the MIT License. It has three main deployments:

1. **Local workstation:** Modern PySide6 desktop UI, modern Typer/Rich CLI, and legacy Tkinter/CLI interfaces backed by a local SQLite vault.
2. **Remote desktop client:** The same desktop UI launched with `--remote <url>`, enrolling as a device and unlocking through an SCM server.
3. **Self-hosted server:** `scm server start` or Docker Compose, serving a web dashboard and REST API with device approval and encrypted transport payloads.

Project home: [github.com/abhishekraha/SimpleCredentialManager](https://github.com/abhishekraha/SimpleCredentialManager)  
Interactive product site: [abhishekraha.github.io/SimpleCredentialManager](https://abhishekraha.github.io/SimpleCredentialManager/)
