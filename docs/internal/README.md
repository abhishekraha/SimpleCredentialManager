# Internal Documentation Index

This index collects historical plans, design specifications, and architecture blueprints kept for project history and maintainer context. **These documents are not user-facing product documentation.** They may describe ideas that were later changed, narrowed, or never implemented.

For current behavior, start with the [Documentation Portal](../README.md), [Security Model](../security.md), [CLI Reference](../reference/cli.md), and [Server API Reference](../reference/server-api.md). When historical documents conflict with the code, treat the code as authoritative.

## Current maintainer references

- [Architecture Deep Dive](../ARCHITECTURE_DEEP_DIVE.md) — current runtime architecture of services, storage, interfaces, and Server Mode.
- [v2 → v3 Migration Guide](../MIGRATION_V2_TO_V3.md) — what automatic migration actually does, how to verify it, and how to roll back.

## Historical plans and specs

Historical planning and design documents from phased implementations live in the local `docs/plans/` and `docs/specs/` directories, and "Superpowers" architecture notes live in `docs/superpowers/`. All three directories are ignored by Git and not published with the repository. Use the current code and the product documentation linked above as the authoritative reference.

## Known outdated claims in archived documents

Archived documents may mention features that are not active in the current codebase, including Argon2id as the active KDF, KEK/DEK envelope encryption with instant master-password rotation, QR-code scanning, lazy per-record decryption, server-side response encryption, or tamper-proof audit logs. See the [Security Model](../security.md) for the implemented model and limitations.
