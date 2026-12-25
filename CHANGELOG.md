# Changelog

All notable changes to RemoteDeck are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- `export --output` refuses to overwrite read-only files, the SQLite database, its sidecar files or their aliases. It replaces the destination only after writing the full JSON document to a temporary file in the same directory.
- Concurrent `edit` commands no longer overwrite each other's changes to different fields.
- `search` matches literal substrings with Unicode case folding and searches individual tag values rather than their JSON representation.
- SFTP launch commands bracket IPv6 addresses exactly once, with or without a username.

## [1.0.0] - 2026-12-23

### Added

- Local connection catalog stored in a SQLite database, with name, protocol, host, port, username, tags and notes.
- Support for RDP, SSH, VNC, SFTP and Telnet protocols with protocol-specific default ports.
- Encrypted password storage using Argon2id key derivation (random per-database salt) and XChaCha20-Poly1305 authenticated encryption with a fresh random nonce per password.
- Master password support loaded from an environment variable, with a configurable variable name via `--master-password-env`/`REMOTEDECK_MASTER_PASSWORD_ENV`.
- CLI commands: `add`, `edit`, `list`, `search`, `show`, `launch`, `remove`, `export` and `import`.
- In-place connection editing with partial field updates, renaming, tag replacement and password rotation or removal.
- Versioned JSON export/import of connection metadata without password material, including idempotent import, `--replace` metadata updates and import validation.
- Machine-readable connection listing with `list --json`.
- Launch of external clients (`mstsc`, `ssh`, `sftp`, `vncviewer`, `telnet`) with a `--dry-run` command preview and a note when a stored password is not passed to the client.
- Automated test suite covering crypto round-trips, storage, CRUD, validation, editing, export/import and command building.
- CI workflow for Linux and Windows with formatting, Clippy and tests.
- Release workflow that verifies tag/version alignment, builds Linux and Windows x86_64 archives, generates SHA-256 checksums and publishes a GitHub Release.

[Unreleased]: https://github.com/juzorei/RemoteDeck/compare/v1.0.0...main
[1.0.0]: https://github.com/juzorei/RemoteDeck/releases/tag/v1.0.0
