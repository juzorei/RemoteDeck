# RemoteDeck

[![CI](https://github.com/juzorei/RemoteDeck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juzorei/RemoteDeck/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-stable-orange.svg)](https://www.rust-lang.org/)

Local connection manager for RDP, SSH, VNC, SFTP and Telnet. One Rust binary plus SQLite with encrypted password storage and launch of external clients (`mstsc`, `ssh`, `sftp`, `vncviewer`, `telnet`).

## Why RemoteDeck

- One searchable catalog for remote connections and credentials.
- Encrypted password storage with a master password.
- Thin CLI that delegates actual sessions to native clients.
- Works without a GUI, cloud account or sync service.

## Features

- SQLite profiles: name, protocol, host, port, username, tags, notes.
- Argon2id + XChaCha20-Poly1305 password encryption.
- Search by name, host, user, tag or notes.
- Protocol-aware command building and `--dry-run`.
- In-place editing of connection fields and password rotation/removal.
- JSON export/import of connection metadata (passwords are never exported).
- Default ports: RDP 3389, SSH 22, VNC 5900, SFTP 22, Telnet 23.

## Quick start

```bash
git clone https://github.com/juzorei/RemoteDeck.git
cd RemoteDeck
cargo build --release

export REMOTEDECK_DB="data/remotedeck.db"
export REMOTEDECK_MASTER_PASSWORD="my-master-password"

./target/release/remotedeck add prod-ssh --protocol ssh --host 10.0.0.10 --user alice --tags prod,web
./target/release/remotedeck list
./target/release/remotedeck launch prod-ssh --dry-run
./target/release/remotedeck launch prod-ssh
```

## CLI

| Command | Description |
| --- | --- |
| `add NAME --protocol P --host HOST [--port N] [--user U] [--tags a,b] [--password-env ENV] [--notes TEXT]` | Add connection |
| `edit NAME [--new-name N] [--protocol P] [--host HOST] [--port N] [--user U] [--tags a,b] [--notes TEXT] [--password-env ENV] [--password VALUE] [--clear-password]` | Update only the provided fields |
| `list [--protocol P] [--tag T] [--json]` | List connections (optionally as JSON) |
| `search QUERY` | Search connections |
| `show NAME [--show-password]` | Show connection details |
| `launch NAME [--dry-run]` | Launch external client |
| `remove NAME` | Remove connection |
| `export [--output PATH]` | Export connections as JSON without passwords |
| `import PATH [--replace]` | Import connections from an export file |

### Editing connections

`edit` changes only the fields you pass and refreshes `updated_at`. The connection name stays the same unless `--new-name` is given. Passing an empty `--user` or `--notes` clears that field, and `--tags` replaces the tag list.

```bash
remotedeck edit prod-ssh --host 10.0.0.20 --port 2222 --tags prod,web --notes "Primary shell"
remotedeck edit prod-ssh --new-name prod-ssh-2 --protocol ssh
```

Password changes use the same master password as `add`:

```bash
export SSH_PASSWORD="new-secret"
remotedeck edit prod-ssh --password-env SSH_PASSWORD
remotedeck edit prod-ssh --clear-password
```

`--password`/`--password-env` cannot be combined with `--clear-password`. Storing or rotating a password requires the master password environment variable; clearing a stored password does not.

## Import and export

`export` writes a versioned JSON document with connection metadata only. Passwords, password nonces and ciphertexts are never included; `has_password` only reports whether a password is currently stored.

```json
{
  "version": 1,
  "connections": [
    {
      "name": "prod-ssh",
      "protocol": "ssh",
      "host": "10.0.0.10",
      "port": 22,
      "username": "alice",
      "tags": ["prod", "web"],
      "notes": "Primary shell",
      "has_password": true,
      "created_at": "2026-01-01T12:00:00.000Z",
      "updated_at": "2026-01-01T12:00:00.000Z"
    }
  ]
}
```

```bash
# Write JSON to stdout
remotedeck export

# Write JSON to a file
remotedeck export --output backups/connections.json

# Import new connections; existing names are skipped
remotedeck import backups/connections.json

# Import and update metadata of existing connections
remotedeck import backups/connections.json --replace

# Machine-readable connection list
remotedeck list --json
```

Import validates `version: 1` and the required fields (`name`, `protocol`, `host`, `port`) and prints a summary in the form `imported: N, skipped: N, updated: N`.

- Without `--replace`, connections whose names already exist are skipped, so re-importing the same file is idempotent and never creates duplicates.
- With `--replace`, metadata (`protocol`, `host`, `port`, `username`, `tags`, `notes`) is updated; any existing stored password stays untouched.
- Passwords are never imported. Records added by import start with no stored password.

## Protocols

| Protocol | External command |
| --- | --- |
| RDP | `mstsc /v:<host>[:<port>]` |
| SSH | `ssh -p <port> <user>@<host>` |
| SFTP | `sftp -P <port> <user>@<host>` |
| VNC | `vncviewer <host>::<port>` |
| Telnet | `telnet <host> <port>` |

## Security

- Stored passwords are encrypted with a key derived from `REMOTEDECK_MASTER_PASSWORD`.
- Exported JSON never contains passwords, password nonces or ciphertexts.
- External clients do not receive passwords on the command line; use ssh-agent or a client credential store.
- Losing the master password loses stored passwords.

## Limitations

- No embedded RDP/VNC client, GUI, folders or device sync yet.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE).
