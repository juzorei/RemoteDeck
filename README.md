# RemoteDeck

[![CI](https://github.com/juzorei/RemoteDeck/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/juzorei/RemoteDeck/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/juzorei/RemoteDeck.svg)](https://github.com/juzorei/RemoteDeck/releases)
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
- Machine-readable output with `list --json`.
- Default ports: RDP 3389, SSH 22, VNC 5900, SFTP 22, Telnet 23.

## Installation

### Prebuilt binaries

GitHub Releases provide prebuilt archives for Linux (x86_64) and Windows (x86_64):

- `remotedeck-v<version>-x86_64-unknown-linux-gnu.tar.gz`
- `remotedeck-v<version>-x86_64-pc-windows-msvc.zip`
- `remotedeck-v<version>-SHA256SUMS.txt`

Each archive contains the `remotedeck` binary (`.exe` on Windows), `README.md`, `LICENSE` and `CHANGELOG.md`.

Linux:

```bash
VERSION=1.0.0
curl -fLO "https://github.com/juzorei/RemoteDeck/releases/download/v${VERSION}/remotedeck-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
curl -fLO "https://github.com/juzorei/RemoteDeck/releases/download/v${VERSION}/remotedeck-v${VERSION}-SHA256SUMS.txt"
sha256sum -c --ignore-missing "remotedeck-v${VERSION}-SHA256SUMS.txt"
tar -xzf "remotedeck-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
install -m 755 "remotedeck-v${VERSION}-x86_64-unknown-linux-gnu/remotedeck" ~/.local/bin/
```

Windows (PowerShell):

```powershell
$VERSION = "1.0.0"
$base = "https://github.com/juzorei/RemoteDeck/releases/download/v$VERSION"
Invoke-WebRequest "$base/remotedeck-v$VERSION-x86_64-pc-windows-msvc.zip" -OutFile "remotedeck-v$VERSION-x86_64-pc-windows-msvc.zip"
Invoke-WebRequest "$base/remotedeck-v$VERSION-SHA256SUMS.txt" -OutFile "remotedeck-v$VERSION-SHA256SUMS.txt"
Get-FileHash "remotedeck-v$VERSION-x86_64-pc-windows-msvc.zip" -Algorithm SHA256
# Compare the printed hash with the matching line in remotedeck-v$VERSION-SHA256SUMS.txt
Expand-Archive "remotedeck-v$VERSION-x86_64-pc-windows-msvc.zip" -DestinationPath .
.\remotedeck-v$VERSION-x86_64-pc-windows-msvc\remotedeck.exe --version
```

### Build from source

Requires a stable Rust toolchain.

```bash
git clone https://github.com/juzorei/RemoteDeck.git
cd RemoteDeck
cargo build --release --locked
```

The binary is written to `target/release/remotedeck` (`target\release\remotedeck.exe` on Windows).

## Quick start

```bash
export REMOTEDECK_DB="data/remotedeck.db"
export REMOTEDECK_MASTER_PASSWORD="my-master-password"

remotedeck add prod-ssh --protocol ssh --host 10.0.0.10 --user alice --tags prod,web
remotedeck list
remotedeck launch prod-ssh --dry-run
remotedeck launch prod-ssh
```

`REMOTEDECK_DB` is optional; it defaults to `data/remotedeck.db` relative to the current directory. In PowerShell, set environment variables with `$env:REMOTEDECK_DB = "data/remotedeck.db"`.

## CLI

Global options must be given before the subcommand (or through environment variables):

- `--db PATH` / `REMOTEDECK_DB` — SQLite database path (default `data/remotedeck.db`).
- `--master-password-env VAR` / `REMOTEDECK_MASTER_PASSWORD_ENV` — name of the environment variable that holds the master password (default `REMOTEDECK_MASTER_PASSWORD`).

| Command | Description |
| --- | --- |
| `add NAME --protocol P --host HOST [--port N] [--user U] [--tags a,b] [--password VALUE] [--password-env ENV] [--notes TEXT]` | Add connection. `--password-env` is preferred over `--password` |
| `edit NAME [--new-name N] [--protocol P] [--host HOST] [--port N] [--user U] [--tags a,b] [--notes TEXT] [--password VALUE] [--password-env ENV] [--clear-password]` | Update only the provided fields |
| `list [--protocol P] [--tag T] [--json]` | List connections, optionally filtered or as a JSON array |
| `search QUERY` | Case-insensitive substring search in name, host, user, tags and notes |
| `show NAME [--show-password]` | Show connection details; `--show-password` decrypts and prints the stored password |
| `launch NAME [--dry-run]` | Launch the external client; `--dry-run` prints the command instead |
| `remove NAME` | Remove connection |
| `export [--output PATH]` | Export connections as JSON without passwords |
| `import PATH [--replace]` | Import connections from an export file |

`search` matches literal substrings using Unicode case folding. For example, `search STRASSE` matches `Straße`, and `%` and `_` match only those characters. Each tag is searched as a separate value, not as JSON.

### Editing connections

`edit` reads and updates a profile in one SQLite write transaction, so concurrent edits to different fields do not overwrite each other. It changes only the fields you pass and refreshes `updated_at`. The connection name stays the same unless `--new-name` is given. Passing an empty `--user` or `--notes` clears that field, and `--tags` replaces the tag list (an empty list clears it).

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

## Storage and encryption

Connections are stored in a local SQLite database (`--db`/`REMOTEDECK_DB`, default `data/remotedeck.db`; missing parent directories are created and WAL mode is enabled). Connection metadata is stored in plaintext in the database; only passwords are encrypted.

- The master password is read from the environment variable named by `--master-password-env`/`REMOTEDECK_MASTER_PASSWORD_ENV`, defaulting to `REMOTEDECK_MASTER_PASSWORD`. It is never accepted as a command-line argument.
- A random 16-byte salt is generated once per database and stored in the `settings` table. The 32-byte encryption key is derived from the master password with Argon2id (19 MiB memory, 2 iterations, 1 lane, version 0x13).
- Each password is encrypted with XChaCha20-Poly1305 using a fresh random 24-byte nonce. The nonce and ciphertext are stored Base64-encoded in the `connections` table.
- If no master password is configured, metadata commands still work, but storing a password fails. Existing stored passwords can still be cleared without the master password.
- The master password cannot be changed in place; changing it does not re-encrypt existing passwords, so stored passwords become unreadable without the original master password.

## Launch behavior and platforms

`launch` builds a protocol-specific command and starts the external client as a child process without waiting for it to exit, printing the client name and PID. `--dry-run` prints the shell-quoted command for display instead of starting anything. If a password is stored, a note is printed to stderr because external clients do not receive passwords on the command line; use ssh-agent, a client credential store, or type the password when prompted.

| Protocol | External command |
| --- | --- |
| RDP | `mstsc /v:<host>` for default port 3389, `mstsc /v:<host>:<port>` otherwise |
| SSH | `ssh -p <port> <user>@<host>` (or `<host>` when no user is set) |
| SFTP | `sftp -P <port> <user>@<host>` (or `<host>` when no user is set) |
| VNC | `vncviewer <host>::<port>` |
| Telnet | `telnet <host> <port>` |

SFTP accepts IPv6 hosts with or without brackets: `2001:db8::1` and `[2001:db8::1]` both produce a destination such as `alice@[2001:db8::1]`.

Platform differences:

- `mstsc` is the built-in Windows Remote Desktop client and is not available on Linux or macOS by default; RDP records can still be stored and exported on any platform, and `--dry-run` works everywhere.
- `ssh` and `sftp` are available out of the box on most Linux and macOS systems and require the OpenSSH client on Windows.
- `telnet` is often not installed by default on modern systems and may need to be enabled or installed.
- `vncviewer` requires a VNC client installed and on `PATH`.
- Launch fails with a clear error when the external program is not installed or not on `PATH`. RDP launches do not pass the stored username; log in in the client.

## Import and export

`export` writes a versioned JSON document with connection metadata only. Passwords, password nonces and ciphertexts are never included; `has_password` only reports whether a password is currently stored.

With `--output`, RemoteDeck writes and syncs a temporary file in the destination directory before replacing the destination. It refuses to replace read-only files, symbolic links, the active SQLite database or its `-wal`, `-shm` and `-journal` files, including hard links to those SQLite files.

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

`list --json` prints a JSON array of connection objects with `id`, `name`, `protocol`, `host`, `port`, `username`, `tags`, `has_password`, `notes`, `created_at` and `updated_at`. Like `export`, it never contains password material. The optional `--protocol` and `--tag` filters apply to both table and JSON output.

Import validates `version: 1` and the required fields (`name`, `protocol`, `host`, `port`); `username`, `tags`, `notes`, `has_password`, `created_at` and `updated_at` are optional and default to empty/unset. Protocols are normalized to lowercase and must be one of `rdp`, `ssh`, `vnc`, `sftp`, `telnet`; ports must be between 1 and 65535. The whole file is validated before any changes are applied, and import prints a summary in the form `imported: N, skipped: N, updated: N`.

- Without `--replace`, connections whose names already exist are skipped, so re-importing the same file is idempotent and never creates duplicates.
- With `--replace`, metadata (`protocol`, `host`, `port`, `username`, `tags`, `notes`) of existing connections is updated and `updated_at` is refreshed; any existing stored password stays untouched.
- Passwords are never imported. Records added by import start with no stored password.

## Security

- Stored passwords are encrypted with a key derived from the master password in `REMOTEDECK_MASTER_PASSWORD` (or the configured environment variable). The master password is only read from the environment, not from command-line arguments.
- Each password uses a unique random nonce, and the database stores only the encrypted ciphertext and nonce.
- Exported JSON and `list --json` never contain passwords, password nonces or ciphertexts.
- Prefer `--password-env` over `--password`/`edit --password`: values passed on the command line can appear in shell history and process listings.
- `show --show-password` prints the decrypted password to stdout; use it only in a trusted terminal. It requires the master password environment variable.
- External clients do not receive passwords on the command line; use ssh-agent or a client credential store.
- Connection metadata (names, hosts, users, tags, notes) is stored unencrypted in the SQLite database.
- Losing the master password loses stored passwords. There is no recovery mechanism.

## Limitations

- No embedded RDP/VNC client, GUI, folders, tags management UI or device sync yet.
- External client commands are fixed to the programs listed above; custom client commands or paths are not configurable.
- Stored passwords can be viewed with `show --show-password`, but are not passed automatically to external clients and are excluded from exports.
- The master password cannot be changed or rotated without re-adding stored passwords.
- SQLite metadata is not encrypted at rest; protect the database file with operating-system permissions.

## Development

```bash
cargo fmt --all -- --check
cargo clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo build --release --locked
```

## License

AGPL-3.0-only. See [`LICENSE`](LICENSE).
