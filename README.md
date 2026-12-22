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
| `add NAME --protocol P --host HOST [--port N] [--user U] [--tags a,b] [--password-env ENV]` | Add connection |
| `list [--protocol P] [--tag T]` | List connections |
| `search QUERY` | Search connections |
| `show NAME [--show-password]` | Show connection details |
| `launch NAME [--dry-run]` | Launch external client |
| `remove NAME` | Remove connection |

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
