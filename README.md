# RemoteDeck

Local connection manager for RDP, SSH, VNC, SFTP and Telnet. One Rust binary plus SQLite with encrypted password storage and launch of external clients (`mstsc`, `ssh`, `sftp`, `vncviewer`, `telnet`).

## Build

```bash
cargo build --release
```

## Usage

```bash
export REMOTEDECK_DB="data/remotedeck.db"
export REMOTEDECK_MASTER_PASSWORD="my-master-password"

remotedeck add prod-ssh --protocol ssh --host 10.0.0.10 --user alice --tags prod,web
remotedeck add prod-rdp --protocol rdp --host 10.0.0.20 --user administrator --password-env PROD_RDP_PASSWORD

remotedeck list
remotedeck list --protocol ssh
remotedeck list --tag prod
remotedeck search 10.0.0
remotedeck show prod-rdp
remotedeck show prod-rdp --show-password
remotedeck launch prod-ssh --dry-run
remotedeck launch prod-ssh
remotedeck remove prod-ssh
```

## Protocols

| Protocol | Command |
| --- | --- |
| RDP | `mstsc /v:<host>[:<port>]` |
| SSH | `ssh -p <port> <user>@<host>` |
| SFTP | `sftp -P <port> <user>@<host>` |
| VNC | `vncviewer <host>::<port>` |
| Telnet | `telnet <host> <port>` |

## Notes

- Passwords are encrypted with Argon2id + XChaCha20-Poly1305.
- External clients do not receive passwords on the command line; use ssh-agent or a client credential store.
- Losing the master password loses stored passwords.

## Limitations

- No embedded RDP/VNC client, GUI, folders or device sync.

## License

AGPL-3.0-only. See `LICENSE`.
