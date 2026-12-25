use crate::db::{default_port, normalize_protocol, ConnectionEntry};
use anyhow::{anyhow, Context, Result};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    pub program: String,
    pub args: Vec<String>,
    pub note: Option<String>,
}

impl CommandSpec {
    pub fn display(&self) -> String {
        let mut parts = Vec::with_capacity(self.args.len() + 1);
        parts.push(shell_quote(&self.program));
        for arg in &self.args {
            parts.push(shell_quote(arg));
        }
        parts.join(" ")
    }
}

pub fn build_command(entry: &ConnectionEntry) -> Result<CommandSpec> {
    let protocol = normalize_protocol(&entry.protocol)
        .ok_or_else(|| anyhow!("unsupported protocol {:?}", entry.protocol))?;
    let host = entry.host.as_str();
    let user = entry.username.as_deref();

    let (program, args) = match protocol {
        "rdp" => {
            let target = if entry.port == default_port("rdp") {
                host.to_string()
            } else {
                format!("{host}:{}", entry.port)
            };
            ("mstsc".to_string(), vec![format!("/v:{target}")])
        }
        "ssh" => {
            let mut args = vec!["-p".to_string(), entry.port.to_string()];
            args.push(match user {
                Some(user) => format!("{user}@{host}"),
                None => host.to_string(),
            });
            ("ssh".to_string(), args)
        }
        "sftp" => {
            let mut args = vec!["-P".to_string(), entry.port.to_string()];
            // SFTP uses ':' to introduce a remote path. Keep any IPv6 zone ID.
            let address = host.split_once('%').map_or(host, |(ip, _)| ip);
            let host = if address.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]")
            } else {
                host.to_owned()
            };
            args.push(match user {
                Some(user) => format!("{user}@{host}"),
                None => host,
            });
            ("sftp".to_string(), args)
        }
        "vnc" => (
            "vncviewer".to_string(),
            vec![format!("{host}::{}", entry.port)],
        ),
        "telnet" => (
            "telnet".to_string(),
            vec![host.to_string(), entry.port.to_string()],
        ),
        other => return Err(anyhow!("unsupported protocol {other:?}")),
    };

    let note = if entry.has_password {
        Some(
            "An encrypted password is stored for this connection, but external clients do not accept it on the command line. Use ssh-agent, a client credential store, or type it when prompted."
                .to_string(),
        )
    } else {
        None
    };

    Ok(CommandSpec {
        program,
        args,
        note,
    })
}

pub fn launch(entry: &ConnectionEntry, dry_run: bool) -> Result<()> {
    let spec = build_command(entry)?;
    if let Some(note) = &spec.note {
        eprintln!("note: {note}");
    }
    if dry_run {
        println!("{}", spec.display());
        return Ok(());
    }
    let child = Command::new(&spec.program)
        .args(&spec.args)
        .spawn()
        .with_context(|| {
            format!(
                "failed to start {} (is it installed and on PATH?)",
                spec.program
            )
        })?;
    println!("started {} with pid {}", spec.program, child.id());
    Ok(())
}

fn shell_quote(value: &str) -> String {
    if !value.is_empty()
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_./:@\\".contains(c))
    {
        value.to_string()
    } else {
        format!("'{}'", value.replace('\'', "'\\''"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(protocol: &str, port: i64) -> ConnectionEntry {
        ConnectionEntry {
            id: 1,
            name: "test".into(),
            protocol: protocol.into(),
            host: "host.example".into(),
            port,
            username: Some("alice".into()),
            tags: vec![],
            has_password: false,
            notes: None,
            created_at: String::new(),
            updated_at: String::new(),
        }
    }

    #[test]
    fn builds_ssh_command() {
        let spec = build_command(&entry("ssh", 2222)).unwrap();
        assert_eq!(spec.program, "ssh");
        assert_eq!(spec.args, vec!["-p", "2222", "alice@host.example"]);
        assert!(spec.display().contains("alice@host.example"));
    }

    #[test]
    fn builds_rdp_command_with_default_and_custom_port() {
        let spec = build_command(&entry("rdp", 3389)).unwrap();
        assert_eq!(spec.args, vec!["/v:host.example"]);
        let spec = build_command(&entry("rdp", 3390)).unwrap();
        assert_eq!(spec.args, vec!["/v:host.example:3390"]);
    }

    #[test]
    fn builds_vnc_and_sftp_and_telnet() {
        assert_eq!(
            build_command(&entry("vnc", 5901)).unwrap().args,
            vec!["host.example::5901"]
        );
        assert_eq!(
            build_command(&entry("sftp", 22)).unwrap().args,
            vec!["-P", "22", "alice@host.example"]
        );
        assert_eq!(
            build_command(&entry("telnet", 23)).unwrap().args,
            vec!["host.example", "23"]
        );
    }

    #[test]
    fn sftp_brackets_ipv6_once_with_or_without_a_user() {
        for host in ["2001:db8::1", "[2001:db8::1]"] {
            let mut target = entry("sftp", 2222);
            target.host = host.into();
            assert_eq!(
                build_command(&target).unwrap().args,
                ["-P", "2222", "alice@[2001:db8::1]"]
            );
            target.username = None;
            assert_eq!(
                build_command(&target).unwrap().args,
                ["-P", "2222", "[2001:db8::1]"]
            );
        }
    }

    #[test]
    fn unsupported_protocol_is_rejected() {
        assert!(build_command(&entry("ftp", 21)).is_err());
    }

    #[test]
    fn password_note_is_added() {
        let mut e = entry("ssh", 22);
        e.has_password = true;
        assert!(build_command(&e).unwrap().note.is_some());
    }
}
