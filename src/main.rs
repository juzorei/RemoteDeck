mod crypto;
mod db;
mod launch;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use db::{ConnectionEntry, ConnectionUpdate, NewConnection, Store};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Parser)]
#[command(
    name = "remotedeck",
    version,
    about = "Local connection manager for RDP, SSH, VNC and SFTP"
)]
struct Cli {
    /// SQLite database path.
    #[arg(long, env = "REMOTEDECK_DB", default_value = "data/remotedeck.db")]
    db: PathBuf,

    /// Environment variable holding the master password for stored connection passwords.
    #[arg(
        long,
        env = "REMOTEDECK_MASTER_PASSWORD_ENV",
        default_value = "REMOTEDECK_MASTER_PASSWORD"
    )]
    master_password_env: String,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Add a connection.
    Add {
        name: String,
        #[arg(long)]
        protocol: String,
        #[arg(long)]
        host: String,
        #[arg(long)]
        port: Option<i64>,
        #[arg(long)]
        user: Option<String>,
        /// Comma-separated tags.
        #[arg(long, value_delimiter = ',')]
        tags: Vec<String>,
        /// Password to encrypt and store (prefer --password-env).
        #[arg(long)]
        password: Option<String>,
        /// Environment variable containing the password.
        #[arg(long)]
        password_env: Option<String>,
        #[arg(long)]
        notes: Option<String>,
    },
    /// Edit an existing connection, changing only the provided fields.
    Edit {
        name: String,
        /// Rename the connection.
        #[arg(long)]
        new_name: Option<String>,
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        host: Option<String>,
        #[arg(long)]
        port: Option<i64>,
        /// Set the username (an empty string clears it).
        #[arg(long)]
        user: Option<String>,
        /// Replace tags with a comma-separated list.
        #[arg(long, value_delimiter = ',')]
        tags: Option<Vec<String>>,
        /// Set notes (an empty string clears them).
        #[arg(long)]
        notes: Option<String>,
        /// Password to encrypt and store (prefer --password-env).
        #[arg(long)]
        password: Option<String>,
        /// Environment variable containing the password.
        #[arg(long)]
        password_env: Option<String>,
        /// Remove the stored password.
        #[arg(long)]
        clear_password: bool,
    },
    /// List connections.
    List {
        #[arg(long)]
        protocol: Option<String>,
        #[arg(long)]
        tag: Option<String>,
        /// Output the list as JSON.
        #[arg(long)]
        json: bool,
    },
    /// Export connections as JSON without passwords.
    Export {
        /// Write the JSON document to a file instead of stdout.
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Import connections from an exported JSON file.
    Import {
        path: PathBuf,
        /// Update existing connections instead of skipping them.
        #[arg(long)]
        replace: bool,
    },
    /// Search connections by name, host, user, tags or notes.
    Search { query: String },
    /// Show a connection.
    Show {
        name: String,
        #[arg(long)]
        show_password: bool,
    },
    /// Remove a connection.
    Remove { name: String },
    /// Launch a connection with an external client.
    Launch {
        name: String,
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() -> Result<()> {
    let Cli {
        db,
        master_password_env,
        command,
    } = Cli::parse();
    let master = std::env::var(&master_password_env)
        .ok()
        .filter(|value| !value.is_empty());
    let store = Store::open(&db, master.as_deref())?;

    match command {
        Command::Add {
            name,
            protocol,
            host,
            port,
            user,
            tags,
            password,
            password_env,
            notes,
        } => {
            let password = resolve_password(password, password_env)?;
            let id = store.add(&NewConnection {
                name: name.clone(),
                protocol,
                host,
                port,
                username: user,
                tags,
                password,
                notes,
            })?;
            println!("added {name:?} (id {id})");
        }
        Command::Edit {
            name,
            new_name,
            protocol,
            host,
            port,
            user,
            tags,
            notes,
            password,
            password_env,
            clear_password,
        } => {
            if clear_password && (password.is_some() || password_env.is_some()) {
                return Err(anyhow!(
                    "--password and --password-env cannot be combined with --clear-password"
                ));
            }
            let password = resolve_password(password, password_env)?;
            let entry = store.update_connection(
                &name,
                &ConnectionUpdate {
                    new_name,
                    protocol,
                    host,
                    port,
                    username: user,
                    tags,
                    notes,
                    password,
                    clear_password,
                },
            )?;
            if entry.name == name {
                println!("updated {name:?}");
            } else {
                println!("updated {name:?} -> {:?}", entry.name);
            }
        }
        Command::List {
            protocol,
            tag,
            json,
        } => {
            let entries = store.list(protocol.as_deref(), tag.as_deref())?;
            if json {
                println!("{}", serde_json::to_string_pretty(&entries)?);
            } else {
                print_entries(&entries);
            }
        }
        Command::Export { output } => {
            let data = store.export_connections()?;
            let json = serde_json::to_string_pretty(&data)?;
            match output {
                Some(path) => {
                    write_output(&store.file_path()?, &path, format!("{json}\n").as_bytes())
                        .with_context(|| format!("failed to write {}", path.display()))?;
                    println!(
                        "exported {} connection(s) to {}",
                        data.connections.len(),
                        path.display()
                    );
                }
                None => println!("{json}"),
            }
        }
        Command::Import { path, replace } => {
            let json = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read {}", path.display()))?;
            let data = db::parse_import_json(&json)?;
            let summary = store.import_connections(&data, replace)?;
            println!("{summary}");
        }
        Command::Search { query } => {
            let entries = store.search(&query)?;
            print_entries(&entries);
        }
        Command::Show {
            name,
            show_password,
        } => {
            let entry = store
                .get_by_name(&name)?
                .ok_or_else(|| anyhow!("connection named {name:?} not found"))?;
            print_entry_detail(&entry);
            if show_password {
                match store.password_for(&name)? {
                    Some(password) => println!("password: {password}"),
                    None => println!("password: (not stored)"),
                }
            }
        }
        Command::Remove { name } => {
            if store.remove(&name)? {
                println!("removed {name:?}");
            } else {
                return Err(anyhow!("connection named {name:?} not found"));
            }
        }
        Command::Launch { name, dry_run } => {
            let entry = store
                .get_by_name(&name)?
                .ok_or_else(|| anyhow!("connection named {name:?} not found"))?;
            launch::launch(&entry, dry_run)?;
        }
    }
    Ok(())
}

// Do not open and close a second handle to a SQLite file on Unix: closing
// it could release the process's POSIX locks on that inode.
#[cfg(unix)]
fn is_same_file(left: &Path, right: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let (a, b) = (left.metadata()?, right.metadata()?);
    Ok((a.dev(), a.ino()) == (b.dev(), b.ino()))
}

#[cfg(not(unix))]
use same_file::is_same_file;

fn write_output(db: &Path, output: &Path, data: &[u8]) -> Result<()> {
    use std::io::Write;

    let name = output.file_name().context("output must name a file")?;
    // Path::file_name strips trailing separators and '/.'. Do not silently
    // turn a directory-only path into a request to replace an existing file.
    if !output
        .as_os_str()
        .as_encoded_bytes()
        .ends_with(name.as_encoded_bytes())
    {
        bail!("output must name a file, not a directory");
    }
    let parent = output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let parent = parent.canonicalize()?;
    let target = parent.join(name);
    #[cfg(windows)]
    if name.to_string_lossy().ends_with(['.', ' ']) || name.to_string_lossy().contains(':') {
        bail!("ambiguous Windows output filename");
    }
    let exists = match target.symlink_metadata() {
        Ok(meta) if !meta.is_file() => {
            bail!("refusing to replace a link or non-regular file with SQLite output")
        }
        Ok(meta) if meta.permissions().readonly() => bail!("refusing to replace a read-only file"),
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(err.into()),
    };
    if !db.as_os_str().is_empty() {
        const SIDECARS: [&str; 3] = ["wal", "shm", "journal"];
        let resolved = db.canonicalize()?;
        // Even before a sidecar exists, its base name can be a hard link,
        // short name or other alias for the open database.
        if let Some((base, _)) = name
            .to_str()
            .and_then(|s| s.rsplit_once('-'))
            .filter(|(_, suffix)| SIDECARS.iter().any(|s| s.eq_ignore_ascii_case(suffix)))
        {
            let base = parent.join(base);
            if base.try_exists()? && is_same_file(&base, db)? {
                bail!("refusing to overwrite a SQLite sidecar file");
            }
        }
        if exists {
            if is_same_file(&target, db)? {
                bail!("refusing to overwrite the SQLite database");
            }
            // Also reject unrelated names linked to an existing sidecar.
            for base in [db, resolved.as_path()] {
                for suffix in SIDECARS {
                    let mut path = base.as_os_str().to_owned();
                    path.push(format!("-{suffix}"));
                    let sidecar = Path::new(&path);
                    if sidecar.try_exists()? && is_same_file(&target, sidecar)? {
                        bail!("refusing to overwrite a SQLite sidecar file");
                    }
                }
            }
        }
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent)?;
    temp.write_all(data)?;
    temp.as_file().sync_all()?;
    temp.persist(target)?;
    Ok(())
}

fn resolve_password(
    password: Option<String>,
    password_env: Option<String>,
) -> Result<Option<String>> {
    match (password, password_env) {
        (Some(value), _) => Ok(Some(value)),
        (None, Some(env_name)) => std::env::var(&env_name)
            .map(Some)
            .map_err(|_| anyhow!("environment variable {env_name} is not set")),
        (None, None) => Ok(None),
    }
}

fn print_entries(entries: &[ConnectionEntry]) {
    if entries.is_empty() {
        println!("(no connections)");
        return;
    }
    println!(
        "{:<24} {:<8} {:<28} {:<12} {:<20} PASSWORD",
        "NAME", "PROTO", "HOST:PORT", "USER", "TAGS"
    );
    for entry in entries {
        println!(
            "{:<24} {:<8} {:<28} {:<12} {:<20} {}",
            entry.name,
            entry.protocol,
            format!("{}:{}", entry.host, entry.port),
            entry.username.clone().unwrap_or_else(|| "-".into()),
            entry.tags.join(","),
            if entry.has_password { "stored" } else { "-" }
        );
    }
}

fn print_entry_detail(entry: &ConnectionEntry) {
    println!("name: {}", entry.name);
    println!("protocol: {}", entry.protocol);
    println!("host: {}", entry.host);
    println!("port: {}", entry.port);
    println!(
        "user: {}",
        entry.username.clone().unwrap_or_else(|| "-".into())
    );
    println!("tags: {}", entry.tags.join(","));
    println!(
        "password: {}",
        if entry.has_password {
            "stored (encrypted)"
        } else {
            "not stored"
        }
    );
    if let Some(notes) = &entry.notes {
        println!("notes: {notes}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn parses_new_cli_commands() {
        let cli = Cli::try_parse_from([
            "remotedeck",
            "edit",
            "prod-ssh",
            "--host",
            "10.0.0.20",
            "--port",
            "2222",
            "--protocol",
            "ssh",
            "--user",
            "bob",
            "--tags",
            "prod,web",
            "--notes",
            "updated",
            "--password-env",
            "MY_PASSWORD",
            "--clear-password",
        ])
        .unwrap();
        match cli.command {
            Command::Edit {
                name,
                new_name,
                protocol,
                host,
                port,
                user,
                tags,
                notes,
                password,
                password_env,
                clear_password,
            } => {
                assert_eq!(name, "prod-ssh");
                assert!(new_name.is_none());
                assert_eq!(protocol.as_deref(), Some("ssh"));
                assert_eq!(host.as_deref(), Some("10.0.0.20"));
                assert_eq!(port, Some(2222));
                assert_eq!(user.as_deref(), Some("bob"));
                assert_eq!(tags, Some(vec!["prod".to_string(), "web".to_string()]));
                assert_eq!(notes.as_deref(), Some("updated"));
                assert!(password.is_none());
                assert_eq!(password_env.as_deref(), Some("MY_PASSWORD"));
                assert!(clear_password);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["remotedeck", "export", "--output", "out.json"]).unwrap();
        match cli.command {
            Command::Export { output } => {
                assert_eq!(output.as_deref(), Some(std::path::Path::new("out.json")));
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["remotedeck", "import", "in.json", "--replace"]).unwrap();
        match cli.command {
            Command::Import { path, replace } => {
                assert_eq!(path, std::path::PathBuf::from("in.json"));
                assert!(replace);
            }
            other => panic!("unexpected command: {other:?}"),
        }

        let cli = Cli::try_parse_from(["remotedeck", "list", "--json"]).unwrap();
        assert!(matches!(cli.command, Command::List { json: true, .. }));
    }

    #[test]
    fn export_rejects_password_flag() {
        assert!(Cli::try_parse_from(["remotedeck", "export", "--include-passwords"]).is_err());
    }
}
