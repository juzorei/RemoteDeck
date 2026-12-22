mod crypto;
mod db;
mod launch;

use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use db::{ConnectionEntry, ConnectionUpdate, NewConnection, Store};
use std::path::PathBuf;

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
        Command::List { protocol, tag } => {
            let entries = store.list(protocol.as_deref(), tag.as_deref())?;
            print_entries(&entries);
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
