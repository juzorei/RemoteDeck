use crate::crypto::{b64_decode, b64_encode, decrypt, derive_key, encrypt, random_bytes, SALT_LEN};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::Serialize;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;

const SCHEMA: &str = r#"
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    protocol TEXT NOT NULL,
    host TEXT NOT NULL,
    port INTEGER NOT NULL,
    username TEXT,
    tags TEXT NOT NULL DEFAULT '[]',
    password_nonce TEXT,
    password_ciphertext TEXT,
    notes TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
"#;

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionEntry {
    pub id: i64,
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    pub username: Option<String>,
    pub tags: Vec<String>,
    pub has_password: bool,
    pub notes: Option<String>,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Clone)]
pub struct NewConnection {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: Option<i64>,
    pub username: Option<String>,
    pub tags: Vec<String>,
    pub password: Option<String>,
    pub notes: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionUpdate {
    /// New connection name. When omitted, the name is unchanged.
    pub new_name: Option<String>,
    pub protocol: Option<String>,
    pub host: Option<String>,
    pub port: Option<i64>,
    /// Set the username. An empty string clears it.
    pub username: Option<String>,
    /// Replace all tags. An empty list clears them.
    pub tags: Option<Vec<String>>,
    /// Set notes. An empty string clears them.
    pub notes: Option<String>,
    /// Plaintext password to encrypt and store. Requires the master password.
    pub password: Option<String>,
    /// Remove the stored password.
    pub clear_password: bool,
}

pub fn normalize_protocol(protocol: &str) -> Option<&'static str> {
    match protocol.trim().to_ascii_lowercase().as_str() {
        "rdp" => Some("rdp"),
        "ssh" => Some("ssh"),
        "vnc" => Some("vnc"),
        "sftp" => Some("sftp"),
        "telnet" => Some("telnet"),
        _ => None,
    }
}

pub fn default_port(protocol: &str) -> i64 {
    match protocol {
        "rdp" => 3389,
        "ssh" => 22,
        "vnc" => 5900,
        "sftp" => 22,
        "telnet" => 23,
        _ => 0,
    }
}

#[derive(Clone)]
pub struct Store {
    conn: Arc<Mutex<Connection>>,
    key: Option<[u8; 32]>,
}

impl Store {
    pub fn open(path: &Path, master_password: Option<&str>) -> Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path).context("failed to open SQLite database")?;
        Self::configure(&conn)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            key: None,
        };
        store.migrate()?;
        store.with_master(master_password)
    }

    #[allow(dead_code)]
    pub fn open_in_memory(master_password: Option<&str>) -> Result<Self> {
        let conn = Connection::open_in_memory().context("failed to open in-memory SQLite")?;
        Self::configure(&conn)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            key: None,
        };
        store.migrate()?;
        store.with_master(master_password)
    }

    fn with_master(mut self, master_password: Option<&str>) -> Result<Self> {
        let salt_b64 = self.ensure_salt()?;
        if let Some(password) = master_password {
            let salt = b64_decode(&salt_b64)?;
            self.key = Some(derive_key(password, &salt)?);
        }
        Ok(self)
    }

    fn configure(conn: &Connection) -> Result<()> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.busy_timeout(StdDuration::from_secs(5))?;
        Ok(())
    }

    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Connection>> {
        self.conn
            .lock()
            .map_err(|_| anyhow!("database mutex poisoned"))
    }

    fn migrate(&self) -> Result<()> {
        let conn = self.lock()?;
        conn.execute_batch(SCHEMA)?;
        Ok(())
    }

    fn ensure_salt(&self) -> Result<String> {
        let conn = self.lock()?;
        let existing: Option<String> = conn
            .query_row(
                "SELECT value FROM settings WHERE key = 'vault_salt'",
                [],
                |row| row.get(0),
            )
            .optional()?;
        if let Some(value) = existing {
            return Ok(value);
        }
        let salt = b64_encode(&random_bytes::<SALT_LEN>());
        conn.execute(
            "INSERT OR IGNORE INTO settings(key, value) VALUES ('vault_salt', ?1)",
            params![salt],
        )?;
        let value: String = conn.query_row(
            "SELECT value FROM settings WHERE key = 'vault_salt'",
            [],
            |row| row.get(0),
        )?;
        Ok(value)
    }

    pub fn add(&self, new: &NewConnection) -> Result<i64> {
        let name = new.name.trim();
        if name.is_empty() {
            return Err(anyhow!("connection name must not be empty"));
        }
        let protocol = normalize_protocol(&new.protocol)
            .ok_or_else(|| anyhow!("unsupported protocol {:?}", new.protocol))?;
        let host = new.host.trim();
        if host.is_empty() {
            return Err(anyhow!("host must not be empty"));
        }
        let port = new.port.unwrap_or_else(|| default_port(protocol));
        if !(1..=65535).contains(&port) {
            return Err(anyhow!("port must be between 1 and 65535"));
        }
        let tags: Vec<String> = new
            .tags
            .iter()
            .map(|tag| tag.trim().to_string())
            .filter(|tag| !tag.is_empty())
            .collect();
        let tags_json = serde_json::to_string(&tags)?;
        let (nonce, ciphertext) = match &new.password {
            Some(password) => {
                let key = self.key.as_ref().ok_or_else(|| {
                    anyhow!(
                        "master password is required to store a password; set the master-password environment variable"
                    )
                })?;
                let (nonce, ciphertext) = encrypt(key, password)?;
                (Some(nonce), Some(ciphertext))
            }
            None => (None, None),
        };
        let now = now_iso();
        let conn = self.lock()?;
        conn.execute(
            r#"
            INSERT INTO connections(
                name, protocol, host, port, username, tags,
                password_nonce, password_ciphertext, notes, created_at, updated_at
            )
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            "#,
            params![
                name,
                protocol,
                host,
                port,
                new.username.as_deref(),
                tags_json,
                nonce,
                ciphertext,
                new.notes.as_deref(),
                now,
                now,
            ],
        )
        .map_err(|err| {
            if err.to_string().contains("UNIQUE") {
                anyhow!("connection named {name:?} already exists")
            } else {
                anyhow!("failed to add connection: {err}")
            }
        })?;
        Ok(conn.last_insert_rowid())
    }

    pub fn update_connection(
        &self,
        name: &str,
        update: &ConnectionUpdate,
    ) -> Result<ConnectionEntry> {
        if update.password.is_some() && update.clear_password {
            return Err(anyhow!(
                "cannot set and clear the password at the same time"
            ));
        }

        let new_name = match update.new_name.as_deref() {
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(anyhow!("connection name must not be empty"));
                }
                trimmed.to_string()
            }
            None => name.to_string(),
        };

        let protocol = match update.protocol.as_deref() {
            Some(value) => normalize_protocol(value)
                .ok_or_else(|| anyhow!("unsupported protocol {value:?}"))?
                .to_string(),
            None => String::new(),
        };

        let host = match update.host.as_deref() {
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    return Err(anyhow!("host must not be empty"));
                }
                trimmed.to_string()
            }
            None => String::new(),
        };

        if let Some(port) = update.port {
            if !(1..=65535).contains(&port) {
                return Err(anyhow!("port must be between 1 and 65535"));
            }
        }

        let password = match &update.password {
            Some(password) => {
                let key = self.key.as_ref().ok_or_else(|| {
                    anyhow!(
                        "master password is required to store a password; set the master-password environment variable"
                    )
                })?;
                Some(encrypt(key, password)?)
            }
            None => None,
        };

        let conn = self.lock()?;
        let existing = conn
            .query_row(
                r#"
                SELECT id, name, protocol, host, port, username, tags,
                       password_ciphertext IS NOT NULL, notes, created_at, updated_at
                FROM connections WHERE name = ?1
                "#,
                params![name],
                row_to_entry,
            )
            .optional()?
            .ok_or_else(|| anyhow!("connection named {name:?} not found"))?;

        let protocol = if protocol.is_empty() {
            existing.protocol.clone()
        } else {
            protocol
        };
        let host = if host.is_empty() {
            existing.host.clone()
        } else {
            host
        };
        let port = update.port.unwrap_or(existing.port);
        let username = match &update.username {
            Some(value) => {
                let trimmed = value.trim();
                if trimmed.is_empty() {
                    None
                } else {
                    Some(trimmed.to_string())
                }
            }
            None => existing.username.clone(),
        };
        let tags = match &update.tags {
            Some(values) => {
                let normalized: Vec<String> = values
                    .iter()
                    .map(|tag| tag.trim().to_string())
                    .filter(|tag| !tag.is_empty())
                    .collect();
                serde_json::to_string(&normalized)?
            }
            None => serde_json::to_string(&existing.tags)?,
        };
        let notes = match &update.notes {
            Some(value) if value.is_empty() => None,
            Some(value) => Some(value.clone()),
            None => existing.notes.clone(),
        };
        let updated_at = next_timestamp(&existing.updated_at);

        let rows = if let Some((nonce, ciphertext)) = &password {
            conn.execute(
                r#"
                UPDATE connections
                SET name = ?1, protocol = ?2, host = ?3, port = ?4, username = ?5,
                    tags = ?6, notes = ?7, password_nonce = ?8, password_ciphertext = ?9,
                    updated_at = ?10
                WHERE name = ?11
                "#,
                params![
                    new_name,
                    protocol,
                    host,
                    port,
                    username,
                    tags,
                    notes,
                    nonce.as_str(),
                    ciphertext.as_str(),
                    updated_at,
                    name,
                ],
            )
        } else if update.clear_password {
            conn.execute(
                r#"
                UPDATE connections
                SET name = ?1, protocol = ?2, host = ?3, port = ?4, username = ?5,
                    tags = ?6, notes = ?7, password_nonce = NULL, password_ciphertext = NULL,
                    updated_at = ?8
                WHERE name = ?9
                "#,
                params![new_name, protocol, host, port, username, tags, notes, updated_at, name,],
            )
        } else {
            conn.execute(
                r#"
                UPDATE connections
                SET name = ?1, protocol = ?2, host = ?3, port = ?4, username = ?5,
                    tags = ?6, notes = ?7, updated_at = ?8
                WHERE name = ?9
                "#,
                params![new_name, protocol, host, port, username, tags, notes, updated_at, name,],
            )
        }
        .map_err(|err| {
            if err.to_string().contains("UNIQUE") {
                anyhow!("connection named {new_name:?} already exists")
            } else {
                anyhow!("failed to update connection: {err}")
            }
        })?;

        if rows == 0 {
            return Err(anyhow!("connection named {name:?} not found"));
        }

        let entry = conn.query_row(
            r#"
            SELECT id, name, protocol, host, port, username, tags,
                   password_ciphertext IS NOT NULL, notes, created_at, updated_at
            FROM connections WHERE name = ?1
            "#,
            params![new_name],
            row_to_entry,
        )?;
        Ok(entry)
    }

    pub fn list(&self, protocol: Option<&str>, tag: Option<&str>) -> Result<Vec<ConnectionEntry>> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, name, protocol, host, port, username, tags,
                   password_ciphertext IS NOT NULL, notes, created_at, updated_at
            FROM connections
            ORDER BY name COLLATE NOCASE ASC
            "#,
        )?;
        let rows = stmt
            .query_map([], row_to_entry)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let protocol = protocol.map(|value| value.to_ascii_lowercase());
        let tag = tag.map(|value| value.to_ascii_lowercase());
        Ok(rows
            .into_iter()
            .filter(|entry| {
                protocol
                    .as_deref()
                    .map(|wanted| entry.protocol == wanted)
                    .unwrap_or(true)
            })
            .filter(|entry| {
                tag.as_deref()
                    .map(|wanted| entry.tags.iter().any(|t| t.to_ascii_lowercase() == wanted))
                    .unwrap_or(true)
            })
            .collect())
    }

    pub fn search(&self, query: &str) -> Result<Vec<ConnectionEntry>> {
        let pattern = format!("%{}%", query.trim());
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT id, name, protocol, host, port, username, tags,
                   password_ciphertext IS NOT NULL, notes, created_at, updated_at
            FROM connections
            WHERE name LIKE ?1 COLLATE NOCASE
               OR host LIKE ?1 COLLATE NOCASE
               OR COALESCE(username, '') LIKE ?1 COLLATE NOCASE
               OR tags LIKE ?1 COLLATE NOCASE
               OR COALESCE(notes, '') LIKE ?1 COLLATE NOCASE
            ORDER BY name COLLATE NOCASE ASC
            "#,
        )?;
        let rows = stmt
            .query_map(params![pattern], row_to_entry)?
            .collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_by_name(&self, name: &str) -> Result<Option<ConnectionEntry>> {
        let conn = self.lock()?;
        let entry = conn
            .query_row(
                r#"
                SELECT id, name, protocol, host, port, username, tags,
                       password_ciphertext IS NOT NULL, notes, created_at, updated_at
                FROM connections WHERE name = ?1
                "#,
                params![name],
                row_to_entry,
            )
            .optional()?;
        Ok(entry)
    }

    pub fn password_for(&self, name: &str) -> Result<Option<String>> {
        let key = self
            .key
            .as_ref()
            .ok_or_else(|| anyhow!("master password is not configured"))?;
        let conn = self.lock()?;
        let row: Option<(Option<String>, Option<String>)> = conn
            .query_row(
                "SELECT password_nonce, password_ciphertext FROM connections WHERE name = ?1",
                params![name],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((nonce, ciphertext)) = row else {
            return Err(anyhow!("connection named {name:?} not found"));
        };
        match (nonce, ciphertext) {
            (Some(nonce), Some(ciphertext)) => Ok(Some(decrypt(key, &nonce, &ciphertext)?)),
            _ => Ok(None),
        }
    }

    pub fn remove(&self, name: &str) -> Result<bool> {
        let conn = self.lock()?;
        let count = conn.execute("DELETE FROM connections WHERE name = ?1", params![name])?;
        Ok(count > 0)
    }
}

fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<ConnectionEntry> {
    let tags_json: String = row.get(6)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    Ok(ConnectionEntry {
        id: row.get(0)?,
        name: row.get(1)?,
        protocol: row.get(2)?,
        host: row.get(3)?,
        port: row.get(4)?,
        username: row.get(5)?,
        tags,
        has_password: row.get::<_, i64>(7)? != 0,
        notes: row.get(8)?,
        created_at: row.get(9)?,
        updated_at: row.get(10)?,
    })
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn next_timestamp(previous: &str) -> String {
    let now = Utc::now();
    let chosen = match DateTime::parse_from_rfc3339(previous) {
        Ok(previous) => {
            let previous = previous.with_timezone(&Utc);
            if now <= previous {
                previous + Duration::milliseconds(1)
            } else {
                now
            }
        }
        Err(_) => now,
    };
    chosen.to_rfc3339_opts(SecondsFormat::Millis, true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(name: &str, protocol: &str) -> NewConnection {
        NewConnection {
            name: name.into(),
            protocol: protocol.into(),
            host: "example.test".into(),
            port: None,
            username: Some("alice".into()),
            tags: vec!["prod".into()],
            password: None,
            notes: None,
        }
    }

    #[test]
    fn add_list_search_remove() {
        let store = Store::open_in_memory(Some("master-123")).unwrap();
        let id = store.add(&new("prod-ssh", "ssh")).unwrap();
        assert!(id > 0);
        assert!(store.add(&new("prod-ssh", "ssh")).is_err());
        store
            .add(&NewConnection {
                password: Some("secret".into()),
                port: Some(2222),
                ..new("prod-rdp", "rdp")
            })
            .unwrap();

        let all = store.list(None, None).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].name, "prod-rdp");
        assert_eq!(all[0].port, 2222);
        assert!(all[0].has_password);
        assert_eq!(store.list(Some("ssh"), None).unwrap().len(), 1);
        assert_eq!(store.list(None, Some("prod")).unwrap().len(), 2);
        assert_eq!(store.search("example.test").unwrap().len(), 2);
        assert_eq!(store.search("prod-ssh").unwrap()[0].name, "prod-ssh");

        assert_eq!(
            store.password_for("prod-rdp").unwrap().as_deref(),
            Some("secret")
        );
        assert!(store.remove("prod-ssh").unwrap());
        assert!(!store.remove("prod-ssh").unwrap());
        assert_eq!(store.list(None, None).unwrap().len(), 1);
    }

    #[test]
    fn default_ports_and_validation() {
        let store = Store::open_in_memory(None).unwrap();
        let ssh = store.add(&new("a", "ssh")).unwrap();
        assert!(ssh > 0);
        assert!(store.add(&new("b", "nope")).is_err());
        assert!(store
            .add(&NewConnection {
                host: "".into(),
                ..new("c", "rdp")
            })
            .is_err());
        let entries = store.list(None, None).unwrap();
        assert_eq!(entries[0].port, 22);
    }

    #[test]
    fn password_requires_master() {
        let store = Store::open_in_memory(None).unwrap();
        let err = store
            .add(&NewConnection {
                password: Some("secret".into()),
                ..new("x", "ssh")
            })
            .unwrap_err();
        assert!(err.to_string().contains("master password"));
    }

    #[test]
    fn wrong_master_cannot_decrypt() {
        // File-backed to share the salt between two store instances.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let store = Store::open(&path, Some("right-master")).unwrap();
            store
                .add(&NewConnection {
                    password: Some("secret".into()),
                    ..new("x", "ssh")
                })
                .unwrap();
        }
        let store = Store::open(&path, Some("wrong-master")).unwrap();
        assert!(store.password_for("x").is_err());
    }
}
