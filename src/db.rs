use crate::crypto::{b64_decode, b64_encode, decrypt, derive_key, encrypt, random_bytes, SALT_LEN};
use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, Duration, SecondsFormat, Utc};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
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

pub const EXPORT_VERSION: u32 = 1;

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

/// A connection record in an export file. It never contains password material.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportConnection {
    pub name: String,
    pub protocol: String,
    pub host: String,
    pub port: i64,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub has_password: bool,
    #[serde(default)]
    pub created_at: String,
    #[serde(default)]
    pub updated_at: String,
}

/// Top-level JSON document used by `export` and `import`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExportData {
    pub version: u32,
    pub connections: Vec<ExportConnection>,
}

/// Outcome of importing an export file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ImportSummary {
    pub imported: usize,
    pub skipped: usize,
    pub updated: usize,
}

impl std::fmt::Display for ImportSummary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "imported: {}, skipped: {}, updated: {}",
            self.imported, self.skipped, self.updated
        )
    }
}

pub fn parse_import_json(json: &str) -> Result<ExportData> {
    let data: ExportData = serde_json::from_str(json).context("invalid import JSON")?;
    prepare_connections(&data)?;
    Ok(data)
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

        // Acquire the writer lock before reading fields that this edit must preserve.
        let mut conn = self.lock()?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let existing = tx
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
            tx.execute(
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
            tx.execute(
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
            tx.execute(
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

        let entry = tx.query_row(
            r#"
            SELECT id, name, protocol, host, port, username, tags,
                   password_ciphertext IS NOT NULL, notes, created_at, updated_at
            FROM connections WHERE name = ?1
            "#,
            params![new_name],
            row_to_entry,
        )?;
        tx.commit()?;
        Ok(entry)
    }

    /// SQLite's actual filename, which can differ from the supplied path (e.g. a URI).
    pub fn file_path(&self) -> Result<std::path::PathBuf> {
        self.lock()?
            .path()
            .map(std::path::PathBuf::from)
            .context("cannot determine SQLite database path")
    }

    /// Export all connections without any password or ciphertext data.
    pub fn export_connections(&self) -> Result<ExportData> {
        let conn = self.lock()?;
        let mut stmt = conn.prepare(
            r#"
            SELECT name, protocol, host, port, username, tags, notes,
                   password_ciphertext IS NOT NULL, created_at, updated_at
            FROM connections
            ORDER BY name COLLATE NOCASE ASC
            "#,
        )?;
        let rows = stmt.query_map([], |row| {
            let tags_json: String = row.get(5)?;
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            Ok(ExportConnection {
                name: row.get(0)?,
                protocol: row.get(1)?,
                host: row.get(2)?,
                port: row.get(3)?,
                username: row.get(4)?,
                tags,
                notes: row.get(6)?,
                has_password: row.get::<_, i64>(7)? != 0,
                created_at: row.get(8)?,
                updated_at: row.get(9)?,
            })
        })?;
        let connections = rows.collect::<std::result::Result<Vec<_>, _>>()?;
        Ok(ExportData {
            version: EXPORT_VERSION,
            connections,
        })
    }

    /// Validate and import connections from an export document.
    ///
    /// Without `replace`, existing names are skipped. With `replace`, their metadata is
    /// updated while any stored password is left untouched.
    pub fn import_connections(&self, data: &ExportData, replace: bool) -> Result<ImportSummary> {
        let prepared = prepare_connections(data)?;
        let now = now_iso();
        let mut conn = self.lock()?;
        let tx = conn.transaction()?;
        let mut summary = ImportSummary::default();
        for connection in prepared {
            let exists: i64 = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM connections WHERE name = ?1)",
                params![connection.name],
                |row| row.get(0),
            )?;
            if exists != 0 {
                if replace {
                    tx.execute(
                        r#"
                        UPDATE connections
                        SET protocol = ?1, host = ?2, port = ?3, username = ?4,
                            tags = ?5, notes = ?6, updated_at = ?7
                        WHERE name = ?8
                        "#,
                        params![
                            connection.protocol,
                            connection.host,
                            connection.port,
                            connection.username,
                            connection.tags_json,
                            connection.notes,
                            now,
                            connection.name,
                        ],
                    )?;
                    summary.updated += 1;
                } else {
                    summary.skipped += 1;
                }
            } else {
                let created_at = connection.created_at.as_deref().unwrap_or(&now);
                let updated_at = connection.updated_at.as_deref().unwrap_or(&now);
                tx.execute(
                    r#"
                    INSERT INTO connections(
                        name, protocol, host, port, username, tags,
                        password_nonce, password_ciphertext, notes, created_at, updated_at
                    )
                    VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL, NULL, ?7, ?8, ?9)
                    "#,
                    params![
                        connection.name,
                        connection.protocol,
                        connection.host,
                        connection.port,
                        connection.username,
                        connection.tags_json,
                        connection.notes,
                        created_at,
                        updated_at,
                    ],
                )?;
                summary.imported += 1;
            }
        }
        tx.commit()?;
        Ok(summary)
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
        use unicase::UniCase;

        // SQLite LIKE folds only ASCII and treats '%' and '_' as wildcards.
        // Search decoded tag values individually, never their JSON encoding.
        let needle = UniCase::new(query).to_folded_case();
        let mut entries = self.list(None, None)?;
        entries.retain(|entry| {
            [&entry.name, &entry.host]
                .into_iter()
                .chain(&entry.username)
                .chain(&entry.notes)
                .chain(&entry.tags)
                .any(|value| UniCase::new(value).to_folded_case().contains(&needle))
        });
        Ok(entries)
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

struct PreparedConnection {
    name: String,
    protocol: &'static str,
    host: String,
    port: i64,
    username: Option<String>,
    tags_json: String,
    notes: Option<String>,
    created_at: Option<String>,
    updated_at: Option<String>,
}

fn prepare_connections(data: &ExportData) -> Result<Vec<PreparedConnection>> {
    if data.version != EXPORT_VERSION {
        return Err(anyhow!(
            "unsupported export version {}; expected version {}",
            data.version,
            EXPORT_VERSION
        ));
    }
    let mut prepared = Vec::with_capacity(data.connections.len());
    for (index, connection) in data.connections.iter().enumerate() {
        let item = prepare_connection(connection).with_context(|| {
            format!(
                "invalid connection at index {index} (name {:?})",
                connection.name
            )
        })?;
        prepared.push(item);
    }
    Ok(prepared)
}

fn prepare_connection(connection: &ExportConnection) -> Result<PreparedConnection> {
    let name = connection.name.trim();
    if name.is_empty() {
        return Err(anyhow!("name must not be empty"));
    }
    let protocol = normalize_protocol(&connection.protocol)
        .ok_or_else(|| anyhow!("unsupported protocol {:?}", connection.protocol))?;
    let host = connection.host.trim();
    if host.is_empty() {
        return Err(anyhow!("host must not be empty"));
    }
    if !(1..=65535).contains(&connection.port) {
        return Err(anyhow!("port must be between 1 and 65535"));
    }
    let tags: Vec<String> = connection
        .tags
        .iter()
        .map(|tag| tag.trim().to_string())
        .filter(|tag| !tag.is_empty())
        .collect();
    let tags_json = serde_json::to_string(&tags)?;
    let created_at = connection.created_at.trim();
    let created_at = if created_at.is_empty() {
        None
    } else {
        Some(created_at.to_string())
    };
    let updated_at = connection.updated_at.trim();
    let updated_at = if updated_at.is_empty() {
        None
    } else {
        Some(updated_at.to_string())
    };
    Ok(PreparedConnection {
        name: name.to_string(),
        protocol,
        host: host.to_string(),
        port: connection.port,
        username: connection.username.clone(),
        tags_json,
        notes: connection.notes.clone(),
        created_at,
        updated_at,
    })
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
    let candidate = now.to_rfc3339_opts(SecondsFormat::Millis, true);
    let Ok(previous) = DateTime::parse_from_rfc3339(previous) else {
        return candidate;
    };
    let previous = previous.with_timezone(&Utc);
    let candidate_is_later = DateTime::parse_from_rfc3339(&candidate)
        .map(|candidate| candidate.with_timezone(&Utc) > previous)
        .unwrap_or(false);
    if candidate_is_later {
        candidate
    } else {
        (previous + Duration::milliseconds(1)).to_rfc3339_opts(SecondsFormat::Millis, true)
    }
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

    #[test]
    fn edit_preserves_fields_committed_while_waiting_for_another_writer() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("profiles.db");
        let store = Store::open(&path, None).unwrap();
        store.add(&new("server", "ssh")).unwrap();
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch(
            "BEGIN IMMEDIATE; UPDATE connections SET notes = 'concurrent edit' WHERE name = 'server'",
        ).unwrap();
        // Release the independent writer exactly when the edit first needs the lock.
        store
            .lock()
            .unwrap()
            .busy_handler(Some(move |attempt| {
                attempt == 0 && writer.execute_batch("COMMIT").is_ok()
            }))
            .unwrap();

        let edited = store
            .update_connection(
                "server",
                &ConnectionUpdate {
                    host: Some("new.example".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(edited.host, "new.example");
        assert_eq!(edited.notes.as_deref(), Some("concurrent edit"));
        let saved = store.get_by_name("server").unwrap().unwrap();
        assert_eq!(saved.notes, edited.notes);
        assert_eq!(saved.host, edited.host);
    }

    #[test]
    fn search_matches_literal_unicode_substrings_in_individual_fields() {
        let store = Store::open_in_memory(None).unwrap();
        store.add(&new("other", "ssh")).unwrap();
        store
            .add(&NewConnection {
                host: "MÜNCHEN.example".into(),
                username: Some("Юлия".into()),
                tags: vec!["СЕРВЕР".into(), "a\"b".into()],
                notes: Some("Straße 50%_".into()),
                ..new("Кластер", "ssh")
            })
            .unwrap();
        for query in ["ласТ", "mün", "ЮЛИ", "ерВ", "a\"b", "STRASSE", "%", "_"] {
            let result = store.search(query).unwrap();
            assert_eq!(result.len(), 1, "{query}");
            assert_eq!(result[0].name, "Кластер");
        }
    }

    #[test]
    fn search_does_not_match_wildcards_or_json_syntax() {
        let store = Store::open_in_memory(None).unwrap();
        store.add(&new("only", "ssh")).unwrap();
        for query in ["%", "_", "[", "\"", "]", " only"] {
            assert!(store.search(query).unwrap().is_empty(), "{query}");
        }
    }

    #[test]
    fn edit_changes_only_given_fields() {
        let store = Store::open_in_memory(Some("master-123")).unwrap();
        store
            .add(&NewConnection {
                name: "prod-ssh".into(),
                protocol: "ssh".into(),
                host: "old.example".into(),
                port: Some(2222),
                username: Some("alice".into()),
                tags: vec!["prod".into(), "web".into()],
                password: Some("secret".into()),
                notes: Some("initial notes".into()),
            })
            .unwrap();
        let original = store.get_by_name("prod-ssh").unwrap().unwrap();

        let updated = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    host: Some("new.example".into()),
                    ..Default::default()
                },
            )
            .unwrap();

        assert_eq!(updated.name, "prod-ssh");
        assert_eq!(updated.host, "new.example");
        assert_eq!(updated.protocol, original.protocol);
        assert_eq!(updated.port, original.port);
        assert_eq!(updated.username, original.username);
        assert_eq!(updated.tags, original.tags);
        assert_eq!(updated.notes, original.notes);
        assert_eq!(updated.has_password, original.has_password);
        assert_eq!(updated.created_at, original.created_at);
        assert_ne!(updated.updated_at, original.updated_at);
        assert_eq!(
            store.password_for("prod-ssh").unwrap().as_deref(),
            Some("secret")
        );

        let updated = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    protocol: Some("rdp".into()),
                    port: Some(3390),
                    username: Some("bob".into()),
                    tags: Some(vec!["lab".into(), " ".into(), "rdp".into()]),
                    notes: Some("changed".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(updated.protocol, "rdp");
        assert_eq!(updated.port, 3390);
        assert_eq!(updated.username.as_deref(), Some("bob"));
        assert_eq!(updated.tags, vec!["lab".to_string(), "rdp".to_string()]);
        assert_eq!(updated.notes.as_deref(), Some("changed"));
        assert_eq!(updated.host, "new.example");
        assert!(updated.has_password);
        assert_eq!(
            store.password_for("prod-ssh").unwrap().as_deref(),
            Some("secret")
        );
    }

    #[test]
    fn edit_validates_fields_and_missing_record() {
        let store = Store::open_in_memory(None).unwrap();
        let err = store
            .update_connection("missing", &ConnectionUpdate::default())
            .unwrap_err();
        assert!(err.to_string().contains("not found"));

        store.add(&new("prod-ssh", "ssh")).unwrap();
        store.add(&new("other", "rdp")).unwrap();

        let err = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    protocol: Some("ftp".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("protocol"));

        let err = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    host: Some("  ".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("host"));

        for port in [0, 65536] {
            let err = store
                .update_connection(
                    "prod-ssh",
                    &ConnectionUpdate {
                        port: Some(port),
                        ..Default::default()
                    },
                )
                .unwrap_err();
            assert!(err.to_string().contains("port"));
        }

        let err = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    new_name: Some("other".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("already exists"));

        assert_eq!(
            store.get_by_name("prod-ssh").unwrap().unwrap().host,
            "example.test"
        );

        let renamed = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    new_name: Some("renamed".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(renamed.name, "renamed");
        assert!(store.get_by_name("prod-ssh").unwrap().is_none());
        assert!(store.get_by_name("renamed").unwrap().is_some());
    }

    #[test]
    fn edit_password_set_and_clear_with_master() {
        let store = Store::open_in_memory(Some("master-123")).unwrap();
        store.add(&new("prod-ssh", "ssh")).unwrap();
        let original = store.get_by_name("prod-ssh").unwrap().unwrap();
        assert!(!original.has_password);

        let updated = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    password: Some("first-secret".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(updated.has_password);
        assert_eq!(
            store.password_for("prod-ssh").unwrap().as_deref(),
            Some("first-secret")
        );
        assert_eq!(updated.host, original.host);
        assert_eq!(updated.username, original.username);
        assert_eq!(updated.tags, original.tags);

        let updated = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    password: Some("second-secret".into()),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(updated.has_password);
        assert_eq!(
            store.password_for("prod-ssh").unwrap().as_deref(),
            Some("second-secret")
        );

        let err = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    password: Some("ignored".into()),
                    clear_password: true,
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("clear"));
        assert_eq!(
            store.password_for("prod-ssh").unwrap().as_deref(),
            Some("second-secret")
        );

        let updated = store
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    clear_password: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!updated.has_password);
        assert!(store.password_for("prod-ssh").unwrap().is_none());
        assert_eq!(updated.name, "prod-ssh");
        assert_eq!(updated.host, original.host);
    }

    #[test]
    fn edit_password_without_master() {
        let store = Store::open_in_memory(None).unwrap();
        store.add(&new("no-master", "ssh")).unwrap();
        let err = store
            .update_connection(
                "no-master",
                &ConnectionUpdate {
                    password: Some("secret".into()),
                    ..Default::default()
                },
            )
            .unwrap_err();
        assert!(err.to_string().contains("master password"));
        assert!(
            !store
                .get_by_name("no-master")
                .unwrap()
                .unwrap()
                .has_password
        );

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        {
            let store = Store::open(&path, Some("master-123")).unwrap();
            store
                .add(&NewConnection {
                    password: Some("secret".into()),
                    ..new("with-password", "ssh")
                })
                .unwrap();
        }
        let store = Store::open(&path, None).unwrap();
        assert!(
            store
                .get_by_name("with-password")
                .unwrap()
                .unwrap()
                .has_password
        );
        let updated = store
            .update_connection(
                "with-password",
                &ConnectionUpdate {
                    clear_password: true,
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(!updated.has_password);

        let store = Store::open(&path, Some("master-123")).unwrap();
        assert!(store.password_for("with-password").unwrap().is_none());
    }

    #[test]
    fn export_omits_passwords_and_ciphertext() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        let store = Store::open(&path, Some("master-123")).unwrap();
        store
            .add(&NewConnection {
                name: "prod-ssh".into(),
                protocol: "ssh".into(),
                host: "10.0.0.10".into(),
                port: Some(2222),
                username: Some("alice".into()),
                tags: vec!["prod".into(), "web".into()],
                password: Some("super-secret-password".into()),
                notes: Some("primary shell".into()),
            })
            .unwrap();
        store.add(&new("db-rdp", "rdp")).unwrap();

        let secret = "super-secret-password";
        let (nonce, ciphertext): (String, String) = {
            let conn = store.lock().unwrap();
            conn.query_row(
                "SELECT password_nonce, password_ciphertext FROM connections WHERE name = 'prod-ssh'",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap()
        };

        let data = store.export_connections().unwrap();
        assert_eq!(data.version, 1);
        assert_eq!(data.connections.len(), 2);
        let exported = data
            .connections
            .iter()
            .find(|connection| connection.name == "prod-ssh")
            .unwrap();
        assert_eq!(exported.protocol, "ssh");
        assert_eq!(exported.host, "10.0.0.10");
        assert_eq!(exported.port, 2222);
        assert_eq!(exported.username.as_deref(), Some("alice"));
        assert_eq!(exported.tags, vec!["prod".to_string(), "web".to_string()]);
        assert_eq!(exported.notes.as_deref(), Some("primary shell"));
        assert!(exported.has_password);
        assert!(!exported.created_at.is_empty());
        assert!(!exported.updated_at.is_empty());

        let json = serde_json::to_string_pretty(&data).unwrap();
        assert!(!json.contains(secret));
        assert!(!json.contains(&nonce));
        assert!(!json.contains(&ciphertext));
        assert!(!json.contains("password_nonce"));
        assert!(!json.contains("password_ciphertext"));

        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["version"].as_u64(), Some(1));
        let keys: Vec<&str> = value["connections"][0]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        for key in keys {
            assert!(
                matches!(
                    key,
                    "name"
                        | "protocol"
                        | "host"
                        | "port"
                        | "username"
                        | "tags"
                        | "notes"
                        | "has_password"
                        | "created_at"
                        | "updated_at"
                ),
                "unexpected export key: {key}"
            );
        }

        let reparsed = parse_import_json(&json).unwrap();
        assert_eq!(reparsed, data);
    }

    #[test]
    fn import_adds_skips_and_replaces() {
        let source = Store::open_in_memory(Some("source-master")).unwrap();
        source
            .add(&NewConnection {
                name: "prod-ssh".into(),
                protocol: "ssh".into(),
                host: "10.0.0.10".into(),
                port: Some(2222),
                username: Some("alice".into()),
                tags: vec!["prod".into()],
                password: Some("source-secret".into()),
                notes: Some("shell".into()),
            })
            .unwrap();
        source.add(&new("db-rdp", "rdp")).unwrap();
        let exported = source.export_connections().unwrap();

        let target = Store::open_in_memory(Some("target-master")).unwrap();
        let summary = target.import_connections(&exported, false).unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                imported: 2,
                skipped: 0,
                updated: 0
            }
        );
        let entries = target.list(None, None).unwrap();
        assert_eq!(entries.len(), 2);
        let prod = target.get_by_name("prod-ssh").unwrap().unwrap();
        assert_eq!(prod.host, "10.0.0.10");
        assert_eq!(prod.port, 2222);
        assert_eq!(prod.username.as_deref(), Some("alice"));
        assert_eq!(prod.tags, vec!["prod".to_string()]);
        assert_eq!(prod.notes.as_deref(), Some("shell"));
        assert!(!prod.has_password);
        assert!(target.password_for("prod-ssh").unwrap().is_none());
        let db_rdp = target.get_by_name("db-rdp").unwrap().unwrap();
        assert_eq!(db_rdp.port, 3389);

        let summary = target.import_connections(&exported, false).unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                imported: 0,
                skipped: 2,
                updated: 0
            }
        );
        assert_eq!(target.list(None, None).unwrap().len(), 2);

        target
            .update_connection(
                "prod-ssh",
                &ConnectionUpdate {
                    password: Some("keep-me".into()),
                    ..Default::default()
                },
            )
            .unwrap();

        let mut changed = exported.clone();
        let prod = changed
            .connections
            .iter_mut()
            .find(|connection| connection.name == "prod-ssh")
            .unwrap();
        prod.host = "10.0.0.20".into();
        prod.port = 2200;
        prod.username = Some("bob".into());
        prod.tags = vec!["staging".into()];
        prod.notes = Some("updated".into());
        changed.connections.push(ExportConnection {
            name: "new-vnc".into(),
            protocol: "vnc".into(),
            host: "10.0.0.30".into(),
            port: 5901,
            username: None,
            tags: vec!["lab".into()],
            notes: None,
            has_password: false,
            created_at: String::new(),
            updated_at: String::new(),
        });

        let summary = target.import_connections(&changed, false).unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                imported: 1,
                skipped: 2,
                updated: 0
            }
        );
        let prod = target.get_by_name("prod-ssh").unwrap().unwrap();
        assert_eq!(prod.host, "10.0.0.10");
        assert_eq!(prod.port, 2222);

        let mut changed_again = changed.clone();
        changed_again
            .connections
            .iter_mut()
            .find(|connection| connection.name == "prod-ssh")
            .unwrap()
            .host = "10.0.0.40".into();
        changed_again
            .connections
            .retain(|connection| connection.name != "new-vnc");
        let summary = target.import_connections(&changed_again, true).unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                imported: 0,
                skipped: 0,
                updated: 2
            }
        );
        let prod = target.get_by_name("prod-ssh").unwrap().unwrap();
        assert_eq!(prod.host, "10.0.0.40");
        assert_eq!(prod.port, 2200);
        assert_eq!(prod.username.as_deref(), Some("bob"));
        assert_eq!(prod.tags, vec!["staging".to_string()]);
        assert_eq!(prod.notes.as_deref(), Some("updated"));
        assert!(prod.has_password);
        assert_eq!(
            target.password_for("prod-ssh").unwrap().as_deref(),
            Some("keep-me")
        );
        assert_eq!(target.list(None, None).unwrap().len(), 3);
        assert!(target.get_by_name("new-vnc").unwrap().is_some());
    }

    #[test]
    fn import_validation_errors_are_clear() {
        let err = parse_import_json("{not json").unwrap_err();
        let message = format!("{err:#}");
        assert!(message.contains("invalid import JSON"), "{message}");

        let err = parse_import_json(r#"{"version":2,"connections":[]}"#).unwrap_err();
        assert!(err.to_string().contains("version 2"), "{err}");

        let err = parse_import_json(r#"{"version":1}"#).unwrap_err();
        assert!(format!("{err:#}").contains("connections"), "{err:#}");

        for (json, expected) in [
            (
                r#"{"version":1,"connections":[{"protocol":"ssh","host":"h","port":22}]}"#,
                "name",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","host":"h","port":22}]}"#,
                "protocol",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","protocol":"ssh","port":22}]}"#,
                "host",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","protocol":"ssh","host":"h"}]}"#,
                "port",
            ),
            (
                r#"{"version":1,"connections":[{"name":" ","protocol":"ssh","host":"h","port":22}]}"#,
                "name",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","protocol":"ftp","host":"h","port":22}]}"#,
                "protocol",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","protocol":"ssh","host":" ","port":22}]}"#,
                "host",
            ),
            (
                r#"{"version":1,"connections":[{"name":"a","protocol":"ssh","host":"h","port":0}]}"#,
                "port",
            ),
        ] {
            let err = parse_import_json(json).unwrap_err();
            let message = format!("{err:#}");
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message:?}"
            );
        }

        let store = Store::open_in_memory(None).unwrap();
        let bad = ExportData {
            version: 1,
            connections: vec![
                ExportConnection {
                    name: "valid".into(),
                    protocol: "ssh".into(),
                    host: "h".into(),
                    port: 22,
                    username: None,
                    tags: vec![],
                    notes: None,
                    has_password: false,
                    created_at: String::new(),
                    updated_at: String::new(),
                },
                ExportConnection {
                    name: "invalid".into(),
                    protocol: "ftp".into(),
                    host: "h".into(),
                    port: 22,
                    username: None,
                    tags: vec![],
                    notes: None,
                    has_password: false,
                    created_at: String::new(),
                    updated_at: String::new(),
                },
            ],
        };
        assert!(store.import_connections(&bad, false).is_err());
        assert!(store.list(None, None).unwrap().is_empty());

        let mut wrong_version = bad.clone();
        wrong_version.version = 2;
        wrong_version.connections.truncate(1);
        let err = store.import_connections(&wrong_version, false).unwrap_err();
        assert!(err.to_string().contains("version"), "{err}");
    }

    #[test]
    fn import_accepts_minimal_connection_fields() {
        let data = parse_import_json(
            r#"{"version":1,"connections":[{"name":"minimal","protocol":"SSH","host":"host.test","port":22}]}"#,
        )
        .unwrap();
        let store = Store::open_in_memory(None).unwrap();
        let summary = store.import_connections(&data, false).unwrap();
        assert_eq!(
            summary,
            ImportSummary {
                imported: 1,
                skipped: 0,
                updated: 0
            }
        );
        let entry = store.get_by_name("minimal").unwrap().unwrap();
        assert_eq!(entry.protocol, "ssh");
        assert!(entry.username.is_none());
        assert!(entry.tags.is_empty());
        assert!(entry.notes.is_none());
        assert!(!entry.has_password);
        assert!(!entry.created_at.is_empty());
        assert!(!entry.updated_at.is_empty());
    }
}
