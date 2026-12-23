use std::collections::HashMap;
use std::path::{Path, PathBuf};

use chrono::{DateTime, TimeZone, Utc};

use super::{
    compute_provider_roots, discover_and_parse_with, discover_files_with, discovered_file,
    read_json, DiscoveredFile, HomeFallback, Provider as ProviderDriver, XdgBase,
};
use crate::storage::Storage;
use crate::types::{Provider, UsageRecord};

/// The database OpenCode 1.2+ keeps beside its `storage` directory.
pub(crate) const DB_FILE: &str = "opencode.db";

pub struct OpenCodeProvider;

impl ProviderDriver for OpenCodeProvider {
    fn id(&self) -> Provider {
        Provider::OpenCode
    }

    fn root_dirs(&self) -> Vec<PathBuf> {
        compute_roots()
    }

    fn discover_and_parse(
        &self,
        storage: &mut dyn Storage,
        progress: Option<&dyn Fn(usize, usize)>,
        prune: bool,
    ) {
        let roots = compute_roots();

        // Single walk per storage root. We want the session/*.json to seed the
        // sessionID → project map, and the message/*.json as parse targets;
        // classify by parent dir name rather than walking both subtrees twice.
        let (session_files, message_files) = discover_session_and_message(&roots);
        let session_projects = build_session_projects(&session_files);

        let databases = roots
            .iter()
            .filter(|_| cfg!(feature = "sqlite"))
            .filter_map(|root| discovered_file(&root.parent()?.join(DB_FILE)));
        let files = message_files.into_iter().chain(databases).collect();

        discover_and_parse_with(self.name(), files, storage, progress, prune, |path| {
            #[cfg(feature = "sqlite")]
            if path.ends_with(DB_FILE) {
                return parse_sqlite_db(path, &session_projects);
            }
            parse_message_file(path, &session_projects)
        });
    }
}

/// Walk each storage root once and split `*.json` files into `session/` and
/// `message/` buckets by parent directory name.
fn discover_session_and_message(roots: &[PathBuf]) -> (Vec<DiscoveredFile>, Vec<DiscoveredFile>) {
    // We walk via discover_files_with so the size/mtime metadata pickup and the
    // follow_links(false) policy stay in one place.
    let mut session = Vec::new();
    let mut message = Vec::new();
    let all = discover_files_with(roots, |p| p.extension().is_some_and(|e| e == "json"));
    for df in all {
        match classify_storage_file(&df.path) {
            Some(StorageKind::Session) => session.push(df),
            Some(StorageKind::Message) => message.push(df),
            None => {}
        }
    }
    (session, message)
}

enum StorageKind {
    Session,
    Message,
}

/// Classify `.../<root>/session/...json` vs `.../<root>/message/...json`.
/// The opencode layout nests one level deep under each bucket (session IDs
/// live in subdirs), so we walk up ancestors until we hit `session` or
/// `message`.
fn classify_storage_file(path: &Path) -> Option<StorageKind> {
    for ancestor in path.ancestors() {
        match ancestor.file_name().and_then(|n| n.to_str()) {
            Some("session") => return Some(StorageKind::Session),
            Some("message") => return Some(StorageKind::Message),
            _ => {}
        }
    }
    None
}

fn build_session_projects(session_files: &[DiscoveredFile]) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for f in session_files {
        if let Some((session_id, project)) = parse_session_file(&f.path) {
            map.insert(session_id, project);
        }
    }
    map
}

fn compute_roots() -> Vec<PathBuf> {
    compute_provider_roots(
        Some("OPENCODE_DATA_DIR"),
        &["storage"],
        &[HomeFallback {
            base: XdgBase::Data,
            subpaths: &["opencode", "storage"],
        }],
    )
}

fn parse_session_file(path: &Path) -> Option<(String, String)> {
    let parsed: serde_json::Value = read_json(path)??;

    let session_id = parsed.get("id")?.as_str()?.to_string();

    // Use directory basename as project name, fall back to projectID
    let project = parsed
        .get("directory")
        .and_then(|v| v.as_str())
        .and_then(|d| d.rsplit('/').next())
        .filter(|s| !s.is_empty())
        .or_else(|| parsed.get("projectID").and_then(|v| v.as_str()))
        .unwrap_or("opencode")
        .to_string();

    Some((session_id, project))
}

fn parse_message_file(
    path: &Path,
    session_projects: &HashMap<String, String>,
) -> Option<Vec<UsageRecord>> {
    let parsed: serde_json::Value = read_json(path)??;
    let field = |name: &str| parsed.get(name).and_then(|v| v.as_str());

    let record = field("id")
        .filter(|_| field("providerID").is_some())
        .and_then(|id| {
            let session_id = field("sessionID").unwrap_or("unknown");
            extract_record(&parsed, id, session_id, session_projects)
        });
    Some(record.into_iter().collect())
}

/// Parse an `opencode.db`, skipping rows that do not convert. `None` when it cannot be read.
#[cfg(feature = "sqlite")]
fn parse_sqlite_db(
    db_path: &Path,
    session_projects: &HashMap<String, String>,
) -> Option<Vec<UsageRecord>> {
    let conn =
        rusqlite::Connection::open_with_flags(db_path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)
            .ok()?;

    let mut stmt = conn
        .prepare(
            "SELECT id, session_id, data FROM message \
             WHERE CASE WHEN json_valid(data) \
             THEN json_extract(data, '$.role') = 'assistant' \
             AND json_extract(data, '$.tokens') IS NOT NULL END",
        )
        .ok()?;

    let rows = stmt
        .query_map([], |row| {
            let id: String = row.get(0)?;
            let session_id: String = row.get(1)?;
            let data: String = row.get(2)?;
            Ok((id, session_id, data))
        })
        .ok()?;

    let mut records = Vec::new();

    for row in rows {
        let (id, session_id, data) = match row {
            Ok(r) => r,
            Err(rusqlite::Error::SqliteFailure(..)) => return None,
            Err(_) => continue,
        };

        let parsed: serde_json::Value = match serde_json::from_str(&data) {
            Ok(v) => v,
            Err(_) => continue,
        };

        records.extend(extract_record(&parsed, &id, &session_id, session_projects));
    }

    Some(records)
}

fn extract_record(
    parsed: &serde_json::Value,
    message_id: &str,
    session_id: &str,
    session_projects: &HashMap<String, String>,
) -> Option<UsageRecord> {
    let model = parsed.get("modelID").and_then(|v| v.as_str())?.to_string();

    // Timestamp from time.created (milliseconds)
    let time = parsed.get("time")?;
    let created_ms = time.get("created").and_then(|v| v.as_i64())?;
    let timestamp: DateTime<Utc> = Utc.timestamp_millis_opt(created_ms).single()?;

    // Tokens
    let tokens = parsed.get("tokens")?;
    let input = tokens.get("input").and_then(|v| v.as_u64()).unwrap_or(0);
    let output = tokens.get("output").and_then(|v| v.as_u64()).unwrap_or(0);
    let reasoning = tokens
        .get("reasoning")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let output = output.saturating_add(reasoning);

    let cache_read = tokens
        .get("cache")
        .and_then(|c| c.get("read"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let cache_write = tokens
        .get("cache")
        .and_then(|c| c.get("write"))
        .and_then(|v| v.as_u64())
        .unwrap_or(0);

    // Skip zero-token messages
    if input == 0 && output == 0 {
        return None;
    }

    let project = session_projects
        .get(session_id)
        .cloned()
        .unwrap_or_else(|| "opencode".to_string());

    Some(UsageRecord {
        provider: Provider::OpenCode,
        session_id: session_id.to_string(),
        timestamp,
        project,
        model,
        message_id: message_id.to_string(),
        request_id: String::new(),
        input_tokens: input,
        output_tokens: output,
        cache_creation_input_tokens: cache_write,
        cache_creation_1h_input_tokens: 0,
        cache_read_input_tokens: cache_read,
        fast_mode: false,
        account_uuid: None,
        aggregate: false,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{default_storage, with_scratch_home};

    const DATA: &str = r#"{"id":"m1","sessionID":"s","role":"assistant","providerID":"p","modelID":"m","time":{"created":1790848800000},"tokens":{"input":1,"output":2}}"#;

    /// OpenCode's storage root, with an empty database beside it.
    #[cfg(feature = "sqlite")]
    fn data_dir() -> (PathBuf, rusqlite::Connection) {
        let root = compute_roots().remove(0);
        std::fs::create_dir_all(root.join("message/s")).unwrap();
        let conn = rusqlite::Connection::open(root.with_file_name(DB_FILE)).unwrap();
        conn.execute_batch("CREATE TABLE message (id TEXT, session_id TEXT, data TEXT)")
            .unwrap();
        (root, conn)
    }

    #[cfg(feature = "sqlite")]
    fn add(conn: &rusqlite::Connection, id: Option<&str>, data: &str) {
        conn.execute(
            "INSERT INTO message VALUES (?1, 's', ?2)",
            rusqlite::params![id, data],
        )
        .unwrap();
    }

    fn scanned() -> Vec<UsageRecord> {
        let mut store = default_storage();
        OpenCodeProvider.discover_and_parse(store.as_mut(), None, false);
        crate::dedup::dedup(store.drain_all())
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn one_bad_opencode_row_does_not_hide_the_rest() {
        with_scratch_home("opencode-bad-row", || {
            let (_root, conn) = data_dir();
            add(&conn, Some("half"), &DATA[..DATA.len() - 1]);
            add(&conn, None, DATA);
            add(&conn, Some("m1"), DATA);

            let records = scanned();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].message_id, "m1");
        });
    }

    #[cfg(feature = "sqlite")]
    #[test]
    fn json_and_database_copies_count_once() {
        with_scratch_home("opencode-two-copies", || {
            let (root, conn) = data_dir();
            add(&conn, Some("m1"), DATA);
            std::fs::write(root.join("message/s/m1.json"), DATA).unwrap();

            let records = scanned();
            assert_eq!(records.len(), 1);
            assert_eq!(records[0].output_tokens, 2);
        });
    }

    #[test]
    fn opencode_reasoning_is_output() {
        with_scratch_home("opencode-reasoning", || {
            let data = DATA.replace(r#""output":2"#, r#""output":2,"reasoning":5"#);

            #[cfg(feature = "sqlite")]
            {
                let (_root, conn) = data_dir();
                add(&conn, Some("m2"), &data);
            }
            let dir = compute_roots().remove(0).join("message/s");
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join("m1.json"), data).unwrap();

            let records = scanned();
            assert_eq!(records.len(), if cfg!(feature = "sqlite") { 2 } else { 1 });
            assert!(records.iter().all(|r| r.output_tokens == 7));
        });
    }
}
