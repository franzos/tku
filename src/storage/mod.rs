pub mod bitcode_store;
mod format;
#[cfg(feature = "sqlite")]
pub mod import;
mod legacy;
pub mod relocate;
mod rollup;
#[cfg(feature = "sqlite")]
pub mod sqlite_store;
pub mod upgrade;

use std::cmp::Ordering;
use std::path::Path;

use crate::types::UsageRecord;

/// Storage backend for cached usage records.
///
/// All file-level operations are scoped by provider name so
/// multiple providers can share a backend without interference.
pub trait Storage {
    /// Check if a file is cached and fresh (matching mtime + size).
    fn is_cached(&mut self, provider: &str, file_path: &Path, mtime: i64, size: u64) -> bool;

    /// Store parsed records for a file, replacing what it held.
    /// An empty parse of a file that has records moves only its mtime and size.
    fn insert(
        &mut self,
        provider: &str,
        file_path: &Path,
        mtime: i64,
        size: u64,
        records: Vec<UsageRecord>,
    );

    /// Remove the given provider's entries whose source file is confirmed gone.
    ///
    /// Destructive: source transcripts are routinely deleted by the tools that
    /// wrote them, so these records usually have no other copy. Opt-in only,
    /// via `--prune`.
    fn prune(&mut self, provider: &str);

    /// Persist any pending changes to disk. No-op if nothing changed.
    /// Takes `&mut self` so a backend can compact before writing.
    /// A backend may defer changes that are safe to redo from source, such as
    /// inserts of live files; those stay pending and are not a failure.
    /// Returns false when a pending change could not be persisted.
    fn flush(&mut self) -> bool;

    /// Make every later `flush` write all pending changes, deferred ones included.
    fn force_write(&mut self) {}

    /// Move all cached records out of the store. Call after flush().
    fn drain_all(&mut self) -> Vec<UsageRecord>;

    /// Retag the `claude` records of account `old` as `new`, including the
    /// account segment of compacted aggregate message ids. When both dirs are
    /// given, cached file paths under `old_dir` move under `new_dir`; a path
    /// whose target is already cached keeps its old key.
    fn rekey_account(
        &mut self,
        old: &str,
        new: &str,
        old_dir: Option<&Path>,
        new_dir: Option<&Path>,
    );
}

/// `path` moved from under `old_dir` to under `new_dir`, or `None` when it is
/// not under `old_dir`.
fn remap_path(path: &str, old_dir: &Path, new_dir: &Path) -> Option<String> {
    let rest = Path::new(path).strip_prefix(old_dir).ok()?;
    Some(new_dir.join(rest).to_string_lossy().into_owned())
}

/// Order of file keys when copies of a message are merged: `account exec`
/// transcripts first, whose path names the account, then by key.
fn read_order() -> impl Fn(&str, &str) -> Ordering {
    // A string prefix: `Path::starts_with` per comparison dominates a poll.
    let exec_root = crate::paths::transcripts_dir("claude")
        .map(|root| root.join("").to_string_lossy().into_owned());
    let is_exec = move |key: &str| exec_root.as_ref().is_some_and(|r| key.starts_with(r));
    move |a, b| is_exec(b).cmp(&is_exec(a)).then_with(|| a.cmp(b))
}

/// Whether the source file stored under `key` is confirmed absent.
fn source_is_gone(key: &str) -> bool {
    let path = Path::new(key);
    // Keys are lossy: with a replacement character, `key` may not be the name of its source.
    path.is_absolute()
        && !key.contains(char::REPLACEMENT_CHARACTER)
        && matches!(path.try_exists(), Ok(false))
}

/// Run `f` under a [`crate::paths::TestHome`] on a fresh scratch dir, so a
/// store under test never loads or writes the real cache or walks real transcripts.
#[cfg(test)]
pub(crate) fn with_scratch_home<R>(tag: &str, f: impl FnOnce() -> R) -> R {
    let dir = std::env::temp_dir().join(format!(
        "tku-storage-test-{tag}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    let home = crate::paths::TestHome::set(&dir);

    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));

    drop(home);
    let _ = std::fs::remove_dir_all(&dir);
    result.unwrap_or_else(|e| std::panic::resume_unwind(e))
}

pub fn default_storage() -> Box<dyn Storage> {
    #[cfg(feature = "sqlite")]
    {
        match sqlite_store::SqliteStorage::open() {
            Ok(s) => Box::new(s),
            Err(e) => {
                eprintln!("warning: sqlite cache unavailable ({e}); falling back to bitcode cache");
                Box::new(bitcode_store::BitcodeStorage::new())
            }
        }
    }
    #[cfg(not(feature = "sqlite"))]
    {
        Box::new(bitcode_store::BitcodeStorage::new())
    }
}

#[cfg(test)]
pub(crate) fn test_record(timestamp: &str) -> UsageRecord {
    UsageRecord {
        provider: crate::types::Provider::Claude,
        session_id: "s".into(),
        timestamp: timestamp.parse().unwrap(),
        project: "p".into(),
        model: "opus".into(),
        message_id: "m".into(),
        request_id: "r".into(),
        input_tokens: 1,
        output_tokens: 2,
        cache_creation_input_tokens: 0,
        cache_creation_1h_input_tokens: 0,
        cache_read_input_tokens: 0,
        fast_mode: false,
        account_uuid: None,
        aggregate: false,
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;

    use super::*;
    use crate::paths;

    fn write_config(data: &[u8]) {
        let path = paths::config_file().unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }

    /// Store one record of 2020 and return whether the flush rolled it up.
    fn flush_rolls_up_an_old_record() -> bool {
        let mut store = default_storage();
        let records = vec![test_record("2020-01-01T01:00:00Z")];
        store.insert("claude", Path::new("/s.jsonl"), 1, 1, records);
        assert!(store.flush());
        let records = default_storage().drain_all();
        assert_eq!(records.len(), 1);
        records[0].aggregate
    }

    #[test]
    fn a_broken_config_does_not_roll_up_compact_or_quarantine() {
        with_scratch_home("config-broken", || {
            let limits = "cache_max_bytes = 1\nrollup_after_days = 1\n";
            let syntax = format!("{limits}broken");
            let value = format!("{limits}pricing_source = \"nope\"");
            let encoding = [limits.as_bytes(), b"# \xff"].concat();
            for config in [syntax.as_bytes(), value.as_bytes(), &encoding] {
                write_config(config);
                // The size quarantine and the compaction both compare against this ceiling.
                assert_eq!(bitcode_store::configured_max_bytes(), u64::MAX);
                assert!(!flush_rolls_up_an_old_record());
            }

            let config = paths::config_file().unwrap();
            fs::remove_file(&config).unwrap();
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink("/nonexistent/config.toml", &config).unwrap();
                assert!(!flush_rolls_up_an_old_record());
                fs::remove_file(&config).unwrap();
            }
            assert!(flush_rolls_up_an_old_record());
        });
    }

    #[test]
    fn a_huge_rollup_age_does_not_panic() {
        with_scratch_home("config-huge-rollup", || {
            write_config(format!("rollup_after_days = {}", u32::MAX).as_bytes());
            assert!(!flush_rolls_up_an_old_record());
        });
    }

    fn copy(id: &str, account: Option<&str>, timestamp: &str, output: u64) -> UsageRecord {
        UsageRecord {
            message_id: id.into(),
            request_id: id.into(),
            output_tokens: output,
            account_uuid: account.map(str::to_string),
            ..test_record(timestamp)
        }
    }

    fn exec_file(account: &str) -> std::path::PathBuf {
        paths::spawn_transcripts_dir("claude", account)
            .unwrap()
            .join("p/s.jsonl")
    }

    #[test]
    fn a_message_under_two_accounts_counts_once_with_the_exec_tag() {
        with_scratch_home("exec-tag", || {
            let exec = exec_file("org-x");
            let plain = Path::new("/a.jsonl");
            assert!(plain < exec.as_path());
            let mut store = default_storage();
            for (path, account, second, output) in [
                (Path::new("/z.jsonl"), "org-z", 2, 30),
                (plain, "org-a", 1, 10),
                (exec.as_path(), "org-x", 3, 20),
            ] {
                let ts = format!("2026-10-01T10:00:0{second}Z");
                let records = vec![copy("m1", Some(account), &ts, output)];
                store.insert("claude", path, 1, 1, records);
            }

            let drained = store.drain_all();
            let outputs: Vec<u64> = drained.iter().map(|r| r.output_tokens).collect();
            assert_eq!(outputs, [20, 10, 30]);
            assert_eq!(
                crate::dedup::dedup(drained),
                [copy("m1", Some("org-x"), "2026-10-01T10:00:01Z", 30)]
            );
        });
    }

    /// (account, day) -> output and input tokens, as a report counts them.
    fn owned(mut store: Box<dyn Storage>) -> BTreeMap<(String, String), (u64, u64)> {
        let mut out = BTreeMap::new();
        for r in crate::dedup::dedup(store.drain_all()) {
            let account = r.account_uuid.unwrap_or_default();
            let day = r.timestamp.date_naive().to_string();
            let sum: &mut (u64, u64) = out.entry((account, day)).or_default();
            sum.0 += r.output_tokens;
            sum.1 += r.input_tokens;
        }
        out
    }

    #[test]
    fn rollup_keeps_the_owner_the_reader_showed() {
        with_scratch_home("rollup-owner", || {
            let old = "2020-01-01T01:00:00Z";
            let later = "2020-01-01T02:00:00Z";
            let live = chrono::Utc::now().to_rfc3339();
            let keyless = || copy("", Some("org-a"), old, 1_000_000);
            let (exec_live, exec_old) = (exec_file("org-live"), exec_file("org-old"));
            let files: [(&Path, Vec<UsageRecord>); 5] = [
                (
                    Path::new("/a.jsonl"),
                    vec![
                        copy("exec-live", Some("org-a"), old, 1),
                        copy("exec-old", Some("org-a"), later, 10),
                        copy("plain", Some("org-a"), old, 100),
                        copy("untagged", None, old, 1_000),
                        keyless(),
                    ],
                ),
                (
                    Path::new("/b.jsonl"),
                    vec![copy("plain", Some("org-b"), old, 200), keyless()],
                ),
                (
                    Path::new("/live.jsonl"),
                    vec![
                        copy("untagged", Some("org-c"), old, 1_000),
                        copy("exec-old", Some("org-c"), old, 20),
                        copy("c", Some("org-c"), &live, 0),
                    ],
                ),
                (
                    &exec_live,
                    vec![
                        copy("exec-live", Some("org-live"), later, 2),
                        copy("x", Some("org-live"), &live, 0),
                    ],
                ),
                (&exec_old, vec![copy("exec-old", Some("org-old"), later, 5)]),
            ];
            let filled = || {
                let mut store = default_storage();
                for (path, records) in &files {
                    store.insert("claude", path, 1, 1, records.clone());
                }
                store
            };

            let shown = owned(filled());
            let day = |account: &str| shown[&(account.to_string(), "2020-01-01".to_string())];
            assert_eq!(day("org-live"), (2, 1));
            assert_eq!(day("org-old"), (20, 1));
            assert_eq!(day("org-a"), (2_000_200, 3));
            assert_eq!(day("org-c"), (1_000, 1));

            let mut store = filled();
            assert!(store.flush());
            assert!(default_storage().drain_all().iter().any(|r| r.aggregate));
            assert_eq!(owned(default_storage()), shown);

            // A sealed message keeps its owner when an exec copy turns up later.
            let mut store = default_storage();
            let late = vec![copy("plain", Some("org-late"), old, 900)];
            store.insert("claude", &exec_file("org-late"), 1, 1, late);
            assert!(store.flush());
            assert_eq!(owned(default_storage()), shown);
        });
    }

    #[cfg(unix)]
    #[test]
    fn new_store_files_are_private() {
        use std::os::unix::fs::PermissionsExt;

        with_scratch_home("store-modes", || {
            let mut store = default_storage();
            let records = vec![test_record("2026-10-01T10:00:00Z")];
            store.insert("claude", Path::new("/s.jsonl"), 1, 1, records);
            assert!(store.flush());

            let data = paths::data_dir().unwrap();
            let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&data), 0o700);
            let mut names = Vec::new();
            for entry in fs::read_dir(&data).unwrap().flatten() {
                assert_eq!(mode(&entry.path()), 0o600, "{:?}", entry.file_name());
                names.push(entry.file_name().into_string().unwrap());
            }
            names.sort();
            if cfg!(feature = "sqlite") {
                assert_eq!(names, ["records.db", "records.db-shm", "records.db-wal"]);
            } else {
                assert_eq!(names, [".store.lock", "claude.bin"]);
            }
        });
    }
}
