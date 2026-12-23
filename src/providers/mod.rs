pub mod amp;
pub mod claude;
pub mod codex;
pub mod droid;
pub mod gemini;
pub mod kimi;
pub mod openclaw;
pub mod opencode;
pub mod pi;

use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime};

use rayon::prelude::*;
use walkdir::WalkDir;

use crate::accounts::redact;
use crate::output::printable;
use crate::paths::xdg_dir;
use crate::storage::Storage;
use crate::types::UsageRecord;

/// Hard ceiling on whole-file size for every source but OpenCode's database.
/// Legitimate session transcripts don't approach this; anything larger is
/// either a junk file or a resource-exhaustion attempt.
pub(crate) const MAX_FILE_BYTES: u64 = 500 * 1024 * 1024;

/// Per-line cap. JSONL lines that exceed this are skipped (not parsed),
/// which protects against a single pathological record from OOMing the
/// process. 16 MB is well above anything Claude/Codex generate in practice.
const MAX_LINE_BYTES: usize = 16 * 1024 * 1024;

/// Progress callback throttle. On a warm cache we churn through tens of
/// thousands of files in well under a second; emitting a redraw per file
/// just floods the TTY with flushes. 50 ms / 32 files feels responsive
/// without the stutter.
const PROGRESS_THROTTLE_MS: u128 = 50;
const PROGRESS_THROTTLE_FILES: usize = 32;

pub trait Provider {
    /// Typed identity used on `UsageRecord.provider`.
    /// Prefer this over [`Self::name`] for matching/filtering; the string
    /// form is kept only for storage key plumbing that still threads `&str`.
    fn id(&self) -> crate::types::Provider;

    /// String form of the provider ID. Default impl defers to `id()` so new
    /// providers only need to implement `id()` + `root_dirs()` + `discover_and_parse()`.
    fn name(&self) -> &str {
        self.id().as_str()
    }

    fn root_dirs(&self) -> Vec<PathBuf>;

    /// Files this provider owns that may contain secrets.
    ///
    /// Defaults to the usage roots, which is right for every provider whose
    /// transcripts are the only thing it writes. Claude overrides it: its usage
    /// root is `~/.claude/projects`, but prompt history, file-history and the
    /// paste cache live as *siblings* of that directory, not children.
    fn scrub_targets(&self) -> Vec<crate::scrub::ScrubTarget> {
        self.root_dirs()
            .into_iter()
            .map(|r| crate::scrub::ScrubTarget::any(r, "transcripts"))
            .collect()
    }

    fn discover_and_parse(
        &self,
        storage: &mut dyn Storage,
        progress: Option<&dyn Fn(usize, usize)>,
        prune: bool,
    );
}

/// Scan every provider's sources into `storage`, with a `Scanning sessions` count on `progress`.
pub fn scan_all(storage: &mut dyn Storage, progress: &crate::progress::Progress, prune: bool) {
    let progress_cb =
        |current: usize, total: usize| progress.count("Scanning sessions", current, total);
    let cb = progress
        .is_active()
        .then_some(&progress_cb as &dyn Fn(usize, usize));
    for provider in all_providers() {
        provider.discover_and_parse(storage, cb, prune);
    }
    progress.clear();
}

/// Collect all provider root directories for file watching.
pub fn all_watch_paths() -> Vec<PathBuf> {
    all_providers()
        .iter()
        .flat_map(|p| p.root_dirs())
        .filter(|p| p.exists())
        .collect()
}

pub fn all_providers() -> Vec<Box<dyn Provider>> {
    vec![
        Box::new(claude::ClaudeProvider),
        Box::new(codex::CodexProvider),
        Box::new(pi::PiProvider),
        Box::new(amp::AmpProvider),
        Box::new(opencode::OpenCodeProvider),
        Box::new(gemini::GeminiProvider),
        Box::new(droid::DroidProvider),
        Box::new(openclaw::OpenClawProvider),
        Box::new(kimi::KimiProvider),
    ]
}

pub(crate) struct DiscoveredFile {
    pub path: PathBuf,
    pub mtime: i64,
    pub size: u64,
}

pub(crate) fn discovered_file(path: &Path) -> Option<DiscoveredFile> {
    let meta = std::fs::metadata(path).ok().filter(|m| m.is_file())?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(SystemTime::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some(DiscoveredFile {
        path: path.to_path_buf(),
        mtime,
        size: meta.len(),
    })
}

/// Walk `roots` once each and return every file whose extension (case-exact)
/// matches. Thin wrapper over [`discover_files_with`] for the common case.
pub(crate) fn discover_files(roots: &[PathBuf], extension: &str) -> Vec<DiscoveredFile> {
    discover_files_with(roots, |p| p.extension().is_some_and(|ext| ext == extension))
}

/// Walk `roots` once each and collect every file matching `accept`.
///
/// Callers that need finer control than a plain extension check should use
/// this — e.g. droid's `*.settings.json` (a compound suffix), or opencode's
/// single-walk classification where the same walk feeds `session/` and
/// `message/` subtrees from a shared parent root.
pub(crate) fn discover_files_with<F>(roots: &[PathBuf], accept: F) -> Vec<DiscoveredFile>
where
    F: Fn(&Path) -> bool,
{
    let mut files = Vec::new();

    for root in roots {
        if !root.exists() {
            continue;
        }
        for entry in WalkDir::new(root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if accept(entry.path()) {
                if let Some(df) = discovered_file(entry.path()) {
                    files.push(df);
                }
            }
        }
    }

    files
}

/// Parse every file `storage` does not have fresh and insert the result.
///
/// `parse` returns `None` for a source it could not read, which is not inserted and so retried on the next run.
pub(crate) fn discover_and_parse_with<F>(
    name: &str,
    files: Vec<DiscoveredFile>,
    storage: &mut dyn Storage,
    progress: Option<&dyn Fn(usize, usize)>,
    prune: bool,
    parse: F,
) where
    F: Fn(&Path) -> Option<Vec<UsageRecord>> + Sync,
{
    let total = files.len();

    // Throttled progress emitter — forwards to the caller's callback at most
    // every PROGRESS_THROTTLE_MS ms or PROGRESS_THROTTLE_FILES files, plus a
    // guaranteed final `total/total` so the UI never shows a stale number.
    let mut last_tick = Instant::now();
    let mut last_emitted: usize = 0;
    let mut emit = |current: usize, total: usize| {
        if let Some(cb) = &progress {
            let time_due = last_tick.elapsed().as_millis() >= PROGRESS_THROTTLE_MS;
            let count_due = current.saturating_sub(last_emitted) >= PROGRESS_THROTTLE_FILES;
            let is_final = current >= total;
            if time_due || count_due || is_final {
                cb(current, total);
                last_tick = Instant::now();
                last_emitted = current;
            }
        }
    };

    // Phase 1: filter out cached files (sequential — needs &mut storage)
    let mut cached_count = 0;
    let mut uncached: Vec<&DiscoveredFile> = Vec::new();
    for file in &files {
        if storage.is_cached(name, &file.path, file.mtime, file.size) {
            cached_count += 1;
            emit(cached_count, total);
        } else {
            uncached.push(file);
        }
    }

    // Phase 2: parse uncached files in parallel
    let results: Vec<_> = uncached
        .par_iter()
        .map(|file| {
            if file.size > MAX_FILE_BYTES && !file.path.ends_with(opencode::DB_FILE) {
                eprintln!("skipping oversize file: {}", printable(&redact(&file.path)));
                return (*file, Some(Vec::new()));
            }
            (*file, parse(&file.path))
        })
        .collect();

    // Phase 3: insert results (sequential — needs &mut storage)
    for (i, (file, records)) in results.into_iter().enumerate() {
        emit(cached_count + i + 1, total);
        if let Some(records) = records {
            storage.insert(name, &file.path, file.mtime, file.size, records);
        }
    }

    if prune {
        storage.prune(name);
    }
}

/// XDG base directory kind, determining which env var and fallback to use.
pub(crate) enum XdgBase {
    /// Uses XDG_CONFIG_HOME, falls back to ~/.config
    Config,
    /// Uses XDG_DATA_HOME, falls back to ~/.local/share
    Data,
    /// Direct ~/.<name> path (legacy tool defaults)
    Home,
}

/// A home-relative fallback path: XDG base kind + subpath segments to join.
pub(crate) struct HomeFallback {
    pub base: XdgBase,
    pub subpaths: &'static [&'static str],
}

/// The directory in a provider's own variable. An empty value counts as unset.
pub(crate) fn provider_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

/// Compute provider root directories using a common pattern:
///
/// 1. If `env_var` is set and not empty, use its value joined with each of `env_subpaths`
/// 2. Otherwise, for each `HomeFallback`, resolve the XDG base directory
///    and join its subpath segments
///
/// Returns an empty Vec if neither the env var nor HOME is available.
pub(crate) fn compute_provider_roots(
    env_var: Option<&str>,
    env_subpaths: &[&str],
    home_fallbacks: &[HomeFallback],
) -> Vec<PathBuf> {
    // If the provider-specific env var is set, use it directly
    if let Some(base) = env_var.and_then(provider_dir) {
        if env_subpaths.is_empty() {
            return vec![base];
        }
        return env_subpaths.iter().map(|sub| base.join(sub)).collect();
    }

    let home = match std::env::var_os("HOME").map(PathBuf::from) {
        Some(h) => h,
        None => return Vec::new(),
    };

    home_fallbacks
        .iter()
        .map(|fb| {
            let base = match fb.base {
                XdgBase::Config => {
                    xdg_dir("XDG_CONFIG_HOME").unwrap_or_else(|| home.join(".config"))
                }
                XdgBase::Data => {
                    xdg_dir("XDG_DATA_HOME").unwrap_or_else(|| home.join(".local").join("share"))
                }
                XdgBase::Home => home.clone(),
            };
            let mut path = base;
            for seg in fb.subpaths {
                path = path.join(seg);
            }
            path
        })
        .collect()
}

/// The value in a JSON file: `None` when it is unreadable or not valid JSON,
/// `Some(None)` when it is valid JSON of another shape than `T`.
pub(crate) fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Option<Option<T>> {
    match serde_json::from_slice(&std::fs::read(path).ok()?) {
        Ok(value) => Some(Some(value)),
        Err(e) if e.is_data() => Some(None),
        Err(_) => None,
    }
}

/// Call `extract` with every line of a file, in order, and collect what it returns.
///
/// Lines over `MAX_LINE_BYTES` and lines that are not UTF-8 are skipped.
/// `None` on any I/O error, so a partial read never passes for the whole file.
pub(crate) fn parse_jsonl_lines<F, T>(path: &Path, mut extract: F) -> Option<Vec<T>>
where
    F: FnMut(&str) -> Option<T>,
{
    let mut reader = BufReader::new(std::fs::File::open(path).ok()?);
    let mut results = Vec::new();
    let mut line = Vec::new();

    loop {
        line.clear();
        let n = reader
            .by_ref()
            .take(MAX_LINE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)
            .ok()?;
        if n == 0 {
            return Some(results);
        }
        if n > MAX_LINE_BYTES {
            if !line.ends_with(b"\n") {
                reader.skip_until(b'\n').ok()?;
            }
            continue;
        }
        if let Ok(line) = std::str::from_utf8(&line) {
            results.extend(extract(line));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::{default_storage, with_scratch_home};

    fn home() -> PathBuf {
        PathBuf::from(std::env::var_os("HOME").unwrap())
    }

    fn write(path: &Path, body: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, body).unwrap();
    }

    fn scan(provider: &dyn Provider) {
        let mut store = default_storage();
        provider.discover_and_parse(store.as_mut(), None, false);
        store.force_write();
        assert!(store.flush());
    }

    fn stored() -> usize {
        default_storage().drain_all().len()
    }

    fn is_fresh(provider: &dyn Provider, path: &Path) -> bool {
        let df = discovered_file(path).unwrap();
        default_storage().is_cached(provider.name(), path, df.mtime, df.size)
    }

    fn claude_line(id: &str) -> String {
        let ts = chrono::Utc::now().to_rfc3339();
        format!(
            r#"{{"type":"assistant","timestamp":"{ts}","requestId":"r-{id}","message":{{"id":"{id}","model":"m","usage":{{"input_tokens":1,"output_tokens":2}}}}}}"#
        ) + "\n"
    }

    #[test]
    fn empty_xdg_values_fall_back_to_home() {
        with_scratch_home("empty-xdg", || {
            let roots = || -> Vec<PathBuf> {
                [&claude::ClaudeProvider as &dyn Provider, &amp::AmpProvider]
                    .iter()
                    .flat_map(|p| p.root_dirs())
                    .collect()
            };
            let set = |value: &Path| {
                for var in ["XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR"] {
                    std::env::set_var(var, value);
                }
            };
            let expected = [
                home().join(".claude/projects"),
                home().join(".config/claude/projects"),
                home().join(".local/share/amp/threads"),
            ];
            for value in ["", "relative"] {
                set(Path::new(value));
                assert_eq!(roots(), expected, "{value:?}");
                assert_eq!(
                    crate::paths::spawn_dir("claude"),
                    Some(home().join("data/spawn/claude")),
                    "{value:?}"
                );
            }

            let xdg = home().join("xdg");
            set(&xdg);
            assert_eq!(
                roots(),
                [
                    home().join(".claude/projects"),
                    xdg.join("claude/projects"),
                    xdg.join("amp/threads"),
                ]
            );
            assert_eq!(
                crate::paths::spawn_dir("claude"),
                Some(xdg.join("tku/spawn/claude"))
            );
        });
    }

    #[cfg(unix)]
    #[test]
    fn an_unreadable_source_keeps_its_records_and_is_retried() {
        use std::os::unix::fs::PermissionsExt;

        with_scratch_home("source-unreadable", || {
            let source = home().join(".claude/projects/-p/s.jsonl");
            let mode = |m| {
                std::fs::set_permissions(&source, std::fs::Permissions::from_mode(m)).unwrap();
            };
            write(&source, &claude_line("m1"));
            scan(&claude::ClaudeProvider);
            assert_eq!(stored(), 1);

            write(&source, &(claude_line("m1") + &claude_line("m2")));
            mode(0o000);
            scan(&claude::ClaudeProvider);
            assert_eq!(stored(), 1);
            assert!(!is_fresh(&claude::ClaudeProvider, &source));

            mode(0o600);
            scan(&claude::ClaudeProvider);
            assert_eq!(stored(), 2);
            assert!(is_fresh(&claude::ClaudeProvider, &source));
        });
    }

    #[test]
    fn a_half_written_json_source_keeps_its_records() {
        let sources: [(&dyn Provider, &str, &str); 4] = [
            (
                &amp::AmpProvider,
                ".local/share/amp/threads/t.json",
                r#"{"id":"t","usageLedger":{"events":[{"id":"e","timestamp":"2026-10-01T10:00:00Z","tokens":{"input":1,"output":2}}]}}"#,
            ),
            (
                &droid::DroidProvider,
                ".factory/sessions/s.settings.json",
                r#"{"model":"m","tokenUsage":{"inputTokens":1,"outputTokens":2}}"#,
            ),
            (
                &gemini::GeminiProvider,
                ".gemini/tmp/p/s.json",
                r#"{"sessionId":"s","messages":[{"id":"m","type":"gemini","model":"m","tokens":{"input":1,"output":2}}]}"#,
            ),
            (
                &opencode::OpenCodeProvider,
                ".local/share/opencode/storage/message/s/m.json",
                r#"{"id":"m","providerID":"p","modelID":"m","time":{"created":1790848800000},"tokens":{"input":1,"output":2}}"#,
            ),
        ];
        for (provider, path, body) in sources {
            with_scratch_home("source-half-written", || {
                let source = home().join(path);
                write(&source, body);
                scan(provider);
                assert_eq!(stored(), 1, "{path}");

                write(&source, &body[..body.len() - 1]);
                scan(provider);
                assert_eq!(stored(), 1, "{path}");
                assert!(!is_fresh(provider, &source), "{path}");

                write(&source, "[]");
                scan(provider);
                assert_eq!(stored(), 1, "{path}");
                assert!(is_fresh(provider, &source), "{path}");
            });
        }
    }

    #[test]
    fn prune_keeps_records_whose_source_exists_outside_the_scanned_roots() {
        with_scratch_home("prune-outside-roots", || {
            let prune = || {
                let mut store = default_storage();
                codex::CodexProvider.discover_and_parse(store.as_mut(), None, true);
                store.force_write();
                assert!(store.flush());
            };
            let source = home().join(".codex/sessions/s.jsonl");
            write(&source, "");
            let mut store = default_storage();
            let mut r = crate::storage::test_record("2026-10-01T10:00:00Z");
            r.provider = crate::types::Provider::Codex;
            for path in [source.as_path(), Path::new("relative.jsonl")] {
                r.message_id = path.display().to_string();
                store.insert("codex", path, 1, 1, vec![r.clone()]);
            }
            assert!(store.flush());

            std::env::set_var("CODEX_HOME", home().join("elsewhere"));
            prune();
            assert_eq!(stored(), 2);

            std::fs::remove_file(&source).unwrap();
            prune();
            assert_eq!(stored(), 1);
        });
    }

    #[test]
    fn a_lone_surrogate_in_an_unused_field_does_not_hide_a_session() {
        with_scratch_home("source-surrogate", || {
            let source = home().join(".gemini/tmp/p/s.json");
            write(
                &source,
                r#"{"sessionId":"s","messages":[{"id":"m","type":"gemini","model":"m","content":"\ud83d","tokens":{"input":1,"output":2}}]}"#,
            );
            scan(&gemini::GeminiProvider);
            assert_eq!(stored(), 1);
        });
    }

    #[test]
    fn a_truncated_source_keeps_its_records_and_becomes_fresh() {
        with_scratch_home("source-truncated", || {
            let source = home().join(".claude/projects/-p/s.jsonl");
            write(&source, &claude_line("m1"));
            scan(&claude::ClaudeProvider);

            write(&source, "");
            scan(&claude::ClaudeProvider);
            assert_eq!(stored(), 1);
            assert!(is_fresh(&claude::ClaudeProvider, &source));
        });
    }

    #[test]
    fn only_the_opencode_database_may_exceed_the_size_cap() {
        with_scratch_home("source-oversize", || {
            let files = ["/x/s.jsonl", "/x/opencode.db"].map(|path| DiscoveredFile {
                path: path.into(),
                mtime: 0,
                size: MAX_FILE_BYTES + 1,
            });
            let parsed = std::sync::Mutex::new(Vec::new());
            let mut store = default_storage();
            discover_and_parse_with("opencode", files.into(), store.as_mut(), None, false, |p| {
                parsed.lock().unwrap().push(p.to_path_buf());
                Some(Vec::new())
            });
            assert_eq!(parsed.into_inner().unwrap(), [Path::new("/x/opencode.db")]);
            assert!(store.is_cached("opencode", Path::new("/x/s.jsonl"), 0, MAX_FILE_BYTES + 1));
        });
    }

    /// Opening a directory succeeds on unix and every read of it fails.
    #[cfg(unix)]
    #[test]
    fn a_persistent_read_error_ends_the_parse() {
        with_scratch_home("source-read-error", || {
            assert!(parse_jsonl_lines(&home(), |_| Some(())).is_none());
        });
    }

    #[test]
    fn a_directory_named_like_a_transcript_is_not_a_source() {
        with_scratch_home("source-directory", || {
            let root = home().join("root");
            std::fs::create_dir_all(root.join("dir.jsonl")).unwrap();
            write(&root.join("dir.jsonl/s.jsonl"), "");
            let found: Vec<PathBuf> = discover_files(std::slice::from_ref(&root), "jsonl")
                .into_iter()
                .map(|f| f.path)
                .collect();
            assert_eq!(found, [root.join("dir.jsonl/s.jsonl")]);
        });
    }
}
