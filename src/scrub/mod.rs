//! Find and redact secrets across local agent session stores.
//!
//! Two passes. Pass 1 discovers secret *values* by walking JSON string leaves
//! (never keys) and applying gated detectors. Pass 2 sweeps every byte-exact
//! occurrence of each confirmed value across every store — one edit typically
//! stores the same secret 4-6 times, in `originalFile`, `oldString`,
//! `newString`, `structuredPatch`, `tool_use.input` and the tool result, so
//! redaction has to key on the value rather than on the match site.

pub mod detect;
pub mod fingerprint;
pub mod redact;
pub mod report;
pub mod rewrite;
pub mod state;

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use anyhow::{Context, Result};
use rayon::prelude::*;
use walkdir::WalkDir;

use crate::output::printable;
use crate::providers::MAX_FILE_BYTES;
use crate::scrub::detect::{Category, Detector, Engine};
use crate::scrub::rewrite::{Matcher, Secret};
use crate::scrub::state::ScrubState;

/// Extensions that are never text. Skipped so they don't inflate the
/// "unreadable" count with expected misses.
const BINARY_EXTS: &[&str] = &[
    "pdf", "bin", "png", "jpg", "jpeg", "gif", "webp", "zip", "gz", "xz", "zst", "wasm", "so",
    "xls", "xlsx", "db", "sqlite",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    /// One JSON object per line.
    Jsonl,
    /// A single JSON document.
    Json,
    /// Opaque text.
    PlainText,
}

#[derive(Debug, Clone, Copy)]
pub enum Accept {
    Ext(&'static [&'static str]),
    AnyFile,
}

#[derive(Debug, Clone)]
pub struct ScrubTarget {
    pub root: PathBuf,
    pub accept: Accept,
    pub label: &'static str,
    /// Scanned even while live, never rewritten.
    pub report_only: bool,
}

impl ScrubTarget {
    pub fn jsonl(root: PathBuf, label: &'static str) -> Self {
        Self {
            root,
            accept: Accept::Ext(&["jsonl"]),
            label,
            report_only: false,
        }
    }

    pub fn report_only(root: PathBuf, label: &'static str) -> Self {
        Self {
            root,
            accept: Accept::Ext(&["json"]),
            label,
            report_only: true,
        }
    }

    pub fn any(root: PathBuf, label: &'static str) -> Self {
        Self {
            root,
            accept: Accept::AnyFile,
            label,
            report_only: false,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScrubFile {
    pub path: PathBuf,
    pub kind: TargetKind,
    pub label: &'static str,
    pub report_only: bool,
    /// Captured at discovery and re-checked immediately before the write.
    pub mtime: SystemTime,
    pub size: u64,
}

fn kind_for(path: &Path) -> TargetKind {
    match path.extension().and_then(|e| e.to_str()) {
        Some("jsonl") => TargetKind::Jsonl,
        Some("json") => TargetKind::Json,
        _ => TargetKind::PlainText,
    }
}

/// Every target of every provider, missing ones included.
fn all_targets() -> Vec<ScrubTarget> {
    crate::providers::all_providers()
        .iter()
        .flat_map(|provider| provider.scrub_targets())
        .collect()
}

pub fn collect_targets() -> Vec<ScrubTarget> {
    let mut seen = HashSet::new();
    let mut targets = all_targets();
    targets.retain(|target| {
        // Claude resolves two roots (~/.claude and $XDG_CONFIG_HOME/claude);
        // without this the sibling stores are registered twice.
        target.root.exists()
            && seen
                .insert(std::fs::canonicalize(&target.root).unwrap_or_else(|_| target.root.clone()))
    });
    targets
}

fn is_live(mtime: SystemTime, stale_after: Duration) -> bool {
    SystemTime::now()
        .duration_since(mtime)
        .map(|age| age < stale_after)
        .unwrap_or(true)
}

#[derive(Default)]
pub struct Discovery {
    pub files: Vec<ScrubFile>,
    pub live: Vec<PathBuf>,
    pub oversize: Vec<PathBuf>,
    pub symlinks: Vec<PathBuf>,
}

/// Phase, items done, items total. A total of 0 means "not yet known".
pub type Progress<'a> = &'a (dyn Fn(&str, usize, usize) + Sync);

/// Emit at most every this many items. The callback writes to a TTY, and the
/// scan hot path churns through thousands of files a second on a warm cache.
const PROGRESS_EVERY: usize = 64;

pub fn discover(
    targets: &[ScrubTarget],
    stale_after: Duration,
    progress: Option<Progress>,
) -> Discovery {
    let mut d = Discovery::default();
    let mut seen: HashSet<PathBuf> = HashSet::new();
    let mut walked = 0usize;

    for target in targets {
        for entry in WalkDir::new(&target.root)
            .follow_links(false)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            let path = entry.path();

            walked += 1;
            if let Some(cb) = progress {
                if walked.is_multiple_of(PROGRESS_EVERY) {
                    cb("Finding files", walked, 0);
                }
            }

            // symlink_metadata, not is_file(): `~/.claude/debug/latest` is a
            // symlink, and renaming over it would destroy the link and leave
            // the real file unredacted. A report-only file is never renamed over.
            let meta = if target.report_only {
                std::fs::metadata(path)
            } else {
                std::fs::symlink_metadata(path)
            };
            let Ok(meta) = meta else {
                continue;
            };
            if meta.file_type().is_symlink() {
                d.symlinks.push(path.to_path_buf());
                continue;
            }
            if !meta.file_type().is_file() {
                continue;
            }

            let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
            match target.accept {
                Accept::Ext(exts) => {
                    if !exts.contains(&ext) {
                        continue;
                    }
                }
                Accept::AnyFile => {
                    if BINARY_EXTS.contains(&ext) {
                        continue;
                    }
                }
            }

            if !seen.insert(path.to_path_buf()) {
                continue;
            }
            if meta.len() > MAX_FILE_BYTES {
                d.oversize.push(path.to_path_buf());
                continue;
            }
            let Ok(mtime) = meta.modified() else {
                continue;
            };
            if !target.report_only && is_live(mtime, stale_after) {
                d.live.push(path.to_path_buf());
                continue;
            }

            d.files.push(ScrubFile {
                path: path.to_path_buf(),
                kind: kind_for(path),
                label: target.label,
                report_only: target.report_only,
                mtime,
                size: meta.len(),
            });
        }
    }

    d
}

// --- Pass 1 ---

fn scan_value(v: &serde_json::Value, engine: &Engine, out: &mut Vec<detect::Hit>) {
    match v {
        serde_json::Value::String(s) => engine.scan(s, out),
        serde_json::Value::Array(a) => a.iter().for_each(|x| scan_value(x, engine, out)),
        serde_json::Value::Object(o) => {
            for (key, val) in o {
                match val {
                    serde_json::Value::String(s) if detect::key_hints_at_credential(key) => {
                        // Re-scan as `key: value` so the contextual detectors see
                        // the label. Structured config puts it in the key, where
                        // a leaf-only scan can never reach it. Unquoted, because
                        // `env-assign` is stricter about the ending of quoted names.
                        engine.scan(s, out);
                        engine.scan(&format!("{key}: {s}"), out);
                    }
                    other => scan_value(other, engine, out),
                }
            }
        }
        _ => {}
    }
}

fn collect_leaves<'a>(v: &'a serde_json::Value, out: &mut Vec<&'a str>) {
    match v {
        serde_json::Value::String(s) => out.push(s),
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_leaves(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| collect_leaves(x, out)),
        _ => {}
    }
}

/// Where a value sits on disk, kept only when `--preview` asked for it.
struct RawSite {
    path: PathBuf,
    label: &'static str,
    line: usize,
    /// On-disk text around the match, still containing it. Held at
    /// [`SCAN_WINDOW`] so the guard pass sees whole neighbouring values;
    /// masked and cut down to [`SHOW_WINDOW`] before it reaches the report.
    context: String,
}

/// Captured either side of the match. Wide enough that a value clipped at the
/// boundary — and therefore too short for the guard's length gate to
/// recognise — is far outside the text that actually gets displayed.
const SCAN_WINDOW: usize = 512;
/// Displayed either side of the match.
const SHOW_WINDOW: usize = 40;

fn clamp_left(s: &str, mut i: usize) -> usize {
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn clamp_right(s: &str, mut i: usize) -> usize {
    while i > 0 && i < s.len() && !s.is_char_boundary(i) {
        i -= 1;
    }
    i.min(s.len())
}

/// Is the occurrence at `off` a standalone token rather than the middle of a
/// longer one?
///
/// A short value can appear as a substring of an unrelated, longer credential —
/// a 15-character URL password inside a 32-character API key, say — and taking
/// the first `find` would then report a location the detector never matched at.
fn is_standalone(data: &str, off: usize, len: usize) -> bool {
    // `=` is deliberately absent: it is base64 padding but also the assignment
    // operator, and treating `KEY=value` as one token would reject every
    // environment-variable site.
    let credential_byte =
        |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-');
    let before_ok = off == 0 || !credential_byte(data.as_bytes()[off - 1]);
    let after = off + len;
    let after_ok = after >= data.len() || !credential_byte(data.as_bytes()[after]);
    before_ok && after_ok
}

fn find_site_offset(data: &str, form: &str) -> Option<usize> {
    let mut from = 0;
    let mut fallback = None;
    while let Some(rel) = data[from..].find(form) {
        let off = from + rel;
        if is_standalone(data, off, form.len()) {
            return Some(off);
        }
        fallback.get_or_insert(off);
        from = off + form.len();
    }
    fallback
}

fn extract_site(data: &str, value: &str, path: &Path, label: &'static str) -> Option<RawSite> {
    let (off, len) = rewrite::encoded_forms(value)
        .into_iter()
        .find_map(|form| find_site_offset(data, &form).map(|o| (o, form.len())))?;

    let line_start = data[..off].rfind('\n').map(|i| i + 1).unwrap_or(0);
    let line_end = data[off..]
        .find('\n')
        .map(|i| off + i)
        .unwrap_or(data.len());

    let start = clamp_left(data, off.saturating_sub(SCAN_WINDOW).max(line_start));
    let end = clamp_right(data, (off + len + SCAN_WINDOW).min(line_end));

    Some(RawSite {
        path: path.to_path_buf(),
        label,
        line: data[..off].matches('\n').count() + 1,
        context: data[start..end].to_string(),
    })
}

/// Capture one site per value, from the *decoded* string leaf wherever the file
/// is JSON.
///
/// Decoding matters for more than readability. In a raw `.jsonl` line a newline
/// is the two bytes `\` `n`, so a detector's value capture runs straight through
/// it and swallows the following key too; the resulting blob contains a
/// backslash, fails the credential shape gate, and the guard pass never sees the
/// neighbouring secret it was supposed to mask.
fn collect_sites(
    data: &str,
    file: &ScrubFile,
    values: &HashMap<String, (&'static Detector, usize)>,
    sites: &mut HashMap<String, RawSite>,
) {
    let take = |text: &str, line: usize, sites: &mut HashMap<String, RawSite>| {
        for value in values.keys() {
            // Standalone, not merely present: a leaf that happens to contain the
            // value inside a longer token is not where the detector matched.
            let standalone = rewrite::encoded_forms(value).iter().any(|f| {
                find_site_offset(text, f).is_some_and(|o| is_standalone(text, o, f.len()))
            });
            if sites.contains_key(value) || !standalone {
                continue;
            }
            if let Some(mut site) = extract_site(text, value, &file.path, file.label) {
                // 0 means "keep the line extract_site worked out", which is
                // correct only for plain text, where offsets are file offsets.
                if line != 0 {
                    site.line = line;
                }
                sites.insert(value.clone(), site);
            }
        }
    };

    match file.kind {
        TargetKind::Jsonl => {
            for (i, line) in data.lines().enumerate() {
                match serde_json::from_str::<serde_json::Value>(line) {
                    Ok(v) => {
                        let mut leaves = Vec::new();
                        collect_leaves(&v, &mut leaves);
                        for leaf in leaves {
                            take(leaf, i + 1, sites);
                        }
                    }
                    Err(_) => take(line, i + 1, sites),
                }
            }
        }
        TargetKind::Json => match serde_json::from_str::<serde_json::Value>(data) {
            Ok(v) => {
                let mut leaves = Vec::new();
                collect_leaves(&v, &mut leaves);
                for leaf in leaves {
                    take(leaf, 1, sites);
                }
            }
            Err(_) => take(data, 1, sites),
        },
        TargetKind::PlainText => take(data, 0, sites),
    }
}

struct FileScan {
    /// value -> (detector, occurrences in this file)
    values: HashMap<String, (&'static Detector, usize)>,
    sites: HashMap<String, RawSite>,
    bytes: u64,
    unreadable: bool,
}

fn count_hits(hits: Vec<detect::Hit>) -> HashMap<String, (&'static Detector, usize)> {
    let mut values = HashMap::new();
    for hit in hits {
        values.entry(hit.value).or_insert((hit.detector, 0)).1 += 1;
    }
    values
}

fn scan_file(file: &ScrubFile, engine: &Engine, preview: bool) -> FileScan {
    let Ok(data) = std::fs::read_to_string(&file.path) else {
        return FileScan {
            values: HashMap::new(),
            sites: HashMap::new(),
            bytes: 0,
            unreadable: true,
        };
    };
    let bytes = data.len() as u64;
    let mut hits = Vec::new();
    let mut raw_hits = Vec::new();

    match file.kind {
        TargetKind::Jsonl => {
            for line in data.lines() {
                match serde_json::from_str::<serde_json::Value>(line) {
                    // String leaves only — scanning the raw line would let a
                    // detector fire on a JSON key.
                    Ok(v) => scan_value(&v, engine, &mut hits),
                    Err(_) => engine.scan(line, &mut hits),
                }
            }
        }
        // The rewrite tells JSON from text by parsing, so the scan does too.
        TargetKind::Json | TargetKind::PlainText => {
            match serde_json::from_str::<serde_json::Value>(&data) {
                Ok(v) => {
                    scan_value(&v, engine, &mut hits);
                    if file.kind == TargetKind::PlainText {
                        engine.scan(&data, &mut raw_hits);
                    }
                }
                Err(_) => engine.scan(&data, &mut hits),
            }
        }
    }

    let mut values = count_hits(hits);
    // The raw text also holds object keys, duplicate keys and arrays of lines.
    // Decoded, a hit has the value it has in the tree and is the same occurrence.
    for hit in &mut raw_hits {
        if let Ok(decoded) = serde_json::from_str(&format!("\"{}\"", hit.value)) {
            hit.value = decoded;
        }
    }
    for (value, (det, count)) in count_hits(raw_hits) {
        let seen = values.entry(value).or_insert((det, 0));
        seen.1 = seen.1.max(count);
    }

    // Guarded on `values`: collect_sites re-walks the file, and the
    // overwhelming majority of files have no hits at all.
    let mut sites = HashMap::new();
    if preview && !values.is_empty() {
        collect_sites(&data, file, &values, &mut sites);
    }

    FileScan {
        values,
        sites,
        bytes,
        unreadable: false,
    }
}

// --- Orchestration ---

pub struct Options {
    pub only: Option<Vec<String>>,
    pub skip: Vec<String>,
    pub apply: bool,
    pub stale_after: Duration,
    pub max_spread: usize,
    pub include_wide: bool,
    /// Sites to show per finding. 0 disables preview collection entirely.
    pub preview: usize,
    /// Write every detected secret, in plaintext, here.
    pub export: Option<PathBuf>,
}

/// Refuse an export path that is taken or inside a directory scrub itself scans.
fn check_export_path(path: &Path, targets: &[ScrubTarget]) -> Result<()> {
    let shown = printable(&path.display().to_string());
    // Not `exists()`, which reports a dangling symlink as free.
    if std::fs::symlink_metadata(path).is_ok() {
        anyhow::bail!("refusing to overwrite {shown}: it may be the undo map of an earlier run");
    }
    if resolve_name(&std::path::absolute(path)?).is_none() {
        anyhow::bail!("cannot write {shown}: its directory does not exist");
    }
    if !export_path_is_safe(path, targets) {
        anyhow::bail!(
            "refusing to write {shown} inside a directory scrub scans: the next run would \
             detect the export and, with --apply, redact your own undo map"
        );
    }
    Ok(())
}

/// `path` with its directory resolved, whether or not `path` itself exists.
/// `None` when the directory does not.
fn resolve_name(path: &Path) -> Option<PathBuf> {
    let dir = std::fs::canonicalize(path.parent()?).ok()?;
    Some(dir.join(path.file_name()?))
}

/// Whether `path` is outside every directory scrub scans.
///
/// Otherwise the next run detects the export, reports its own output as
/// findings, and — with `--apply` — redacts the undo map.
fn export_path_is_safe(path: &Path, targets: &[ScrubTarget]) -> bool {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    export_path_is_safe_from(path, &cwd, targets)
}

/// `base` is the directory a relative `path` resolves against. Taking it as an
/// argument keeps the test off `set_current_dir`, which is process-global and
/// would race the parallel test runner.
fn export_path_is_safe_from(path: &Path, base: &Path, targets: &[ScrubTarget]) -> bool {
    // Resolve first. `Path::new("secrets.json").parent()` is `Some("")`, which
    // fails to canonicalize, and a relative path can never `starts_with` an
    // absolute root — so without this the guard silently passes everything,
    // including the bare filename the docs suggest.
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    };
    let abs = resolve_name(&joined).unwrap_or(joined);
    // Only containment matters: a file is scanned when it sits inside a root.
    // Writing to a parent of a root is fine.
    !targets.iter().any(|t| {
        std::fs::canonicalize(&t.root)
            .ok()
            .or_else(|| resolve_name(&t.root))
            .is_some_and(|root| abs.starts_with(root))
    })
}

/// Write the plaintext secret inventory.
///
/// Doubles as an undo map: every entry pairs the value with the exact
/// replacement the sweep writes, so restoring one is a search for its
/// `[REDACTED:…]` marker. Written and synced before the sweep starts.
fn write_export(path: &Path, entries: &[(String, &Finding)], applied: bool) -> Result<()> {
    let secrets: Vec<serde_json::Value> = entries
        .iter()
        .map(|(value, f)| {
            serde_json::json!({
                "detector": f.detector_id,
                "fingerprint": f.fp,
                "full_fingerprint": f.full_fp,
                "value": value,
                "replacement": f.masked,
                "occurrences": f.occurrences,
                "files": f.files,
                "swept": !f.wide,
                "rotate": report::rotation_hint(f.detector_id),
            })
        })
        .collect();

    let doc = serde_json::json!({
        "note": "Plaintext secrets, written before anything is redacted. Every entry pairs \
                 `value` with the `replacement` that `--apply` puts in its place, so this is \
                 also an undo map: search for the replacement, restore the value. Entries \
                 with `swept` false and files tku left alone keep the value. Rotate these \
                 and delete this file.",
        "applied": applied,
        "count": secrets.len(),
        "secrets": secrets,
    });

    let data = serde_json::to_vec_pretty(&doc)?;
    let dir = path.parent().filter(|p| !p.as_os_str().is_empty());
    crate::atomic_write::create_synced(path, &data, 0o600)
        .and_then(|()| crate::atomic_write::sync_dir(dir.unwrap_or(Path::new("."))))
        .with_context(|| {
            format!(
                "failed to write {}, nothing was redacted",
                printable(&path.display().to_string())
            )
        })
}

/// One occurrence, rendered for display. Neither side contains the secret.
pub struct PreviewSite {
    pub path: PathBuf,
    pub label: &'static str,
    pub line: usize,
    pub before: String,
    pub after: String,
}

pub struct Finding {
    pub detector_id: &'static str,
    pub category: Category,
    pub fp: String,
    pub full_fp: String,
    pub masked: String,
    pub occurrences: usize,
    pub files: usize,
    /// Reported but excluded from the sweep for exceeding `--max-spread`.
    pub wide: bool,
    /// Fingerprint of the private key this value is a line of.
    pub part_of: Option<String>,
    pub sites: Vec<PreviewSite>,
}

#[derive(Default)]
pub struct ScrubOutcome {
    pub findings: Vec<Finding>,
    pub files_scanned: usize,
    pub bytes_scanned: u64,
    pub files_rewritten: usize,
    pub applied: bool,
    pub live_skipped: Vec<PathBuf>,
    pub oversize_skipped: Vec<PathBuf>,
    pub symlinks_skipped: Vec<PathBuf>,
    pub unreadable: usize,
    /// Files that hold a secret the sweep covers and were not rewritten.
    pub failed: Vec<(PathBuf, String)>,
    /// Report-only files that hold findings, and how many.
    pub report_only: Vec<(PathBuf, usize)>,
    /// Files scanned per store label, so the report can show that e.g.
    /// file-history was actually reached and not silently empty.
    pub per_store: BTreeMap<&'static str, usize>,
    /// Where the plaintext export was written, and how many secrets it holds.
    pub exported: Option<(PathBuf, usize)>,
}

struct ValueStat {
    detector: &'static Detector,
    occurrences: usize,
    files: usize,
    part_of: Option<String>,
}

/// Count one file's occurrences of `value`.
fn add_stat(
    stats: &mut BTreeMap<String, ValueStat>,
    value: String,
    detector: &'static Detector,
    count: usize,
    part_of: Option<String>,
) {
    match stats.entry(value) {
        Entry::Vacant(e) => {
            e.insert(ValueStat {
                detector,
                occurrences: count,
                files: 1,
                part_of,
            });
        }
        Entry::Occupied(mut e) => {
            let s = e.get_mut();
            s.occurrences += count;
            s.files += 1;
            // A key line is swept however widely a contextual detector saw it.
            if s.detector.spread_limited() && !detector.spread_limited() {
                s.detector = detector;
            }
            // A value detected in its own right is reported as such.
            s.part_of = s.part_of.take().zip(part_of).map(|(a, b)| a.min(b));
        }
    }
}

/// How many files each candidate *appears* in, byte-exact.
///
/// The spread guard used to count the files a value was *detected* in, which is
/// a different and much smaller number. `portal` was detected as a URL password
/// in 4 files, passed the threshold, and the sweep then rewrote the word
/// "portal" in 169 files of ordinary prose. Detection spread says nothing about
/// blast radius; this does.
fn count_value_spread(
    files: &[ScrubFile],
    values: &[String],
    progress: Option<Progress>,
) -> Result<HashMap<String, usize>> {
    if values.is_empty() {
        return Ok(HashMap::new());
    }

    let mut patterns = Vec::new();
    let mut owner = Vec::new();
    for (i, v) in values.iter().enumerate() {
        for form in rewrite::encoded_forms(v) {
            if form.is_empty() {
                continue;
            }
            patterns.push(form);
            owner.push(i);
        }
    }
    let ac = aho_corasick::AhoCorasick::new(&patterns)?;

    let done = AtomicUsize::new(0);
    let total = files.len();
    let per_file: Vec<Vec<usize>> = files
        .par_iter()
        .map(|f| {
            let mut seen = vec![false; values.len()];
            if let Ok(data) = std::fs::read_to_string(&f.path) {
                for m in ac.find_overlapping_iter(&data) {
                    seen[owner[m.pattern().as_usize()]] = true;
                }
            }
            if let Some(cb) = progress {
                let n = done.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_multiple_of(PROGRESS_EVERY) || n == total {
                    cb("Measuring spread", n, total);
                }
            }
            seen.iter()
                .enumerate()
                .filter_map(|(i, s)| s.then_some(i))
                .collect()
        })
        .collect();

    let mut counts = vec![0usize; values.len()];
    for hits in per_file {
        for i in hits {
            counts[i] += 1;
        }
    }
    Ok(values.iter().cloned().zip(counts).collect())
}

/// Scrub anything credential-shaped out of preview context.
///
/// The window around a match is raw on-disk text, and secrets cluster: an
/// `AWS_ACCESS_KEY_ID` line is usually followed by `AWS_SECRET_ACCESS_KEY`.
/// `guard` therefore runs the *full* default detector set, not the user's
/// `--only` selection, so narrowing the report can never widen the exposure.
fn sanitize_context(s: &str, guard: &Engine) -> String {
    let mut hits = Vec::new();
    guard.scan(s, &mut hits);
    let mut out = s.to_string();
    for hit in hits {
        for form in rewrite::encoded_forms(&hit.value) {
            out = out.replace(&form, "[…]");
        }
    }
    detect::mask_credential_runs(&out)
}

/// Replace the match with `marker`, mask every other secret in the window, and
/// only then cut down to display width.
///
/// Order matters. Cutting first would slice a neighbouring value in half, and a
/// half-length value falls under the detectors' length gate — so the guard pass
/// would not recognise it and the fragment would be printed. On a real corpus
/// that surfaced 16 characters of an `AWS_SECRET_ACCESS_KEY`.
fn render_one(context: &str, value: &str, marker: &str, guard: &Engine) -> String {
    let mut line = context.to_string();
    for form in rewrite::encoded_forms(value) {
        line = line.replace(&form, marker);
    }
    let line = sanitize_context(&line, guard).replace(['\n', '\r', '\t'], " ");

    let Some(at) = line.find(marker) else {
        return line;
    };
    let start = clamp_left(&line, at.saturating_sub(SHOW_WINDOW));
    let end = clamp_right(&line, (at + marker.len() + SHOW_WINDOW).min(line.len()));
    let mut out = String::new();
    if start > 0 {
        out.push('…');
    }
    out.push_str(&line[start..end]);
    if end < line.len() {
        out.push('…');
    }
    out
}

/// Render both sides of a site without ever printing a secret.
fn render_site(
    site: &RawSite,
    det: &'static Detector,
    value: &str,
    fp: &str,
    guard: &Engine,
) -> PreviewSite {
    PreviewSite {
        path: site.path.clone(),
        label: site.label,
        line: site.line,
        before: render_one(&site.context, value, &redact::preview(det, value), guard),
        after: render_one(&site.context, value, &redact::mask(det, value, fp), guard),
    }
}

pub fn run(opts: &Options, state: &ScrubState, progress: Option<Progress>) -> Result<ScrubOutcome> {
    let custom = detect::build_custom(&state.custom)?;
    let dets = detect::resolve(&custom, opts.only.as_deref(), &opts.skip)?;
    let engine = Engine::new(&dets)?;

    let targets = collect_targets();
    if let Some(path) = &opts.export {
        check_export_path(path, &all_targets())?;
    }
    let discovery = discover(&targets, opts.stale_after, progress);
    let files = discovery.files;

    let mut outcome = ScrubOutcome {
        files_scanned: files.len(),
        applied: opts.apply,
        live_skipped: discovery.live,
        oversize_skipped: discovery.oversize,
        symlinks_skipped: discovery.symlinks,
        ..Default::default()
    };

    for f in &files {
        *outcome.per_store.entry(f.label).or_insert(0) += 1;
    }

    // Pass 1 — discover, parallel per file.
    let want_preview = opts.preview > 0;
    // Always the full default set, so `--only` can't widen preview exposure.
    let guard = if want_preview {
        Some(Engine::new(&detect::resolve(&custom, None, &[])?)?)
    } else {
        None
    };
    let scanned = AtomicUsize::new(0);
    let total = files.len();
    let scans: Vec<FileScan> = files
        .par_iter()
        .map(|f| {
            let out = scan_file(f, &engine, want_preview);
            if let Some(cb) = progress {
                let n = scanned.fetch_add(1, Ordering::Relaxed) + 1;
                if n.is_multiple_of(PROGRESS_EVERY) || n == total {
                    cb("Scanning", n, total);
                }
            }
            out
        })
        .collect();

    let sweep: Vec<(&ScrubFile, bool)> = files
        .iter()
        .zip(&scans)
        .filter(|(f, s)| !f.report_only && !s.unreadable)
        .map(|(f, s)| (f, !s.values.is_empty()))
        .collect();
    let allowed = state.allowed();
    let mut report_only: Vec<(&ScrubFile, Vec<String>)> = Vec::new();
    let mut stats: BTreeMap<String, ValueStat> = BTreeMap::new();
    let mut allowed_keys: BTreeSet<String> = BTreeSet::new();
    let mut raw_sites: HashMap<String, Vec<RawSite>> = HashMap::new();
    for (file, mut scan) in files.iter().zip(scans) {
        outcome.bytes_scanned += scan.bytes;
        if scan.unreadable {
            outcome.unreadable += 1;
            continue;
        }
        for (value, site) in scan.sites.drain() {
            let slot = raw_sites.entry(value).or_default();
            if slot.len() < opts.preview {
                slot.push(site);
            }
        }
        if file.report_only {
            report_only.push((file, scan.values.keys().cloned().collect()));
        }
        let mut lines: HashMap<String, (&'static Detector, String, usize)> = HashMap::new();
        for (value, (det, count)) in scan.values {
            let fp = state.fingerprint(&value);
            let is_key = det.id == detect::PRIVATE_KEY;
            if allowed.contains(&fp) {
                if is_key {
                    allowed_keys.insert(value);
                }
                continue;
            }
            if is_key {
                let key = fingerprint::short(&fp);
                // A block of one line equals that line.
                for line in detect::key_lines(&value)
                    .into_iter()
                    .filter(|l| *l != value)
                {
                    let slot = lines
                        .entry(line)
                        .or_insert_with(|| (det, key.to_string(), 0));
                    slot.2 += count;
                    // Keys come in random order, and copies of a key share lines.
                    if key < slot.1.as_str() {
                        slot.1 = key.to_string();
                    }
                }
            }
            add_stat(&mut stats, value, det, count, None);
        }
        for (line, (det, key, count)) in lines {
            if !allowed.contains(&state.fingerprint(&line)) {
                add_stat(&mut stats, line, det, count, Some(key));
            }
        }
    }

    // Another copy of an allowlisted key, numbered or cut short, has a
    // fingerprint of its own but the same lines.
    let in_allowed_key = |line: &str| allowed_keys.iter().any(|k| k.contains(line));
    if !allowed_keys.is_empty() {
        stats.retain(|value, s| {
            if s.part_of.is_some() {
                return !in_allowed_key(value);
            }
            let lines = match s.detector.id {
                detect::PRIVATE_KEY => detect::key_lines(value),
                _ => Vec::new(),
            };
            lines.is_empty() || !lines.iter().all(|l| in_allowed_key(l))
        });
    }

    for (file, values) in report_only {
        let held = values.iter().filter(|v| stats.contains_key(*v)).count();
        if held > 0 {
            outcome.report_only.push((file.path.clone(), held));
        }
    }

    // A contextual hit spread across many files is a false positive — on the
    // reference corpus the wide ones were `grant_type…`, `kSecAttr…` and
    // `NOTARY…`. Vendor-prefixed hits carry their own confidence, so they are
    // never spread-limited.
    let spread_candidates: Vec<String> = stats
        .iter()
        .filter(|(_, s)| s.detector.spread_limited())
        .map(|(v, _)| v.clone())
        .collect();
    let corpus_spread = count_value_spread(&files, &spread_candidates, progress)?;

    let is_wide = |value: &str, s: &ValueStat| {
        s.detector.spread_limited()
            && corpus_spread.get(value).copied().unwrap_or(s.files) > opts.max_spread
            && !opts.include_wide
    };

    let mut findings: Vec<Finding> = Vec::with_capacity(stats.len());
    let mut plaintext: Vec<String> = Vec::with_capacity(stats.len());
    let mut secrets: Vec<Secret> = Vec::new();
    for (value, stat) in &stats {
        let full = state.fingerprint(value);
        let fp = fingerprint::short(&full).to_string();
        let wide = is_wide(value, stat);
        findings.push(Finding {
            detector_id: stat.detector.id,
            category: stat.detector.category,
            fp: fp.clone(),
            full_fp: full,
            masked: redact::mask(stat.detector, value, &fp),
            occurrences: stat.occurrences,
            files: corpus_spread
                .get(value)
                .copied()
                .unwrap_or(stat.files)
                .max(stat.files),
            wide,
            part_of: stat.part_of.clone(),
            sites: match &guard {
                Some(g) => raw_sites
                    .remove(value)
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| render_site(&s, stat.detector, value, &fp, g))
                    .collect(),
                None => Vec::new(),
            },
        });
        plaintext.push(value.clone());
        if !wide {
            secrets.push(Secret {
                value: value.clone(),
                detector: stat.detector,
                fp,
            });
        }
    }

    let matcher = Matcher::new(&secrets)?;

    // Before the sweep: a redaction without its undo entry cannot be reverted.
    if let Some(path) = &opts.export {
        // Paired at construction, so this cannot drift when `findings` is sorted.
        let entries: Vec<(String, &Finding)> =
            plaintext.iter().cloned().zip(findings.iter()).collect();
        write_export(path, &entries, opts.apply)?;
        outcome.exported = Some((path.clone(), entries.len()));
    }

    // Pass 2 — sweep. Needs the complete value set, so it is a real barrier.
    if opts.apply && !secrets.is_empty() {
        let total = sweep.len();
        let written = AtomicUsize::new(0);
        let results: Vec<(PathBuf, Result<bool>)> = sweep
            .par_iter()
            .map(|&(f, flagged)| {
                let out = (
                    f.path.clone(),
                    rewrite_file(f, &matcher, opts.stale_after, flagged),
                );
                if let Some(cb) = progress {
                    let n = written.fetch_add(1, Ordering::Relaxed) + 1;
                    if n.is_multiple_of(PROGRESS_EVERY) || n == total {
                        cb("Redacting", n, total);
                    }
                }
                out
            })
            .collect();
        for (path, res) in results {
            match res {
                Ok(true) => outcome.files_rewritten += 1,
                Ok(false) => {}
                Err(e) => outcome.failed.push((path, e.to_string())),
            }
        }
    }

    findings.sort_by(|a, b| {
        a.detector_id
            .cmp(b.detector_id)
            .then(b.occurrences.cmp(&a.occurrences))
    });
    outcome.findings = findings;

    Ok(outcome)
}

/// Returns true when the file was rewritten, false when it needed no rewrite or
/// is gone. `flagged` marks a file the scan found a value in, which a no-op
/// sweep must then prove is gone.
fn rewrite_file(
    file: &ScrubFile,
    matcher: &Matcher,
    stale_after: Duration,
    flagged: bool,
) -> Result<bool> {
    match try_rewrite_file(file, matcher, stale_after, flagged) {
        // A stale temp file goes when its target is rewritten first.
        Err(_) if file.path.try_exists().is_ok_and(|found| !found) => Ok(false),
        res => res,
    }
}

fn try_rewrite_file(
    file: &ScrubFile,
    matcher: &Matcher,
    stale_after: Duration,
    flagged: bool,
) -> Result<bool> {
    let data = std::fs::read_to_string(&file.path)?;
    let jsonl = matches!(file.kind, TargetKind::Jsonl);
    let Some(out) = rewrite::rewrite_text(&data, matcher, jsonl)? else {
        if flagged {
            rewrite::assert_absent(&data, matcher, jsonl)?;
        }
        return Ok(false);
    };

    // Liveness was sampled at discovery, potentially minutes ago. Re-check
    // against the file we just read: renaming over a transcript a live agent
    // holds open by fd silently discards everything it appended since.
    let meta = std::fs::symlink_metadata(&file.path)?;
    if !meta.file_type().is_file() {
        anyhow::bail!("no longer a regular file");
    }
    if meta.len() != file.size || meta.modified().ok() != Some(file.mtime) {
        anyhow::bail!("changed on disk during the scan");
    }
    if is_live(file.mtime, stale_after) {
        anyhow::bail!("became live during the scan");
    }

    let mode = {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            Some(meta.permissions().mode() & 0o777)
        }
        #[cfg(not(unix))]
        {
            Some(0o600)
        }
    };

    // Re-checked once more immediately before the rename: the write and fsync
    // above take real time on a large transcript, and that is exactly the
    // window in which an idle session can wake up and append.
    let path = &file.path;
    let (size, mtime) = (meta.len(), meta.modified().ok());
    crate::atomic_write::atomic_write_checked(path, out.as_bytes(), mode, mtime, || {
        let now = std::fs::symlink_metadata(path)?;
        if now.len() != size || now.modified().ok() != mtime {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "changed on disk while being rewritten",
            ));
        }
        Ok(())
    })?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::providers::Provider as _;

    fn scratch(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(SystemTime::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("tku-scrub-{tag}-{}-{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn claude_targets_include_the_sibling_stores() {
        let labels: Vec<&str> = crate::providers::claude::ClaudeProvider
            .scrub_targets()
            .iter()
            .map(|t| t.label)
            .collect();
        assert!(labels.contains(&"transcripts"));
        assert!(labels.contains(&"prompt-history"));
        assert!(labels.contains(&"file-history"));
        assert!(labels.contains(&"config"));
    }

    #[test]
    fn codex_targets_its_jsonl_sessions() {
        // The provider reads ~/.codex/sessions/**.jsonl, so scrub must cover it
        // even though newer Codex builds have moved to sqlite.
        assert!(!crate::providers::codex::CodexProvider
            .scrub_targets()
            .is_empty());
    }

    #[test]
    fn kind_is_derived_from_the_extension() {
        assert_eq!(kind_for(Path::new("a/b.jsonl")), TargetKind::Jsonl);
        assert_eq!(kind_for(Path::new("a/b.json")), TargetKind::Json);
        assert_eq!(kind_for(Path::new("a/b.md")), TargetKind::PlainText);
        assert_eq!(kind_for(Path::new("a/b")), TargetKind::PlainText);
    }

    #[test]
    fn a_freshly_written_file_counts_as_live() {
        let now = SystemTime::now();
        assert!(is_live(now, Duration::from_secs(300)));
        assert!(!is_live(
            now - Duration::from_secs(600),
            Duration::from_secs(300)
        ));
    }

    #[test]
    fn discovery_skips_symlinks() {
        let dir = scratch("symlink");
        std::fs::write(dir.join("real.jsonl"), "{}\n").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(dir.join("real.jsonl"), dir.join("link.jsonl")).unwrap();

        let targets = vec![ScrubTarget::jsonl(dir.clone(), "test")];
        let d = discover(&targets, Duration::from_secs(0), None);

        assert_eq!(d.files.len(), 1);
        assert!(d.files[0].path.ends_with("real.jsonl"));
        #[cfg(unix)]
        assert_eq!(d.symlinks.len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_file_that_changes_after_discovery_is_not_rewritten() {
        const KEY: &str = "sk-or-v1-cdb75f9a2e1b4c8d6f0a3e5b7c9d1f2a4b6c8d0e2f4a6b8c";
        let dir = scratch("toctou");
        let path = dir.join("s.jsonl");
        std::fs::write(&path, format!("{{\"a\":\"{KEY}\"}}\n")).unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let file = ScrubFile {
            path: path.clone(),
            kind: TargetKind::Jsonl,
            label: "test",
            report_only: false,
            mtime: meta.modified().unwrap(),
            size: meta.len(),
        };

        // Grow the file behind our back, as a live session would.
        std::fs::write(&path, format!("{{\"a\":\"{KEY}\"}}\n{{\"b\":2}}\n")).unwrap();

        let det = detect::DETECTORS
            .iter()
            .find(|d| d.id == "openrouter-key")
            .unwrap();
        let secrets = vec![Secret {
            value: KEY.to_string(),
            detector: det,
            fp: "a3f91c04".to_string(),
        }];
        let matcher = Matcher::new(&secrets).unwrap();

        assert!(rewrite_file(&file, &matcher, Duration::from_secs(0), true).is_err());
        let after = std::fs::read_to_string(&path).unwrap();
        assert!(after.contains(KEY), "file must be left untouched");
        assert!(after.contains("\"b\":2"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn preview_context_does_not_leak_a_neighbouring_secret() {
        // Regression: the window around an AWS key id runs straight into the
        // secret access key on the next line. Narrowing the report with --only
        // must not widen what the preview prints.
        const ID: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        const NEIGHBOUR: &str = "JO0DBFC29JNAi30cP3MbOjtYnUkcHfQx";
        let det = detect::DETECTORS
            .iter()
            .find(|d| d.id == "aws-access-key-id")
            .unwrap();
        let guard = Engine::new(&detect::resolve(&[], None, &[]).unwrap()).unwrap();

        // Same line and separate line; and with the neighbour pushed far enough
        // out that a naive implementation would clip it mid-value.
        for pad in [0usize, 30, 300] {
            let raw = format!(
                "AWS_ACCESS_KEY_ID={ID}{}\nAWS_SECRET_ACCESS_KEY={NEIGHBOUR}\n",
                " ".repeat(pad)
            );
            let site = extract_site(&raw, ID, Path::new("t.txt"), "test").unwrap();
            let rendered = render_site(&site, det, ID, "deadbeef", &guard);

            for side in [&rendered.before, &rendered.after] {
                assert!(!side.contains(ID), "pad {pad}: target leaked: {side}");
                // No prefix of the neighbour, however short, may survive.
                for n in (8..=NEIGHBOUR.len()).rev() {
                    assert!(
                        !side.contains(&NEIGHBOUR[..n]),
                        "pad {pad}: {n} chars of the neighbouring secret leaked: {side}"
                    );
                }
            }
            assert!(rendered.after.contains("[REDACTED:deadbeef]"));
        }
    }

    #[test]
    fn preview_of_a_jsonl_line_does_not_leak_a_neighbouring_secret() {
        // The case the plain-text test missed: inside a .jsonl line a newline
        // is the two bytes `\` `n`, so scanning raw text mis-bounds the
        // neighbouring value and the guard pass fails to mask it.
        const ID: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        const NEIGHBOUR: &str = "JO0DBFC29JNAi30cP3MbOjtYnUkcHfQx";

        let dir = scratch("preview-jsonl");
        let path = dir.join("s.jsonl");
        let stdout = format!("AWS_ACCESS_KEY_ID={ID}\nAWS_SECRET_ACCESS_KEY={NEIGHBOUR}\n");
        let line = serde_json::json!({ "toolUseResult": { "stdout": stdout } }).to_string();
        assert!(line.contains("\\n"), "fixture must carry escaped newlines");
        std::fs::write(&path, format!("{line}\n")).unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let file = ScrubFile {
            path: path.clone(),
            kind: TargetKind::Jsonl,
            label: "test",
            report_only: false,
            mtime: meta.modified().unwrap(),
            size: meta.len(),
        };

        let engine = Engine::new(&detect::resolve(&[], None, &[]).unwrap()).unwrap();
        let scan = scan_file(&file, &engine, true);
        let site = scan.sites.get(ID).expect("a site for the key id");

        let det = detect::DETECTORS
            .iter()
            .find(|d| d.id == "aws-access-key-id")
            .unwrap();
        let rendered = render_site(site, det, ID, "deadbeef", &engine);

        for side in [&rendered.before, &rendered.after] {
            assert!(!side.contains(ID), "target leaked: {side}");
            for n in (8..=NEIGHBOUR.len()).rev() {
                assert!(
                    !side.contains(&NEIGHBOUR[..n]),
                    "{n} chars of the neighbouring secret leaked: {side}"
                );
            }
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_site_is_located_where_the_value_stands_alone() {
        // A short value can occur inside an unrelated longer token; reporting
        // that position would point the preview at the wrong line entirely.
        let embedded = "TOKEN=Aa1Bb2Cc3Dd4Ee5Ff6Gg7Hh8Ii9Jj0Kk";
        let real = "url is zorp://admin:Ff6Gg7Hh8Ii9Jj0@db.internal/x";
        let data = format!("{embedded}\n{real}\n");

        let site = extract_site(&data, "Ff6Gg7Hh8Ii9Jj0", Path::new("t.txt"), "test").unwrap();
        assert_eq!(
            site.line, 2,
            "site should be on the line it stands alone on"
        );
        assert!(site.context.contains("zorp://"));
    }

    #[test]
    fn the_export_pairs_each_secret_with_its_own_replacement() {
        // The pairing must not depend on `findings` ordering: sorting them for
        // display would otherwise hand every entry the wrong plaintext, and the
        // resulting undo map restores secrets into the wrong places.
        const A: &str = "sk-or-v1-cdb75f9a2e1b4c8d6f0a3e5b7c9d1f2a4b6c8d0e2f4a6b8c1d3e5f7a9b0c2d4";
        const B: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");

        let dir = scratch("export");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let path = store.join("s.jsonl");
        std::fs::write(&path, format!("{{\"a\":\"{A}\",\"b\":\"{B}\"}}\n")).unwrap();

        let targets = vec![ScrubTarget::jsonl(store.clone(), "test")];
        let dets = detect::resolve(&[], None, &[]).unwrap();
        let engine = Engine::new(&dets).unwrap();
        let d = discover(&targets, Duration::from_secs(0), None);
        let scan = scan_file(&d.files[0], &engine, false);

        let mut entries_owned = Vec::new();
        for (value, (det, count)) in &scan.values {
            entries_owned.push((
                value.clone(),
                Finding {
                    detector_id: det.id,
                    category: det.category,
                    fp: "ffffffff".to_string(),
                    full_fp: "f".repeat(64),
                    masked: redact::mask(det, value, "ffffffff"),
                    occurrences: *count,
                    files: 1,
                    wide: false,
                    part_of: None,
                    sites: Vec::new(),
                },
            ));
        }
        let entries: Vec<(String, &Finding)> =
            entries_owned.iter().map(|(v, f)| (v.clone(), f)).collect();

        let out = dir.join("secrets.json");
        write_export(&out, &entries, false).unwrap();

        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
        for e in doc["secrets"].as_array().unwrap() {
            let value = e["value"].as_str().unwrap();
            let replacement = e["replacement"].as_str().unwrap();
            let det = detect::DETECTORS
                .iter()
                .find(|d| d.id == e["detector"].as_str().unwrap())
                .unwrap();
            assert_eq!(
                replacement,
                redact::mask(det, value, "ffffffff"),
                "replacement does not correspond to its own value"
            );
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "export must not be world-readable");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_export_refuses_to_land_inside_a_scanned_store() {
        let dir = scratch("export-guard");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();
        let targets = vec![ScrubTarget::jsonl(store.clone(), "test")];

        assert!(!export_path_is_safe(&store.join("secrets.json"), &targets));
        assert!(export_path_is_safe(&dir.join("secrets.json"), &targets));

        // A bare relative filename resolves against the working directory.
        // Without that, `parent()` is `""`, canonicalisation fails, and the
        // guard passes everything — including the form the docs recommend.
        let bare = Path::new("secrets.json");
        assert!(
            !export_path_is_safe_from(bare, &store, &targets),
            "relative path inside a scanned store must be refused"
        );
        assert!(export_path_is_safe_from(bare, &dir, &targets));
        assert!(!export_path_is_safe_from(
            Path::new("./secrets.json"),
            &store,
            &targets
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_url_password_that_is_a_common_word_does_not_rewrite_prose() {
        // Regression, found only at full corpus scale. `postgres://x:portal@…`
        // is a genuine URL password, but sweeping the value replaced the word
        // "portal" in 169 files of ordinary prose. The old guard counted files
        // the value was *detected* in (4, under the threshold) rather than
        // files it *appears* in (169).
        let dir = scratch("wideword");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();

        for i in 0..4 {
            std::fs::write(
                store.join(format!("u{i}.jsonl")),
                "{\"a\":\"postgres://svc:portal@localhost/db\"}\n",
            )
            .unwrap();
        }
        for i in 0..20 {
            std::fs::write(
                store.join(format!("w{i}.jsonl")),
                "{\"b\":\"the portal is reachable, see portal_reachable\"}\n",
            )
            .unwrap();
        }

        let targets = vec![ScrubTarget::jsonl(store.clone(), "test")];
        let d = discover(&targets, Duration::from_secs(0), None);
        let dets = detect::resolve(&[], None, &[]).unwrap();
        let engine = Engine::new(&dets).unwrap();

        // First line of defence: a bare lowercase word is not a password, so it
        // is never detected and never reaches the sweep at all.
        let detected = d
            .files
            .iter()
            .filter(|f| scan_file(f, &engine, false).values.contains_key("portal"))
            .count();
        assert_eq!(detected, 0, "the shape gate must reject a dictionary word");

        assert!(!detect::passes_password_shape("portal"));
        assert!(!detect::passes_password_shape("forseti"));
        assert!(!detect::passes_password_shape("stackpit"));
        assert!(!detect::passes_password_shape("pass"));
        assert!(detect::passes_password_shape("hunter2pass"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_spread_guard_counts_files_the_value_appears_in() {
        // Second line of defence, for a value that does pass the shape gate but
        // is still common in prose. Detection spread and corpus spread differ,
        // and the guard must use the larger one.
        let dir = scratch("spread");
        let store = dir.join("store");
        std::fs::create_dir_all(&store).unwrap();

        for i in 0..4 {
            std::fs::write(
                store.join(format!("u{i}.jsonl")),
                "{\"a\":\"postgres://svc:Hunter2Pass@localhost/db\"}\n",
            )
            .unwrap();
        }
        for i in 0..20 {
            std::fs::write(
                store.join(format!("w{i}.jsonl")),
                "{\"b\":\"the Hunter2Pass build step\"}\n",
            )
            .unwrap();
        }

        let targets = vec![ScrubTarget::jsonl(store.clone(), "test")];
        let d = discover(&targets, Duration::from_secs(0), None);
        let dets = detect::resolve(&[], None, &[]).unwrap();
        let engine = Engine::new(&dets).unwrap();

        let detected = d
            .files
            .iter()
            .filter(|f| {
                scan_file(f, &engine, false)
                    .values
                    .contains_key("Hunter2Pass")
            })
            .count();
        let values = ["Hunter2Pass", "the Hunter2Pass build"].map(String::from);
        let spread = count_value_spread(&d.files, &values, None).unwrap();

        assert_eq!(detected, 4, "detected only where the URL is");
        assert_eq!(spread["Hunter2Pass"], 24, "but present in every file");
        assert_eq!(spread["the Hunter2Pass build"], 20, "also around a shorter");
        assert!(
            spread["Hunter2Pass"] > 5,
            "corpus spread must exceed --max-spread so the sweep is held back"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// Runs scrub over `files`, written below `~/.claude/projects` of a scratch
    /// home, and returns the outcome, the files and the export.
    fn scrub_home(
        tag: &str,
        files: &[(&str, String)],
        state: &ScrubState,
    ) -> (ScrubOutcome, Vec<String>, serde_json::Value) {
        let home = scratch(tag);
        let _env = crate::paths::TestHome::set(&home);
        let root = home.join(".claude/projects/p");
        std::fs::create_dir_all(&root).unwrap();
        for (name, text) in files {
            std::fs::write(root.join(name), text).unwrap();
        }
        let export = home.join("undo.json");
        let outcome = run(&apply_to(&export), state, None).unwrap();
        let after = files
            .iter()
            .map(|(name, _)| std::fs::read_to_string(root.join(name)).unwrap())
            .collect();
        let undo = serde_json::from_str(&std::fs::read_to_string(&export).unwrap()).unwrap();
        std::fs::remove_dir_all(&home).ok();
        (outcome, after, undo)
    }

    fn apply_to(export: &Path) -> Options {
        Options {
            only: None,
            skip: Vec::new(),
            apply: true,
            stale_after: Duration::ZERO,
            max_spread: 5,
            include_wide: false,
            preview: 0,
            export: Some(export.to_path_buf()),
        }
    }

    const AWS_ID: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");

    /// A scratch home with one transcript that holds `AWS_ID`.
    fn with_secret_transcript(tag: &str, f: impl FnOnce(&Path, &Path)) {
        crate::storage::with_scratch_home(tag, || {
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            let transcript = home.join(".claude/projects/p/s.jsonl");
            std::fs::create_dir_all(transcript.parent().unwrap()).unwrap();
            std::fs::write(&transcript, format!("{{\"a\":\"{AWS_ID}\"}}\n")).unwrap();
            f(&home, &transcript);
        });
    }

    fn holds_secret(path: &Path) -> bool {
        std::fs::read_to_string(path).unwrap().contains(AWS_ID)
    }

    #[test]
    fn a_failed_export_changes_nothing() {
        with_secret_transcript("export-fails", |home, transcript| {
            for name in ["missing/undo.json", ".claude/history.jsonl"] {
                let progress = |_: &str, _: usize, _: usize| panic!("scanned before refusing");
                let export = home.join(name);
                assert!(run(&apply_to(&export), &test_state(), Some(&progress)).is_err());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let locked = home.join("locked");
                std::fs::create_dir(&locked).unwrap();
                std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).unwrap();
                let export = locked.join("undo.json");
                assert!(run(&apply_to(&export), &test_state(), None).is_err());
            }
            assert!(holds_secret(transcript));

            let export = home.join("undo.json");
            run(&apply_to(&export), &test_state(), None).unwrap();
            assert!(holds_secret(&export) && !holds_secret(transcript));
        });
    }

    #[test]
    fn an_existing_export_is_kept() {
        with_secret_transcript("export-exists", |home, transcript| {
            let file = home.join("undo.json");
            std::fs::write(&file, "earlier").unwrap();
            let mut taken = vec![file.clone()];
            #[cfg(unix)]
            {
                let link = home.join("link.json");
                std::os::unix::fs::symlink(home.join("nowhere"), &link).unwrap();
                taken.push(link);
            }
            for export in &taken {
                let scanned = std::sync::atomic::AtomicBool::new(false);
                let progress = |_: &str, _: usize, _: usize| scanned.store(true, Ordering::Relaxed);
                let result = run(&apply_to(export), &test_state(), Some(&progress));
                assert!(result.is_err(), "{}", export.display());
                assert!(!scanned.into_inner(), "refused only after the scan");

                // The path can be taken between the check and the write.
                assert!(write_export(export, &[], true).is_err());
                assert!(export.symlink_metadata().is_ok());
            }
            assert_eq!(std::fs::read_to_string(&file).unwrap(), "earlier");
            assert!(!home.join("nowhere").exists());
            assert!(holds_secret(transcript));
            let left = std::fs::read_dir(home).unwrap().flatten();
            assert!(left
                .into_iter()
                .all(|e| !e.file_name().to_string_lossy().ends_with(".tmp")));
        });
    }

    #[test]
    fn claude_json_is_reported_and_never_rewritten() {
        const ONLY_HERE: &str = concat!("AKIAQN", "PYDW3K2LMNOPQS");
        let body = format!(r#"{{"mcpServers":{{"x":{{"env":["{AWS_ID}","{ONLY_HERE}"]}}}}}}"#);
        let check = |home: &Path, transcript: &Path, real: &Path| {
            let hour_ago = SystemTime::now() - Duration::from_secs(3600);
            let file = std::fs::File::options().write(true).open(transcript);
            file.unwrap().set_modified(hour_ago).unwrap();
            let opts = Options {
                stale_after: Duration::from_secs(300),
                ..apply_to(&home.join("undo.json"))
            };
            let outcome = run(&opts, &test_state(), None).unwrap();

            assert_eq!(std::fs::read_to_string(real).unwrap(), body);
            assert!(!holds_secret(transcript));
            assert_eq!(outcome.report_only, [(home.join(".claude.json"), 2)]);
            assert!(outcome.failed.is_empty() && outcome.live_skipped.is_empty());
            assert!(outcome.symlinks_skipped.is_empty());
            assert_eq!((outcome.findings.len(), outcome.files_rewritten), (2, 1));
            let shared = test_state().fingerprint(AWS_ID);
            let shared = outcome.findings.iter().find(|f| f.full_fp == shared);
            assert_eq!(shared.map(|f| (f.files, f.occurrences)), Some((2, 2)));
        };
        with_secret_transcript("claude-json", |home, transcript| {
            let config = home.join(".claude.json");
            std::fs::write(&config, &body).unwrap();
            check(home, transcript, &config);
        });
        #[cfg(unix)]
        with_secret_transcript("claude-json-link", |home, transcript| {
            let real = home.join("dotfiles.json");
            std::fs::write(&real, &body).unwrap();
            std::os::unix::fs::symlink(&real, home.join(".claude.json")).unwrap();
            check(home, transcript, &real);
        });
    }

    #[test]
    fn an_allowed_short_fingerprint_is_ignored() {
        let key = detect::fake_key("", 5, 3);
        let files = [
            ("s.jsonl", format!("{{\"a\":\"{AWS_ID}\"}}\n")),
            ("k.jsonl", patch_line(&key) + "\n"),
            (
                "w.jsonl",
                serde_json::json!({ "k": key.join("\n") }).to_string(),
            ),
        ];
        let full = [AWS_ID, &key.join("\n")].map(|v| test_state().fingerprint(v));
        let allow = |len: usize| ScrubState {
            allow: full.iter().map(|f| f[..len].to_string()).collect(),
            ..test_state()
        };

        for len in [8, 20, 64] {
            let (outcome, after, _) = scrub_home("allow-short", &files, &allow(len));
            assert_eq!(outcome.findings.len(), 0, "{len} characters");
            assert!(files.iter().zip(&after).all(|((_, before), a)| before == a));
        }
        let (outcome, after, _) = scrub_home("allow-shorter", &files, &allow(7));
        assert!(!outcome.findings.is_empty());
        assert!(!after[0].contains(AWS_ID));

        let mut state = allow(8);
        assert!(!state.allow_hash(&full[0]) && !state.allow_hash(&full[0][..9]));
        assert_eq!(state.allow.len(), 2);
    }

    #[test]
    fn a_file_that_is_gone_is_not_a_failure() {
        let mtime = SystemTime::now();
        let file = ScrubFile {
            path: std::env::temp_dir().join("tku-scrub-no-such-file.jsonl"),
            kind: TargetKind::Jsonl,
            label: "test",
            report_only: false,
            mtime,
            size: 1,
        };
        let matcher = Matcher::new(&[]).unwrap();
        assert!(!rewrite_file(&file, &matcher, Duration::ZERO, true).unwrap());
    }

    #[test]
    fn exec_dirs_have_their_own_prompt_history() {
        with_secret_transcript("exec-history", |home, _| {
            let dir = crate::paths::spawn_dir("claude").unwrap().join("work");
            std::fs::create_dir_all(&dir).unwrap();
            let history = dir.join("history.jsonl");
            std::fs::write(&history, format!("{{\"a\":\"{AWS_ID}\"}}\n")).unwrap();
            #[cfg(unix)]
            std::os::unix::fs::symlink(home.join(".claude/projects"), dir.join("projects"))
                .unwrap();

            let outcome = run(&apply_to(&home.join("undo.json")), &test_state(), None).unwrap();
            assert!(!holds_secret(&history));
            assert_eq!(outcome.files_scanned, 2);
        });
    }

    #[test]
    fn openclaw_scans_only_its_sessions() {
        crate::storage::with_scratch_home("openclaw-targets", || {
            let home = PathBuf::from(std::env::var_os("HOME").unwrap());
            let agent = home.join(".openclaw/agents/main");
            std::fs::create_dir_all(&agent).unwrap();
            for name in ["auth-profiles.json", "s.jsonl"] {
                std::fs::write(agent.join(name), "{}").unwrap();
            }
            let found = discover(&collect_targets(), Duration::ZERO, None).files;
            let paths: Vec<PathBuf> = found.into_iter().map(|f| f.path).collect();
            assert_eq!(paths, [agent.join("s.jsonl")]);
        });
    }

    fn test_state() -> ScrubState {
        ScrubState {
            salt: "test".to_string(),
            ..Default::default()
        }
    }

    fn patch_line(lines: &[String]) -> String {
        let added: Vec<String> = lines.iter().map(|l| format!("+{l}")).collect();
        serde_json::json!({ "structuredPatch": [{ "lines": added }] }).to_string()
    }

    #[test]
    fn patch_lines_of_a_key_are_swept() {
        let key = detect::fake_key("RSA ", 1, 25);
        let input = format!(
            "{}\n{}\n",
            serde_json::json!({ "newString": key.join("\n") }),
            patch_line(&key)
        );
        let (outcome, after, _) = scrub_home("patch", &[("s.jsonl", input)], &test_state());

        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        let lines: Vec<&str> = after[0].lines().collect();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0].matches("[REDACTED:private-key:").count(), 1);
        assert_eq!(lines[1].matches("[REDACTED:private-key:").count(), 25);
        for line in &key[1..26] {
            assert!(!after[0].contains(line.trim_start_matches('+')));
        }
        let own: HashSet<&str> = outcome
            .findings
            .iter()
            .filter(|f| f.part_of.is_some())
            .map(|f| f.fp.as_str())
            .collect();
        assert_eq!(own.len(), 25);
        assert_eq!(outcome.findings.len(), 26);
    }

    #[test]
    fn the_undo_map_restores_patch_lines() {
        let key = detect::fake_key("", 2, 6);
        let numbered: Vec<String> = key
            .iter()
            .enumerate()
            .map(|(i, l)| format!("{:>6}\u{2192}{l}", i + 1))
            .collect();
        let service_account = serde_json::json!({ "private_key": key.join("\n") }).to_string();
        let jsonl = [
            serde_json::json!({ "originalFile": key.join("\n") }).to_string(),
            serde_json::json!({ "crlf": key.join("\r\n") }).to_string(),
            serde_json::json!({ "stdout": service_account }).to_string(),
            serde_json::json!({ "read": numbered.join("\n") }).to_string(),
            patch_line(&key),
        ]
        .join("\n");
        let files = [
            ("s.jsonl", jsonl),
            ("key.json", service_account.clone()),
            ("copy.txt", format!("cat key.json\n{service_account}\n")),
            ("key.txt", format!("before\n{}\nafter\n", key.join("\n"))),
        ];
        let (outcome, after, undo) = scrub_home("undo", &files, &test_state());

        assert!(outcome.failed.is_empty(), "{:?}", outcome.failed);
        let entries = undo["secrets"].as_array().unwrap();
        let markers: HashSet<&str> = entries
            .iter()
            .map(|e| e["replacement"].as_str().unwrap())
            .collect();
        assert_eq!(markers.len(), entries.len());

        for ((name, before), after) in files.iter().zip(&after) {
            for line in &key[1..7] {
                assert!(!after.contains(line.as_str()), "{name}");
            }
            assert_eq!(
                after.lines().count() < before.lines().count(),
                *name == "key.txt"
            );
            let mut restored = after.clone();
            for e in entries {
                let value = e["value"].as_str().unwrap();
                let forms = rewrite::encoded_forms(value);
                let form = if name.contains(".json") {
                    forms.last().unwrap()
                } else {
                    &forms[0]
                };
                restored = restored.replace(e["replacement"].as_str().unwrap(), form);
            }
            assert!(restored == *before, "{name} is not restored");
        }
    }

    #[test]
    fn plain_text_that_parses_as_json_is_scanned_as_text_too() {
        const A: &str = concat!("AKIAQN", "PYDW3K2LMNOPQR");
        const B: &str = concat!("AKIAQN", "PYDW3K2LMNOPQS");
        let key = detect::fake_key("", 14, 5);
        let source: Vec<String> = key.iter().map(|l| format!("{l}\n")).collect();
        let short: Vec<&str> = vec![&key[0], "MIIEvQIBADANBg", &key[7]];
        let pretty = |v: &serde_json::Value| serde_json::to_string_pretty(v).unwrap();
        let files = [
            ("notebook", pretty(&serde_json::json!({ "source": source }))),
            ("duplicate", format!(r#"{{"a":"{A}","a":"x"}}"#)),
            ("object-key", format!(r#"{{"{B}":1}}"#)),
            (
                "one-string",
                pretty(&serde_json::json!({ "k": key.join("\n") })),
            ),
            ("short-array", pretty(&serde_json::json!(short))),
        ];
        let (outcome, after, _) = scrub_home("plain-json", &files, &test_state());

        for line in &key[1..6] {
            assert!(!after[0].contains(line.trim_start_matches('+')));
        }
        assert!(!after[1].contains(A));
        assert!(after[2] == files[2].1 && after[4] == files[4].1);
        let mut failed: Vec<&str> = outcome
            .failed
            .iter()
            .filter_map(|(path, _)| path.file_name()?.to_str())
            .collect();
        failed.sort_unstable();
        assert_eq!(failed, ["object-key", "short-array"]);

        let whole = test_state().fingerprint(&key.join("\n"));
        let found = outcome.findings.iter().find(|f| f.full_fp == whole);
        assert_eq!(found.unwrap().occurrences, 1);
        assert_eq!(
            outcome
                .findings
                .iter()
                .filter(|f| f.part_of.is_none())
                .count(),
            5
        );
    }

    #[test]
    fn a_json_key_labels_its_value() {
        let engine = Engine::new(&detect::resolve(&[], None, &[]).unwrap()).unwrap();
        let found = |json: serde_json::Value| {
            let mut hits = Vec::new();
            scan_value(&json, &engine, &mut hits);
            hits.len()
        };
        let token = "Qq9Rr8Ss7Tt6Uu5Vv4Ww3Xx2Yy1Zz0";
        for name in [
            "Authorization",
            "x-api-key",
            "ACME_API_KEY",
            "API_KEY_PROD",
            "secret_key_base",
        ] {
            assert_eq!(found(serde_json::json!({ name: token })), 1, "{name}");
        }
        let bearer = format!("Bearer {token}");
        assert_eq!(found(serde_json::json!({ "Authorization": bearer })), 1);
    }

    #[test]
    fn an_allowlisted_key_keeps_its_lines() {
        let key = detect::fake_key("EC ", 3, 4);
        let other = detect::fake_key("EC ", 4, 4);
        let numbered: Vec<String> = key.iter().map(|l| format!("7\t{l}")).collect();
        let input = [
            serde_json::json!({ "a": key.join("\n") }).to_string(),
            serde_json::json!({ "b": numbered.join("\n") }).to_string(),
            serde_json::json!({ "c": key[..3].join("\n") }).to_string(),
            patch_line(&key),
        ]
        .join("\n");
        let files = [
            ("s.jsonl", input.clone()),
            ("o.txt", format!("{}\n", other.join("\n"))),
        ];
        let mut state = test_state();
        state.allow_hash(&state.fingerprint(&key[..].join("\n")));
        let (outcome, after, _) = scrub_home("allow", &files, &state);

        assert!(after[0] == input, "an allowlisted key was changed");
        assert!(!after[1].contains(&other[1]));
        assert_eq!(outcome.findings.len(), 5);
    }

    #[test]
    fn a_file_with_no_secrets_is_byte_identical_after_apply() {
        let dir = scratch("negative");
        let path = dir.join("clean.jsonl");
        let body = "{\"z\":1,\"a\":\"nothing here\"}\n{\"b\":[1,2,3]}\n";
        std::fs::write(&path, body).unwrap();

        let meta = std::fs::metadata(&path).unwrap();
        let file = ScrubFile {
            path: path.clone(),
            kind: TargetKind::Jsonl,
            label: "test",
            report_only: false,
            mtime: meta.modified().unwrap(),
            size: meta.len(),
        };

        let det = detect::DETECTORS
            .iter()
            .find(|d| d.id == "openrouter-key")
            .unwrap();
        let matcher = Matcher::new(&[Secret {
            value: "sk-or-v1-cdb75f9a2e1b4c8d6f0a3e5b7c9d1f2a4b6c8d0e2f4a6b8c".to_string(),
            detector: det,
            fp: "a3f91c04".to_string(),
        }])
        .unwrap();

        assert!(!rewrite_file(&file, &matcher, Duration::from_secs(0), true).unwrap());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), body);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn end_to_end_scan_then_apply_then_rescan_is_clean() {
        const KEY: &str = "sk-or-v1-cdb75f9a2e1b4c8d6f0a3e5b7c9d1f2a4b6c8d0e2f4a6b8c";
        let dir = scratch("e2e");
        let path = dir.join("session.jsonl");
        std::fs::write(
            &path,
            format!(
                "{{\"type\":\"user\",\"toolUseResult\":{{\"stdout\":\"OPENROUTER_API_KEY={KEY}\"}}}}\n\
                 {{\"type\":\"assistant\",\"message\":{{\"content\":[{{\"input\":{{\"command\":\"curl -H 'Bearer {KEY}'\"}}}}]}}}}\n"
            ),
        )
        .unwrap();

        let targets = vec![ScrubTarget::jsonl(dir.clone(), "test")];
        let dets = detect::resolve(&[], None, &[]).unwrap();
        let engine = Engine::new(&dets).unwrap();

        let d = discover(&targets, Duration::from_secs(0), None);
        assert_eq!(d.files.len(), 1);
        let scan = scan_file(&d.files[0], &engine, false);
        assert!(scan.values.keys().any(|v| v == KEY));

        let det = detect::DETECTORS
            .iter()
            .find(|x| x.id == "openrouter-key")
            .unwrap();
        let matcher = Matcher::new(&[Secret {
            value: KEY.to_string(),
            detector: det,
            fp: "a3f91c04".to_string(),
        }])
        .unwrap();
        assert!(rewrite_file(&d.files[0], &matcher, Duration::from_secs(0), true).unwrap());
        let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
        assert_eq!(mtime, d.files[0].mtime);

        let after = std::fs::read_to_string(&path).unwrap();
        assert!(!after.contains(KEY));
        assert_eq!(after.lines().count(), 2);
        for line in after.lines() {
            serde_json::from_str::<serde_json::Value>(line).unwrap();
        }

        let d2 = discover(&targets, Duration::from_secs(0), None);
        assert!(scan_file(&d2.files[0], &engine, false).values.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }
}
