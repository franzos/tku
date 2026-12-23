//! Central path resolution for tku.
//!
//! Every on-disk file the binary reads or writes flows through here so the
//! layout stays consistent and is trivially relocatable for tests.
//!
//! `TKU_HOME` override: if the environment variable is set, the three roots
//! (`cache`, `config`, `data`) live under `$TKU_HOME/{cache,config,data}`
//! instead of the platform-specific `ProjectDirs` locations. Useful for
//! integration tests and sandboxed runs; a single env-var gives a fully
//! isolated overlay without touching the user's real caches.

use std::path::{Path, PathBuf};

use directories::ProjectDirs;

pub fn project_dirs() -> Option<ProjectDirs> {
    ProjectDirs::from("", "", "tku")
}

/// The directory in an `XDG_*` variable; the XDG spec ignores empty and relative values.
pub fn xdg_dir(var: &str) -> Option<PathBuf> {
    std::env::var_os(var)
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
}

fn tku_home() -> Option<PathBuf> {
    std::env::var_os("TKU_HOME").map(PathBuf::from)
}

pub fn cache_dir() -> Option<PathBuf> {
    if let Some(h) = tku_home() {
        Some(h.join("cache"))
    } else {
        project_dirs().map(|d| d.cache_dir().to_path_buf())
    }
}

pub fn config_dir() -> Option<PathBuf> {
    if let Some(h) = tku_home() {
        Some(h.join("config"))
    } else {
        project_dirs().map(|d| d.config_dir().to_path_buf())
    }
}

/// Data directory root. Home-based per-user location; holds the usage archive
/// and is the `spawn_dir` fallback when `$XDG_RUNTIME_DIR` is unset.
pub fn data_dir() -> Option<PathBuf> {
    if let Some(h) = tku_home() {
        Some(h.join("data"))
    } else {
        project_dirs().map(|d| d.data_dir().to_path_buf())
    }
}

/// Create `path` and its missing parents with mode 0700, which the XDG base
/// directory spec asks for. Existing directories keep their mode.
pub fn create_private_dir(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    builder.create(path)
}

// --- Cache files ---

/// Pricing JSON cache, one per source: `pricing-litellm.json`, etc.
pub fn pricing_cache_file(source: &str) -> Option<PathBuf> {
    cache_dir().map(|d| d.join(format!("pricing-{source}.json")))
}

/// Currency exchange-rate cache. Single file shared across currency codes;
/// the rate table inside covers all symbols.
pub fn exchange_cache_file() -> Option<PathBuf> {
    cache_dir().map(|d| d.join("exchange.json"))
}

/// Cached OAuth profile response per Claude account id: `profile-<id>.json`.
/// Used to detect plan switches without hammering the API on every run.
pub fn profile_cache_file(account_id: &str) -> Option<PathBuf> {
    cache_dir().map(|d| d.join(format!("profile-{account_id}.json")))
}

// --- Data files (the usage archive; often the only copy, so not in the cache dir) ---

/// Per-provider bitcode store file, e.g. `claude.bin`.
pub fn bitcode_cache_file(provider: &str) -> Option<PathBuf> {
    data_dir().map(|d| d.join(format!("{provider}.bin")))
}

/// Sqlite records database (feature = "sqlite").
#[cfg_attr(not(feature = "sqlite"), allow(dead_code))]
pub fn sqlite_db_file() -> Option<PathBuf> {
    data_dir().map(|d| d.join("records.db"))
}

/// Subscription snapshot store, one per tool: `subscription-claude.json`.
pub fn subscription_snapshot_file(tool: &str) -> Option<PathBuf> {
    data_dir().map(|d| d.join(format!("subscription-{tool}.json")))
}

/// Held while an upgrade of the on-disk data runs. Upgrades take the store lock themselves.
pub fn migrate_lock_file() -> Option<PathBuf> {
    data_dir().map(|d| d.join(".migrate.lock"))
}

// --- Config files ---

pub fn config_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join("config.toml"))
}

/// Scrub salt + allowlist. Deliberately separate from `config.toml`: that file
/// is hand-written and `Config` derives only `Deserialize`, so round-tripping it
/// through a serializer would drop the user's comments and unknown keys.
pub fn scrub_state_file() -> Option<PathBuf> {
    config_dir().map(|d| d.join("scrub.toml"))
}

/// Root of the stashed-credentials hierarchy for a given tool.
pub fn accounts_dir(tool: &str) -> Option<PathBuf> {
    config_dir().map(|d| d.join("accounts").join(tool))
}

pub fn registry_file(tool: &str) -> Option<PathBuf> {
    accounts_dir(tool).map(|d| d.join("registry.json"))
}

/// Held by `account exec` while a session runs on the stash beside it.
pub fn exec_lock_file(tool: &str, name: &str) -> Option<PathBuf> {
    accounts_dir(tool).map(|d| d.join(format!("{name}.lock")))
}

// --- Runtime files ---

/// Root for `account exec`'s isolated Claude config dirs. Prefers
/// `$XDG_RUNTIME_DIR` (tmpfs, cleared at logout) so seeded credentials don't
/// linger on disk. Falls back to a `$HOME`-based per-user
/// dir, never a shared world-writable temp dir like `/tmp`.
pub fn spawn_dir(tool: &str) -> Option<PathBuf> {
    if let Some(rt) = xdg_dir("XDG_RUNTIME_DIR") {
        return Some(rt.join("tku").join("spawn").join(tool));
    }
    data_dir().map(|d| d.join("spawn").join(tool))
}

// --- Persistent transcripts (`account exec`) ---

/// Root of the persistent transcript store for a tool. `account exec` runs
/// with its config dir on tmpfs, which would take the session transcripts
/// down with it at logout, so `projects/` is symlinked out to here.
pub fn transcripts_dir(tool: &str) -> Option<PathBuf> {
    data_dir().map(|d| d.join("transcripts").join(tool))
}

/// Where an exec'd session's transcripts actually live. Keyed by account id
/// rather than account name: names are mutable and reusable, so a name-keyed
/// store would silently re-attribute an earlier login's history to whatever
/// account later took the name.
pub fn spawn_transcripts_dir(tool: &str, account_id: &str) -> Option<PathBuf> {
    transcripts_dir(tool).map(|d| d.join(account_id).join("projects"))
}

/// Serialises tests that point `TKU_HOME` somewhere of their own. The variable
/// is process-global, so every test that sets it must hold this.
#[cfg(test)]
pub(crate) static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Points `TKU_HOME`, `XDG_RUNTIME_DIR` and `HOME` at a scratch dir and unsets
/// the XDG base and provider root variables while holding `ENV_LOCK`; restores
/// all of them on drop. `spawn_dir` prefers the runtime dir and provider roots
/// resolve from `HOME`, so `TKU_HOME` alone would still reach the real ones.
#[cfg(test)]
pub(crate) struct TestHome {
    saved: Vec<(&'static str, Option<std::ffi::OsString>)>,
    _lock: std::sync::MutexGuard<'static, ()>,
}

#[cfg(test)]
const TEST_UNSET: &[&str] = &[
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "AMP_DATA_DIR",
    "CODEX_HOME",
    "FACTORY_HOME",
    "GEMINI_HOME",
    "KIMI_HOME",
    "OPENCODE_DATA_DIR",
    "PI_AGENT_DIR",
];

#[cfg(test)]
impl TestHome {
    pub(crate) fn set(dir: &Path) -> Self {
        let lock = ENV_LOCK
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let set = ["TKU_HOME", "XDG_RUNTIME_DIR", "HOME"];
        let saved = set
            .iter()
            .chain(TEST_UNSET)
            .map(|&k| (k, std::env::var_os(k)))
            .collect();
        for k in set {
            std::env::set_var(k, dir);
        }
        for k in TEST_UNSET {
            std::env::remove_var(k);
        }
        Self { saved, _lock: lock }
    }
}

#[cfg(test)]
impl Drop for TestHome {
    fn drop(&mut self) {
        for (k, v) in self.saved.drain(..) {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transcript_paths_follow_tku_home() {
        let tmp = std::env::temp_dir().join("tku-paths-test");
        let _home = TestHome::set(&tmp);

        assert_eq!(
            transcripts_dir("claude"),
            Some(tmp.join("data").join("transcripts").join("claude"))
        );
        assert_eq!(
            spawn_transcripts_dir("claude", "acct-123"),
            Some(
                tmp.join("data")
                    .join("transcripts")
                    .join("claude")
                    .join("acct-123")
                    .join("projects")
            )
        );
        assert_eq!(
            spawn_dir("claude"),
            Some(tmp.join("tku").join("spawn").join("claude"))
        );
    }
}
