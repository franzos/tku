//! Multi-account support for Claude Code.
//!
//! tku stashes the live Claude Code login (`~/.claude/.credentials.json`, or
//! the login Keychain on macOS) under
//! `~/.config/tku/accounts/claude/<name>.credentials.json` and records every
//! swap in a registry file, so historical usage records can be attributed to
//! the account that was active at the time.
//!
//! Design notes:
//! - Only the OAuth credentials are swapped. Everything else in `~/.claude/`
//!   (skills, CLAUDE.md, settings, hooks) stays shared.
//! - Account key (`id`) is `<account_uuid>@<org_uuid>` from the profile API,
//!   or the bare org UUID while the account UUID is unresolved. Names are aliases.
//! - Tokens Claude Code rotates in the live login are copied back into the
//!   active account's stash once the profile API confirms their owner.
//! - Refresh tokens are single-use, so a login is never overwritten unless a
//!   copy exists: `use` keeps an unsaved one as `<name>.previous.credentials.json`.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::{anyhow, bail, Context, Result};
use chrono::{DateTime, Utc};
use directories::BaseDirs;
use serde::{Deserialize, Serialize};

use crate::atomic_write::{atomic_write, create_synced, sync_dir};
use crate::creds;
use crate::paths;
use crate::spawn::{delete_login, lock_exec, parse_login, recover_logins, Login};
use crate::subscription::{fetch_account_identity, AccountIdentity};
use crate::types::UsageRecord;

const TOOL_CLAUDE: &str = "claude";
const STASH_SUFFIX: &str = ".credentials.json";
/// Owner of a kept login while the active account is unknown. Not a valid account name.
pub(crate) const UNKNOWN_OWNER: &str = "@unknown";

/// Key of a resolved account. One person holds the same account UUID in every org.
pub fn account_key(account_uuid: &str, org_uuid: &str) -> String {
    format!("{account_uuid}@{org_uuid}")
}

// --- Types ---

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(from = "AccountDe")]
pub struct Account {
    pub name: String,
    /// Account key: `<account_uuid>@<org_uuid>`, or the org UUID while unresolved.
    pub id: String,
    pub org_uuid: String,
    pub added_at: DateTime<Utc>,
    pub last_used_at: DateTime<Utc>,
    #[serde(default)]
    pub subscription_type: Option<String>,
    #[serde(default)]
    pub rate_limit_tier: Option<String>,
    /// Cached `oauthAccount` blob in the shape Claude Code writes to
    /// `~/.claude.json`. Populated from the profile API at `add`
    /// time and re-applied on `use_account` so Claude Code's UI reflects
    /// the swapped identity (Claude Code only writes this file at first
    /// onboarding, never on subsequent /login).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oauth_account: Option<serde_json::Value>,
}

/// Version 1 registries carry no `id`; it falls back to `org_uuid`.
#[derive(Deserialize)]
struct AccountDe {
    name: String,
    #[serde(default)]
    id: Option<String>,
    org_uuid: String,
    added_at: DateTime<Utc>,
    last_used_at: DateTime<Utc>,
    #[serde(default)]
    subscription_type: Option<String>,
    #[serde(default)]
    rate_limit_tier: Option<String>,
    #[serde(default)]
    oauth_account: Option<serde_json::Value>,
}

impl From<AccountDe> for Account {
    fn from(de: AccountDe) -> Self {
        Self {
            name: de.name,
            id: de.id.unwrap_or_else(|| de.org_uuid.clone()),
            org_uuid: de.org_uuid,
            added_at: de.added_at,
            last_used_at: de.last_used_at,
            subscription_type: de.subscription_type,
            rate_limit_tier: de.rate_limit_tier,
            oauth_account: de.oauth_account,
        }
    }
}

impl Account {
    /// True while the account UUID is unknown and `id` holds the org UUID.
    pub fn is_provisional(&self) -> bool {
        self.id == self.org_uuid
    }

    /// First 8 characters of the account UUID, or of the org UUID while provisional.
    pub fn short_id(&self) -> String {
        short_org(
            self.id
                .split_once('@')
                .map_or(self.id.as_str(), |(account, _)| account),
        )
    }

    pub fn blob_account_uuid(&self) -> Option<&str> {
        self.oauth_account
            .as_ref()?
            .get("accountUuid")
            .and_then(|v| v.as_str())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "SwitchEntryDe")]
pub struct SwitchEntry {
    pub at: DateTime<Utc>,
    pub id: String,
    pub name: String,
    pub source: SwitchSource,
}

/// Version 1 switch entries carry `org_uuid` in place of `id`.
#[derive(Deserialize)]
struct SwitchEntryDe {
    at: DateTime<Utc>,
    #[serde(default)]
    id: Option<String>,
    #[serde(default)]
    org_uuid: Option<String>,
    name: String,
    source: SwitchSource,
}

impl TryFrom<SwitchEntryDe> for SwitchEntry {
    type Error = &'static str;

    fn try_from(de: SwitchEntryDe) -> std::result::Result<Self, Self::Error> {
        let id = de
            .id
            .or(de.org_uuid)
            .ok_or("switch entry has neither `id` nor `org_uuid`")?;
        Ok(Self {
            at: de.at,
            id,
            name: de.name,
            source: de.source,
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SwitchSource {
    /// User ran `tku account use`
    Explicit,
    /// Login switched outside tku, recorded by `tku account add`
    Implicit,
    /// First-run auto-registration
    Bootstrap,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Registry {
    #[serde(default = "default_version")]
    pub version: u32,
    #[serde(default)]
    pub accounts: Vec<Account>,
    #[serde(default)]
    pub switch_log: Vec<SwitchEntry>,
}

const REGISTRY_VERSION: u32 = 2;

/// Files without a `version` field predate version 2.
fn default_version() -> u32 {
    1
}

impl Default for Registry {
    fn default() -> Self {
        Self {
            version: REGISTRY_VERSION,
            accounts: Vec::new(),
            switch_log: Vec::new(),
        }
    }
}

impl Registry {
    pub fn find_by_name(&self, name: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.name == name)
    }

    pub fn find_by_id(&self, id: &str) -> Option<&Account> {
        self.accounts.iter().find(|a| a.id == id)
    }

    /// Rewrite `old` to `new` on the matching account and its switch entries.
    pub fn rekey_ids(&mut self, old: &str, new: &str) -> bool {
        if old == new {
            return false;
        }
        let mut changed = false;
        for a in self.accounts.iter_mut().filter(|a| a.id == old) {
            a.id = new.to_string();
            changed = true;
        }
        for e in self.switch_log.iter_mut().filter(|e| e.id == old) {
            e.id = new.to_string();
            changed = true;
        }
        changed
    }

    pub fn latest_switch(&self) -> Option<&SwitchEntry> {
        self.switch_log.iter().max_by_key(|e| e.at)
    }

    fn active_account(&self) -> Option<&Account> {
        self.find_by_id(&self.latest_switch()?.id)
    }

    fn earliest_switch(&self) -> Option<&SwitchEntry> {
        self.switch_log.iter().min_by_key(|e| e.at)
    }

    /// Account active at a given timestamp: the most recent switch-log entry
    /// whose `at` is ≤ ts, else the earliest entry.
    pub fn account_at(&self, ts: DateTime<Utc>) -> Option<&SwitchEntry> {
        self.switch_log
            .iter()
            .filter(|e| e.at <= ts)
            .max_by_key(|e| e.at)
            .or_else(|| self.earliest_switch())
    }

    /// Name of the account owning a record: the account whose id equals `tag`,
    /// else the switch-log owner at `ts`. A tag on a record older than the
    /// first switch is ignored.
    pub fn owner_of(&self, tag: Option<&str>, ts: DateTime<Utc>) -> Option<&str> {
        tag.filter(|_| self.earliest_switch().is_none_or(|e| e.at <= ts))
            .and_then(|t| self.find_by_id(t))
            .map(|a| a.name.as_str())
            .or_else(|| self.account_at(ts).map(|e| e.name.as_str()))
    }
}

// --- Paths ---

fn registry_path(tool: &str) -> Option<PathBuf> {
    paths::registry_file(tool)
}

pub fn stashed_creds_path(tool: &str, name: &str) -> Option<PathBuf> {
    paths::accounts_dir(tool).map(|d| d.join(format!("{name}{STASH_SUFFIX}")))
}

/// Replace the user's home-dir prefix with `~` for user-visible paths.
/// Leaves paths outside `$HOME` untouched. Avoids leaking the username in
/// error messages that may be shared in bug reports.
pub(crate) fn redact(path: &Path) -> String {
    if let Some(base) = BaseDirs::new() {
        let home = base.home_dir();
        if let Ok(rest) = path.strip_prefix(home) {
            if rest.as_os_str().is_empty() {
                return "~".to_string();
            }
            return format!("~/{}", rest.display());
        }
    }
    path.display().to_string()
}

// --- Registry I/O ---

/// For commands that only read: an unusable registry counts as empty, with a
/// warning. Anything that saves the registry uses [`try_load_registry`].
pub fn load_registry(tool: &str) -> Registry {
    try_load_registry(tool).unwrap_or_else(|e| {
        eprintln!("warning: {e:#}; continuing without saved accounts");
        Registry::default()
    })
}

/// The registry; empty only when the file does not exist.
pub(crate) fn try_load_registry(tool: &str) -> Result<Registry> {
    let path = registry_path(tool).context("cannot determine registry path")?;
    let data = match fs::read_to_string(&path) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Registry::default()),
        Err(e) => {
            return Err(e)
                .with_context(|| format!("cannot read the account registry {}", redact(&path)))
        }
    };
    serde_json::from_str(&data)
        .with_context(|| format!("the account registry {} is corrupt", redact(&path)))
}

pub(crate) fn registered(registry: &Registry, name: &str) -> Result<Account> {
    registry.find_by_name(name).cloned().ok_or_else(|| {
        anyhow!("Account '{name}' not found. Run `tku account list` to see available accounts.")
    })
}

/// The exec lock on the registered account `name`, and the registry as read under it.
fn lock_account(name: &str) -> Result<(crate::lock::FileLock, Registry)> {
    registered(&try_load_registry(TOOL_CLAUDE)?, name)?;
    let Some(lock) = lock_exec(name)? else {
        bail!("Account '{name}' is running in `tku account exec`. End that session first.");
    };
    let registry = try_load_registry(TOOL_CLAUDE)?;
    registered(&registry, name)?;
    Ok((lock, registry))
}

fn save_registry(tool: &str, registry: &Registry) -> Result<()> {
    let path = registry_path(tool).context("cannot determine registry path")?;
    if let Some(parent) = path.parent() {
        paths::create_private_dir(parent).with_context(|| format!("create {}", redact(parent)))?;
    }
    let data = serde_json::to_string_pretty(registry).context("serialize registry")?;
    // Atomic write: two concurrent `tku` invocations switching accounts must
    // not be able to truncate each other's switch-log entries. The registry
    // also carries the canonical account id → name mapping, so a torn write
    // here would corrupt attribution for every subsequent run.
    atomic_write(&path, data.as_bytes(), Some(0o600))
        .with_context(|| format!("write {}", redact(&path)))?;
    Ok(())
}

// --- Credential inspection ---

#[derive(Clone)]
struct CredsInfo {
    access_token: Option<String>,
    expires_at: Option<u64>,
    subscription_type: Option<String>,
    rate_limit_tier: Option<String>,
}

// Hand-written Debug that omits the access token: any `{:?}` print of a
// CredsInfo (or a struct that contains one) would otherwise leak the bearer
// token into logs or error chains.
impl std::fmt::Debug for CredsInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CredsInfo")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("subscription_type", &self.subscription_type)
            .field("rate_limit_tier", &self.rate_limit_tier)
            .finish()
    }
}

/// Identity fields of a `.claude.json` `oauthAccount` block.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OauthIds {
    pub account_uuid: Option<String>,
    pub org_uuid: Option<String>,
}

impl OauthIds {
    /// None when the blob carries neither field.
    fn from_blob(blob: &serde_json::Value) -> Option<Self> {
        let field = |k: &str| blob.get(k).and_then(|v| v.as_str()).map(String::from);
        let ids = Self {
            account_uuid: field("accountUuid"),
            org_uuid: field("organizationUuid"),
        };
        (ids != Self::default()).then_some(ids)
    }

    /// Account key, when the block carries both UUIDs.
    pub fn id(&self) -> Option<String> {
        Some(account_key(
            self.account_uuid.as_deref()?,
            self.org_uuid.as_deref()?,
        ))
    }
}

/// Live login's ids from `~/.claude.json`'s `oauthAccount` block. Only as
/// fresh as Claude Code's last write to that file. No network.
pub(crate) fn current_claude_oauth_ids() -> Option<OauthIds> {
    OauthIds::from_blob(&read_current_claude_oauth_account()?)
}

/// `oauthAccount` ids from the Claude config at `path`, for an isolated config dir.
pub(crate) fn oauth_ids_at(path: &Path) -> Option<OauthIds> {
    OauthIds::from_blob(&read_oauth_account_at(path)?)
}

/// Best-effort hint for callers that tolerate an unknown login.
fn read_current_claude_creds_info() -> Option<CredsInfo> {
    static WARNED: AtomicBool = AtomicBool::new(false);
    match read_live() {
        Ok(live) => live.map(|(_, info)| info),
        Err(e) => {
            if !WARNED.swap(true, Ordering::Relaxed) {
                if creds::is_locked(&e) {
                    eprintln!("warning: macOS Keychain is locked; live login unknown");
                } else {
                    eprintln!("warning: live login unknown: {e:#}");
                }
            }
            None
        }
    }
}

/// Live credentials blob and its parsed fields; `None` when there is no usable login.
fn read_live() -> Result<Option<(Vec<u8>, CredsInfo)>> {
    let Some(bytes) = creds::live()?.read()? else {
        return Ok(None);
    };
    Ok(parse_creds_info(&bytes).map(|info| (bytes, info)))
}

fn parse_creds_info(bytes: &[u8]) -> Option<CredsInfo> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    // Credentials without the OAuth object are unusable for any purpose.
    value.get("claudeAiOauth")?;
    let access_token = value
        .pointer("/claudeAiOauth/accessToken")
        .and_then(|v| v.as_str())
        .map(String::from);
    let expires_at = value
        .pointer("/claudeAiOauth/expiresAt")
        .and_then(|v| v.as_u64());
    let subscription_type = value
        .pointer("/claudeAiOauth/subscriptionType")
        .and_then(|v| v.as_str())
        .map(String::from);
    let rate_limit_tier = value
        .pointer("/claudeAiOauth/rateLimitTier")
        .and_then(|v| v.as_str())
        .map(String::from);
    Some(CredsInfo {
        access_token,
        expires_at,
        subscription_type,
        rate_limit_tier,
    })
}

/// Write `data` to `path` atomically with mode 0600 from the moment of
/// creation (no post-hoc chmod window).
fn write_secure(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    atomic_write(path, data, Some(0o600))
}

pub(crate) fn access_token(bytes: &[u8]) -> Option<String> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    value
        .pointer("/claudeAiOauth/accessToken")?
        .as_str()
        .filter(|t| !t.is_empty())
        .map(String::from)
}

pub(crate) fn stashed_access_token(name: &str) -> Option<String> {
    access_token(&fs::read(stashed_creds_path(TOOL_CLAUDE, name)?).ok()?)
}

fn stash_creds_bytes(tool: &str, name: &str, data: &[u8]) -> Result<PathBuf> {
    let dst = stashed_creds_path(tool, name).context("cannot determine stash path")?;
    if let Some(parent) = dst.parent() {
        paths::create_private_dir(parent).with_context(|| format!("create {}", redact(parent)))?;
    }
    write_secure(&dst, data).with_context(|| format!("write {}", redact(&dst)))?;
    if let Some(dir) = dst.parent() {
        sync_dir(dir).with_context(|| format!("sync {}", redact(dir)))?;
    }
    Ok(dst)
}

/// Write the stash of `name`. A different login already there may be the only
/// copy of it, so it is kept as a `.previous` file.
fn replace_stash(name: &str, data: &[u8]) -> Result<()> {
    let path = stashed_creds_path(TOOL_CLAUDE, name).context("cannot determine stash path")?;
    match fs::read(&path) {
        Ok(old) if old != data && parse_login(&old).is_some() => {
            let kept = keep_login(name, &old)?;
            eprintln!(
                "Kept the earlier saved login of '{name}' at {}.",
                redact(&kept)
            );
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            return Err(e).with_context(|| format!("read {}", redact(&path)))
        }
        _ => {}
    }
    stash_creds_bytes(TOOL_CLAUDE, name, data)?;
    Ok(())
}

// --- Displaced logins ---

/// The `<owner>.previous[-<n>].credentials.json` files. Names have no dot, so
/// none of them is a stash or belongs to an account `<owner>-...`.
fn previous_files(owner: &str) -> Result<Vec<PathBuf>> {
    let dir = paths::accounts_dir(TOOL_CLAUDE).context("cannot determine the accounts dir")?;
    let entries = match fs::read_dir(&dir) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", redact(&dir))),
    };
    let prefix = format!("{owner}.previous");
    let is_previous = |name: &str| {
        name.strip_prefix(&prefix)
            .and_then(|rest| rest.strip_suffix(STASH_SUFFIX))
            .is_some_and(|n| {
                n.is_empty()
                    || n.strip_prefix('-')
                        .is_some_and(|n| n.parse::<u32>().is_ok())
            })
    };
    let mut files: Vec<PathBuf> = entries
        .flatten()
        .filter(|e| e.file_name().to_str().is_some_and(is_previous))
        .map(|e| e.path())
        .collect();
    // Shorter first, so `-10` follows `-9`.
    files.sort_by_key(|p| (p.as_os_str().len(), p.clone()));
    Ok(files)
}

/// Create the first free `.previous` file of `owner` with `create`, which must
/// fail with `AlreadyExists` instead of overwriting.
fn create_previous(owner: &str, create: impl Fn(&Path) -> std::io::Result<()>) -> Result<PathBuf> {
    let dir = paths::accounts_dir(TOOL_CLAUDE).context("cannot determine the accounts dir")?;
    let mut path = dir.join(format!("{owner}.previous{STASH_SUFFIX}"));
    let mut n = 1;
    loop {
        match create(&path) {
            Ok(()) => break,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                n += 1;
                path = dir.join(format!("{owner}.previous-{n}{STASH_SUFFIX}"));
            }
            Err(e) => return Err(e).with_context(|| format!("create {}", redact(&path))),
        }
    }
    sync_dir(&dir).with_context(|| format!("sync {}", redact(&dir)))?;
    Ok(path)
}

fn holds(path: &Path, login: &Login) -> bool {
    fs::read(path)
        .ok()
        .and_then(|b| parse_login(&b))
        .is_some_and(|l| l.access_token == login.access_token)
}

fn in_a_stash(registry: &Registry, login: &Login) -> bool {
    registry
        .accounts
        .iter()
        .filter_map(|a| stashed_creds_path(TOOL_CLAUDE, &a.name))
        .any(|p| holds(&p, login))
}

fn find_previous(registry: &Registry, login: &Login) -> Result<Option<PathBuf>> {
    let names = registry.accounts.iter().map(|a| a.name.as_str());
    for owner in names.chain([UNKNOWN_OWNER]) {
        if let Some(kept) = previous_files(owner)?.into_iter().find(|p| holds(p, login)) {
            return Ok(Some(kept));
        }
    }
    Ok(None)
}

/// Whether a stash or a `.previous` file holds `login`.
pub(crate) fn is_saved(registry: &Registry, login: &Login) -> Result<bool> {
    Ok(in_a_stash(registry, login) || find_previous(registry, login)?.is_some())
}

/// Save the login `bytes` as a `.previous` file of `owner`, unless one holds it already.
pub(crate) fn keep_login(owner: &str, bytes: &[u8]) -> Result<PathBuf> {
    if let Some(login) = parse_login(bytes) {
        let mut files = previous_files(owner)?.into_iter();
        if let Some(kept) = files.find(|p| holds(p, &login)) {
            return Ok(kept);
        }
    }
    create_previous(owner, |path| create_synced(path, bytes, 0o600))
}

/// Make sure the login `bytes` survives being overwritten. Returns the copy
/// that holds it when no account does; `None` when nothing has to be kept.
fn keep_displaced_login(registry: &Registry, bytes: &[u8]) -> Result<Option<PathBuf>> {
    let Some(login) = parse_login(bytes) else {
        return Ok(None);
    };
    if in_a_stash(registry, &login) {
        return Ok(None);
    }
    if let Some(kept) = find_previous(registry, &login)? {
        return Ok(Some(kept));
    }
    let owner = registry
        .active_account()
        .map_or(UNKNOWN_OWNER, |a| a.name.as_str());
    keep_login(owner, bytes).map(Some)
}

// --- Bootstrap / reconciliation ---

/// Cheap reconciliation pass: keep the active account's vault and plan
/// metadata current with whatever Claude Code wrote to the live login since
/// our last run. This covers the gap where the user runs `claude /login` (or
/// Claude refreshes the token in the background) without subsequently
/// invoking `tku account use` — the fresh tokens would otherwise sit only in
/// the live login and be lost on the next swap-back.
///
/// Called on every `tku` invocation except for `account use` (which runs
/// its own snapshot inline) and `account` subcommands that don't touch
/// credentials. No-op when the live token hasn't changed. The live login's
/// owner is confirmed through the profile API, so without `network` (`tku bar`
/// and friends) the snapshot waits for the next `tku sub`.
pub fn reconcile_live_creds(network: bool) {
    if !network {
        return;
    }
    if let Err(e) = reconcile_with(fetch_account_identity) {
        eprintln!("warning: could not save the live login: {e:#}");
    }
}

fn reconcile_with(lookup: impl Fn(&str, Option<&str>) -> Result<AccountIdentity>) -> Result<()> {
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let Some(account) = registry.active_account() else {
        return Ok(());
    };
    let Some(live_token) = read_current_claude_creds_info().and_then(|i| i.access_token) else {
        return Ok(());
    };
    if stashed_access_token(&account.name).as_deref() != Some(live_token.as_str()) {
        return snapshot_live_into_active_vault(lookup);
    }
    if !account.is_provisional() {
        return Ok(());
    }
    let Ok(identity) = lookup(&live_token, Some(&account.id)) else {
        return Ok(());
    };
    // Another process may have changed the accounts during the call.
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let idx = registry
        .accounts
        .iter()
        .position(|a| a.id == account.id && a.name == account.name);
    if let Some(idx) = idx {
        let live_is_vault = stashed_access_token(&account.name) == Some(live_token);
        confirm_or_backfill(&registry, idx, &identity, live_is_vault);
    }
    Ok(())
}

/// `tku sub` bootstrap: registers the live login as "default" when the
/// registry is empty, resolving its identity through the profile API and
/// anchoring the first switch entry to the earliest record. Kept off the
/// per-command path so `tku bar` and friends never block on the network.
pub fn bootstrap_via_profile_api(claude_records: &[&UsageRecord]) {
    if let Err(e) = bootstrap_with(claude_records, fetch_account_identity) {
        eprintln!("warning: could not register the current account: {e:#}");
    }
}

fn bootstrap_with(
    claude_records: &[&UsageRecord],
    lookup: impl Fn(&str, Option<&str>) -> Result<AccountIdentity>,
) -> Result<()> {
    let Some((bytes, info)) = read_live().ok().flatten() else {
        return Ok(());
    };
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let now_ms = Utc::now().timestamp_millis() as u64;
    let Some(token) = profile_bootstrap_token(&registry, &info, now_ms) else {
        return Ok(());
    };
    let identity = lookup(token, None)
        .context("the profile API lookup failed. Re-run `tku sub` once it is reachable")?;
    // Another process may have registered an account during the call.
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    if !registry.accounts.is_empty() {
        return Ok(());
    }
    let id = identity.id();
    register_default(
        &mut registry,
        earliest_record(claude_records),
        info,
        id.clone(),
        identity.org_uuid,
        Some(identity.oauth_account),
    );
    replace_stash("default", &bytes)?;
    save_registry(TOOL_CLAUDE, &registry)?;
    crate::subscription::adopt_unknown_snapshots(&id);
    Ok(())
}

/// Token to resolve the first account with, or None when there is nothing to
/// do: registry already populated, no token, or an expired token.
fn profile_bootstrap_token<'a>(
    registry: &Registry,
    info: &'a CredsInfo,
    now_ms: u64,
) -> Option<&'a str> {
    if !registry.accounts.is_empty() {
        return None;
    }
    if info.expires_at.is_some_and(|exp| now_ms > exp) {
        return None;
    }
    info.access_token.as_deref()
}

fn earliest_record(claude_records: &[&UsageRecord]) -> DateTime<Utc> {
    claude_records
        .iter()
        .map(|r| r.timestamp)
        .min()
        .unwrap_or_else(Utc::now)
}

fn register_default(
    registry: &mut Registry,
    anchor: DateTime<Utc>,
    info: CredsInfo,
    id: String,
    org_uuid: String,
    oauth_account: Option<serde_json::Value>,
) {
    let now = Utc::now();
    registry.accounts.push(Account {
        name: "default".to_string(),
        id: id.clone(),
        org_uuid,
        added_at: now,
        last_used_at: now,
        subscription_type: info.subscription_type,
        rate_limit_tier: info.rate_limit_tier,
        oauth_account,
    });
    registry.switch_log.push(SwitchEntry {
        at: anchor,
        id,
        name: "default".to_string(),
        source: SwitchSource::Bootstrap,
    });
}

fn short_org(org: &str) -> String {
    org.chars().take(8).collect()
}

// --- Account commands ---

pub(crate) fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() {
        bail!("Account name cannot be empty");
    }
    if name.len() > 64 {
        bail!("Account name is too long (max 64 chars)");
    }
    if name.starts_with('-') {
        bail!("Account name cannot start with '-' (looks like a flag)");
    }
    if !name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        bail!(
            "Account name must match [A-Za-z0-9_-] (no spaces, paths, control chars, or Unicode)"
        );
    }
    Ok(())
}

pub fn add(name: &str) -> Result<()> {
    validate_name(name)?;
    let live = creds::live()?;
    let data = live
        .read()
        .with_context(|| {
            format!(
                "Cannot read the live Claude Code login ({})",
                live.describe()
            )
        })?
        .ok_or_else(|| {
            anyhow!(
                "No Claude Code login found ({}). Sign in to Claude Code first.",
                live.describe()
            )
        })?;
    let info = parse_creds_info(&data)
        .ok_or_else(|| anyhow!("Live credentials ({}) are unparseable", live.describe()))?;
    // Modern Claude Code creds files don't carry `organizationUuid`, so we
    // resolve identity via the profile API using the live access token.
    // We also stash the resulting `oauthAccount` blob so `use_account` can
    // keep `.claude.json` in sync with the swapped credentials — Claude
    // Code only writes that file at first onboarding, never on /login.
    let token = info.access_token.clone().ok_or_else(|| {
        anyhow!(
            "Credentials file has no access token. Sign in to Claude Code first, then try again."
        )
    })?;
    let identity = fetch_account_identity(&token, None)
        .context("Could not fetch account identity from the Anthropic profile API")?;
    add_identity(name, &data, info, &token, identity, stashed_access_token)
}

/// Save the login `data` whose owner is `identity` as account `name`. When an
/// account already owns it, that account's stash is brought up to date instead.
fn add_identity(
    name: &str,
    data: &[u8],
    info: CredsInfo,
    token: &str,
    identity: AccountIdentity,
    stash_token: impl Fn(&str) -> Option<String>,
) -> Result<()> {
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    let already_saved = |existing: &str| {
        let email = identity
            .oauth_account
            .get("emailAddress")
            .and_then(|v| v.as_str())
            .map(|e| format!(" ({e})"))
            .unwrap_or_default();
        anyhow!(
            "This Claude login{email} is already saved as '{existing}'.\n\
             To save a different account, log out of Claude Code and log back in with the other one first:\n  \
               claude /logout\n  \
               claude /login\n  \
               tku account add {name}"
        )
    };
    let saved_as = |owner: &str| {
        if owner != name {
            return Err(already_saved(owner));
        }
        eprintln!("'{name}' holds this login.");
        Ok(())
    };
    let warn_provisional = match add_outcome(&registry, &identity, token, &stash_token) {
        AddOutcome::Duplicate { name: owner } => {
            if refresh_stash(&owner, token, stash_token)? {
                eprintln!("Updated the saved login of '{owner}'.");
            }
            record_implicit_switch(&owner)?;
            return saved_as(&owner);
        }
        AddOutcome::ResolveProvisional { name: owner } => {
            if let Some(account) = registry.accounts.iter_mut().find(|a| a.name == owner) {
                account.oauth_account = Some(identity.oauth_account.clone());
            }
            save_registry(TOOL_CLAUDE, &registry)?;
            resolve_provisional(&owner, &identity.account_uuid)?;
            record_implicit_switch(&owner)?;
            return saved_as(&owner);
        }
        AddOutcome::Register { .. } if registry.find_by_name(name).is_some() => bail!(
            "Account '{name}' already exists. Use `tku account rename` to rename or `tku account remove` to delete."
        ),
        AddOutcome::Register { warn_provisional } => warn_provisional,
    };

    replace_stash(name, data)?;

    let id = identity.id();
    let now = Utc::now();
    let account = Account {
        name: name.to_string(),
        id: id.clone(),
        org_uuid: identity.org_uuid,
        added_at: now,
        last_used_at: now,
        subscription_type: info.subscription_type,
        rate_limit_tier: info.rate_limit_tier,
        oauth_account: Some(identity.oauth_account),
    };
    let (short_id, short_org_uuid) = (account.short_id(), short_org(&account.org_uuid));
    registry.accounts.push(account);
    // Append a switch-log entry so consumers that infer the active account
    // from `latest_switch()` (list, current, subscription keying) see the
    // newly-added account as live. This is correct by construction — `add`
    // can only register the account that owns the currently-live creds.
    // Tagged Implicit because the actual swap happened outside tku at an
    // unknown earlier time; we anchor to `now` since we can't recover it.
    let needs_switch_entry = registry.latest_switch().map(|s| s.id != id).unwrap_or(true);
    if needs_switch_entry {
        registry.switch_log.push(SwitchEntry {
            at: now,
            id: id.clone(),
            name: name.to_string(),
            source: SwitchSource::Implicit,
        });
    }
    save_registry(TOOL_CLAUDE, &registry)?;
    if registry.accounts.len() == 1 {
        crate::subscription::adopt_unknown_snapshots(&id);
    }

    eprintln!("Registered account '{name}' (id: {short_id}, org: {short_org_uuid}).");
    if let Some(other) = warn_provisional {
        eprintln!(
            "warning: '{other}' is saved for the same organization, but its account id is not \
             resolved yet. If it is the same login, run `tku account use {other}` to resolve it, \
             then remove one of the two."
        );
    }
    Ok(())
}

/// Record that the registered account `name` is live, unless it is the latest switch.
fn record_implicit_switch(name: &str) -> Result<()> {
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    let id = registered(&registry, name)?.id;
    if registry.latest_switch().is_some_and(|s| s.id == id) {
        return Ok(());
    }
    registry.switch_log.push(SwitchEntry {
        at: Utc::now(),
        id,
        name: name.to_string(),
        source: SwitchSource::Implicit,
    });
    save_registry(TOOL_CLAUDE, &registry)?;
    eprintln!("Recorded '{name}' as the active account.");
    Ok(())
}

/// Replace the stash of the registered account `name` with the live login, whose
/// token must still be `token`. False when the stash holds that login already.
fn refresh_stash(
    name: &str,
    token: &str,
    stash_token: impl Fn(&str) -> Option<String>,
) -> Result<bool> {
    let Some(_lock) = lock_exec(name)? else {
        bail!(
            "This Claude login belongs to '{name}', which is running in `tku account exec`; \
             its saved login was not updated."
        );
    };
    // Claude Code may have rotated the login during the profile call.
    let live = read_live()?.map(|(bytes, _)| bytes).unwrap_or_default();
    if access_token(&live).as_deref() != Some(token) {
        bail!("The live login changed while it was looked up, run it again.");
    }
    if stash_token(name).as_deref() == Some(token) {
        return Ok(false);
    }
    if parse_login(&live).is_none() {
        bail!("The live login is incomplete; the saved login of '{name}' was not updated.");
    }
    replace_stash(name, &live)?;
    Ok(true)
}

#[derive(Debug, PartialEq, Eq)]
enum AddOutcome {
    /// The login is already saved under `name`.
    Duplicate { name: String },
    /// The provisional account `name` holds this login's token.
    ResolveProvisional { name: String },
    /// Save as a new account; `warn_provisional` names an unresolved account in the same org.
    Register { warn_provisional: Option<String> },
}

fn add_outcome(
    registry: &Registry,
    identity: &AccountIdentity,
    live_token: &str,
    stash_token: impl Fn(&str) -> Option<String>,
) -> AddOutcome {
    if let Some(existing) = registry.find_by_id(&identity.id()) {
        return AddOutcome::Duplicate {
            name: existing.name.clone(),
        };
    }
    let Some(provisional) = registry
        .accounts
        .iter()
        .find(|a| a.is_provisional() && a.org_uuid == identity.org_uuid)
    else {
        return AddOutcome::Register {
            warn_provisional: None,
        };
    };
    let name = provisional.name.clone();
    if stash_token(&name).as_deref() == Some(live_token) {
        AddOutcome::ResolveProvisional { name }
    } else {
        AddOutcome::Register {
            warn_provisional: Some(name),
        }
    }
}

/// Rekey the provisional account `name` to `account_uuid` in its org and save
/// the registry. False when the rekey was not possible; the registry is unchanged then.
fn resolve_provisional(name: &str, account_uuid: &str) -> Result<bool> {
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    let Some((old, new)) = registry
        .find_by_name(name)
        .filter(|a| a.is_provisional())
        .map(|a| (a.id.clone(), account_key(account_uuid, &a.org_uuid)))
    else {
        return Ok(false);
    };
    if let Some(other) = registry.find_by_id(&new) {
        eprintln!(
            "warning: account id {} already belongs to '{}'; leaving '{name}' unresolved",
            other.short_id(),
            other.name
        );
        return Ok(false);
    }
    let mut store = crate::storage::default_storage();
    rekey(&mut registry, store.as_mut(), &old, &new);
    if !store.flush() {
        eprintln!(
            "tku: warning: record cache not written; '{name}' stays unresolved until the next run"
        );
        return Ok(false);
    }
    // Writing the record cache takes long enough for another process to save the registry.
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    registry.rekey_ids(&old, &new);
    save_registry(TOOL_CLAUDE, &registry)?;
    Ok(true)
}

/// True when `identity` is the account at `idx`. A provisional account is
/// resolved to `identity` only when it is the sole provisional account of that
/// org and `live_is_vault` says the live token is the one in its stash.
fn confirm_or_backfill(
    registry: &Registry,
    idx: usize,
    identity: &AccountIdentity,
    live_is_vault: bool,
) -> bool {
    let account = &registry.accounts[idx];
    if identity.id() == account.id {
        return true;
    }
    if !live_is_vault || !account.is_provisional() || account.org_uuid != identity.org_uuid {
        return false;
    }
    let same_org = registry
        .accounts
        .iter()
        .filter(|a| a.is_provisional() && a.org_uuid == identity.org_uuid)
        .count();
    if same_org != 1 {
        return false;
    }
    resolve_provisional(&account.name, &identity.account_uuid).unwrap_or_else(|e| {
        eprintln!(
            "warning: could not resolve the id of '{}': {e:#}",
            account.name
        );
        false
    })
}

/// Account without a stored `oauthAccount` blob that the live `ids` belong to:
/// the one with that account id, or the sole provisional account of that org
/// whose stash holds `live_token`.
fn capture_target(
    registry: &Registry,
    ids: &OauthIds,
    live_token: Option<&str>,
    stash_token: impl Fn(&str) -> Option<String>,
) -> Option<usize> {
    if let Some(id) = ids.id() {
        if let Some(idx) = registry.accounts.iter().position(|a| a.id == id) {
            return registry.accounts[idx]
                .oauth_account
                .is_none()
                .then_some(idx);
        }
    }
    let org = ids.org_uuid.as_deref()?;
    let live_token = live_token?;
    let mut same_org = registry
        .accounts
        .iter()
        .enumerate()
        .filter(|(_, a)| a.is_provisional() && a.org_uuid == org);
    let (idx, account) = same_org.next()?;
    if same_org.next().is_some() || account.oauth_account.is_some() {
        return None;
    }
    (stash_token(&account.name).as_deref() == Some(live_token)).then_some(idx)
}

pub fn use_account(name: &str) -> Result<()> {
    use_account_with(name, fetch_account_identity)
}

fn use_account_with(
    name: &str,
    lookup: impl Fn(&str, Option<&str>) -> Result<AccountIdentity>,
) -> Result<()> {
    validate_name(name)?;
    registered(&try_load_registry(TOOL_CLAUDE)?, name)?;

    // Best effort: a rotated login that cannot be attributed to the active
    // account is kept as a displaced login below.
    if let Err(e) = snapshot_live_into_active_vault(&lookup) {
        eprintln!("warning: could not save the live login to the active account: {e:#}");
    }

    let (lock, mut registry) = lock_account(name)?;
    recover_logins(&registry, &registered(&registry, name)?)?;
    let src = stashed_creds_path(TOOL_CLAUDE, name).context("cannot determine stash path")?;
    let data = fs::read(&src)
        .with_context(|| format!("cannot read the saved login of '{name}' ({})", redact(&src)))?;
    let live = creds::live()?;
    let live_bytes = live
        .read()
        .with_context(|| format!("cannot read the live login ({})", live.describe()))?;
    if let Some(bytes) = &live_bytes {
        serde_json::from_slice::<serde_json::Value>(bytes).with_context(|| {
            format!(
                "the live login ({}) is not valid JSON; not overwriting it",
                live.describe()
            )
        })?;
        if let Some(kept) = keep_displaced_login(&registry, bytes)
            .context("cannot keep a copy of the live login; not switching")?
        {
            eprintln!(
                "The live login is not saved under any account. A copy is at {}.\n\
                 To get it back:\n  \
                   tku account list    # saves the login that is live by then; go on only if it prints no warning\n  \
                   {}\n  \
                   tku account add <new name>",
                redact(&kept),
                live.restore_command(&kept)
            );
        }
    }

    // `~/.claude.json` may hold the only identity of an account whose stashed
    // token is too old for the profile API.
    if let Some(blob) = read_current_claude_oauth_account() {
        let live_token = live_bytes.as_deref().and_then(access_token);
        let target = OauthIds::from_blob(&blob).and_then(|ids| {
            capture_target(&registry, &ids, live_token.as_deref(), stashed_access_token)
        });
        if let Some(idx) = target {
            registry.accounts[idx].oauth_account = Some(blob);
        }
    }

    let live_token = live_bytes.as_deref().and_then(access_token);
    live.replace(&data, live_token.as_deref())
        .with_context(|| format!("cannot switch to '{name}'"))?;

    let account = registered(&registry, name)?;
    let previous = registry
        .active_account()
        .map_or("an unknown account".to_string(), |a| {
            format!("'{}'", a.name)
        });
    let now = Utc::now();
    registry.switch_log.push(SwitchEntry {
        at: now,
        id: account.id.clone(),
        name: name.to_string(),
        source: SwitchSource::Explicit,
    });
    if let Some(a) = registry.accounts.iter_mut().find(|a| a.name == name) {
        a.last_used_at = now;
    }
    let saved = save_registry(TOOL_CLAUDE, &registry);
    if let Some(blob) = &account.oauth_account {
        if let Err(e) = apply_oauth_account_to_claude_config(blob) {
            eprintln!("warning: could not update ~/.claude.json: {e:#}");
        }
    }
    drop(lock);
    saved.with_context(|| {
        format!(
            "Claude Code is logged in as '{name}', but the switch was not recorded: usage still \
             counts for {previous} until `tku account use {name}` succeeds"
        )
    })?;
    eprintln!(
        "Switched to '{name}' (org: {}).",
        short_org(&account.org_uuid)
    );

    if account.oauth_account.is_none() || account.is_provisional() {
        if let Err(e) = backfill_identity(&account, &data, lookup) {
            eprintln!("warning: could not save the identity of '{name}': {e:#}");
        }
    }
    Ok(())
}

/// Look up the identity of `account`, whose login `data` was just made live.
/// Resolving a provisional id takes the exec lock, so the caller must not hold it.
fn backfill_identity(
    account: &Account,
    data: &[u8],
    lookup: impl Fn(&str, Option<&str>) -> Result<AccountIdentity>,
) -> Result<()> {
    let found = access_token(data)
        .context("the saved login has no access token")
        .and_then(|token| lookup(&token, Some(&account.id)));
    let identity = match found {
        Ok(identity) => identity,
        Err(_) if account.oauth_account.is_some() => return Ok(()),
        Err(e) => {
            return Err(e).context(
                "Claude Code's UI shows the previous account until you launch claude once and \
                 re-run this command",
            )
        }
    };
    // Another process may have changed the accounts during the call.
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    let still_active = registry
        .latest_switch()
        .is_some_and(|s| s.id == account.id && s.name == account.name);
    let Some(stored) = registry
        .accounts
        .iter_mut()
        .find(|a| a.id == account.id && a.name == account.name)
    else {
        return Ok(());
    };
    stored.oauth_account = Some(identity.oauth_account.clone());
    save_registry(TOOL_CLAUDE, &registry)?;
    if still_active {
        if let Err(e) = apply_oauth_account_to_claude_config(&identity.oauth_account) {
            eprintln!("warning: could not update ~/.claude.json: {e:#}");
        }
    }
    if account.is_provisional() && identity.org_uuid == account.org_uuid {
        resolve_provisional(&account.name, &identity.account_uuid)?;
    }
    Ok(())
}

/// Read the current `oauthAccount` object from `~/.claude.json`,
/// if present. Used by the pre-swap migration to capture the originally-
/// onboarded account's identity before it gets overwritten.
fn read_current_claude_oauth_account() -> Option<serde_json::Value> {
    read_oauth_account_at(&BaseDirs::new()?.home_dir().join(".claude.json"))
}

fn read_oauth_account_at(path: &Path) -> Option<serde_json::Value> {
    let data = fs::read(path).ok()?;
    let mut value: serde_json::Value = serde_json::from_slice(&data).ok()?;
    value.get_mut("oauthAccount").map(serde_json::Value::take)
}

/// Copy the live login into the stash of the active account and refresh that
/// account's plan fields.
///
/// - No-op when there is no complete live login or the stash already holds its token.
/// - The profile API must attribute the live login to the active account.
///   Otherwise the stash stays as it is, with a warning. Comparing plans
///   instead would mix up two accounts on the same plan.
/// - No-op when another switch was recorded during that call.
fn snapshot_live_into_active_vault(
    lookup: impl Fn(&str, Option<&str>) -> Result<AccountIdentity>,
) -> Result<()> {
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let (Some(switch), Some(account)) = (registry.latest_switch(), registry.active_account())
    else {
        return Ok(());
    };
    let Some((live_bytes, info)) = read_live()? else {
        return Ok(());
    };
    let Some(login) = parse_login(&live_bytes) else {
        return Ok(());
    };
    if stashed_access_token(&account.name).as_deref() == Some(login.access_token.as_str()) {
        return Ok(());
    }
    // The live token may belong to another login; its profile is cached under its own id.
    let identity = match lookup(&login.access_token, None) {
        Ok(identity) => identity,
        Err(e) => {
            eprintln!(
                "warning: the profile API could not confirm the owner of the live login ({e:#}); \
                 the saved login of '{}' was not updated.",
                account.name
            );
            return Ok(());
        }
    };

    // Another process may have switched, renamed or removed accounts during the call.
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    if registry
        .latest_switch()
        .is_none_or(|s| (s.at, &s.id) != (switch.at, &switch.id))
    {
        return Ok(());
    }
    let Some(idx) = registry.accounts.iter().position(|a| a.id == switch.id) else {
        return Ok(());
    };
    let name = registry.accounts[idx].name.clone();
    if !confirm_or_backfill(&registry, idx, &identity, false) {
        let why = if registry.accounts[idx].is_provisional() {
            "may not belong"
        } else {
            "does not belong"
        };
        eprintln!(
            "warning: the live login {why} to the active account '{name}', so its saved login \
             was not updated. Run `tku account add <new name>` to save the live login."
        );
        return Ok(());
    }

    stash_creds_bytes(TOOL_CLAUDE, &name, &live_bytes)?;
    let account = &mut registry.accounts[idx];
    if info.subscription_type.is_some() {
        account.subscription_type = info.subscription_type;
    }
    if info.rate_limit_tier.is_some() {
        account.rate_limit_tier = info.rate_limit_tier;
    }
    save_registry(TOOL_CLAUDE, &registry)
}

/// Patch `~/.claude.json` so its `oauthAccount` key matches `blob`.
/// Preserves all other fields (projects, onboarding state, etc). Atomic.
fn apply_oauth_account_to_claude_config(blob: &serde_json::Value) -> Result<()> {
    let path = BaseDirs::new()
        .map(|b| b.home_dir().join(".claude.json"))
        .ok_or_else(|| anyhow!("cannot determine ~/.claude.json path"))?;
    apply_oauth_account_to_config(&path, Some(blob))
}

/// Patch the Claude config at `path` so its `oauthAccount` key matches `blob`,
/// or is absent without one, preserving all other fields (projects, onboarding state, etc). Atomic.
/// Used both for the global `~/.claude.json` and for an isolated
/// `$CLAUDE_CONFIG_DIR/.claude.json` seeded by `account exec`.
pub(crate) fn apply_oauth_account_to_config(
    path: &Path,
    blob: Option<&serde_json::Value>,
) -> Result<()> {
    let mut value: serde_json::Value = match fs::read_to_string(path) {
        Ok(data) => {
            serde_json::from_str(&data).with_context(|| format!("parse {}", redact(path)))?
        }
        // Missing file is fine — Claude Code will recreate on next launch.
        // We still write our oauthAccount so the next launch sees the right
        // identity from the start.
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => serde_json::json!({}),
        Err(e) => return Err(anyhow!("read {}: {}", redact(path), e)),
    };
    let Some(obj) = value.as_object_mut() else {
        bail!("{} is not a JSON object", redact(path));
    };
    match blob {
        Some(blob) => obj.insert("oauthAccount".to_string(), blob.clone()),
        None => obj.remove("oauthAccount"),
    };
    let serialized = serde_json::to_string_pretty(&value).context("serialize claude config")?;
    // 0o600: `oauthAccount` carries email + org name + UUIDs. Even though
    // there's no bearer token in this file, world-readable identity leakage
    // is gratuitous on a multi-user box.
    atomic_write(path, serialized.as_bytes(), Some(0o600))
        .with_context(|| format!("write {}", redact(path)))?;
    Ok(())
}

pub fn list(offline: bool) -> Result<()> {
    // Pick up any token / plan changes that happened outside tku since the
    // last run, so the displayed plan and "active" marker reflect reality
    // instead of whatever was captured at `add` time.
    reconcile_live_creds(!offline);
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let active_id = registry.latest_switch().map(|s| s.id.as_str());

    if registry.accounts.is_empty() {
        eprintln!("No accounts registered.");
        eprintln!();
        eprintln!("Run `tku sub` once to auto-register your current account as 'default',");
        eprintln!("or `tku account add <name>` to register under a custom name.");
        return Ok(());
    }

    println!("Accounts (claude):");
    for a in &registry.accounts {
        let marker = if active_id == Some(a.id.as_str()) {
            "*"
        } else {
            " "
        };
        let plan = format_plan(a.subscription_type.as_deref(), a.rate_limit_tier.as_deref());
        println!(
            "  {} {:<20} id: {}  org: {}  {}",
            marker,
            a.name,
            a.short_id(),
            short_org(&a.org_uuid),
            plan
        );
    }
    println!();
    println!("* = currently active");
    Ok(())
}

pub fn current(offline: bool) -> Result<()> {
    reconcile_live_creds(!offline);
    let registry = try_load_registry(TOOL_CLAUDE)?;
    let info = read_current_claude_creds_info();

    match info {
        Some(info) => {
            let plan = format_plan(
                info.subscription_type.as_deref(),
                info.rate_limit_tier.as_deref(),
            );
            match registry.latest_switch() {
                Some(latest) => match registry.find_by_id(&latest.id) {
                    Some(a) => println!(
                        "Active: {} (id: {}, org: {}, {})",
                        a.name,
                        a.short_id(),
                        short_org(&a.org_uuid),
                        plan
                    ),
                    None => println!("Active: {} ({plan})", latest.name),
                },
                None => println!("Active: <unknown> ({plan})"),
            }
        }
        None => {
            eprintln!("No active Claude credentials found.");
        }
    }
    Ok(())
}

pub fn rename(old: &str, new: &str) -> Result<()> {
    validate_name(old)?;
    validate_name(new)?;
    if old == new {
        bail!("Old and new names are identical");
    }

    let (_lock, mut registry) = lock_account(old)?;
    if registry.find_by_name(new).is_some() {
        bail!("Account '{new}' already exists.");
    }
    // A Keychain item is named after its dir's path, so it cannot move with the dir.
    if cfg!(target_os = "macos") {
        recover_logins(&registry, &registered(&registry, old)?)?;
    }

    let old_path = stashed_creds_path(TOOL_CLAUDE, old).context("stash path")?;
    let new_path = stashed_creds_path(TOOL_CLAUDE, new).context("stash path")?;
    if new_path.symlink_metadata().is_ok() {
        bail!(
            "{} exists but belongs to no account. Move it away first.",
            redact(&new_path)
        );
    }
    let spawn_dir = paths::spawn_dir(TOOL_CLAUDE).context("spawn dir")?;
    let (old_dir, new_dir) = (spawn_dir.join(old), spawn_dir.join(new));
    let (old_exec, new_exec) = (creds::isolated(&old_dir), creds::isolated(&new_dir));
    let exec_login = if old_dir.exists() {
        old_exec.read()?.filter(|b| parse_login(b).is_some())
    } else {
        None
    };
    if exec_login.is_some() && new_dir.exists() && new_exec.read()?.is_some() {
        bail!(
            "A login of an earlier '{new}' is still in {}. Move it away first.",
            new_exec.describe()
        );
    }

    for a in registry.accounts.iter_mut() {
        if a.name == old {
            a.name = new.to_string();
        }
    }
    for e in registry.switch_log.iter_mut() {
        if e.name == old {
            e.name = new.to_string();
        }
    }

    let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut step = || -> Result<()> {
        if let Some(login) = &exec_login {
            paths::create_private_dir(&new_dir)
                .with_context(|| format!("create {}", redact(&new_dir)))?;
            delete_login(&new_dir)?;
            // Before the login, which must never be there without its identity.
            let identity = old_dir.join(".claude.json");
            match fs::read(&identity) {
                Ok(data) => write_secure(&new_dir.join(".claude.json"), &data)?,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e).with_context(|| format!("read {}", redact(&identity))),
            }
            new_exec.write(login)?;
        }
        for file in previous_files(old)? {
            let to = create_previous(new, |to| fs::hard_link(&file, to))?;
            fs::remove_file(&file).with_context(|| format!("remove {}", redact(&file)))?;
            moved.push((file, to));
        }
        let mut rename = |from: PathBuf, to: PathBuf| -> Result<()> {
            fs::rename(&from, &to)
                .with_context(|| format!("rename {} → {}", redact(&from), redact(&to)))?;
            moved.push((from, to));
            Ok(())
        };
        for dir in crate::spawn::exec_dirs(old)? {
            let name = dir.file_name().unwrap_or_default().to_string_lossy();
            if let Some(rest) = name.strip_prefix(&format!(".{old}.")) {
                let to = spawn_dir.join(format!(".{new}.{rest}"));
                rename(dir, to)?;
            }
        }
        if old_path.exists() {
            rename(old_path.clone(), new_path.clone())?;
        }
        save_registry(TOOL_CLAUDE, &registry)
    };
    if let Err(e) = step() {
        for (from, to) in moved.iter().rev() {
            if let Err(e) = fs::rename(to, from) {
                eprintln!("warning: could not move {} back: {e}", redact(to));
            }
        }
        if exec_login.is_some() {
            let _ = delete_login(&new_dir);
        }
        return Err(e);
    }
    if old_dir.exists() {
        if let Err(e) = delete_login(&old_dir) {
            eprintln!("warning: could not remove {}: {e:#}", old_exec.describe());
        }
    }

    eprintln!("Renamed '{old}' → '{new}'.");
    Ok(())
}

pub fn remove(name: &str, force: bool) -> Result<()> {
    validate_name(name)?;
    let (_lock, mut registry) = lock_account(name)?;

    // Removing the live account would delete the only saved copy *and* leave
    // the live login in an unsaved state — easy to do by accident.
    if !force && is_active(&registry, name) {
        bail!(
            "'{name}' is the currently-active account. Switch away first with `tku account use <other>`,\n\
             or pass --force to remove it anyway (the live login will stay in place but\n\
             won't be saved anywhere)."
        );
    }

    // The registry comes last, so a failed removal can be repeated.
    for dir in crate::spawn::exec_dirs(name)? {
        delete_login(&dir)?;
    }
    let stash = stashed_creds_path(TOOL_CLAUDE, name).context("stash path")?;
    for path in previous_files(name)?.into_iter().chain([stash]) {
        match fs::remove_file(&path) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                return Err(e).with_context(|| format!("remove {}", redact(&path)))
            }
            _ => {}
        }
    }
    registry.accounts.retain(|a| a.name != name);
    save_registry(TOOL_CLAUDE, &registry)?;

    eprintln!("Removed account '{name}'.");
    eprintln!("Switch log entries preserved for historical attribution.");
    Ok(())
}

/// Move everything keyed by account id `old` to `new`: exec transcripts,
/// registry, record cache, snapshots and profile cache. Each step warns and
/// continues on failure. The caller saves the registry and flushes the store.
pub fn rekey(
    registry: &mut Registry,
    store: &mut dyn crate::storage::Storage,
    old: &str,
    new: &str,
) {
    match registry.find_by_id(old).map(|a| a.name.clone()) {
        Some(name) => {
            if let Err(e) = rekey_transcripts(&name, old, new) {
                eprintln!("tku: warning: could not move exec transcripts of '{name}': {e:#}");
            }
        }
        None => eprintln!("tku: warning: no account with id {old}; exec transcripts left in place"),
    }

    registry.rekey_ids(old, new);

    let old_dir = paths::spawn_transcripts_dir(TOOL_CLAUDE, old);
    let new_dir = paths::spawn_transcripts_dir(TOOL_CLAUDE, new);
    // Remapping while the old directory remains would count its files twice.
    let dirs = match (old_dir, new_dir) {
        (Some(o), Some(n)) if !o.exists() => Some((o, n)),
        _ => None,
    };
    store.rekey_account(
        old,
        new,
        dirs.as_ref().map(|(o, _)| o.as_path()),
        dirs.as_ref().map(|(_, n)| n.as_path()),
    );

    if let Err(e) = crate::subscription::rekey_snapshots(old, new) {
        eprintln!("tku: warning: could not move subscription snapshots: {e:#}");
    }
    if let Err(e) = rekey_profile_cache(old, new) {
        eprintln!("tku: warning: could not move the profile cache: {e:#}");
    }
}

/// Rekeys every account whose cached blob names its account UUID from the org
/// UUID to `<account_uuid>@<org_uuid>`, then marks the registry version 2.
pub const ACCOUNT_IDS: crate::migrate::Migration = crate::migrate::Migration {
    label: "account ids",
    pending: account_ids_pending,
    run: migrate_account_ids,
};

fn account_ids_pending() -> bool {
    let registry = load_registry(TOOL_CLAUDE);
    registry.version < REGISTRY_VERSION && !registry.accounts.is_empty()
}

fn migrate_account_ids(progress: &crate::progress::Progress) -> Result<String> {
    let mut registry = try_load_registry(TOOL_CLAUDE)?;
    let pairs: Vec<(String, String)> = registry
        .accounts
        .iter()
        .filter_map(|a| {
            let new = account_key(a.blob_account_uuid()?, &a.org_uuid);
            (new != a.id).then(|| (a.id.clone(), new))
        })
        .collect();
    if !pairs.is_empty() {
        progress.show("Loading the record cache...");
        let mut store = crate::storage::default_storage();
        for (i, (old, new)) in pairs.iter().enumerate() {
            progress.count("Rekeying accounts", i + 1, pairs.len());
            rekey(&mut registry, store.as_mut(), old, new);
        }
        progress.show("Writing the record cache...");
        if !store.flush() {
            bail!("record cache not written");
        }
    }

    registry.version = REGISTRY_VERSION;
    save_registry(TOOL_CLAUDE, &registry).context("save the account registry")?;

    let mut summary = format!("rekeyed {} account(s)", pairs.len());
    let unresolved: Vec<&str> = registry
        .accounts
        .iter()
        .filter(|a| a.is_provisional())
        .map(|a| a.name.as_str())
        .collect();
    if !unresolved.is_empty() {
        summary.push_str(&format!(
            "; no account UUID cached yet for {} (`tku account use <name>` resolves it)",
            unresolved.join(", ")
        ));
    }
    Ok(summary)
}

fn rekey_transcripts(name: &str, old: &str, new: &str) -> Result<()> {
    let Some(root) = paths::transcripts_dir(TOOL_CLAUDE) else {
        return Ok(());
    };
    let (from, to) = (root.join(old), root.join(new));
    if !from.exists() {
        return Ok(());
    }
    // Shares the `account exec` lock so a session cannot link into `from` mid-rename.
    let Some(_lock) = lock_exec(name)? else {
        eprintln!(
            "tku: warning: '{name}' is running in `tku account exec`; {} was not moved",
            redact(&from)
        );
        return Ok(());
    };
    if to.exists() {
        eprintln!(
            "tku: warning: both {} and {} exist; leaving both in place",
            redact(&from),
            redact(&to)
        );
        return Ok(());
    }
    fs::rename(&from, &to).with_context(|| format!("rename {} to {}", redact(&from), redact(&to)))
}

fn rekey_profile_cache(old: &str, new: &str) -> Result<()> {
    let (Some(from), Some(to)) = (
        paths::profile_cache_file(old),
        paths::profile_cache_file(new),
    ) else {
        return Ok(());
    };
    if !from.exists() {
        return Ok(());
    }
    if to.exists() {
        fs::remove_file(&from).with_context(|| format!("remove {}", redact(&from)))
    } else {
        fs::rename(&from, &to)
            .with_context(|| format!("rename {} to {}", redact(&from), redact(&to)))
    }
}

fn is_active(registry: &Registry, name: &str) -> bool {
    match (registry.latest_switch(), registry.find_by_name(name)) {
        (Some(latest), Some(account)) => latest.id == account.id,
        _ => false,
    }
}

fn format_plan(sub_type: Option<&str>, rate_tier: Option<&str>) -> String {
    crate::subscription::format_plan_label(sub_type, rate_tier)
}

#[cfg(test)]
pub(crate) mod test_support {
    use super::{Account, Registry, SwitchEntry, SwitchSource};
    use crate::types::{Provider, UsageRecord};
    use chrono::{DateTime, Duration, TimeZone, Utc};

    pub(crate) fn ts(hour: i64) -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap() + Duration::hours(hour)
    }

    /// "alice" (acct-a@org-1) and "bob" (acct-b@org-1); alice from hour 0, bob from 1, alice from 2.
    pub(crate) fn same_org_registry() -> Registry {
        let account = |name: &str, id: &str| Account {
            name: name.into(),
            id: id.into(),
            org_uuid: "org-1".into(),
            added_at: ts(0),
            last_used_at: ts(0),
            subscription_type: None,
            rate_limit_tier: None,
            oauth_account: None,
        };
        let switch = |hour, name: &str, id: &str| SwitchEntry {
            at: ts(hour),
            id: id.into(),
            name: name.into(),
            source: SwitchSource::Explicit,
        };
        Registry {
            accounts: vec![
                account("alice", "acct-a@org-1"),
                account("bob", "acct-b@org-1"),
            ],
            switch_log: vec![
                switch(0, "alice", "acct-a@org-1"),
                switch(1, "bob", "acct-b@org-1"),
                switch(2, "alice", "acct-a@org-1"),
            ],
            ..Registry::default()
        }
    }

    pub(crate) fn record(tag: Option<&str>, timestamp: DateTime<Utc>) -> UsageRecord {
        UsageRecord {
            provider: Provider::Claude,
            session_id: "s".into(),
            timestamp,
            project: "p".into(),
            model: "opus".into(),
            message_id: "m".into(),
            request_id: "r".into(),
            input_tokens: 1,
            output_tokens: 1,
            cache_creation_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_read_input_tokens: 0,
            fast_mode: false,
            account_uuid: tag.map(String::from),
            aggregate: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info() -> CredsInfo {
        CredsInfo {
            access_token: Some("tok".to_string()),
            expires_at: Some(2_000),
            subscription_type: Some("max".to_string()),
            rate_limit_tier: None,
        }
    }

    #[test]
    fn profile_bootstrap_runs_only_for_an_empty_registry_with_a_live_token() {
        let empty = Registry::default();
        assert_eq!(profile_bootstrap_token(&empty, &info(), 1_000), Some("tok"));

        let mut populated = Registry::default();
        register_default(
            &mut populated,
            Utc::now(),
            info(),
            "acct-1@org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        assert_eq!(profile_bootstrap_token(&populated, &info(), 1_000), None);

        let expired = info();
        assert_eq!(profile_bootstrap_token(&empty, &expired, 3_000), None);

        let no_token = CredsInfo {
            access_token: None,
            ..info()
        };
        assert_eq!(profile_bootstrap_token(&empty, &no_token, 1_000), None);
    }

    #[test]
    fn register_default_anchors_switch_to_earliest_record() {
        let mut registry = Registry::default();
        let anchor = DateTime::parse_from_rfc3339("2025-01-02T03:04:05Z")
            .unwrap()
            .with_timezone(&Utc);
        let oauth = serde_json::json!({ "organizationUuid": "org-1" });
        register_default(
            &mut registry,
            anchor,
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            Some(oauth.clone()),
        );
        let account = &registry.accounts[0];
        assert_eq!(account.name, "default");
        assert_eq!(account.id, "org-1");
        assert_eq!(account.org_uuid, "org-1");
        assert!(account.is_provisional());
        assert_eq!(account.subscription_type.as_deref(), Some("max"));
        assert_eq!(account.oauth_account, Some(oauth));
        let switch = registry.latest_switch().unwrap();
        assert_eq!(switch.at, anchor);
        assert_eq!(switch.id, "org-1");
        assert_eq!(switch.source, SwitchSource::Bootstrap);
    }

    #[test]
    fn register_default_sets_id_and_org_separately() {
        let mut registry = Registry::default();
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "acct-1@org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        let account = &registry.accounts[0];
        assert_eq!(account.id, "acct-1@org-1");
        assert_eq!(account.org_uuid, "org-1");
        assert!(!account.is_provisional());
        assert_eq!(registry.latest_switch().unwrap().id, "acct-1@org-1");
    }

    fn identity(account_uuid: &str, org_uuid: &str) -> AccountIdentity {
        AccountIdentity {
            account_uuid: account_uuid.to_string(),
            org_uuid: org_uuid.to_string(),
            oauth_account: serde_json::json!({ "accountUuid": account_uuid }),
        }
    }

    /// Registry with one provisional account "work" in org-1.
    fn provisional_registry() -> Registry {
        let mut registry = Registry::default();
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        registry.accounts[0].name = "work".to_string();
        registry
    }

    fn stash(token: &'static str) -> impl Fn(&str) -> Option<String> {
        move |name| (name == "work").then(|| token.to_string())
    }

    #[test]
    fn add_outcome_resolves_provisional_on_token_match() {
        let registry = provisional_registry();
        assert_eq!(
            add_outcome(&registry, &identity("acct-1", "org-1"), "tok", stash("tok")),
            AddOutcome::ResolveProvisional {
                name: "work".to_string()
            }
        );
    }

    #[test]
    fn add_outcome_registers_new_same_org_account_with_warning() {
        let registry = provisional_registry();
        assert_eq!(
            add_outcome(
                &registry,
                &identity("acct-2", "org-1"),
                "tok-2",
                stash("tok")
            ),
            AddOutcome::Register {
                warn_provisional: Some("work".to_string())
            }
        );
        assert_eq!(
            add_outcome(
                &registry,
                &identity("acct-3", "org-2"),
                "tok-3",
                stash("tok")
            ),
            AddOutcome::Register {
                warn_provisional: None
            }
        );
    }

    #[test]
    fn add_outcome_rejects_duplicate_id() {
        let mut registry = provisional_registry();
        registry.rekey_ids("org-1", "acct-1@org-1");
        assert_eq!(
            add_outcome(
                &registry,
                &identity("acct-1", "org-1"),
                "tok-new",
                stash("tok")
            ),
            AddOutcome::Duplicate {
                name: "work".to_string()
            }
        );
        assert_eq!(
            add_outcome(
                &registry,
                &identity("acct-2", "org-1"),
                "tok-2",
                stash("tok")
            ),
            AddOutcome::Register {
                warn_provisional: None
            }
        );
    }

    #[test]
    fn add_outcome_registers_same_person_in_another_org() {
        let mut registry = provisional_registry();
        registry.rekey_ids("org-1", "acct-1@org-1");
        assert_eq!(
            add_outcome(
                &registry,
                &identity("acct-1", "org-2"),
                "tok-2",
                stash("tok")
            ),
            AddOutcome::Register {
                warn_provisional: None
            }
        );
    }

    #[test]
    fn account_key_pairs_account_and_org() {
        assert_eq!(account_key("acct-1", "org-1"), "acct-1@org-1");
        assert_eq!(identity("acct-1", "org-1").id(), "acct-1@org-1");
        assert_eq!(
            ids(Some("acct-1"), "org-1").id().as_deref(),
            Some("acct-1@org-1")
        );
        assert_eq!(ids(None, "org-1").id(), None);

        let mut registry = provisional_registry();
        let org = "0b5e2d7c-1111-4222-8333-944455556666";
        registry.accounts[0].org_uuid = org.to_string();
        registry.accounts[0].id = org.to_string();
        assert_eq!(registry.accounts[0].short_id(), "0b5e2d7c");
        registry.accounts[0].id = account_key("7f3a9c1e-aaaa-4bbb-8ccc-dddd00001111", org);
        assert_eq!(registry.accounts[0].short_id(), "7f3a9c1e");
    }

    #[test]
    fn v1_registry_loads_with_id_equal_org() {
        let json = r#"{
            "version": 1,
            "accounts": [{
                "name": "work",
                "org_uuid": "org-1",
                "added_at": "2025-01-01T00:00:00Z",
                "last_used_at": "2025-01-02T00:00:00Z",
                "oauth_account": { "accountUuid": "acct-1", "organizationUuid": "org-1" }
            }],
            "switch_log": [
                { "at": "2025-01-01T00:00:00Z", "org_uuid": "org-1", "name": "work", "source": "bootstrap" },
                { "at": "2025-01-02T00:00:00Z", "org_uuid": "org-2", "name": "other", "source": "implicit" }
            ]
        }"#;
        let registry: Registry = serde_json::from_str(json).unwrap();
        assert_eq!(registry.version, 1);
        let account = &registry.accounts[0];
        assert_eq!(account.id, "org-1");
        assert_eq!(account.org_uuid, "org-1");
        assert!(account.is_provisional());
        assert_eq!(account.blob_account_uuid(), Some("acct-1"));
        let ids: Vec<&str> = registry.switch_log.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(ids, ["org-1", "org-2"]);
        assert!(registry.find_by_id("org-1").is_some());
    }

    #[test]
    fn v2_registry_roundtrips_id() {
        let at = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let registry = Registry {
            version: REGISTRY_VERSION,
            accounts: vec![Account {
                name: "work".to_string(),
                id: "acct-1@org-1".to_string(),
                org_uuid: "org-1".to_string(),
                added_at: at,
                last_used_at: at,
                subscription_type: None,
                rate_limit_tier: None,
                oauth_account: None,
            }],
            switch_log: vec![SwitchEntry {
                at,
                id: "acct-1@org-1".to_string(),
                name: "work".to_string(),
                source: SwitchSource::Explicit,
            }],
        };
        let json = serde_json::to_string(&registry).unwrap();
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["accounts"][0]["id"], "acct-1@org-1");
        assert_eq!(value["switch_log"][0]["id"], "acct-1@org-1");
        assert!(value["switch_log"][0].get("org_uuid").is_none());

        let back: Registry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.version, 2);
        assert_eq!(back.accounts[0].id, "acct-1@org-1");
        assert_eq!(back.accounts[0].org_uuid, "org-1");
        assert!(!back.accounts[0].is_provisional());
        assert_eq!(back.switch_log[0].id, "acct-1@org-1");
    }

    #[test]
    fn rekey_ids_rewrites_account_and_its_switch_entries_only() {
        let mut registry = Registry::default();
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-2".to_string(),
            "org-2".to_string(),
            None,
        );
        registry.accounts[1].name = "other".to_string();

        assert!(registry.rekey_ids("org-1", "acct-1@org-1"));
        assert_eq!(registry.accounts[0].id, "acct-1@org-1");
        assert_eq!(registry.accounts[0].org_uuid, "org-1");
        assert_eq!(registry.accounts[1].id, "org-2");
        assert_eq!(registry.switch_log[0].id, "acct-1@org-1");
        assert_eq!(registry.switch_log[1].id, "org-2");

        assert!(!registry.rekey_ids("org-1", "acct-1@org-1"));
        assert!(!registry.rekey_ids("missing", "acct-9"));
    }

    /// "default" (acct-1) and "other" (acct-2) in org-1, "other" switched to last.
    fn two_account_registry() -> Registry {
        let mut registry = Registry::default();
        for id in ["acct-1@org-1", "acct-2@org-1"] {
            register_default(
                &mut registry,
                Utc::now(),
                info(),
                id.to_string(),
                "org-1".to_string(),
                None,
            );
        }
        registry.accounts[1].name = "other".to_string();
        registry.switch_log[1].name = "other".to_string();
        registry
    }

    #[test]
    fn remove_refuses_the_active_account_without_force() {
        let (dir, home) = rekey_home("remove-active");
        save_registry(TOOL_CLAUDE, &two_account_registry()).unwrap();
        let stash = stash_creds_bytes(TOOL_CLAUDE, "other", b"{}").unwrap();
        let registry_file = paths::registry_file(TOOL_CLAUDE).unwrap();
        let before = fs::read_to_string(&registry_file).unwrap();

        let err = remove("other", false).unwrap_err();

        assert!(err.to_string().contains("currently-active"));
        assert_eq!(fs::read_to_string(&registry_file).unwrap(), before);
        assert_eq!(fs::read(&stash).unwrap(), b"{}");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_active_follows_the_latest_switch() {
        let mut registry = Registry::default();
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        registry.accounts[0].id = "acct-1@org-1".to_string();
        registry.accounts[1].id = "acct-2@org-1".to_string();
        registry.accounts[1].name = "other".to_string();
        registry.switch_log.clear();
        assert!(!is_active(&registry, "default"));

        registry.switch_log.push(SwitchEntry {
            at: Utc::now(),
            id: "acct-2@org-1".to_string(),
            name: "other".to_string(),
            source: SwitchSource::Explicit,
        });
        assert!(is_active(&registry, "other"));
        assert!(!is_active(&registry, "default"));
        assert!(!is_active(&registry, "missing"));
    }

    #[test]
    fn default_registry_is_version_2() {
        assert_eq!(Registry::default().version, 2);
    }

    /// `provisional_registry` plus a second provisional account "side" in org-1.
    fn two_provisionals() -> Registry {
        let mut registry = provisional_registry();
        let mut side = registry.accounts[0].clone();
        side.name = "side".to_string();
        registry.accounts.push(side);
        registry
    }

    #[test]
    fn resolve_provisional_refuses_when_id_taken() {
        let (dir, home) = rekey_home("resolve-taken");
        let mut registry = two_provisionals();
        registry.accounts[1].id = "acct-1@org-1".to_string();
        save_registry(TOOL_CLAUDE, &registry).unwrap();
        assert!(!resolve_provisional("work", "acct-1").unwrap());
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!(registry.accounts[0].id, "org-1");
        assert_eq!(registry.latest_switch().unwrap().id, "org-1");
        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn resolve_provisional_rekeys_registry_and_store() {
        let (dir, home) = rekey_home("resolve");
        seed_migration(2);

        assert!(resolve_provisional("side", "acct-2").unwrap());

        let registry = load_registry(TOOL_CLAUDE);
        let side = registry.find_by_name("side").unwrap();
        assert_eq!(
            (side.id.as_str(), side.org_uuid.as_str()),
            ("acct-2@org-2", "org-2")
        );
        assert_eq!(registry.latest_switch().unwrap().id, "acct-2@org-2");
        assert!(registry.find_by_name("work").unwrap().is_provisional());
        assert_eq!(
            stored_records(),
            [
                ("m1".to_string(), "org-1".to_string()),
                ("m2".to_string(), "acct-2@org-2".to_string()),
                (AGG_ORG.to_string(), "org-1".to_string()),
            ]
        );
        assert_eq!(snapshot_keys(), ["acct-2@org-2", "org-1"]);
        assert!(!paths::profile_cache_file("org-2").unwrap().exists());
        assert!(paths::profile_cache_file("acct-2@org-2").unwrap().exists());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_or_backfill_accepts_matching_id() {
        let mut registry = provisional_registry();
        registry.rekey_ids("org-1", "acct-1@org-1");
        assert!(confirm_or_backfill(
            &registry,
            0,
            &identity("acct-1", "org-1"),
            false
        ));
        assert!(!confirm_or_backfill(
            &registry,
            0,
            &identity("acct-2", "org-1"),
            true
        ));
    }

    #[test]
    fn confirm_or_backfill_resolves_sole_provisional_holding_the_live_token() {
        let (dir, home) = rekey_home("confirm");
        let registry = provisional_registry();
        save_registry(TOOL_CLAUDE, &registry).unwrap();
        assert!(confirm_or_backfill(
            &registry,
            0,
            &identity("acct-1", "org-1"),
            true
        ));
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!(registry.accounts[0].id, "acct-1@org-1");
        assert_eq!(registry.latest_switch().unwrap().id, "acct-1@org-1");
        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn confirm_or_backfill_rejects_org_mismatch() {
        let registry = provisional_registry();
        assert!(!confirm_or_backfill(
            &registry,
            0,
            &identity("acct-1", "org-2"),
            true
        ));
        assert!(registry.accounts[0].is_provisional());
    }

    #[test]
    fn confirm_or_backfill_rejects_ambiguous_same_org_provisionals() {
        let registry = two_provisionals();
        assert!(!confirm_or_backfill(
            &registry,
            0,
            &identity("acct-1", "org-1"),
            true
        ));
        assert!(registry.accounts.iter().all(Account::is_provisional));
    }

    #[test]
    fn confirm_or_backfill_rejects_when_live_token_is_not_the_vault() {
        let registry = provisional_registry();
        assert!(!confirm_or_backfill(
            &registry,
            0,
            &identity("acct-1", "org-1"),
            false
        ));
        assert!(registry.accounts[0].is_provisional());
    }

    fn ids(account_uuid: Option<&str>, org_uuid: &str) -> OauthIds {
        OauthIds {
            account_uuid: account_uuid.map(String::from),
            org_uuid: Some(org_uuid.to_string()),
        }
    }

    #[test]
    fn capture_target_matches_account_id() {
        let mut registry = two_provisionals();
        registry.accounts[1].id = "acct-2@org-1".to_string();
        let live = ids(Some("acct-2"), "org-1");
        assert_eq!(capture_target(&registry, &live, None, stash("x")), Some(1));
        registry.accounts[1].oauth_account = Some(serde_json::json!({}));
        assert_eq!(capture_target(&registry, &live, None, stash("x")), None);
    }

    #[test]
    fn capture_target_needs_the_stash_token_for_a_provisional_org_match() {
        let registry = provisional_registry();
        let live = ids(Some("acct-1"), "org-1");
        assert_eq!(
            capture_target(&registry, &live, Some("tok"), stash("tok")),
            Some(0)
        );
        assert_eq!(
            capture_target(&registry, &live, Some("other"), stash("tok")),
            None
        );
        assert_eq!(capture_target(&registry, &live, None, stash("tok")), None);
    }

    #[test]
    fn capture_target_rejects_two_provisionals_in_one_org() {
        let registry = two_provisionals();
        let live = ids(None, "org-1");
        let both = |_: &str| Some("tok".to_string());
        assert_eq!(capture_target(&registry, &live, Some("tok"), both), None);
    }

    #[test]
    fn earliest_record_falls_back_to_now_when_empty() {
        let before = Utc::now();
        assert!(earliest_record(&[]) >= before);
    }

    fn rekey_home(tag: &str) -> (PathBuf, paths::TestHome) {
        let dir = std::env::temp_dir().join(format!(
            "tku-rekey-test-{tag}-{}-{}",
            std::process::id(),
            Utc::now().timestamp_nanos_opt().unwrap()
        ));
        fs::create_dir_all(dir.join("cache")).unwrap();
        fs::create_dir_all(dir.join("data")).unwrap();
        let home = paths::TestHome::set(&dir);
        (dir, home)
    }

    fn org_registry() -> Registry {
        let mut registry = Registry::default();
        register_default(
            &mut registry,
            Utc::now(),
            info(),
            "org-1".to_string(),
            "org-1".to_string(),
            None,
        );
        registry
    }

    fn transcript_root(id: &str) -> PathBuf {
        paths::transcripts_dir(TOOL_CLAUDE).unwrap().join(id)
    }

    fn seed_transcripts(id: &str) -> PathBuf {
        let projects = paths::spawn_transcripts_dir(TOOL_CLAUDE, id).unwrap();
        fs::create_dir_all(projects.join("p")).unwrap();
        let file = projects.join("p").join("s.jsonl");
        fs::write(&file, id).unwrap();
        file
    }

    fn store_with(file: &Path) -> crate::storage::bitcode_store::BitcodeStorage {
        use crate::storage::Storage;
        let mut store = crate::storage::bitcode_store::BitcodeStorage::new();
        let record = UsageRecord {
            provider: crate::types::Provider::Claude,
            session_id: "s".into(),
            timestamp: Utc::now(),
            project: "p".into(),
            model: "opus".into(),
            message_id: "m".into(),
            request_id: "r".into(),
            input_tokens: 1,
            output_tokens: 1,
            cache_creation_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_read_input_tokens: 0,
            fast_mode: false,
            account_uuid: Some("org-1".into()),
            aggregate: false,
        };
        store.insert("claude", file, 0, 0, vec![record]);
        store
    }

    fn moved(file: &Path, old: &str, new: &str) -> PathBuf {
        let rest = file.strip_prefix(transcript_root(old)).unwrap();
        transcript_root(new).join(rest)
    }

    #[test]
    fn rekey_profile_cache_drops_old_when_target_exists() {
        let (dir, home) = rekey_home("profile");
        let old = paths::profile_cache_file("org-1").unwrap();
        let new = paths::profile_cache_file("acct-1@org-1").unwrap();

        fs::write(&old, "old").unwrap();
        rekey_profile_cache("org-1", "acct-1@org-1").unwrap();
        assert!(!old.exists());
        assert_eq!(fs::read_to_string(&new).unwrap(), "old");

        fs::write(&old, "stale").unwrap();
        fs::write(&new, "fresh").unwrap();
        rekey_profile_cache("org-1", "acct-1@org-1").unwrap();
        assert!(!old.exists());
        assert_eq!(fs::read_to_string(&new).unwrap(), "fresh");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_transcripts_renames() {
        let (dir, home) = rekey_home("transcripts");
        rekey_transcripts("default", "org-1", "acct-1@org-1").unwrap();

        let file = seed_transcripts("org-1");
        rekey_transcripts("default", "org-1", "acct-1@org-1").unwrap();
        assert!(!transcript_root("org-1").exists());
        assert!(moved(&file, "org-1", "acct-1@org-1").exists());
        assert!(paths::exec_lock_file(TOOL_CLAUDE, "default")
            .unwrap()
            .exists());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_transcripts_target_exists_leaves_both() {
        let (dir, home) = rekey_home("transcripts-both");
        let old_file = seed_transcripts("org-1");
        let new_file = seed_transcripts("acct-1@org-1");

        rekey_transcripts("default", "org-1", "acct-1@org-1").unwrap();
        assert_eq!(fs::read_to_string(&old_file).unwrap(), "org-1");
        assert_eq!(fs::read_to_string(&new_file).unwrap(), "acct-1@org-1");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_transcripts_skips_while_lock_held() {
        use crate::storage::Storage;
        let (dir, home) = rekey_home("transcripts-locked");
        let file = seed_transcripts("org-1");
        let mut store = store_with(&file);
        let mut registry = org_registry();

        let lock = crate::spawn::lock_exec("default").unwrap().unwrap();
        rekey(&mut registry, &mut store, "org-1", "acct-1@org-1");
        drop(lock);

        assert!(file.exists());
        assert!(!transcript_root("acct-1@org-1").exists());
        assert_eq!(registry.accounts[0].id, "acct-1@org-1");
        assert!(store.is_cached("claude", &file, 0, 0));
        assert!(!store.is_cached("claude", &moved(&file, "org-1", "acct-1@org-1"), 0, 0));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rekey_remaps_paths_only_after_rename() {
        use crate::storage::Storage;
        let (dir, home) = rekey_home("remap");

        let file = seed_transcripts("org-1");
        let mut store = store_with(&file);
        let mut registry = org_registry();
        rekey(&mut registry, &mut store, "org-1", "acct-1@org-1");
        let target = moved(&file, "org-1", "acct-1@org-1");
        assert!(target.exists());
        assert!(store.is_cached("claude", &target, 0, 0));
        assert!(!store.is_cached("claude", &file, 0, 0));

        fs::remove_dir_all(transcript_root("acct-1@org-1")).unwrap();
        let file = seed_transcripts("org-1");
        seed_transcripts("acct-1@org-1");
        let mut store = store_with(&file);
        let mut registry = org_registry();
        rekey(&mut registry, &mut store, "org-1", "acct-1@org-1");
        assert!(file.exists());
        assert!(store.is_cached("claude", &file, 0, 0));
        assert!(!store.is_cached("claude", &moved(&file, "org-1", "acct-1@org-1"), 0, 0));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn rekey_continues_after_a_failing_step() {
        use crate::storage::Storage;
        use std::os::unix::fs::PermissionsExt;
        let (dir, home) = rekey_home("failing");
        let file = seed_transcripts("org-1");
        let mut store = store_with(&file);
        let mut registry = org_registry();

        let snapshots = paths::subscription_snapshot_file(TOOL_CLAUDE).unwrap();
        let data = r#"{"version":2,"accounts":{"org-1":{"snapshots":[]}}}"#;
        fs::write(&snapshots, data).unwrap();
        let dirs = [paths::cache_dir().unwrap(), paths::data_dir().unwrap()];
        for d in &dirs {
            fs::set_permissions(d, fs::Permissions::from_mode(0o500)).unwrap();
        }

        rekey(&mut registry, &mut store, "org-1", "acct-1@org-1");
        for d in &dirs {
            fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
        }

        assert_eq!(fs::read_to_string(&snapshots).unwrap(), data);
        assert_eq!(registry.accounts[0].id, "acct-1@org-1");
        assert_eq!(registry.switch_log[0].id, "acct-1@org-1");
        assert!(store.is_cached("claude", &moved(&file, "org-1", "acct-1@org-1"), 0, 0));
        let records = store.drain_all();
        assert_eq!(records[0].account_uuid.as_deref(), Some("acct-1@org-1"));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    const AGG_ORG: &str = "tku-agg:s\u{1f}2026-01-01\u{1f}p\u{1f}opus\u{1f}org-1\u{1f}false";
    const AGG_ACCT: &str =
        "tku-agg:s\u{1f}2026-01-01\u{1f}p\u{1f}opus\u{1f}acct-1@org-1\u{1f}false";

    fn migration_aggregate(account: &str, timestamp: DateTime<Utc>) -> UsageRecord {
        let mut r = migration_record(account, "", timestamp);
        r.aggregate = true;
        r.message_id = crate::types::aggregate_id(&r);
        r.request_id = crate::types::AGG_MARKER.to_string();
        r
    }

    fn migration_record(account: &str, message_id: &str, timestamp: DateTime<Utc>) -> UsageRecord {
        UsageRecord {
            provider: crate::types::Provider::Claude,
            session_id: "s".into(),
            timestamp,
            project: "p".into(),
            model: "opus".into(),
            message_id: message_id.into(),
            request_id: "r".into(),
            input_tokens: 1,
            output_tokens: 1,
            cache_creation_input_tokens: 0,
            cache_creation_1h_input_tokens: 0,
            cache_read_input_tokens: 0,
            fast_mode: false,
            account_uuid: Some(account.into()),
            aggregate: false,
        }
    }

    fn write_registry(version: u32) {
        let path = paths::registry_file(TOOL_CLAUDE).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let json = format!(
            r#"{{
                "version": {version},
                "accounts": [
                    {{
                        "name": "work",
                        "org_uuid": "org-1",
                        "added_at": "2025-01-01T00:00:00Z",
                        "last_used_at": "2025-01-02T00:00:00Z",
                        "oauth_account": {{ "accountUuid": "acct-1", "organizationUuid": "org-1" }}
                    }},
                    {{
                        "name": "side",
                        "org_uuid": "org-2",
                        "added_at": "2025-01-01T00:00:00Z",
                        "last_used_at": "2025-01-02T00:00:00Z"
                    }}
                ],
                "switch_log": [
                    {{ "at": "2025-01-01T00:00:00Z", "org_uuid": "org-1", "name": "work", "source": "bootstrap" }},
                    {{ "at": "2025-01-02T00:00:00Z", "org_uuid": "org-2", "name": "side", "source": "implicit" }}
                ]
            }}"#
        );
        fs::write(path, json).unwrap();
    }

    /// Org-keyed state for `work` (org-1, blob acct-1) and `side` (org-2, no
    /// blob). Returns the transcript file that is also a record cache key.
    fn seed_migration(version: u32) -> PathBuf {
        write_registry(version);
        let file = paths::spawn_transcripts_dir(TOOL_CLAUDE, "org-1")
            .unwrap()
            .join("x.jsonl");
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(&file, "{}").unwrap();

        let old = DateTime::parse_from_rfc3339("2026-01-01T12:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let mut store = crate::storage::default_storage();
        store.insert(
            "claude",
            &file,
            0,
            0,
            vec![
                migration_record("org-1", "m1", Utc::now()),
                migration_aggregate("org-1", old),
            ],
        );
        store.insert(
            "claude",
            Path::new("/proj/b.jsonl"),
            0,
            0,
            vec![migration_record("org-2", "m2", Utc::now())],
        );
        store.flush();

        let snapshots = paths::subscription_snapshot_file(TOOL_CLAUDE).unwrap();
        let data =
            r#"{"version":2,"accounts":{"org-1":{"snapshots":[]},"org-2":{"snapshots":[]}}}"#;
        fs::write(snapshots, data).unwrap();
        fs::write(paths::profile_cache_file("org-1").unwrap(), "p1").unwrap();
        fs::write(paths::profile_cache_file("org-2").unwrap(), "p2").unwrap();
        file
    }

    fn registry_ids() -> (u32, Vec<String>, Vec<String>) {
        let registry = load_registry(TOOL_CLAUDE);
        let accounts = registry.accounts.iter().map(|a| a.id.clone()).collect();
        let log = registry.switch_log.iter().map(|e| e.id.clone()).collect();
        (registry.version, accounts, log)
    }

    fn stored_records() -> Vec<(String, String)> {
        let mut store = crate::storage::default_storage();
        // The bitcode store loads a provider file on first access only.
        store.is_cached("claude", Path::new("/proj/b.jsonl"), 0, 0);
        let mut out: Vec<(String, String)> = store
            .drain_all()
            .into_iter()
            .map(|r| (r.message_id, r.account_uuid.unwrap_or_default()))
            .collect();
        out.sort();
        out
    }

    fn snapshot_keys() -> Vec<String> {
        let path = paths::subscription_snapshot_file(TOOL_CLAUDE).unwrap();
        let json: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
        let mut keys: Vec<String> = json["accounts"]
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect();
        keys.sort();
        keys
    }

    fn assert_org_keyed(file: &Path) {
        assert!(file.exists());
        assert!(!transcript_root("acct-1@org-1").exists());
        assert_eq!(
            stored_records(),
            [
                ("m1".to_string(), "org-1".to_string()),
                ("m2".to_string(), "org-2".to_string()),
                (AGG_ORG.to_string(), "org-1".to_string()),
            ]
        );
        assert_eq!(snapshot_keys(), ["org-1", "org-2"]);
        assert!(paths::profile_cache_file("org-1").unwrap().exists());
    }

    fn migrate_to_account_ids() {
        migrate_with_wait(std::time::Duration::from_secs(30));
    }

    fn migrate_with_wait(bound: std::time::Duration) {
        crate::migrate::run_all(
            &[ACCOUNT_IDS],
            bound,
            &crate::progress::Progress::new(false),
        );
    }

    #[test]
    fn migrates_v1_registry_end_to_end() {
        let (dir, home) = rekey_home("migrate");
        let file = seed_migration(1);

        migrate_to_account_ids();

        assert_eq!(registry_ids(), migrated_ids());
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!(registry.accounts[0].org_uuid, "org-1");
        assert!(registry.accounts[1].is_provisional());

        let target = moved(&file, "org-1", "acct-1@org-1");
        assert!(!transcript_root("org-1").exists());
        assert!(target.exists());
        let mut store = crate::storage::default_storage();
        assert!(store.is_cached("claude", &target, 0, 0));
        assert!(!store.is_cached("claude", &file, 0, 0));
        assert!(store.is_cached("claude", Path::new("/proj/b.jsonl"), 0, 0));
        drop(store);
        assert_eq!(stored_records(), migrated_records());

        assert_eq!(snapshot_keys(), ["acct-1@org-1", "org-2"]);
        assert!(!paths::profile_cache_file("org-1").unwrap().exists());
        let profile = paths::profile_cache_file("acct-1@org-1").unwrap();
        assert_eq!(fs::read_to_string(profile).unwrap(), "p1");
        let profile = paths::profile_cache_file("org-2").unwrap();
        assert_eq!(fs::read_to_string(profile).unwrap(), "p2");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_keeps_one_person_in_two_orgs_separate() {
        let (dir, home) = rekey_home("migrate-two-orgs");
        let path = paths::registry_file(TOOL_CLAUDE).unwrap();
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let account = |name: &str, org: &str| {
            serde_json::json!({
                "name": name,
                "org_uuid": org,
                "added_at": "2025-01-01T00:00:00Z",
                "last_used_at": "2025-01-02T00:00:00Z",
                "oauth_account": { "accountUuid": "acct-1", "organizationUuid": org },
            })
        };
        let switch = |at: &str, name: &str, org: &str| serde_json::json!({ "at": at, "org_uuid": org, "name": name, "source": "explicit" });
        let registry = serde_json::json!({
            "version": 1,
            "accounts": [account("personal", "org-1"), account("team", "org-2")],
            "switch_log": [
                switch("2025-01-01T00:00:00Z", "personal", "org-1"),
                switch("2025-01-02T00:00:00Z", "team", "org-2"),
            ],
        });
        fs::write(&path, registry.to_string()).unwrap();
        let mut store = crate::storage::default_storage();
        store.insert(
            "claude",
            Path::new("/proj/a.jsonl"),
            0,
            0,
            vec![migration_record("org-1", "m1", Utc::now())],
        );
        store.insert(
            "claude",
            Path::new("/proj/b.jsonl"),
            0,
            0,
            vec![migration_record("org-2", "m2", Utc::now())],
        );
        store.flush();

        migrate_to_account_ids();

        let ids = vec!["acct-1@org-1".to_string(), "acct-1@org-2".to_string()];
        assert_eq!(registry_ids(), (2, ids.clone(), ids));
        assert_eq!(
            stored_records(),
            [
                ("m1".to_string(), "acct-1@org-1".to_string()),
                ("m2".to_string(), "acct-1@org-2".to_string()),
            ]
        );

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_is_idempotent_on_rerun() {
        let (dir, home) = rekey_home("migrate-rerun");
        seed_migration(1);
        let registry_file = paths::registry_file(TOOL_CLAUDE).unwrap();

        migrate_to_account_ids();
        let registry = fs::read_to_string(&registry_file).unwrap();
        let records = stored_records();
        let snapshots = snapshot_keys();

        migrate_to_account_ids();
        assert_eq!(fs::read_to_string(&registry_file).unwrap(), registry);
        assert_eq!(stored_records(), records);
        assert_eq!(snapshot_keys(), snapshots);
        assert!(transcript_root("acct-1@org-1").exists());
        assert!(!transcript_root("org-1").exists());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn version_2_registry_is_skipped() {
        let (dir, home) = rekey_home("migrate-v2");
        migrate_to_account_ids();
        assert!(!paths::registry_file(TOOL_CLAUDE).unwrap().exists());

        let file = seed_migration(2);
        migrate_to_account_ids();

        let (version, accounts, _) = registry_ids();
        assert_eq!(
            (version, accounts),
            (2, vec!["org-1".into(), "org-2".into()])
        );
        assert_org_keyed(&file);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    fn hold_migrate_lock() -> crate::lock::FileLock {
        crate::lock::FileLock::try_acquire(&paths::migrate_lock_file().unwrap())
            .unwrap()
            .unwrap()
    }

    #[test]
    fn migration_skips_while_lock_held() {
        let (dir, home) = rekey_home("migrate-locked");
        let file = seed_migration(1);

        let lock = hold_migrate_lock();
        migrate_with_wait(std::time::Duration::from_millis(200));
        drop(lock);

        let (version, accounts, _) = registry_ids();
        assert_eq!(
            (version, accounts),
            (1, vec!["org-1".into(), "org-2".into()])
        );
        assert_org_keyed(&file);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn migration_waits_for_a_held_lock() {
        let (dir, home) = rekey_home("migrate-wait");
        seed_migration(1);

        let lock = hold_migrate_lock();
        let holder = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(300));
            drop(lock);
        });
        migrate_to_account_ids();
        holder.join().unwrap();

        assert_eq!(registry_ids(), migrated_ids());
        assert_eq!(stored_records(), migrated_records());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    fn migrated_ids() -> (u32, Vec<String>, Vec<String>) {
        let ids = vec!["acct-1@org-1".to_string(), "org-2".to_string()];
        (2, ids.clone(), ids)
    }

    fn migrated_records() -> Vec<(String, String)> {
        vec![
            ("m1".to_string(), "acct-1@org-1".to_string()),
            ("m2".to_string(), "org-2".to_string()),
            (AGG_ACCT.to_string(), "acct-1@org-1".to_string()),
        ]
    }

    #[test]
    fn registry_saved_at_version_2_when_a_non_store_step_fails() {
        let (dir, home) = rekey_home("migrate-step-fails");
        let file = seed_migration(1);
        let snapshots = paths::subscription_snapshot_file(TOOL_CLAUDE).unwrap();
        fs::remove_file(&snapshots).unwrap();
        fs::create_dir(&snapshots).unwrap();

        migrate_to_account_ids();

        assert_eq!(registry_ids(), migrated_ids());
        assert_eq!(stored_records(), migrated_records());
        assert!(snapshots.is_dir());
        assert!(paths::profile_cache_file("acct-1@org-1").unwrap().exists());
        assert!(moved(&file, "org-1", "acct-1@org-1").exists());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(feature = "sqlite")))]
    #[test]
    fn registry_stays_v1_when_the_cache_flush_fails() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, home) = rekey_home("migrate-flush-fails");
        let file = seed_migration(1);
        let target = moved(&file, "org-1", "acct-1@org-1");

        let data = paths::data_dir().unwrap();
        // The lock file exists, so only the flush fails.
        drop(hold_migrate_lock());
        fs::set_permissions(&data, fs::Permissions::from_mode(0o500)).unwrap();
        migrate_to_account_ids();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700)).unwrap();

        let (version, accounts, _) = registry_ids();
        assert_eq!(
            (version, accounts),
            (1, vec!["org-1".into(), "org-2".into()])
        );
        assert!(!transcript_root("org-1").exists());
        assert!(target.exists());

        migrate_to_account_ids();

        assert_eq!(registry_ids(), migrated_ids());
        assert_eq!(stored_records(), migrated_records());
        let mut store = crate::storage::default_storage();
        assert!(store.is_cached("claude", &target, 0, 0));
        assert!(!store.is_cached("claude", &file, 0, 0));
        drop(store);
        assert_eq!(snapshot_keys(), ["acct-1@org-1", "org-2"]);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn account_at_with_interleaved_same_org_switches() {
        use test_support::{same_org_registry, ts};
        let registry = same_org_registry();
        let owner = |hour| registry.account_at(ts(hour)).map(|e| e.id.as_str());
        assert_eq!(owner(-1), Some("acct-a@org-1"));
        assert_eq!(owner(0), Some("acct-a@org-1"));
        assert_eq!(owner(1), Some("acct-b@org-1"));
        assert_eq!(owner(2), Some("acct-a@org-1"));
        assert_eq!(owner(9), Some("acct-a@org-1"));
    }

    #[test]
    fn owner_of_unknown_tag_falls_back_to_switch_log() {
        use test_support::{same_org_registry, ts};
        let registry = same_org_registry();
        assert_eq!(registry.owner_of(Some("acct-b@org-1"), ts(0)), Some("bob"));
        assert_eq!(registry.owner_of(Some("acct-gone"), ts(1)), Some("bob"));
        assert_eq!(registry.owner_of(None, ts(2)), Some("alice"));
        assert_eq!(registry.owner_of(Some("acct-gone"), ts(-1)), Some("alice"));
    }

    #[test]
    fn records_before_the_first_switch_belong_to_the_earliest_account() {
        use test_support::{same_org_registry, ts};
        let mut registry = same_org_registry();
        registry.switch_log.pop();
        assert_eq!(registry.latest_switch().unwrap().name, "bob");
        let tagged_at = registry.account_at(ts(-1)).map(|e| e.id.as_str());
        assert_eq!(tagged_at, Some("acct-a@org-1"));
        let bob = Some("acct-b@org-1");
        assert_eq!(registry.owner_of(None, ts(-1)), Some("alice"));
        assert_eq!(registry.owner_of(bob, ts(-1)), Some("alice"));
        assert_eq!(registry.owner_of(bob, ts(0)), Some("bob"));

        registry.switch_log.clear();
        assert_eq!(registry.owner_of(bob, ts(-1)), Some("bob"));
    }

    fn creds_bytes(token: &str) -> Vec<u8> {
        serde_json::json!({ "claudeAiOauth": { "accessToken": token } })
            .to_string()
            .into_bytes()
    }

    #[test]
    fn add_registers_same_org_identities_as_separate_accounts() {
        let (dir, home) = rekey_home("add-same-org");
        for (name, account_uuid, token) in
            [("alice", "acct-a", "tok-a"), ("bob", "acct-b", "tok-b")]
        {
            let data = creds_bytes(token);
            let info = parse_creds_info(&data).unwrap();
            add_identity(
                name,
                &data,
                info,
                token,
                identity(account_uuid, "org-1"),
                stashed_access_token,
            )
            .unwrap();
        }

        let registry = load_registry(TOOL_CLAUDE);
        let ids: Vec<(&str, &str)> = registry
            .accounts
            .iter()
            .map(|a| (a.name.as_str(), a.id.as_str()))
            .collect();
        assert_eq!(ids, [("alice", "acct-a@org-1"), ("bob", "acct-b@org-1")]);
        assert!(registry.accounts.iter().all(|a| a.org_uuid == "org-1"));
        assert_eq!(stashed_access_token("alice").as_deref(), Some("tok-a"));
        assert_eq!(stashed_access_token("bob").as_deref(), Some("tok-b"));
        let switches: Vec<&str> = registry.switch_log.iter().map(|e| e.id.as_str()).collect();
        assert_eq!(switches, ["acct-a@org-1", "acct-b@org-1"]);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    /// A complete login, as `parse_login` accepts it.
    fn login(token: &str) -> Vec<u8> {
        serde_json::json!({ "claudeAiOauth": {
            "accessToken": token, "refreshToken": format!("r-{token}"), "expiresAt": 9_999_999_999_999_u64,
        } })
        .to_string()
        .into_bytes()
    }

    fn accounts_file(name: &str) -> PathBuf {
        paths::accounts_dir(TOOL_CLAUDE).unwrap().join(name)
    }

    fn exec_login(dir: &str) -> PathBuf {
        let dir = paths::spawn_dir(TOOL_CLAUDE).unwrap().join(dir);
        fs::create_dir_all(&dir).unwrap();
        dir.join(creds::CREDS_FILE)
    }

    /// Accounts with the id `acct-<name>@org-<name>`, or the bare org for a name
    /// starting with "prov". Each stash holds `tok-<name>`; the first is active.
    fn seed_accounts(names: &[&str]) {
        let mut registry = Registry::default();
        for (i, name) in names.iter().enumerate() {
            let org = format!("org-{name}");
            let provisional = name.starts_with("prov");
            let id = if provisional {
                org.clone()
            } else {
                account_key(&format!("acct-{name}"), &org)
            };
            let blob = serde_json::json!({ "accountUuid": format!("acct-{name}"), "organizationUuid": org });
            let at = Utc::now() - chrono::Duration::hours(i as i64 + 1);
            registry.accounts.push(Account {
                name: name.to_string(),
                id: id.clone(),
                org_uuid: org,
                added_at: at,
                last_used_at: at,
                subscription_type: None,
                rate_limit_tier: None,
                oauth_account: (!provisional).then_some(blob),
            });
            registry.switch_log.push(SwitchEntry {
                at,
                id,
                name: name.to_string(),
                source: SwitchSource::Explicit,
            });
            stash_creds_bytes(TOOL_CLAUDE, name, &login(&format!("tok-{name}"))).unwrap();
        }
        save_registry(TOOL_CLAUDE, &registry).unwrap();
    }

    fn change_registry(change: impl FnOnce(&mut Registry)) {
        let mut registry = try_load_registry(TOOL_CLAUDE).unwrap();
        change(&mut registry);
        save_registry(TOOL_CLAUDE, &registry).unwrap();
    }

    fn switch_to(name: &str) {
        change_registry(|r| {
            let id = r.find_by_name(name).unwrap().id.clone();
            r.switch_log.push(SwitchEntry {
                at: Utc::now(),
                id,
                name: name.to_string(),
                source: SwitchSource::Explicit,
            });
        });
    }

    fn active() -> String {
        let registry = load_registry(TOOL_CLAUDE);
        registry.latest_switch().unwrap().name.clone()
    }

    fn owner(name: &str) -> AccountIdentity {
        let (account, org) = (format!("acct-{name}"), format!("org-{name}"));
        AccountIdentity {
            oauth_account: serde_json::json!({ "accountUuid": account, "organizationUuid": org }),
            account_uuid: account,
            org_uuid: org,
        }
    }

    fn no_api(_: &str, _: Option<&str>) -> Result<AccountIdentity> {
        bail!("no network in tests")
    }

    /// Every file below `dir` with its content; lock files and temp files are left out.
    fn files(dir: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
        walkdir::WalkDir::new(dir)
            .into_iter()
            .flatten()
            .filter(|e| e.file_type().is_file())
            .filter(|e| e.path().extension().is_none_or(|x| x != "lock"))
            .map(|e| (e.path().to_owned(), fs::read(e.path()).unwrap_or_default()))
            .collect()
    }

    fn live_file(dir: &Path) -> PathBuf {
        dir.join(".claude").join(creds::CREDS_FILE)
    }

    fn set_live(dir: &Path, bytes: &[u8]) {
        fs::create_dir_all(dir.join(".claude")).unwrap();
        fs::write(live_file(dir), bytes).unwrap();
    }

    #[cfg(unix)]
    fn set_mode(path: &Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn live_token(dir: &Path) -> Option<String> {
        access_token(&fs::read(live_file(dir)).unwrap())
    }

    fn previous(owner: &str) -> Vec<String> {
        previous_files(owner)
            .unwrap()
            .iter()
            .map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
            .collect()
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn use_keeps_a_displaced_login() {
        let (dir, home) = rekey_home("displaced");
        seed_accounts(&["alice", "bob"]);
        let mut unsaved: serde_json::Value = serde_json::from_slice(&login("tok-new")).unwrap();
        unsaved["mcpOAuth"] = "kept".into();
        let unsaved = unsaved.to_string().into_bytes();
        set_live(&dir, &unsaved);

        use_account_with("bob", no_api).unwrap();

        let kept = accounts_file("alice.previous.credentials.json");
        assert_eq!(fs::read(&kept).unwrap(), unsaved);
        assert_eq!(live_token(&dir).as_deref(), Some("tok-bob"));
        assert_eq!(active(), "bob");
        assert_eq!(stashed_access_token("alice").as_deref(), Some("tok-alice"));
        let ids = current_claude_oauth_ids().unwrap();
        assert_eq!(ids.id().as_deref(), Some("acct-bob@org-bob"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&kept).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }

        // The same login, live again, is not saved twice.
        fs::copy(&kept, live_file(&dir)).unwrap();
        use_account_with("alice", no_api).unwrap();
        assert_eq!(previous("alice"), ["alice.previous.credentials.json"]);
        assert!(previous("bob").is_empty());

        // Without a known active account the copy belongs to nobody.
        change_registry(|r| r.switch_log.clear());
        set_live(&dir, &login("tok-other"));
        use_account_with("bob", no_api).unwrap();
        let kept = accounts_file("@unknown.previous.credentials.json");
        assert_eq!(fs::read(kept).unwrap(), login("tok-other"));
        assert!(validate_name(UNKNOWN_OWNER).is_err());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn use_stops_when_it_cannot_keep_the_login() {
        let (dir, home) = rekey_home("displaced-fails");
        seed_accounts(&["alice", "bob"]);
        set_live(&dir, &login("tok-new"));
        drop(lock_exec("bob").unwrap());
        let before = files(&dir);

        let accounts = paths::accounts_dir(TOOL_CLAUDE).unwrap();
        set_mode(&accounts, 0o500);
        let result = use_account_with("bob", no_api);
        set_mode(&accounts, 0o700);

        let err = format!("{:#}", result.unwrap_err());
        assert!(err.contains("cannot keep a copy"), "{err}");
        assert_eq!(files(&dir), before);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_second_displaced_login_does_not_replace_the_first() {
        let (dir, home) = rekey_home("displaced-twice");
        seed_accounts(&["alice", "bob"]);
        for token in ["tok-1", "tok-2", "tok-3"] {
            set_live(&dir, &login(token));
            use_account_with("bob", no_api).unwrap();
            switch_to("alice");
        }
        for (file, token) in [("", "tok-1"), ("-2", "tok-2"), ("-3", "tok-3")] {
            let kept = accounts_file(&format!("alice.previous{file}.credentials.json"));
            assert_eq!(fs::read(kept).unwrap(), login(token));
        }
        assert_eq!(previous("alice").len(), 3);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_logged_out_blob_is_not_saved() {
        let (dir, home) = rekey_home("logged-out");
        seed_accounts(&["alice", "bob"]);
        for blob in [
            r#"{"claudeAiOauth":{"accessToken":"","refreshToken":"","expiresAt":0}}"#,
            r#"{"claudeAiOauth":{"accessToken":"tok-x","refreshToken":"","expiresAt":1}}"#,
            r#"{"mcpOAuth":{}}"#,
        ] {
            set_live(&dir, blob.as_bytes());
            use_account_with("bob", |_, _| Ok(owner("alice"))).unwrap();
            assert_eq!(live_token(&dir).as_deref(), Some("tok-bob"));
            assert!(previous("alice").is_empty(), "{blob}");
            assert_eq!(stashed_access_token("alice").as_deref(), Some("tok-alice"));
            switch_to("alice");
        }

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn use_saves_a_rotated_login_to_the_active_account() {
        let (dir, home) = rekey_home("snapshot");
        seed_accounts(&["alice", "bob"]);
        set_live(&dir, &login("tok-rotated"));

        use_account_with("bob", |_, _| Ok(owner("alice"))).unwrap();

        let stash = stashed_creds_path(TOOL_CLAUDE, "alice").unwrap();
        assert_eq!(fs::read(stash).unwrap(), login("tok-rotated"));
        assert!(previous("alice").is_empty());
        assert_eq!(active(), "bob");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_switch_during_a_profile_call_survives() {
        let (dir, home) = rekey_home("concurrent-snapshot");
        seed_accounts(&["alice", "bob", "carol"]);
        set_live(&dir, &login("tok-rotated"));
        use_account_with("bob", |_, _| {
            switch_to("carol");
            Ok(owner("alice"))
        })
        .unwrap();
        let log = load_registry(TOOL_CLAUDE).switch_log;
        let last: Vec<&str> = log[log.len() - 2..]
            .iter()
            .map(|e| e.name.as_str())
            .collect();
        assert_eq!(last, ["carol", "bob"]);
        assert_eq!(stashed_access_token("alice").as_deref(), Some("tok-alice"));
        let kept = accounts_file("carol.previous.credentials.json");
        assert_eq!(fs::read(kept).unwrap(), login("tok-rotated"));
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        let (dir, home) = rekey_home("concurrent-backfill");
        seed_accounts(&["alice", "bob", "prov"]);
        set_live(&dir, &login("tok-alice"));
        use_account_with("prov", |token, _| {
            assert_eq!(token, "tok-prov");
            rename("bob", "robert").unwrap();
            switch_to("alice");
            Ok(owner("prov"))
        })
        .unwrap();
        let registry = load_registry(TOOL_CLAUDE);
        assert!(registry.find_by_name("robert").is_some());
        assert_eq!(registry.latest_switch().unwrap().name, "alice");
        let prov = registry.find_by_name("prov").unwrap();
        assert_eq!(prov.id, "acct-prov@org-prov");
        assert_eq!(prov.blob_account_uuid(), Some("acct-prov"));
        assert_eq!(current_claude_oauth_ids(), None);
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        let (dir, home) = rekey_home("concurrent-reconcile");
        seed_accounts(&["prov", "bob"]);
        set_live(&dir, &login("tok-prov"));
        reconcile_with(|_, _| {
            switch_to("bob");
            Ok(owner("prov"))
        })
        .unwrap();
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!(registry.latest_switch().unwrap().name, "bob");
        assert!(!registry.find_by_name("prov").unwrap().is_provisional());
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        let (dir, home) = rekey_home("concurrent-bootstrap");
        set_live(&dir, &login("tok-live"));
        bootstrap_with(&[], |_, _| {
            seed_accounts(&["work"]);
            Ok(owner("live"))
        })
        .unwrap();
        assert!(load_registry(TOOL_CLAUDE).find_by_name("work").is_some());
        assert!(!accounts_file("default.credentials.json").exists());
        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn use_rename_and_remove_refuse_a_running_exec() {
        let (dir, home) = rekey_home("exec-running");
        seed_accounts(&["alice", "bob"]);
        set_live(&dir, &login("tok-alice"));
        let lock = lock_exec("bob").unwrap().unwrap();
        let before = files(&dir);
        for result in [
            use_account_with("bob", no_api),
            rename("bob", "robert"),
            remove("bob", false),
        ] {
            let err = result.unwrap_err().to_string();
            assert!(err.contains("running in `tku account exec`"), "{err}");
            assert_eq!(files(&dir), before);
        }
        drop(lock);
        use_account_with("bob", no_api).unwrap();
        assert_eq!(live_token(&dir).as_deref(), Some("tok-bob"));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn use_installs_the_login_a_killed_session_left() {
        let (dir, home) = rekey_home("use-leftover");
        seed_accounts(&["alice", "bob"]);
        set_live(&dir, &login("tok-alice"));
        let later = |token: &str, expires_at: &str| {
            let login = String::from_utf8(login(token)).unwrap();
            login.replace("9999999999999", expires_at)
        };
        fs::write(exec_login("bob"), later("tok-1", "99999999999991")).unwrap();
        fs::write(exec_login(".bob.7.0.1"), later("tok-2", "99999999999992")).unwrap();
        #[cfg(unix)]
        for name in ["bob", ".bob.7.0.1"] {
            set_mode(exec_login(name).parent().unwrap(), 0o700);
        }

        use_account_with("bob", no_api).unwrap();

        assert_eq!(live_token(&dir).as_deref(), Some("tok-2"));
        assert_eq!(stashed_access_token("bob").as_deref(), Some("tok-2"));
        assert!(!exec_login(".bob.7.0.1").exists());
        let kept = accounts_file("bob.previous.credentials.json");
        assert_eq!(fs::read(kept).unwrap(), login("tok-bob"));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn use_moves_transcripts_of_a_provisional_account() {
        let (dir, home) = rekey_home("use-provisional");
        seed_accounts(&["alice", "prov"]);
        set_live(&dir, &login("tok-alice"));
        let file = seed_transcripts("org-prov");

        use_account_with("prov", |_, _| Ok(owner("prov"))).unwrap();

        assert!(!file.exists());
        assert!(moved(&file, "org-prov", "acct-prov@org-prov").exists());
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!(registry.latest_switch().unwrap().id, "acct-prov@org-prov");
        assert!(!registry.find_by_name("prov").unwrap().is_provisional());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    /// What is on disk when `use` stops at, or carries on past, each step that can fail.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn use_leaves_a_consistent_state_at_every_failure() {
        let run = |tag: &str, live: &[u8], prepare: &dyn Fn(&Path), undo: &dyn Fn(&Path)| {
            let (dir, home) = rekey_home(tag);
            seed_accounts(&["alice", "bob"]);
            set_live(&dir, live);
            drop(lock_exec("bob").unwrap());
            prepare(&dir);
            let before = files(&dir);
            let result = use_account_with("bob", no_api).map_err(|e| format!("{e:#}"));
            undo(&dir);
            (dir, home, before, result)
        };
        let nothing = |_: &Path| {};
        let accounts = |mode| move |_: &Path| set_mode(&accounts_file(""), mode);

        // The stash of the target is missing.
        let drop_stash = |_: &Path| fs::remove_file(accounts_file("bob.credentials.json")).unwrap();
        let (dir, home, before, result) = run("no-stash", &login("tok-new"), &drop_stash, &nothing);
        assert!(result.unwrap_err().contains("saved login of 'bob'"));
        assert_eq!(files(&dir), before);
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // The live login exists but cannot be read.
        let block = |dir: &Path| {
            fs::remove_file(live_file(dir)).unwrap();
            fs::create_dir(live_file(dir)).unwrap();
        };
        let (dir, home, before, result) = run("live-unreadable", b"", &block, &nothing);
        assert!(result.unwrap_err().contains("cannot read the live login"));
        assert_eq!(files(&dir), before);
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // The live login is half-written.
        let torn = br#"{"claudeAiOauth":{"accessToken":"tok-"#;
        let (dir, home, before, result) = run("live-torn", torn, &nothing, &nothing);
        assert!(result.unwrap_err().contains("not valid JSON"));
        assert_eq!(files(&dir), before);
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // Writing the live login fails: the copy is there, nothing else changed.
        let live_dir = |mode| move |dir: &Path| set_mode(&dir.join(".claude"), mode);
        let (dir, home, mut before, result) = run(
            "live-write",
            &login("tok-new"),
            &live_dir(0o500),
            &live_dir(0o700),
        );
        assert!(result.is_err());
        let kept = accounts_file("alice.previous.credentials.json");
        before.insert(kept, login("tok-new"));
        assert_eq!(files(&dir), before);
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // Saving the registry fails: bob is live and shown as such, and the error says so.
        let (dir, home, before, result) = run(
            "registry-write",
            &login("tok-alice"),
            &accounts(0o500),
            &accounts(0o700),
        );
        let err = result.unwrap_err();
        assert!(
            err.contains("logged in as 'bob'") && err.contains("counts for 'alice'"),
            "{err}"
        );
        assert_eq!(live_token(&dir).as_deref(), Some("tok-bob"));
        let ids = current_claude_oauth_ids().unwrap();
        assert_eq!(ids.id().as_deref(), Some("acct-bob@org-bob"));
        let registry_file = paths::registry_file(TOOL_CLAUDE).unwrap();
        assert_eq!(fs::read(&registry_file).unwrap(), before[&registry_file]);
        assert_eq!(stashed_access_token("alice").as_deref(), Some("tok-alice"));
        use_account_with("bob", no_api).unwrap();
        assert_eq!(active(), "bob");
        assert!(previous("alice").is_empty());
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // Applying the identity fails: the switch stands.
        let block = |dir: &Path| fs::create_dir(dir.join(".claude.json")).unwrap();
        let (dir, home, _, result) = run("identity", &login("tok-alice"), &block, &nothing);
        result.unwrap();
        assert_eq!(live_token(&dir).as_deref(), Some("tok-bob"));
        assert_eq!(active(), "bob");
        drop(home);
        let _ = fs::remove_dir_all(&dir);

        // The identity lookup fails: the switch stands, the account stays unresolved.
        let (dir, home) = rekey_home("lookup");
        seed_accounts(&["alice", "prov"]);
        set_live(&dir, &login("tok-alice"));
        use_account_with("prov", no_api).unwrap();
        assert_eq!(live_token(&dir).as_deref(), Some("tok-prov"));
        assert_eq!(active(), "prov");
        let registry = load_registry(TOOL_CLAUDE);
        assert!(registry.find_by_name("prov").unwrap().is_provisional());
        assert!(lock_exec("prov").unwrap().is_some());
        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn remove_deletes_every_copy() {
        let (dir, home) = rekey_home("remove-all");
        seed_accounts(&["alice", "bob", "bob-previous"]);
        for file in [
            "bob.previous",
            "bob.previous-2",
            "bob-previous.previous",
            "@unknown.previous",
        ] {
            let path = accounts_file(&format!("{file}.credentials.json"));
            fs::write(path, login(file)).unwrap();
        }
        fs::write(exec_login("bob"), login("tok-newer")).unwrap();
        fs::write(exec_login(".bob.1.0.2"), login("tok-killed")).unwrap();
        fs::write(exec_login("bob-previous"), login("tok-x")).unwrap();
        let identity = exec_login("bob").with_file_name(".claude.json");
        fs::write(&identity, "{}").unwrap();
        let transcript = exec_login("bob").with_file_name("s.jsonl");
        fs::write(&transcript, "{}").unwrap();

        remove("bob", false).unwrap();

        for gone in ["bob", "bob.previous", "bob.previous-2"] {
            assert!(!accounts_file(&format!("{gone}.credentials.json")).exists());
        }
        for kept in [
            "alice",
            "bob-previous",
            "bob-previous.previous",
            "@unknown.previous",
        ] {
            assert!(accounts_file(&format!("{kept}.credentials.json")).exists());
        }
        assert!(!exec_login("bob").exists() && !identity.exists());
        assert!(!exec_login(".bob.1.0.2").exists());
        assert!(exec_login("bob-previous").exists());
        assert!(transcript.exists());
        assert!(load_registry(TOOL_CLAUDE).find_by_name("bob").is_none());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn rename_moves_every_copy_and_overwrites_none() {
        let (dir, home) = rekey_home("rename-all");
        seed_accounts(&["alice", "bob", "bob-previous"]);
        let write = |file: &str| {
            fs::write(
                accounts_file(&format!("{file}.credentials.json")),
                login(file),
            )
            .unwrap();
        };
        let read = |file: &str| fs::read(accounts_file(&format!("{file}.credentials.json"))).ok();
        for file in [
            "bob.previous",
            "bob.previous-2",
            "bob-previous.previous",
            "robert.previous",
        ] {
            write(file);
        }
        fs::write(exec_login("bob"), login("tok-newer")).unwrap();
        let identity = |dir: &str| exec_login(dir).with_file_name(".claude.json");
        fs::write(identity("bob"), "of tok-newer").unwrap();
        drop(lock_exec("bob").unwrap());

        fs::write(exec_login(".bob.1.0.2"), login("tok-killed")).unwrap();

        // The dir in the way fails the rename once the `.previous` files have moved.
        fs::write(exec_login(".robert.1.0.2"), login("tok-blocking")).unwrap();
        let before = files(&dir);
        let err = format!("{:#}", rename("bob", "robert").unwrap_err());
        assert!(err.contains(".robert.1.0.2"), "{err}");
        assert_eq!(files(&dir), before);
        fs::remove_dir_all(exec_login(".robert.1.0.2").parent().unwrap()).unwrap();

        fs::write(identity("robert"), "of an earlier login").unwrap();
        rename("bob", "robert").unwrap();

        assert_eq!(fs::read(identity("robert")).unwrap(), b"of tok-newer");
        assert!(!identity("bob").exists());
        assert_eq!(read("robert"), Some(login("tok-bob")));
        assert_eq!(read("robert.previous"), Some(login("robert.previous")));
        assert_eq!(read("robert.previous-2"), Some(login("bob.previous")));
        assert_eq!(read("robert.previous-3"), Some(login("bob.previous-2")));
        assert!(read("bob").is_none() && previous("bob").is_empty());
        assert_eq!(read("bob-previous"), Some(login("tok-bob-previous")));
        assert!(read("bob-previous.previous").is_some());
        assert_eq!(fs::read(exec_login("robert")).unwrap(), login("tok-newer"));
        assert!(!exec_login("bob").exists());
        let killed = exec_login(".robert.1.0.2");
        assert_eq!(fs::read(&killed).unwrap(), login("tok-killed"));
        assert!(crate::spawn::exec_dirs("bob").unwrap().len() == 1);

        // An unregistered stash and a leftover exec login block the new name.
        write("carol");
        let before = files(&dir);
        assert!(rename("robert", "carol").is_err());
        fs::write(exec_login("dave"), login("tok-dave")).unwrap();
        assert!(rename("robert", "dave").is_err());
        fs::remove_file(exec_login("dave")).unwrap();
        assert_eq!(files(&dir), before);
        remove("robert", true).unwrap();
        assert!(!killed.exists());

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn an_unreadable_registry_is_never_overwritten() {
        for mode in [0o600, 0o000] {
            let (dir, home) = rekey_home(&format!("registry-{mode}"));
            seed_accounts(&["alice", "bob"]);
            set_live(&dir, &login("tok-new"));
            let registry_file = paths::registry_file(TOOL_CLAUDE).unwrap();
            let broken = b"{\"version\": 1, \"accounts\": [";
            fs::write(&registry_file, broken).unwrap();
            set_mode(&registry_file, mode);
            let before = files(&dir);

            let data = login("tok-new");
            let info = parse_creds_info(&data).unwrap();
            let results = [
                use_account_with("bob", |_, _| Ok(owner("alice"))),
                add_identity(
                    "new",
                    &data,
                    info,
                    "tok-new",
                    owner("new"),
                    stashed_access_token,
                ),
                rename("bob", "robert"),
                remove("bob", true),
                bootstrap_with(&[], |_, _| Ok(owner("new"))),
                reconcile_with(|_, _| Ok(owner("alice"))),
                resolve_provisional("alice", "acct-1").map(drop),
                migrate_account_ids(&crate::progress::Progress::new(false)).map(drop),
            ];
            for (i, result) in results.into_iter().enumerate() {
                let err = format!("{:#}", result.expect_err(&i.to_string()));
                assert!(err.contains("account registry"), "{i}: {err}");
            }
            assert!(load_registry(TOOL_CLAUDE).accounts.is_empty());
            assert_eq!(files(&dir), before);
            set_mode(&registry_file, 0o600);
            assert_eq!(fs::read(&registry_file).unwrap(), broken);

            drop(home);
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn add_refreshes_the_stash_of_a_registered_login() {
        let (dir, home) = rekey_home("add-refresh");
        seed_accounts(&["alice", "bob"]);
        let add = |name: &str, data: &[u8]| {
            set_live(&dir, data);
            let info = parse_creds_info(data).unwrap();
            let token = info.access_token.clone().unwrap();
            add_identity(name, data, info, &token, owner("bob"), stashed_access_token)
        };

        let running = lock_exec("bob").unwrap().unwrap();
        let accounts = paths::accounts_dir(TOOL_CLAUDE).unwrap();
        let before = files(&accounts);
        assert!(add("bob", &login("tok-fresh")).is_err());
        drop(running);
        assert!(add("bob", &creds_bytes("tok-incomplete")).is_err());
        // Rotated after `add` had read it.
        set_live(&dir, &login("tok-rotated"));
        let old = login("tok-looked-up");
        let info = parse_creds_info(&old).unwrap();
        let stale = add_identity(
            "bob",
            &old,
            info,
            "tok-looked-up",
            owner("bob"),
            stashed_access_token,
        );
        assert!(stale.unwrap_err().to_string().contains("run it again"));
        assert_eq!(files(&accounts), before);

        // The registered login is live although the log names another account.
        assert_eq!(active(), "alice");
        assert!(add("alice", &login("tok-bob")).is_err());
        assert_eq!(active(), "bob");
        let log = load_registry(TOOL_CLAUDE).switch_log;
        assert_eq!(log.last().unwrap().source, SwitchSource::Implicit);
        assert_eq!(log.len(), 3);

        add("bob", &login("tok-fresh")).unwrap();
        assert_eq!(stashed_access_token("bob").as_deref(), Some("tok-fresh"));
        let kept = accounts_file("bob.previous.credentials.json");
        assert_eq!(fs::read(kept).unwrap(), login("tok-bob"));
        let err = add("other", &login("tok-fresher")).unwrap_err();
        assert!(err.to_string().contains("already saved as 'bob'"));
        assert_eq!(stashed_access_token("bob").as_deref(), Some("tok-fresher"));
        let registry = load_registry(TOOL_CLAUDE);
        assert_eq!((registry.accounts.len(), registry.switch_log.len()), (2, 3));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_new_account_keeps_an_unregistered_stash_of_its_name() {
        let (dir, home) = rekey_home("add-orphan");
        stash_creds_bytes(TOOL_CLAUDE, "work", &login("tok-orphan")).unwrap();
        let data = login("tok-new");
        let info = parse_creds_info(&data).unwrap();
        add_identity(
            "work",
            &data,
            info,
            "tok-new",
            owner("work"),
            stashed_access_token,
        )
        .unwrap();
        assert_eq!(stashed_access_token("work").as_deref(), Some("tok-new"));
        let kept = accounts_file("work.previous.credentials.json");
        assert_eq!(fs::read(kept).unwrap(), login("tok-orphan"));

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn use_stops_when_the_login_rotates_meanwhile() {
        use std::os::unix::ffi::OsStrExt;
        let (dir, home) = rekey_home("rotated-meanwhile");
        seed_accounts(&["alice", "bob", "carol"]);
        set_live(&dir, &login("tok-1"));
        // `use` reads carol's stash after the live login and blocks on it until the rotation is done.
        let fifo = accounts_file("carol.credentials.json");
        fs::remove_file(&fifo).unwrap();
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `c_path` is a valid NUL-terminated string for the duration of the call.
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let live = live_file(&dir);
        let rotation = std::thread::spawn(move || {
            let mut pipe = fs::OpenOptions::new().write(true).open(&fifo).unwrap();
            fs::write(live, login("tok-2")).unwrap();
            std::io::Write::write_all(&mut pipe, &login("tok-carol")).unwrap();
        });

        let result = use_account_with("bob", no_api);
        rotation.join().unwrap();

        assert_eq!(live_token(&dir).as_deref(), Some("tok-2"));
        assert_eq!(active(), "alice");
        let err = format!("{:#}", result.unwrap_err());
        assert!(
            err.contains("changed while switching, run it again"),
            "{err}"
        );

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn logins_kept_at_the_same_time_get_their_own_file() {
        let (dir, home) = rekey_home("keep-race");
        paths::create_private_dir(&accounts_file("")).unwrap();
        let start = std::sync::Barrier::new(8);
        std::thread::scope(|scope| {
            for i in 0..8 {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    keep_login("alice", &login(&format!("tok-{i}"))).unwrap();
                });
            }
        });
        let mut kept: Vec<Vec<u8>> = previous_files("alice")
            .unwrap()
            .iter()
            .map(|p| fs::read(p).unwrap())
            .collect();
        kept.sort();
        let all: Vec<Vec<u8>> = (0..8).map(|i| login(&format!("tok-{i}"))).collect();
        assert_eq!(kept, all);

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_stash_that_cannot_be_synced_is_an_error() {
        let (dir, home) = rekey_home("stash-sync");
        seed_accounts(&["alice"]);
        // Files can be written, but the dir cannot be opened for the sync.
        set_mode(&accounts_file(""), 0o300);
        let result = stash_creds_bytes(TOOL_CLAUDE, "alice", &login("tok-new"));
        set_mode(&accounts_file(""), 0o700);
        let err = format!("{:#}", result.unwrap_err());
        assert!(err.starts_with("sync "), "{err}");

        drop(home);
        let _ = fs::remove_dir_all(&dir);
    }
}
