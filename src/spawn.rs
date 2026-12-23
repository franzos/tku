//! `tku account exec`: launch an isolated one-shot Claude Code instance
//! authenticated as a stashed account, without disturbing the globally-active
//! `~/.claude`.
//!
//! Claude Code honours `CLAUDE_CONFIG_DIR`: every `~/.claude*` path relocates
//! under it, with no fallback to `~/.claude`. We seed a private dir from the
//! account's stashed credentials (symlinking the shared skills/plugins/etc.
//! by default), launch claude there, mirror any refreshed credentials back to
//! the stash, and refuse to run if the account is already live anywhere.
//! Claude's OAuth refresh tokens are single-use, so two live sessions sharing
//! one login invalidate each other.

use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
#[cfg(unix)]
use std::sync::atomic::{AtomicI32, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use directories::BaseDirs;
use notify::{EventKind, RecursiveMode, Watcher};

use crate::accounts::{self, redact, Account, OauthIds, Registry, UNKNOWN_OWNER};
use crate::atomic_write::{atomic_write, sync_dir};
use crate::creds::{self, CREDS_FILE};
use crate::lock::FileLock;
use crate::paths::create_private_dir;

const TOOL: &str = "claude";
const POLL_EVERY: Duration = Duration::from_secs(10);
/// How long an exit or a signal can go unnoticed.
const TICK: Duration = Duration::from_millis(100);
/// Claude Code prefers these over the login in its config dir.
const AUTH_VARS: &[&str] = &[
    "ANTHROPIC_API_KEY",
    "ANTHROPIC_AUTH_TOKEN",
    "CLAUDE_CODE_OAUTH_TOKEN",
];
const EXIT_CANNOT_RUN: i32 = 126;
const EXIT_NOT_FOUND: i32 = 127;
/// Shared, non-stateful config that every isolated instance can borrow from
/// `~/.claude/` by symlink (or copy under `--copy`).
const SHARED_ENTRIES: &[&str] = &[
    "skills",
    "plugins",
    "agents",
    "commands",
    "CLAUDE.md",
    "output-styles",
];

pub fn run(
    name: &str,
    ephemeral: bool,
    clean: bool,
    copy: bool,
    command: Vec<String>,
) -> Result<i32> {
    accounts::validate_name(name)?;
    // Like sudo/env: exec runs an explicit command, it never launches claude
    // implicitly. `command[0]` is the program, the rest its arguments.
    if command.is_empty() {
        bail!("no command given. usage: tku account exec <name> [--ephemeral] [--clean] [--copy] -- <command> [args...]");
    }

    accounts::registered(&accounts::try_load_registry(TOOL)?, name)?;

    // Per-account advisory lock, held for the lifetime of this process.
    let _lock = match lock_exec(name)? {
        Some(l) => l,
        None => bail!(
            "Account '{name}' is already live in another `tku account exec` session.\n\
             Its single-use refresh token can't be shared without bricking both, so one \
             session per account can run at a time."
        ),
    };
    // Again under the lock: `account use`, `rename` and `remove` hold it while they change this.
    let registry = accounts::try_load_registry(TOOL)?;
    let account = accounts::registered(&registry, name)?;
    recover_logins(&registry, &account)?;

    let stash_creds = accounts::stashed_creds_path(TOOL, name)
        .context("cannot determine stashed credentials path")?;
    if !stash_creds.exists() {
        bail!(
            "Stashed credentials for '{name}' are missing ({}). The registry is out of sync; \
             re-add the account with `tku account add {name}`.",
            redact(&stash_creds)
        );
    }

    // Refuse if this account is the live ~/.claude login, judged by
    // ~/.claude.json's oauthAccount and the switch log. Both can be out of
    // date, so a live token equal to the stashed one counts as well.
    let live_login = creds::live()?;
    let live_token = live_login
        .read()
        .with_context(|| {
            format!(
                "cannot tell whether '{name}' is the live login ({})",
                live_login.describe()
            )
        })?
        .and_then(|b| accounts::access_token(&b));
    let stash_token = accounts::stashed_access_token(name);
    if is_already_live(
        &account,
        accounts::current_claude_oauth_ids().as_ref(),
        registry.latest_switch().map(|s| s.id.as_str()),
    ) || (live_token.is_some() && live_token == stash_token)
    {
        bail!(
            "Account '{name}' is already live as the active ~/.claude login.\n\
             Running it here too would share one single-use refresh token between two sessions \
             and brick both.\n\
             If another saved login is live, record that first: `tku account add <its name>`, \
             then `tku account use <its name>`."
        );
    }

    let parent = private_spawn_dir()?;

    let config = crate::config::load_config();
    let ephemeral = ephemeral || config.spawn.as_ref().and_then(|s| s.ephemeral) == Some(true);

    let (dir, _tmp) = if ephemeral {
        let d = make_ephemeral_dir(&parent, name)?;
        let guard = EphemeralGuard(d.clone());
        (d, Some(guard))
    } else {
        let d = parent.join(name);
        create_private_dir(&d).with_context(|| format!("create {}", redact(&d)))?;
        (d, None)
    };
    let live = creds::isolated(&dir);

    let home = BaseDirs::new().ok_or_else(|| anyhow!("cannot determine home directory"))?;
    let transcripts = crate::paths::spawn_transcripts_dir(TOOL, &account.id)
        .context("cannot determine a data dir for persistent transcripts")?;
    let seed = Seed {
        dir: &dir,
        live: &live,
        stash_creds: &stash_creds,
        claude_home: &home.home_dir().join(".claude"),
        claude_json: &home.home_dir().join(".claude.json"),
        oauth_account: account.oauth_account.as_ref(),
        transcripts: Some(&transcripts),
        clean,
        copy,
    };
    if account.oauth_account.is_none() {
        eprintln!(
            "tku: warning: no cached identity for '{name}'; Claude's /status may show a blank \
             account. Run `tku account use {name}` once (or re-add it) to backfill it."
        );
    }
    let mut synced = seed.apply()?;

    let set: Vec<&str> = AUTH_VARS
        .iter()
        .copied()
        .filter(|var| std::env::var_os(var).is_some_and(|v| !v.is_empty()))
        .collect();
    if !set.is_empty() {
        eprintln!(
            "tku: warning: Claude Code uses {} from the environment instead of the login of \
             '{name}'",
            set.join(", ")
        );
    }

    let email = account
        .oauth_account
        .as_ref()
        .and_then(|v| v.get("emailAddress"))
        .and_then(|v| v.as_str());
    match email {
        Some(addr) => eprintln!(
            "tku: running as account '{name}' ({addr}), isolated config at {}",
            redact(&dir)
        ),
        None => eprintln!(
            "tku: running as account '{name}', isolated config at {}",
            redact(&dir)
        ),
    }

    let expected = (account.id.as_str(), account.org_uuid.as_str());
    launch_and_sync(
        &dir,
        &live,
        &stash_creds,
        name,
        expected,
        &mut synced,
        &command,
    )
}

/// True when either witness names `account` as the live `~/.claude` login: the
/// `oauthAccount` block or the switch log. Each can be out of date, and a wrong
/// "not live" costs the login.
fn is_already_live(account: &Account, oauth: Option<&OauthIds>, switch_id: Option<&str>) -> bool {
    let block_id = oauth.and_then(|ids| {
        if account.is_provisional() {
            ids.org_uuid.clone()
        } else {
            ids.id()
        }
    });
    block_id.as_deref() == Some(account.id.as_str()) || switch_id == Some(account.id.as_str())
}

// --- Leftover logins ---

/// Save the logins killed sessions left in the exec dirs of `account`. The caller holds the exec lock.
pub(crate) fn recover_logins(registry: &Registry, account: &Account) -> Result<()> {
    let name = account.name.as_str();
    let stash = accounts::stashed_creds_path(TOOL, name)
        .context("cannot determine stashed credentials path")?;
    let expected = (account.id.as_str(), account.org_uuid.as_str());

    let mut leftover = Vec::new();
    for dir in exec_dirs(name)? {
        ensure_private_dir(&dir)?;
        let Some(bytes) = creds::isolated(&dir).read()? else {
            continue;
        };
        if let Some(login) = parse_login(&bytes) {
            leftover.push((login, bytes, dir));
        }
    }
    leftover.sort_by(|(a, ..), (b, ..)| b.expires_at.total_cmp(&a.expires_at));

    for (login, bytes, dir) in leftover {
        let live = creds::isolated(&dir);
        let claude_json = dir.join(".claude.json");
        let failed = || {
            format!(
                "cannot save the login an earlier session left in {}",
                live.describe()
            )
        };
        let other = names_another_account(&claude_json, expected);
        let stashed = fs::read(&stash).ok().and_then(|b| parse_login(&b));
        if !other && stashed.is_none_or(|s| s.expires_at < login.expires_at) {
            match try_sync_back(&live, &claude_json, &stash, name, expected, &mut None)
                .with_context(failed)?
            {
                Sync::Written(kept) => {
                    eprintln!(
                        "tku: saved the newer login an earlier session of '{name}' left in {}",
                        live.describe()
                    );
                    if let Some(kept) = kept {
                        eprintln!("tku: the login it replaced is at {}", redact(&kept));
                    }
                }
                Sync::Unchanged => {}
                Sync::LoggedOut | Sync::AccountMismatch => {
                    bail!(
                        "{} changed while it was saved, run it again",
                        live.describe()
                    )
                }
            }
        } else if !accounts::is_saved(registry, &login)? {
            let owner = if other { UNKNOWN_OWNER } else { name };
            let kept = accounts::keep_login(owner, &bytes).with_context(failed)?;
            eprintln!(
                "tku: a login an earlier session of '{name}' left behind is saved at {}",
                redact(&kept)
            );
        }
        delete_login(&dir)?;
    }
    Ok(())
}

/// Delete the login in the exec dir `dir` and the identity that belongs to it.
pub(crate) fn delete_login(dir: &Path) -> Result<()> {
    creds::isolated(dir).delete()?;
    replace_path(&dir.join(".claude.json"))
}

// --- Seeding ---

struct Seed<'a> {
    dir: &'a Path,
    live: &'a creds::Store,
    stash_creds: &'a Path,
    claude_home: &'a Path,
    claude_json: &'a Path,
    oauth_account: Option<&'a serde_json::Value>,
    /// Persistent store `<dir>/projects` is linked to, from
    /// `paths::spawn_transcripts_dir`. The scanner reads that same path.
    transcripts: Option<&'a Path>,
    clean: bool,
    copy: bool,
}

impl Seed<'_> {
    /// Returns the access token of the seeded login.
    fn apply(&self) -> Result<Option<String>> {
        // Credentials: always re-seed from the stash (the single source of
        // truth, kept current by the sync-back below).
        let creds = fs::read(self.stash_creds)
            .with_context(|| format!("read {}", redact(self.stash_creds)))?;
        // Without the delete, `write` would merge into a reused dir's previous blob.
        self.live.delete()?;
        self.live.write(&creds)?;
        let token = accounts::access_token(&creds);

        // .claude.json: start from the user's global copy (projects, onboarding
        // flags) then patch oauthAccount to this account's identity. Clear any
        // pre-existing symlink first so the copy can't be redirected elsewhere.
        let claude_json_dst = self.dir.join(".claude.json");
        replace_path(&claude_json_dst)?;
        if self.claude_json.exists() {
            fs::copy(self.claude_json, &claude_json_dst).with_context(|| {
                format!(
                    "copy {} -> {}",
                    redact(self.claude_json),
                    redact(&claude_json_dst)
                )
            })?;
        }
        if self.oauth_account.is_some() || claude_json_dst.exists() {
            accounts::apply_oauth_account_to_config(&claude_json_dst, self.oauth_account)?;
        }

        for f in ["settings.json", "settings.local.json"] {
            let src = self.claude_home.join(f);
            if src.exists() {
                let dst = self.dir.join(f);
                replace_path(&dst)?;
                fs::copy(&src, &dst)
                    .with_context(|| format!("copy {} -> {}", redact(&src), redact(&dst)))?;
            }
        }

        // Before the `clean` return: under `--clean --ephemeral` a missing link
        // would send real transcripts to tmpfs for `EphemeralGuard` to delete.
        if let Some(target) = self.transcripts {
            install_transcripts_link(self.dir, target)?;
        }

        if self.clean {
            return Ok(token);
        }

        for entry in SHARED_ENTRIES {
            let src = self.claude_home.join(entry);
            if src.symlink_metadata().is_err() {
                continue;
            }
            let dst = self.dir.join(entry);
            replace_path(&dst)?;
            if self.copy {
                copy_path(&src, &dst)?;
            } else {
                symlink(&src, &dst)
                    .with_context(|| format!("symlink {} -> {}", redact(&dst), redact(&src)))?;
            }
        }

        Ok(token)
    }
}

/// Point `<dir>/projects` at the persistent transcript store. Claude Code
/// relocates everything under `CLAUDE_CONFIG_DIR`, transcripts included, and
/// that dir is tmpfs — the link is what keeps a session's history past logout.
///
/// A symlink already pointing at the target is the migration marker, so this is
/// idempotent. `replace_path` is deliberately not used on `projects`: its
/// remove-the-directory branch would delete the transcripts being rescued.
fn install_transcripts_link(dir: &Path, target: &Path) -> Result<()> {
    create_private_dir(target).with_context(|| format!("create {}", redact(target)))?;
    ensure_private_dir(target)?;

    let link = dir.join("projects");
    match link.symlink_metadata() {
        Ok(meta) if meta.file_type().is_symlink() => {
            if fs::read_link(&link).ok().as_deref() == Some(target) {
                return Ok(());
            }
            fs::remove_file(&link).with_context(|| format!("remove {}", redact(&link)))?;
        }
        Ok(meta) if meta.is_dir() => migrate_transcripts(&link, target)?,
        Ok(_) => fs::remove_file(&link).with_context(|| format!("remove {}", redact(&link)))?,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => bail!("stat {}: {}", redact(&link), e),
    }

    symlink(target, &link)
        .with_context(|| format!("symlink {} -> {}", redact(&link), redact(target)))
}

/// Move a pre-upgrade real `projects/` directory into the persistent store,
/// then remove the source so the symlink can take its place.
///
/// Copy-then-remove rather than `fs::rename`: the source is tmpfs and the
/// target is disk, so a rename fails `EXDEV`. Each file is written atomically
/// and its source removed only once its own copy has landed, so an interrupt
/// leaves every remaining file still readable on the source side.
fn migrate_transcripts(src: &Path, target: &Path) -> Result<()> {
    move_dir_contents(src, target)?;
    fs::remove_dir_all(src).with_context(|| format!("remove {}", redact(src)))
}

fn move_dir_contents(src: &Path, dst: &Path) -> Result<()> {
    create_private_dir(dst).with_context(|| format!("create {}", redact(dst)))?;
    for entry in fs::read_dir(src).with_context(|| format!("read {}", redact(src)))? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            move_dir_contents(&from, &to)?;
        } else {
            let data = fs::read(&from).with_context(|| format!("read {}", redact(&from)))?;
            atomic_write(&to, &data, None)
                .with_context(|| format!("write {}", redact(&to)))
                .with_context(|| format!("migrate {}", redact(&from)))?;
            fs::remove_file(&from).with_context(|| format!("remove {}", redact(&from)))?;
        }
    }
    Ok(())
}

/// Remove any existing file, symlink, or directory at `path` so the seed step
/// is idempotent for the reused per-account dir.
fn replace_path(path: &Path) -> Result<()> {
    match path.symlink_metadata() {
        Ok(meta) => {
            if meta.is_dir() && !meta.file_type().is_symlink() {
                fs::remove_dir_all(path).with_context(|| format!("remove {}", redact(path)))?;
            } else {
                fs::remove_file(path).with_context(|| format!("remove {}", redact(path)))?;
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(anyhow!("stat {}: {}", redact(path), e)),
    }
}

fn copy_path(src: &Path, dst: &Path) -> Result<()> {
    if src.is_dir() {
        copy_dir_recursive(src, dst)
    } else {
        fs::copy(src, dst)
            .map(|_| ())
            .with_context(|| format!("copy {} -> {}", redact(src), redact(dst)))
    }
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> Result<()> {
    fs::create_dir_all(dst).with_context(|| format!("create {}", redact(dst)))?;
    for entry in fs::read_dir(src).with_context(|| format!("read {}", redact(src)))? {
        let entry = entry?;
        let from = entry.path();
        let to = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_recursive(&from, &to)?;
        } else {
            fs::copy(&from, &to)
                .with_context(|| format!("copy {} -> {}", redact(&from), redact(&to)))?;
        }
    }
    Ok(())
}

#[cfg(unix)]
fn symlink(src: &Path, dst: &Path) -> io::Result<()> {
    std::os::unix::fs::symlink(src, dst)
}

#[cfg(not(unix))]
fn symlink(src: &Path, dst: &Path) -> io::Result<()> {
    copy_path(src, dst).map_err(|e| io::Error::new(io::ErrorKind::Other, e.to_string()))
}

// --- Launch + credential sync-back ---

fn launch_and_sync(
    dir: &Path,
    live: &creds::Store,
    stash_creds: &Path,
    name: &str,
    expected: (&str, &str),
    synced: &mut Option<String>,
    command: &[String],
) -> Result<i32> {
    let (tx, rx) = mpsc::channel::<()>();
    let watcher = match live.file_path() {
        Some(_) => Some(watch_creds(dir, tx)?),
        None => None,
    };

    let mut cmd = Command::new(&command[0]);
    cmd.args(&command[1..])
        .env("CLAUDE_CONFIG_DIR", dir)
        // An inherited value would change the Keychain service name Claude Code derives.
        .env_remove("CLAUDE_SECURESTORAGE_CONFIG_DIR")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    // Until the final sync a rotated token may exist only in `live`.
    outlive_signals(&mut cmd);

    let claude_json = dir.join(".claude.json");
    let mut child = match spawn_child(&mut cmd, live, &command[0]) {
        Ok(child) => child,
        Err(code) => return Ok(code),
    };

    let mut last_poll = Instant::now();
    let status = loop {
        // Reaps the child, so it comes before the signal: a reaped pid can be reused.
        if let Some(exit) = child.try_wait().transpose() {
            break exit;
        }
        forward_signals(&child);
        if watcher.is_some() {
            match rx.recv_timeout(TICK) {
                Ok(()) => sync_back(live, &claude_json, stash_creds, name, expected, synced),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => std::thread::sleep(TICK),
            }
        } else {
            std::thread::sleep(TICK);
            if last_poll.elapsed() >= POLL_EVERY {
                sync_back(live, &claude_json, stash_creds, name, expected, synced);
                last_poll = Instant::now();
            }
        }
    };

    drop(watcher);
    // Final sync: covers a token rotation that landed between the last watcher
    // event and the child exiting. Not optional: skipping it can leave the
    // stash holding an invalidated refresh token and brick the next spawn.
    sync_back(live, &claude_json, stash_creds, name, expected, synced);
    finish(live, login_is_saved(live));

    Ok(exit_code(status.context("wait for command")?))
}

/// As the shell reports it: 128+n for a command ended by signal n.
fn exit_code(status: ExitStatus) -> i32 {
    #[cfg(unix)]
    if let Some(signal) = std::os::unix::process::ExitStatusExt::signal(&status) {
        return 128 + signal;
    }
    status.code().unwrap_or(1)
}

fn watch_creds(dir: &Path, tx: mpsc::Sender<()>) -> Result<notify::RecommendedWatcher> {
    // Watch the dir, not the file: Claude replaces .credentials.json via an
    // atomic rename, so a direct file watch would go stale after the first
    // rotation.
    let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(ev) = res {
            let touches_creds = ev
                .paths
                .iter()
                .any(|p| p.file_name().map(|n| n == CREDS_FILE).unwrap_or(false));
            if touches_creds
                && matches!(
                    ev.kind,
                    EventKind::Create(_) | EventKind::Modify(_) | EventKind::Any
                )
            {
                let _ = tx.send(());
            }
        }
    })
    .context("create credentials watcher")?;
    watcher
        .watch(dir, RecursiveMode::NonRecursive)
        .with_context(|| format!("watch {}", redact(dir)))?;
    Ok(watcher)
}

/// The error is the exit code for a command that did not start, as `env` has it.
fn spawn_child(
    cmd: &mut Command,
    live: &creds::Store,
    program: &str,
) -> std::result::Result<Child, i32> {
    cmd.spawn().map_err(|e| {
        // Nothing ran, so the seeded login holds no rotated token; an ephemeral
        // dir is about to vanish and with it the only way to name the item.
        finish(live, true);
        let _ = writeln!(io::stderr(), "tku: cannot run '{program}': {e}");
        if e.kind() == io::ErrorKind::NotFound {
            EXIT_NOT_FOUND
        } else {
            EXIT_CANNOT_RUN
        }
    })
}

/// False when deleting `live` could lose a login.
fn login_is_saved(live: &creds::Store) -> bool {
    let saved = || -> Result<bool> {
        let Some(login) = live.read()?.as_deref().and_then(parse_login) else {
            return Ok(true);
        };
        accounts::is_saved(&accounts::try_load_registry(TOOL)?, &login)
    };
    saved().unwrap_or(false)
}

/// Remove a Keychain-backed isolated login once it is `saved` elsewhere.
fn finish(live: &creds::Store, saved: bool) {
    if live.file_path().is_some() {
        return;
    }
    if !saved {
        let _ = writeln!(
            io::stderr(),
            "tku: warning: left {} in place because its login is not saved anywhere else",
            live.describe()
        );
        return;
    }
    if let Err(e) = live.delete() {
        let _ = writeln!(
            io::stderr(),
            "tku: warning: could not remove {}: {e}",
            live.describe()
        );
    }
}

enum Sync {
    /// With the copy of a login that was in the stash and not the session's.
    Written(Option<PathBuf>),
    Unchanged,
    LoggedOut,
    AccountMismatch,
}

/// Must not panic: stderr may be closed by the time this runs.
fn sync_back(
    live: &creds::Store,
    claude_json: &Path,
    stash: &Path,
    name: &str,
    expected: (&str, &str),
    synced: &mut Option<String>,
) {
    let mut err = io::stderr();
    let _ = match try_sync_back(live, claude_json, stash, name, expected, synced) {
        Ok(Sync::Written(None)) => writeln!(
            err,
            "tku: synced refreshed credentials for '{name}' back to the stash"
        ),
        Ok(Sync::Written(Some(kept))) => writeln!(
            err,
            "tku: synced refreshed credentials for '{name}' back to the stash; \
             the other login it held is at {}",
            redact(&kept)
        ),
        Ok(Sync::Unchanged) => Ok(()),
        Ok(Sync::LoggedOut) => writeln!(
            err,
            "tku: warning: in-session credentials look logged-out; not syncing to the stash"
        ),
        Ok(Sync::AccountMismatch) => writeln!(
            err,
            "tku: warning: in-session login changed account; not syncing to the stash"
        ),
        Err(e) => writeln!(
            err,
            "tku: warning: could not sync credentials back to the stash: {e:#}"
        ),
    };
}

/// `synced` is the access token session and stash last had in common, if known.
fn try_sync_back(
    live: &creds::Store,
    claude_json: &Path,
    stash: &Path,
    name: &str,
    expected: (&str, &str),
    synced: &mut Option<String>,
) -> Result<Sync> {
    let Some(bytes) = live.read()? else {
        return Ok(Sync::Unchanged);
    };
    // Reject a logged-out or half-written (torn read) blob before it can
    // clobber a good stash entry: a valid login carries a non-empty access +
    // refresh token and a positive expiry.
    let Some(login) = parse_login(&bytes) else {
        return Ok(Sync::LoggedOut);
    };
    if synced.as_ref() == Some(&login.access_token) {
        return Ok(Sync::Unchanged);
    }
    let stashed = match fs::read(stash) {
        Ok(b) => parse_login(&b).map(|l| (l.access_token, b)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e).with_context(|| format!("read {}", redact(stash))),
    };
    if stashed.as_ref().map(|(token, _)| token) == Some(&login.access_token) {
        return Ok(Sync::Unchanged);
    }
    if names_another_account(claude_json, expected) {
        return Ok(Sync::AccountMismatch);
    }
    let kept = match stashed {
        Some((token, bytes)) if synced.as_ref() != Some(&token) => {
            Some(accounts::keep_login(name, &bytes)?)
        }
        _ => None,
    };
    atomic_write(stash, &bytes, Some(0o600)).with_context(|| format!("write {}", redact(stash)))?;
    if let Some(dir) = stash.parent() {
        sync_dir(dir).with_context(|| format!("sync {}", redact(dir)))?;
    }
    *synced = Some(login.access_token);
    Ok(Sync::Written(kept))
}

/// Whether a `/login` as someone else happened in the session. False without an identity.
fn names_another_account(claude_json: &Path, (id, org_uuid): (&str, &str)) -> bool {
    accounts::oauth_ids_at(claude_json).is_some_and(|ids| {
        if id == org_uuid {
            ids.org_uuid.is_some_and(|seen| seen != org_uuid)
        } else {
            ids.id().is_some_and(|seen| seen != id)
        }
    })
}

pub(crate) struct Login {
    pub(crate) access_token: String,
    expires_at: f64,
}

/// Parse a credentials blob only if it is a complete, usable login. Guards
/// against syncing a logged-out or torn (half-written) file back to the stash.
pub(crate) fn parse_login(bytes: &[u8]) -> Option<Login> {
    let v: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    let oauth = v.get("claudeAiOauth")?;
    let access = oauth
        .get("accessToken")
        .and_then(|t| t.as_str())
        .filter(|s| !s.is_empty())?;
    oauth
        .get("refreshToken")
        .and_then(|t| t.as_str())
        .filter(|s| !s.is_empty())?;
    let expires_at = oauth
        .get("expiresAt")
        .and_then(serde_json::Value::as_f64)
        .filter(|n| *n > 0.0)?;
    Some(Login {
        access_token: access.to_string(),
        expires_at,
    })
}

// --- Signals ---

/// Bit n stands for signal n, so SIGTERM and SIGHUP cannot replace each other.
#[cfg(unix)]
static PENDING: AtomicI32 = AtomicI32::new(0);

#[cfg(unix)]
extern "C" fn note_signal(signal: libc::c_int) {
    PENDING.fetch_or(1 << signal, Ordering::Relaxed);
}

/// Survive the signals that end a session. `cmd` starts with the dispositions from before the call.
#[cfg(unix)]
fn outlive_signals(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;

    let note = note_signal as extern "C" fn(libc::c_int) as libc::sighandler_t;
    let handlers = [
        (libc::SIGINT, libc::SIG_IGN),
        (libc::SIGQUIT, libc::SIG_IGN),
        (libc::SIGTERM, note),
        (libc::SIGHUP, note),
        // Ignored, it makes the kernel reap the child and lose its exit status.
        (libc::SIGCHLD, libc::SIG_DFL),
    ];
    // SAFETY: zeroed is a valid `sigaction`, pointers are to live locals, the handler is one atomic operation.
    let previous = unsafe {
        handlers.map(|(signal, handler)| {
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(signal, std::ptr::null(), &mut old);
            if old.sa_sigaction != libc::SIG_IGN || signal == libc::SIGCHLD {
                let mut new: libc::sigaction = std::mem::zeroed();
                new.sa_sigaction = handler;
                new.sa_flags = libc::SA_RESTART;
                libc::sigaction(signal, &new, std::ptr::null_mut());
            }
            (signal, old)
        })
    };
    // SAFETY: sigaction is async-signal-safe, and the closure allocates nothing.
    unsafe {
        cmd.pre_exec(move || {
            for (signal, old) in &previous {
                libc::sigaction(*signal, old, std::ptr::null_mut());
            }
            Ok(())
        });
    }
}

#[cfg(not(unix))]
fn outlive_signals(_cmd: &mut Command) {}

/// `child` must not have been reaped.
#[cfg(unix)]
fn forward_signals(child: &Child) {
    let pending = PENDING.swap(0, Ordering::Relaxed);
    for signal in [libc::SIGTERM, libc::SIGHUP] {
        if pending & (1 << signal) != 0 {
            // SAFETY: kill touches no memory, and the pid is that of an unreaped child.
            unsafe { libc::kill(child.id() as libc::pid_t, signal) };
        }
    }
}

#[cfg(not(unix))]
fn forward_signals(_child: &Child) {}

/// The lock on account `name` that a session holds while it runs. `Ok(None)`
/// while another process holds it.
pub(crate) fn lock_exec(name: &str) -> Result<Option<FileLock>> {
    let path = crate::paths::exec_lock_file(TOOL, name)
        .context("cannot determine the config dir for the account lock")?;
    FileLock::try_acquire(&path).with_context(|| format!("lock {}", redact(&path)))
}

/// Config dirs of `account exec <name>`: the reused one, and ephemeral ones a
/// killed session left behind.
pub(crate) fn exec_dirs(name: &str) -> Result<Vec<PathBuf>> {
    let Some(parent) = crate::paths::spawn_dir(TOOL) else {
        return Ok(Vec::new());
    };
    let entries = match fs::read_dir(&parent) {
        Ok(entries) => entries,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e).with_context(|| format!("read {}", redact(&parent))),
    };
    let ephemeral = format!(".{name}.");
    Ok(entries
        .flatten()
        .filter(|e| {
            let dir = e.file_name();
            dir == name || dir.to_string_lossy().starts_with(&ephemeral)
        })
        .map(|e| e.path())
        .collect())
}

/// The spawn dir for Claude, created owner-only if missing.
fn private_spawn_dir() -> Result<PathBuf> {
    let parent = crate::paths::spawn_dir(TOOL)
        .context("cannot determine a private runtime dir (set $XDG_RUNTIME_DIR or $HOME)")?;
    create_private_dir(&parent).with_context(|| format!("create {}", redact(&parent)))?;
    ensure_private_dir(&parent)?;
    Ok(parent)
}

// --- Ephemeral dir ---

/// Deletes the dir on drop, unless that would lose a login.
struct EphemeralGuard(PathBuf);

impl Drop for EphemeralGuard {
    fn drop(&mut self) {
        if login_is_saved(&creds::isolated(&self.0)) {
            // A Keychain item is named after the dir and has to go first.
            let _ = delete_login(&self.0);
            let _ = fs::remove_dir_all(&self.0);
        } else {
            let _ = writeln!(
                io::stderr(),
                "tku: warning: kept {} because its login is not saved anywhere else",
                redact(&self.0)
            );
        }
    }
}

fn make_ephemeral_dir(parent: &Path, name: &str) -> Result<PathBuf> {
    for attempt in 0..64 {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        let cand = parent.join(format!(".{name}.{}.{attempt}.{nanos}", std::process::id()));
        match create_dir_excl(&cand) {
            Ok(()) => return Ok(cand),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(anyhow!("create {}: {}", redact(&cand), e)),
        }
    }
    bail!(
        "could not create a unique ephemeral config dir under {}",
        redact(parent)
    )
}

// --- Secure dir creation ---

/// Reject a spawn root that another user owns or that group/other can write to,
/// so a hostile pre-existing dir can't intercept seeded credentials.
#[cfg(unix)]
fn ensure_private_dir(path: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let meta = fs::symlink_metadata(path).with_context(|| format!("stat {}", redact(path)))?;
    // SAFETY: geteuid only reads the effective uid; it touches no memory.
    let uid = unsafe { libc::geteuid() };
    if meta.uid() != uid {
        bail!(
            "{} is not owned by the current user; refusing to seed credentials there",
            redact(path)
        );
    }
    if meta.mode() & 0o022 != 0 {
        bail!(
            "{} is group- or world-writable; refusing to seed credentials there",
            redact(path)
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_private_dir(_path: &Path) -> Result<()> {
    Ok(())
}

fn create_dir_excl(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(false)
            .create(path)
    }
    #[cfg(not(unix))]
    {
        fs::create_dir(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(tag: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "tku-spawn-test-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn account(id: &str, org: &str) -> Account {
        Account {
            name: "a".into(),
            id: id.into(),
            org_uuid: org.into(),
            added_at: chrono::Utc::now(),
            last_used_at: chrono::Utc::now(),
            subscription_type: None,
            rate_limit_tier: None,
            oauth_account: None,
        }
    }

    fn ids(account: Option<&str>, org: Option<&str>) -> OauthIds {
        OauthIds {
            account_uuid: account.map(String::from),
            org_uuid: org.map(String::from),
        }
    }

    #[test]
    fn guard_detects_live_account() {
        let resolved = account("acct-1@org-1", "org-1");
        let provisional = account("org-1", "org-1");

        // Account key match.
        assert!(is_already_live(
            &resolved,
            Some(&ids(Some("acct-1"), Some("org-1"))),
            None
        ));
        // Same org, other seat: a resolved account is not live.
        assert!(!is_already_live(
            &resolved,
            Some(&ids(Some("acct-2"), Some("org-1"))),
            None
        ));
        // Same person, other org.
        assert!(!is_already_live(
            &resolved,
            Some(&ids(Some("acct-1"), Some("org-2"))),
            None
        ));
        // Provisional account matches on org.
        assert!(is_already_live(
            &provisional,
            Some(&ids(Some("acct-2"), Some("org-1"))),
            None
        ));
        assert!(!is_already_live(
            &provisional,
            Some(&ids(None, Some("org-2"))),
            None
        ));
        // Switch log match.
        assert!(is_already_live(&resolved, None, Some("acct-1@org-1")));
        assert!(!is_already_live(&resolved, None, Some("acct-2@org-1")));
        // No witness.
        assert!(!is_already_live(&resolved, None, None));
        assert!(!is_already_live(&provisional, None, None));
    }

    #[test]
    fn guard_falls_back_to_switch_log_without_the_applicable_field() {
        let resolved = account("acct-1@org-1", "org-1");
        let provisional = account("org-1", "org-1");

        assert!(is_already_live(
            &resolved,
            Some(&ids(None, Some("org-1"))),
            Some("acct-1@org-1")
        ));
        assert!(is_already_live(
            &provisional,
            Some(&ids(Some("acct-1"), None)),
            Some("org-1")
        ));
    }

    #[test]
    fn guard_trusts_the_switch_log_over_a_block_naming_another_account() {
        let resolved = account("acct-1@org-1", "org-1");
        let provisional = account("org-1", "org-1");

        assert!(is_already_live(
            &resolved,
            Some(&ids(Some("acct-2"), Some("org-1"))),
            Some("acct-1@org-1")
        ));
        assert!(is_already_live(
            &provisional,
            Some(&ids(None, Some("org-2"))),
            Some("org-1")
        ));
    }

    #[test]
    fn empty_command_is_rejected() {
        // No command after `--`: error before touching the registry or spawning.
        let err = run("some-account", false, false, false, vec![]).unwrap_err();
        assert!(err.to_string().contains("no command given"));
    }

    #[test]
    fn seed_produces_creds_symlinks_and_patched_config() {
        let root = scratch("seed");
        let claude_home = root.join(".claude");
        fs::create_dir_all(claude_home.join("skills")).unwrap();
        fs::write(claude_home.join("skills").join("s.md"), b"skill").unwrap();
        fs::write(claude_home.join("CLAUDE.md"), b"global instructions").unwrap();
        fs::write(claude_home.join("settings.json"), b"{\"theme\":\"dark\"}").unwrap();

        let claude_json = root.join(".claude.json");
        fs::write(
            &claude_json,
            b"{\"projects\":{\"a\":1},\"oauthAccount\":{\"emailAddress\":\"old@x.io\",\
              \"accountUuid\":\"acct-old\",\"organizationUuid\":\"org-new\"}}",
        )
        .unwrap();

        let stash = root.join("stash.credentials.json");
        fs::write(&stash, b"{\"claudeAiOauth\":{\"accessToken\":\"tok-1\"}}").unwrap();

        let blob = serde_json::json!({
            "emailAddress": "new@iota.org",
            "accountUuid": "acct-new",
            "organizationUuid": "org-new",
        });

        let dir = root.join("D");
        fs::create_dir_all(&dir).unwrap();
        let live = creds::Store::File(dir.join(CREDS_FILE));
        let seed = Seed {
            dir: &dir,
            live: &live,
            stash_creds: &stash,
            claude_home: &claude_home,
            claude_json: &claude_json,
            oauth_account: Some(&blob),
            transcripts: None,
            clean: false,
            copy: false,
        };
        seed.apply().unwrap();

        // Credentials copied verbatim from the stash.
        assert_eq!(
            fs::read(dir.join(CREDS_FILE)).unwrap(),
            fs::read(&stash).unwrap()
        );

        // .claude.json keeps other keys, oauthAccount replaced.
        let cfg: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(".claude.json")).unwrap()).unwrap();
        assert_eq!(cfg.pointer("/projects/a").unwrap(), &serde_json::json!(1));
        assert_eq!(
            cfg.pointer("/oauthAccount/emailAddress").unwrap(),
            "new@iota.org"
        );
        assert_eq!(
            accounts::oauth_ids_at(&dir.join(".claude.json")),
            Some(ids(Some("acct-new"), Some("org-new")))
        );

        // Shared entries symlinked; settings copied.
        let skills = dir.join("skills");
        assert!(skills.symlink_metadata().unwrap().file_type().is_symlink());
        assert_eq!(fs::read_link(&skills).unwrap(), claude_home.join("skills"));
        assert!(dir
            .join("CLAUDE.md")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
        assert!(dir.join("settings.json").exists());
        assert!(!dir
            .join("settings.json")
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn clean_skips_shared_symlinks() {
        let root = scratch("clean");
        let claude_home = root.join(".claude");
        fs::create_dir_all(claude_home.join("skills")).unwrap();
        fs::write(claude_home.join("CLAUDE.md"), b"x").unwrap();
        let claude_json = root.join(".claude.json");
        let stash = root.join("stash.credentials.json");
        fs::write(&stash, b"{\"claudeAiOauth\":{\"accessToken\":\"tok\"}}").unwrap();
        let blob = serde_json::json!({"emailAddress": "a@b.io"});

        let dir = root.join("D");
        fs::create_dir_all(&dir).unwrap();
        let live = creds::Store::File(dir.join(CREDS_FILE));
        Seed {
            dir: &dir,
            live: &live,
            stash_creds: &stash,
            claude_home: &claude_home,
            claude_json: &claude_json,
            oauth_account: Some(&blob),
            transcripts: None,
            clean: true,
            copy: false,
        }
        .apply()
        .unwrap();

        assert!(dir.join(CREDS_FILE).exists());
        assert!(dir.join(".claude.json").exists());
        assert!(dir.join("skills").symlink_metadata().is_err());
        assert!(dir.join("CLAUDE.md").symlink_metadata().is_err());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn seed_is_idempotent_and_copy_mode_works() {
        let root = scratch("idem");
        let claude_home = root.join(".claude");
        fs::create_dir_all(claude_home.join("agents")).unwrap();
        fs::write(claude_home.join("agents").join("a.md"), b"agent").unwrap();
        let claude_json = root.join(".claude.json");
        let stash = root.join("stash.credentials.json");
        fs::write(&stash, b"{\"claudeAiOauth\":{\"accessToken\":\"tok\"}}").unwrap();
        let blob = serde_json::json!({"emailAddress": "a@b.io"});

        let dir = root.join("D");
        fs::create_dir_all(&dir).unwrap();
        let live = creds::Store::File(dir.join(CREDS_FILE));
        let mk = |copy: bool| Seed {
            dir: &dir,
            live: &live,
            stash_creds: &stash,
            claude_home: &claude_home,
            claude_json: &claude_json,
            oauth_account: Some(&blob),
            transcripts: None,
            clean: false,
            copy,
        };
        // First seed as symlink, second seed as copy over the top must replace
        // cleanly without error.
        mk(false).apply().unwrap();
        mk(true).apply().unwrap();

        let agents = dir.join("agents");
        assert!(!agents.symlink_metadata().unwrap().file_type().is_symlink());
        assert!(agents.join("a.md").exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn reseed_replaces_previous_creds_verbatim() {
        let root = scratch("reseed");
        let claude_home = root.join(".claude");
        let claude_json = root.join(".claude.json");
        let stash = root.join("stash.credentials.json");
        let dir = root.join("D");
        fs::create_dir_all(&dir).unwrap();
        let live = creds::Store::File(dir.join(CREDS_FILE));
        let seed = Seed {
            dir: &dir,
            live: &live,
            stash_creds: &stash,
            claude_home: &claude_home,
            claude_json: &claude_json,
            oauth_account: None,
            transcripts: None,
            clean: true,
            copy: false,
        };

        fs::write(
            &stash,
            b"{\"claudeAiOauth\":{\"accessToken\":\"tok-1\"},\"mcpOAuth\":{\"k\":\"v\"}}",
        )
        .unwrap();
        seed.apply().unwrap();
        let second = b"{\"claudeAiOauth\":{\"accessToken\":\"tok-2\"}}";
        fs::write(&stash, second).unwrap();
        seed.apply().unwrap();

        assert_eq!(fs::read(dir.join(CREDS_FILE)).unwrap(), second);

        fs::remove_dir_all(&root).unwrap();
    }

    /// Minimal fixture: a spawn dir, a stash, and a persistent target.
    struct Fixture {
        root: PathBuf,
        dir: PathBuf,
        live: creds::Store,
        stash: PathBuf,
        claude_home: PathBuf,
        claude_json: PathBuf,
        target: PathBuf,
        blob: serde_json::Value,
    }

    impl Fixture {
        fn new(tag: &str) -> Self {
            let root = scratch(tag);
            let claude_home = root.join(".claude");
            fs::create_dir_all(&claude_home).unwrap();
            let claude_json = root.join(".claude.json");
            let stash = root.join("stash.credentials.json");
            fs::write(&stash, b"{\"claudeAiOauth\":{\"accessToken\":\"tok\"}}").unwrap();
            let dir = root.join("spawn");
            fs::create_dir_all(&dir).unwrap();
            let target = root.join("persistent").join("acct-123").join("projects");
            Self {
                root,
                live: creds::Store::File(dir.join(CREDS_FILE)),
                dir,
                stash,
                claude_home,
                claude_json,
                target,
                blob: serde_json::json!({"emailAddress": "a@b.io"}),
            }
        }

        fn apply(&self, clean: bool) {
            Seed {
                dir: &self.dir,
                live: &self.live,
                stash_creds: &self.stash,
                claude_home: &self.claude_home,
                claude_json: &self.claude_json,
                oauth_account: Some(&self.blob),
                transcripts: Some(&self.target),
                clean,
                copy: false,
            }
            .apply()
            .unwrap();
        }

        fn link(&self) -> PathBuf {
            self.dir.join("projects")
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn a_pre_existing_projects_dir_is_migrated_then_linked() {
        let f = Fixture::new("migrate");
        let session = f.link().join("proj-a").join("s1.jsonl");
        fs::create_dir_all(session.parent().unwrap()).unwrap();
        fs::write(&session, b"line-one\nline-two\n").unwrap();

        f.apply(false);

        let moved = f.target.join("proj-a").join("s1.jsonl");
        assert_eq!(fs::read(&moved).unwrap(), b"line-one\nline-two\n");
        assert!(f
            .link()
            .symlink_metadata()
            .unwrap()
            .file_type()
            .is_symlink());
        assert_eq!(fs::read_link(f.link()).unwrap(), f.target);
        // Source side is reachable only through the link now.
        assert_eq!(
            fs::read(f.link().join("proj-a").join("s1.jsonl"))
                .unwrap()
                .len(),
            18
        );
    }

    #[test]
    fn a_second_apply_leaves_the_link_and_transcripts_alone() {
        let f = Fixture::new("idem-link");
        fs::create_dir_all(f.link()).unwrap();
        fs::write(f.link().join("s.jsonl"), b"data").unwrap();
        f.apply(false);
        f.apply(false);

        assert_eq!(fs::read(f.target.join("s.jsonl")).unwrap(), b"data");
        assert_eq!(fs::read_link(f.link()).unwrap(), f.target);
        assert_eq!(fs::read_dir(&f.target).unwrap().count(), 1);
    }

    /// Mirrors `EphemeralGuard::drop`, which is the whole reason transcripts
    /// live outside the spawn dir.
    #[test]
    fn wiping_the_spawn_dir_does_not_touch_the_transcripts() {
        let f = Fixture::new("ephemeral");
        fs::create_dir_all(f.link()).unwrap();
        fs::write(f.link().join("s.jsonl"), b"kept").unwrap();
        f.apply(false);

        fs::remove_dir_all(&f.dir).unwrap();

        assert!(!f.dir.exists());
        assert_eq!(fs::read(f.target.join("s.jsonl")).unwrap(), b"kept");
    }

    #[test]
    fn clean_still_installs_the_link() {
        let f = Fixture::new("clean-link");
        f.apply(true);
        assert_eq!(fs::read_link(f.link()).unwrap(), f.target);
    }

    #[test]
    fn a_fresh_account_can_be_written_through_the_new_link() {
        let f = Fixture::new("fresh");
        assert!(!f.link().exists());
        f.apply(false);

        // A dangling link would fail both of these with ENOENT / EEXIST.
        let through = f.link().join("proj-b");
        fs::create_dir_all(&through).unwrap();
        fs::write(through.join("s2.jsonl"), b"written").unwrap();
        assert_eq!(
            fs::read(f.target.join("proj-b").join("s2.jsonl")).unwrap(),
            b"written"
        );
    }

    #[test]
    fn an_interrupted_migration_does_not_lose_the_good_copy() {
        let f = Fixture::new("interrupted");
        fs::create_dir_all(f.link()).unwrap();
        fs::write(f.link().join("s.jsonl"), b"full-good-content").unwrap();
        // A previous run copied half the file before dying.
        fs::create_dir_all(&f.target).unwrap();
        fs::write(f.target.join("s.jsonl"), b"full-go").unwrap();

        f.apply(false);

        assert_eq!(
            fs::read(f.target.join("s.jsonl")).unwrap(),
            b"full-good-content"
        );
    }

    fn login_blob(token: &str) -> String {
        format!(
            "{{\"claudeAiOauth\":{{\"accessToken\":\"{token}\",\
             \"refreshToken\":\"r-{token}\",\"expiresAt\":9999999999}}}}"
        )
    }

    /// The token these stashes are seeded with.
    fn old() -> Option<String> {
        Some("old".to_string())
    }

    const RESOLVED: (&str, &str) = ("acct-1@org-1", "org-1");
    const PROVISIONAL: (&str, &str) = ("org-1", "org-1");

    fn claude_json_with(account: &str, org: &str) -> String {
        format!(
            "{{\"oauthAccount\":{{\"accountUuid\":\"{account}\",\"organizationUuid\":\"{org}\"}}}}"
        )
    }

    #[test]
    fn oauth_ids_at_parses_claude_json() {
        let root = scratch("org");
        let cj = root.join(".claude.json");
        fs::write(&cj, claude_json_with("acct-live", "org-live")).unwrap();
        assert_eq!(
            accounts::oauth_ids_at(&cj),
            Some(ids(Some("acct-live"), Some("org-live")))
        );

        fs::write(
            &cj,
            b"{\"oauthAccount\":{\"organizationUuid\":\"org-live\"}}",
        )
        .unwrap();
        assert_eq!(
            accounts::oauth_ids_at(&cj),
            Some(ids(None, Some("org-live")))
        );

        // Missing block, empty block, missing file: None (best-effort, sync proceeds).
        fs::write(&cj, b"{\"oauthAccount\":{\"emailAddress\":\"a@b.io\"}}").unwrap();
        assert!(accounts::oauth_ids_at(&cj).is_none());
        fs::write(&cj, b"{\"projects\":{}}").unwrap();
        assert!(accounts::oauth_ids_at(&cj).is_none());
        assert!(accounts::oauth_ids_at(&root.join("nope.json")).is_none());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sync_back_syncs_only_complete_rotated_login() {
        let root = scratch("sync");
        let spawn_creds = root.join(CREDS_FILE);
        let live = creds::Store::File(spawn_creds.clone());
        let cj = root.join(".claude.json");
        let stash = root.join("stash.json");
        fs::write(&stash, login_blob("old")).unwrap();
        // Matching account so the identity check passes.
        fs::write(&cj, claude_json_with("acct-1", "org-1")).unwrap();

        // Unchanged token: no write.
        fs::write(&spawn_creds, login_blob("old")).unwrap();
        assert!(matches!(
            try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old()).unwrap(),
            Sync::Unchanged
        ));

        // Complete rotated login: mirrored back.
        fs::write(&spawn_creds, login_blob("new")).unwrap();
        assert!(matches!(
            try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old()).unwrap(),
            Sync::Written(None)
        ));
        assert_eq!(
            parse_login(&fs::read(&stash).unwrap())
                .unwrap()
                .access_token,
            "new"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |m| fs::set_permissions(&root, fs::Permissions::from_mode(m)).unwrap();
            fs::write(&stash, login_blob("old")).unwrap();
            // Files can be written, but the dir cannot be opened for the sync.
            mode(0o300);
            let result = try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old());
            mode(0o700);
            let err = result.err().expect("the dir was not synced").to_string();
            assert!(err.starts_with("sync "), "{err}");
        }

        // Missing spawn creds: no-op.
        fs::remove_file(&spawn_creds).unwrap();
        assert!(matches!(
            try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old()).unwrap(),
            Sync::Unchanged
        ));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sync_back_rejects_logged_out_or_partial_blob() {
        let root = scratch("logout");
        let spawn_creds = root.join(CREDS_FILE);
        let live = creds::Store::File(spawn_creds.clone());
        let cj = root.join(".claude.json");
        let stash = root.join("stash.json");
        fs::write(&stash, login_blob("old")).unwrap();
        fs::write(&cj, claude_json_with("acct-1", "org-1")).unwrap();

        let bad = [
            // empty access token
            "{\"claudeAiOauth\":{\"accessToken\":\"\",\"refreshToken\":\"r\",\"expiresAt\":1}}",
            // missing refresh token
            "{\"claudeAiOauth\":{\"accessToken\":\"a\",\"expiresAt\":1}}",
            // empty refresh token
            "{\"claudeAiOauth\":{\"accessToken\":\"a\",\"refreshToken\":\"\",\"expiresAt\":1}}",
            // zero expiry
            "{\"claudeAiOauth\":{\"accessToken\":\"a\",\"refreshToken\":\"r\",\"expiresAt\":0}}",
            // torn / non-JSON
            "{\"claudeAiOauth\":{\"accessToke",
        ];
        for blob in bad {
            fs::write(&spawn_creds, blob).unwrap();
            assert!(matches!(
                try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old()).unwrap(),
                Sync::LoggedOut
            ));
        }
        // Stash untouched.
        assert_eq!(
            parse_login(&fs::read(&stash).unwrap())
                .unwrap()
                .access_token,
            "old"
        );

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn sync_back_skips_on_account_mismatch() {
        let root = scratch("mismatch");
        let spawn_creds = root.join(CREDS_FILE);
        let live = creds::Store::File(spawn_creds.clone());
        let cj = root.join(".claude.json");
        let stash = root.join("stash.json");
        let check = |claude_json: &str, expected| {
            fs::write(&stash, login_blob("old")).unwrap();
            fs::write(&spawn_creds, login_blob("new")).unwrap();
            fs::write(&cj, claude_json).unwrap();
            try_sync_back(&live, &cj, &stash, "a", expected, &mut old()).unwrap()
        };

        // Resolved account: another seat in the same org is a mismatch.
        assert!(matches!(
            check(&claude_json_with("acct-2", "org-1"), RESOLVED),
            Sync::AccountMismatch
        ));
        // Stash preserved.
        assert_eq!(
            parse_login(&fs::read(&stash).unwrap())
                .unwrap()
                .access_token,
            "old"
        );
        assert!(matches!(
            check(&claude_json_with("acct-1", "org-1"), RESOLVED),
            Sync::Written(None)
        ));
        // Resolved account: the same person in another org is a mismatch.
        assert!(matches!(
            check(&claude_json_with("acct-1", "org-other"), RESOLVED),
            Sync::AccountMismatch
        ));

        // Provisional account: compared by org.
        assert!(matches!(
            check(&claude_json_with("acct-2", "org-other"), PROVISIONAL),
            Sync::AccountMismatch
        ));
        assert!(matches!(
            check(&claude_json_with("acct-2", "org-1"), PROVISIONAL),
            Sync::Written(None)
        ));

        // Absent field: best-effort proceed.
        let org_only = "{\"oauthAccount\":{\"organizationUuid\":\"org-other\"}}";
        assert!(matches!(check(org_only, RESOLVED), Sync::Written(None)));
        let acct_only = "{\"oauthAccount\":{\"accountUuid\":\"acct-2\"}}";
        assert!(matches!(check(acct_only, PROVISIONAL), Sync::Written(None)));
        assert!(matches!(check(acct_only, RESOLVED), Sync::Written(None)));
        assert!(matches!(
            check("{\"projects\":{}}", RESOLVED),
            Sync::Written(None)
        ));

        fs::remove_dir_all(&root).unwrap();
    }

    fn fake_keychain(dir: &Path) -> creds::Store {
        creds::Store::Keychain(creds::Keychain {
            program: creds::fake::security(dir),
            account: "u".into(),
            service: "Claude Code-credentials-test".into(),
            file: dir.join(CREDS_FILE),
            timeout: Duration::from_secs(5),
        })
    }

    fn fake_lock() -> std::sync::MutexGuard<'static, ()> {
        creds::fake::LOCK.lock().unwrap_or_else(|p| p.into_inner())
    }

    #[test]
    fn sync_back_reads_keychain_store() {
        let _g = fake_lock();
        let root = scratch("sync-keychain");
        let live = fake_keychain(&root);
        let cj = root.join(".claude.json");
        let stash = root.join("stash.json");
        fs::write(&stash, login_blob("old")).unwrap();
        fs::write(&cj, claude_json_with("acct-1", "org-1")).unwrap();
        fs::write(root.join("out.1"), format!("{}\n", login_blob("new"))).unwrap();

        assert!(matches!(
            try_sync_back(&live, &cj, &stash, "a", RESOLVED, &mut old()).unwrap(),
            Sync::Written(None)
        ));
        assert_eq!(fs::read(&stash).unwrap(), login_blob("new").as_bytes());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finish_deletes_keychain_item_after_good_sync() {
        let _g = fake_lock();
        let root = scratch("finish-ok");
        finish(&fake_keychain(&root), true);
        assert_eq!(fs::read_to_string(root.join("calls")).unwrap().trim(), "1");
        let argv = fs::read_to_string(root.join("argv.1")).unwrap();
        assert_eq!(argv.lines().next(), Some("delete-generic-password"));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finish_keeps_keychain_item_after_failed_sync() {
        let _g = fake_lock();
        let root = scratch("finish-fail");
        finish(&fake_keychain(&root), false);
        assert!(!root.join("calls").exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn failed_spawn_removes_seeded_keychain_item() {
        let _g = fake_lock();
        let root = scratch("spawn-fail");
        let live = fake_keychain(&root);
        let mut cmd = Command::new(root.join("no-such-program"));
        let code = spawn_child(&mut cmd, &live, "no-such-program").err();
        assert_eq!(code, Some(127));
        assert_eq!(fs::read_to_string(root.join("calls")).unwrap().trim(), "1");
        let argv = fs::read_to_string(root.join("argv.1")).unwrap();
        assert_eq!(argv.lines().next(), Some("delete-generic-password"));

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn finish_leaves_file_store_alone() {
        let root = scratch("finish-file");
        let path = root.join(CREDS_FILE);
        fs::write(&path, login_blob("t")).unwrap();
        finish(&creds::Store::File(path.clone()), true);
        assert!(path.exists());

        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn an_account_without_identity_syncs_back() {
        let f = Fixture::new("no-identity");
        let live_config = format!(
            "{{\"projects\":{{}},{}",
            &claude_json_with("acct-live", "org-live")[1..]
        );
        fs::write(&f.claude_json, live_config).unwrap();
        fs::write(&f.stash, login_blob("old")).unwrap();
        let mut synced = Seed {
            dir: &f.dir,
            live: &f.live,
            stash_creds: &f.stash,
            claude_home: &f.claude_home,
            claude_json: &f.claude_json,
            oauth_account: None,
            transcripts: None,
            clean: true,
            copy: false,
        }
        .apply()
        .unwrap();
        assert_eq!(synced, old());

        let config = f.dir.join(".claude.json");
        assert_eq!(
            fs::read_to_string(&config).unwrap().trim(),
            "{\n  \"projects\": {}\n}"
        );
        fs::write(f.dir.join(CREDS_FILE), login_blob("new")).unwrap();
        let result = try_sync_back(&f.live, &config, &f.stash, "a", PROVISIONAL, &mut synced);
        assert!(matches!(result.unwrap(), Sync::Written(None)));
        assert_eq!(fs::read(&f.stash).unwrap(), login_blob("new").as_bytes());
    }

    fn login_until(token: &str, expires_at: u64) -> String {
        login_blob(token).replace("9999999999", &expires_at.to_string())
    }

    /// The registered account "work", the only one, with `login` in its stash.
    fn register_work(login: &str) -> (Registry, Account, PathBuf) {
        let file = crate::paths::registry_file(TOOL).unwrap();
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        let account = serde_json::json!({
            "name": "work", "id": "acct-1@org-1", "org_uuid": "org-1",
            "added_at": "2026-01-01T00:00:00Z", "last_used_at": "2026-01-01T00:00:00Z",
        });
        let body = serde_json::json!({ "version": 2, "accounts": [account] });
        fs::write(&file, body.to_string()).unwrap();
        let stash = accounts::stashed_creds_path(TOOL, "work").unwrap();
        fs::write(&stash, login).unwrap();
        let registry = accounts::try_load_registry(TOOL).unwrap();
        let account = accounts::registered(&registry, "work").unwrap();
        (registry, account, stash)
    }

    #[cfg(not(target_os = "macos"))]
    fn leave_login(dir: &str, login: &str, claude_json: &str) -> PathBuf {
        let dir = private_spawn_dir().unwrap().join(dir);
        create_private_dir(&dir).unwrap();
        fs::write(dir.join(CREDS_FILE), login).unwrap();
        fs::write(dir.join(".claude.json"), claude_json).unwrap();
        dir.join(CREDS_FILE)
    }

    /// The `.previous` files with their content.
    fn kept() -> Vec<(String, String)> {
        let dir = crate::paths::accounts_dir(TOOL).unwrap();
        let mut kept: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.to_string_lossy().contains(".previous"))
            .map(|p| {
                let name = p.file_name().unwrap().to_string_lossy().into_owned();
                (name, fs::read_to_string(p).unwrap())
            })
            .collect();
        kept.sort();
        kept
    }

    #[test]
    fn a_session_that_never_rotated_leaves_the_stash_alone() {
        crate::storage::with_scratch_home("not-rotated", || {
            let (_, _, stash) = register_work(&login_blob("newer"));
            let root = scratch("not-rotated");
            let file = root.join(CREDS_FILE);
            let live = creds::Store::File(file.clone());
            let cj = root.join(".claude.json");
            let mut synced = old();
            let mut sync = || try_sync_back(&live, &cj, &stash, "work", RESOLVED, &mut synced);

            fs::write(&file, login_blob("old")).unwrap();
            assert!(matches!(sync().unwrap(), Sync::Unchanged));
            assert_eq!(fs::read_to_string(&stash).unwrap(), login_blob("newer"));

            fs::write(&file, login_blob("rotated")).unwrap();
            assert!(matches!(sync().unwrap(), Sync::Written(Some(_))));
            assert_eq!(fs::read_to_string(&stash).unwrap(), login_blob("rotated"));
            let previous = "work.previous.credentials.json".to_string();
            assert_eq!(kept(), [(previous, login_blob("newer"))]);

            // What the session wrote itself is not another login.
            fs::write(&file, login_blob("again")).unwrap();
            assert!(matches!(sync().unwrap(), Sync::Written(None)));
            assert_eq!(kept().len(), 1);

            fs::remove_dir_all(&root).unwrap();
        });
    }

    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_newer_leftover_login_reaches_the_stash() {
        use std::os::unix::fs::PermissionsExt;
        crate::storage::with_scratch_home("leftover", || {
            let (registry, account, stash) = register_work(&login_until("spent", 100));
            let own = claude_json_with("acct-1", "org-1");
            let read = || fs::read_to_string(&stash).unwrap();

            for (token, expires_at) in [("older", 99), ("same-age", 100)] {
                let left = leave_login("work", &login_until(token, expires_at), &own);
                recover_logins(&registry, &account).unwrap();
                assert_eq!(read(), login_until("spent", 100));
                assert!(!left.exists());
            }

            // Killed ephemeral sessions count as well; the newest login wins.
            let newer = leave_login("work", &login_until("newer", 101), &own);
            let newest = leave_login(".work.1.0.1", &login_until("newest", 102), "{}");
            let accounts_dir = stash.parent().unwrap();
            let mode = |m| fs::set_permissions(accounts_dir, fs::Permissions::from_mode(m));
            mode(0o500).unwrap();
            let failed = recover_logins(&registry, &account);
            mode(0o700).unwrap();
            let err = format!("{:#}", failed.unwrap_err());
            assert!(err.contains("cannot save the login"), "{err}");
            assert_eq!(read(), login_until("spent", 100));
            assert!(newer.exists() && newest.exists());

            recover_logins(&registry, &account).unwrap();
            assert_eq!(read(), login_until("newest", 102));
            assert!(!newer.exists() && !newest.exists());
            let previous = |n: &str, token: &str, expires_at| {
                let file = format!("work.previous{n}.credentials.json");
                (file, login_until(token, expires_at))
            };
            assert_eq!(
                kept(),
                [
                    previous("-2", "same-age", 100),
                    previous("-3", "spent", 100),
                    previous("-4", "newer", 101),
                    previous("", "older", 99),
                ]
            );
        });
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn a_leftover_login_of_another_account_is_kept() {
        crate::storage::with_scratch_home("leftover-other", || {
            let (mut registry, account, stash) = register_work(&login_until("work", 100));
            registry.switch_log.push(accounts::SwitchEntry {
                at: chrono::Utc::now(),
                id: account.id.clone(),
                name: account.name.clone(),
                source: accounts::SwitchSource::Explicit,
            });
            let other = claude_json_with("acct-2", "org-1");

            for _ in 0..2 {
                let left = leave_login("work", &login_until("other", 200), &other);
                recover_logins(&registry, &account).unwrap();
                assert!(!left.exists());
            }

            assert_eq!(
                fs::read_to_string(&stash).unwrap(),
                login_until("work", 100)
            );
            let owner = "@unknown.previous.credentials.json".to_string();
            assert_eq!(kept(), [(owner, login_until("other", 200))]);
        });
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn exec_refuses_the_live_token() {
        crate::storage::with_scratch_home("exec-live-token", || {
            register_work(&login_blob("same"));
            let live = creds::live().unwrap();
            live.write(login_blob("same").as_bytes()).unwrap();

            let command = vec!["true".to_string()];
            let err = run("work", false, true, false, command).unwrap_err();

            assert!(err.to_string().contains("active ~/.claude login"), "{err}");
            assert!(!crate::paths::spawn_dir(TOOL).unwrap().exists());
        });
    }
}
