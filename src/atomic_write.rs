//! Atomic file writes: a new temp file in the target's directory is written,
//! fsynced and renamed over the target. The rename replaces a symlink at the
//! target instead of following it.
//!
//! Used for stores, credentials, caches and redacted transcripts. A reader sees
//! the old or the new content, never a part of it.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::scrub::fingerprint::random_hex;

const TMP_HEX_BYTES: usize = 8;

/// Age past which a temp file cannot belong to a write still in progress.
const STALE_TMP: Duration = Duration::from_secs(24 * 60 * 60);

/// Write `contents` to `path` atomically. On Unix the file gets `mode`, or
/// 0600 without one, and is never visible with wider permissions.
pub fn atomic_write(path: &Path, contents: &[u8], mode: Option<u32>) -> io::Result<()> {
    atomic_write_checked(path, contents, mode, None, || Ok(()))
}

/// Create `path` with `contents`, synced. Fails with `AlreadyExists` when
/// anything is at `path`, a dangling symlink included, and leaves no partial
/// file behind on an error.
pub fn create_synced(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode);
    #[cfg(not(unix))]
    let _ = mode;
    let mut f = opts.open(path)?;
    f.write_all(contents)
        .and_then(|()| f.sync_all())
        .inspect_err(|_| {
            let _ = fs::remove_file(path);
        })
}

/// As [`atomic_write`], but `precondition` runs immediately before the rename
/// and aborts the write if it fails. The new file gets `mtime` when it is set.
///
/// Checking before the write instead would leave a window as long as the write
/// itself: `scrub --apply` re-stats a transcript to confirm no agent has
/// appended to it, then spends the write + fsync of up to a few hundred MB
/// before the rename actually lands. A file that wakes up in between would have
/// its new tail silently dropped.
pub fn atomic_write_checked(
    path: &Path,
    contents: &[u8],
    mode: Option<u32>,
    mtime: Option<SystemTime>,
    precondition: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    let tmp = tmp_path(path)?;
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, mode.unwrap_or(0o600));
    let mut f = opts.open(&tmp)?;

    let res = (|| {
        // The umask may have removed bits the caller asked to keep.
        #[cfg(unix)]
        if let Some(m) = mode {
            let _ = f.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(m));
        }
        #[cfg(not(unix))]
        let _ = mode;
        f.write_all(contents)?;
        f.sync_all()?;
        // Before the rename: after it, an append by another process could be backdated.
        if let Some(mtime) = mtime {
            let _ = f.set_modified(mtime);
        }
        precondition()?;
        fs::rename(&tmp, path)
    })();
    if res.is_ok() {
        sweep_stale_tmp(path);
    } else {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn tmp_path(path: &Path) -> io::Result<PathBuf> {
    // Avoid `with_extension` — it drops any multi-dot suffix, so
    // `foo.credentials.json` must not become `foo.credentials.tmp`.
    let hex = random_hex(TMP_HEX_BYTES).map_err(io::Error::other)?;
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(format!(".{hex}.tmp"));
    Ok(path.with_file_name(name))
}

/// Whether `name` is `<target>.<id>.tmp`, where `<id>` is a random id or a pid.
fn is_tmp_of(name: &OsStr, target: &OsStr) -> bool {
    name.as_encoded_bytes()
        .strip_prefix(target.as_encoded_bytes())
        .and_then(|rest| rest.strip_prefix(b"."))
        .and_then(|rest| rest.strip_suffix(b".tmp"))
        .is_some_and(|id| {
            let pid = (1..=7).contains(&id.len()) && id.iter().all(u8::is_ascii_digit);
            let random = id.len() == TMP_HEX_BYTES * 2
                && id.iter().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
            pid || random
        })
}

/// Remove the temp files interrupted writes of `path` left behind.
fn sweep_stale_tmp(path: &Path) {
    let (Some(dir), Some(target)) = (path.parent(), path.file_name()) else {
        return;
    };
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        if !is_tmp_of(&entry.file_name(), target) {
            continue;
        }
        // `DirEntry::metadata` does not follow symlinks, so `is_file` excludes them.
        let stale = entry.metadata().is_ok_and(|m| {
            m.is_file()
                && m.modified()
                    .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > STALE_TMP))
        });
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// fsync a directory so a rename or create inside it survives a crash.
pub fn sync_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        fs::File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::with_scratch_home;

    fn home() -> PathBuf {
        PathBuf::from(std::env::var_os("TKU_HOME").unwrap())
    }

    fn age(path: &Path, hours: u64) {
        let mtime = SystemTime::now() - Duration::from_secs(hours * 60 * 60);
        fs::File::open(path).unwrap().set_modified(mtime).unwrap();
    }

    #[test]
    fn a_foreign_temp_file_does_not_block_a_write() {
        with_scratch_home("atomic-foreign-tmp", || {
            let target = home().join("store.bin");
            let foreign = home().join(format!("store.bin.{}.tmp", std::process::id()));
            fs::write(&foreign, "foreign").unwrap();

            for body in ["one", "two"] {
                atomic_write(&target, body.as_bytes(), None).unwrap();
                assert_eq!(fs::read_to_string(&target).unwrap(), body);
                assert_eq!(fs::read_to_string(&foreign).unwrap(), "foreign");
            }
        });
    }

    #[test]
    fn a_failed_write_leaves_no_temp_file() {
        with_scratch_home("atomic-failed", || {
            let target = home().join("store.bin");
            let failed = || Err(io::Error::other("changed"));
            assert!(atomic_write_checked(&target, b"x", None, None, failed).is_err());
            assert_eq!(fs::read_dir(home()).unwrap().count(), 0);
        });
    }

    #[test]
    fn old_temp_files_are_swept_and_fresh_ones_kept() {
        with_scratch_home("atomic-sweep", || {
            let file = |name: &str, hours| {
                let path = home().join(name);
                fs::write(&path, "x").unwrap();
                age(&path, hours);
                path
            };
            let swept = [
                file("store.bin.0123456789abcdef.tmp", 25),
                file("store.bin.4242.tmp", 25),
            ];
            let mut kept = vec![
                file("store.bin.fedcba9876543210.tmp", 23),
                file("store.bin.4243.tmp", 23),
                file("store.bin.tmp", 25),
                file("store.bin.notes.tmp", 25),
                file("store.bin.20260101.tmp", 25),
                file("store.bin.0123456789abcdeF.tmp", 25),
                file("store.bin.1.4242.tmp", 25),
                file("other.bin.4242.tmp", 25),
                file("my.store.bin.4242.tmp", 25),
            ];
            let dir = home().join("store.bin.4244.tmp");
            fs::create_dir(&dir).unwrap();
            age(&dir, 25);
            kept.push(dir);
            #[cfg(unix)]
            {
                let link = home().join("store.bin.4245.tmp");
                std::os::unix::fs::symlink(home().join("other.bin.4242.tmp"), &link).unwrap();
                kept.push(link);
            }

            atomic_write(&home().join("store.bin"), b"new", None).unwrap();

            for path in swept {
                assert!(!path.exists(), "{}", path.display());
            }
            for path in kept {
                assert!(path.symlink_metadata().is_ok(), "{}", path.display());
            }
        });
    }

    #[cfg(unix)]
    #[test]
    fn a_requested_mode_is_not_narrowed_by_the_umask() {
        use std::os::unix::fs::PermissionsExt;

        with_scratch_home("atomic-mode", || {
            let target = home().join("transcript.jsonl");
            atomic_write(&target, b"x", Some(0o666)).unwrap();
            let mode = fs::metadata(&target).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o666);
        });
    }
}
