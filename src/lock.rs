//! Exclusive locks between tku processes. The kernel releases them when the
//! holder exits, so lock files stay in place and their content means nothing.

use std::fs::{File, OpenOptions, TryLockError};
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

use crate::paths::create_private_dir;

pub(crate) struct FileLock {
    file: File,
}

impl FileLock {
    /// Lock the file at `path`, created if missing. `Ok(None)` while it is held elsewhere.
    pub(crate) fn try_acquire(path: &Path) -> io::Result<Option<Self>> {
        Self::acquire_wait(path, Duration::ZERO, |_| {})
    }

    /// `try_acquire`, retried until `wait` has passed. `on_wait` gets the time
    /// waited so far before each retry.
    pub(crate) fn acquire_wait(
        path: &Path,
        wait: Duration,
        on_wait: impl Fn(Duration),
    ) -> io::Result<Option<Self>> {
        if let Some(dir) = path.parent() {
            create_private_dir(dir)?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
        let file = opts.open(path)?;
        let started = Instant::now();
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Some(Self { file })),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(e)) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(TryLockError::Error(e)) => return Err(e),
            }
            let waited = started.elapsed();
            if waited >= wait {
                return Ok(None);
            }
            on_wait(waited);
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing is not enough while a child forked by another thread has yet to exec.
        let _ = self.file.unlock();
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;
    use crate::storage::with_scratch_home;

    #[test]
    fn a_second_holder_gets_none_until_release() {
        with_scratch_home("lock-second", || {
            let path = crate::paths::migrate_lock_file().unwrap();
            let held = FileLock::try_acquire(&path).unwrap();
            assert!(held.is_some());
            assert!(FileLock::try_acquire(&path).unwrap().is_none());
            drop(held);
            assert!(path.exists());
            assert!(FileLock::try_acquire(&path).unwrap().is_some());
        });
    }

    #[test]
    fn a_leftover_lock_file_does_not_block() {
        with_scratch_home("lock-leftover", || {
            let path = crate::paths::exec_lock_file("claude", "work").unwrap();
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            // The pid of a live process, as a recycled pid would be.
            fs::write(&path, std::process::id().to_string()).unwrap();
            assert!(FileLock::try_acquire(&path).unwrap().is_some());
        });
    }
}
