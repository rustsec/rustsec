//! Utility functions for file locking

use std::time::Duration;

use tame_index::{index::FileLock, utils::flock::LockOptions};

/// Acquires the Cargo package lock, or fails immediately
pub(crate) fn acquire_cargo_package_lock() -> anyhow::Result<FileLock> {
    let lock_opts = LockOptions::cargo_package_lock(None)?.exclusive(false);
    acquire_lock(lock_opts, Duration::from_secs(0))
}

/// Acquires the provided lock with a specified timeout
pub(crate) fn acquire_lock(
    lock_opts: LockOptions<'_>,
    lock_timeout: Duration,
) -> anyhow::Result<FileLock> {
    Ok(if lock_timeout == Duration::from_secs(0) {
        lock_opts.try_lock()?
    } else {
        lock_opts.lock(|_| Some(lock_timeout))?
    })
}
