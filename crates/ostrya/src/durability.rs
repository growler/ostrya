//! The platform form of the durability rule of the write paths.
//!
//! On Linux, `fsync`, `fdatasync`, and `syncfs` drain the drive cache, so one
//! `syncfs` makes each staged file durable. On macOS, a plain `fsync` leaves
//! the data in the drive cache. A full fsync (`F_FULLFSYNC`) drains the drive
//! cache to the device and orders the writes before it. On macOS each staged
//! file thus gets its own `fsync` when its write ends, and one full fsync
//! makes these syncs durable where Linux runs `syncfs`.

use std::os::fd::BorrowedFd;

use crate::repo_fs::{FsError, RepoDir};

/// `true` where each staged file gets its own `fsync` when its write ends,
/// with fsync on, whatever `[core] per-object-fsync` says.
pub(crate) const SYNC_EACH_STAGED: bool = cfg!(target_os = "macos");

/// `true` where [`flush_drive`] makes a call. A writer of a batch of files
/// then writes and syncs each file, and runs one flush for the whole batch
/// before the step that comes after the batch. Where it is `false`, the
/// writer completes each item of the batch before the next item starts.
pub(crate) const FLUSHES_DRIVE: bool = cfg!(target_os = "macos");

/// Makes the files staged below `dir` durable.
///
/// On Linux it is one `syncfs` of the file system that holds `dir`.
#[cfg(target_os = "linux")]
pub(crate) fn sync_staged_files(dir: &RepoDir) -> Result<(), FsError> {
    dir.syncfs()
}

/// Makes the files staged below `dir` durable.
///
/// On macOS each staged file got its `fsync` when its write ended. The call
/// is one full fsync of `dir`, which makes these syncs durable and orders the
/// data before the renames that come after it.
#[cfg(target_os = "macos")]
pub(crate) fn sync_staged_files(dir: &RepoDir) -> Result<(), FsError> {
    dir.flush_drive()
}

/// Syncs the data of the file open at `fd`.
///
/// On Linux it is `fdatasync`.
#[cfg(target_os = "linux")]
pub(crate) fn sync_data(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::fdatasync(fd)
}

/// Syncs the data of the file open at `fd`.
///
/// On macOS it is a plain `fsync`. A full fsync of the drive comes after the
/// last write of the operation.
#[cfg(target_os = "macos")]
pub(crate) fn sync_data(fd: BorrowedFd<'_>) -> rustix::io::Result<()> {
    rustix::fs::fsync(fd)
}

/// Flushes the drive cache after the syncs in the directory open at `fd`.
/// The directory is a directory that a caller names by a path.
///
/// The call is [`repo_fs::flush_drive`](crate::repo_fs::flush_drive). On
/// macOS it is one full fsync (`F_FULLFSYNC`) of `fd`. On Linux it makes no
/// call. An error gives [`Error::Io`](crate::error::Error::Io).
pub(crate) fn flush_drive(fd: BorrowedFd<'_>) -> crate::error::Result<()> {
    Ok(crate::repo_fs::flush_drive(fd)?)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsFd;

    use super::*;
    use crate::repo_fs::TestDir;

    #[test]
    fn sync_data_syncs_a_file() {
        let dir = TestDir::new("sync-data");
        let file = std::fs::File::create(dir.path().join("f")).unwrap();
        sync_data(file.as_fd()).unwrap();
    }

    #[test]
    fn flush_drive_flushes_a_directory() {
        let dir = TestDir::new("flush-drive");
        flush_drive(dir.fd()).unwrap();
    }

    #[test]
    fn sync_staged_files_syncs_a_directory() {
        let dir = TestDir::new("sync-staged");
        let root = RepoDir::from_root_fd(rustix::io::dup(dir.fd()).unwrap());
        sync_staged_files(&root).unwrap();
    }
}
