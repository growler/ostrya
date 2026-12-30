//! The mount of a commit for rootless Podman.
//!
//! The mount daemon `ostrya-mountd` makes the mount in the mount namespace of
//! rootless Podman. The mount stays there after the container ends, and a later
//! launcher uses it again.
//!
//! The mount directory is in the runtime directory of the user:
//!
//! ```text
//! $XDG_RUNTIME_DIR/ostrya-container/<device>-<inode>/<mode>-<fsverity>/<commit>
//! ```
//!
//! The device and the inode are those of the `objects` directory of the
//! repository. If the mount directory already has a read-only overlay mount with
//! the checksum of the commit as its source label, the daemon makes no new mount
//! and does not open the repository. The path thus holds each other value that
//! selects a mount. A mount keeps its `objects` directory in use, so no other
//! directory gets the same device and inode while the mount exists.
//!
//! The daemon opens the repository path in the mount namespace of rootless
//! Podman. The path must name the same directory there as in the mount namespace
//! of the launcher.

use std::ffi::OsStr;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use ostrya::config::Value;
use ostrya_mount::{Helper, MountOptions};
use ostrya_mountd_shared::prepare::{ImageSource, Resolved};
use ostrya_mountd_shared::repo::RepoPlan;
use rustix::fs::{FlockOperation, flock, fstat};
use rustix::process::geteuid;

use crate::dirs::{self, NAME};
use crate::namespaces::Namespaces;

/// Checks `value`, the value of the variable `XDG_RUNTIME_DIR`, and returns the
/// runtime directory.
///
/// The value must be the absolute path of a directory. The user of the process
/// must own the directory, and the group and the others must have no write
/// permission. The function follows a symlink.
///
/// # Errors
///
/// The text for the user.
pub fn runtime_dir(value: Option<&OsStr>) -> Result<PathBuf, String> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Err(
            "XDG_RUNTIME_DIR is not set or is empty, and the launcher keeps the mounts of \
             rootless podman in that directory"
                .to_owned(),
        );
    };
    let path = PathBuf::from(value);
    let refused = |text: String| format!("XDG_RUNTIME_DIR is {}: {text}", path.display());
    if !path.is_absolute() {
        return Err(refused("the path is not absolute".to_owned()));
    }
    let meta = path.metadata().map_err(|e| refused(e.to_string()))?;
    if !meta.is_dir() {
        return Err(refused("the path is not a directory".to_owned()));
    }
    let user = geteuid().as_raw();
    if meta.uid() != user {
        return Err(refused(format!(
            "the directory has the owner {}, and the launcher needs the owner {user}",
            meta.uid()
        )));
    }
    if meta.mode() & 0o022 != 0 {
        return Err(refused(format!(
            "another user can write the directory, which has the mode {:04o}",
            meta.mode() & 0o7777
        )));
    }
    Ok(path)
}

/// Returns the directory below `runtime` where [`mount`] mounts the commit of
/// `resolved`.
///
/// `runtime` is the result of [`runtime_dir`]. The function creates nothing.
///
/// # Errors
///
/// The text for the user, if the mode of the repository cannot be mounted, or if
/// the verity setting of its config is malformed.
pub fn mount_dir(runtime: &Path, resolved: &Resolved) -> Result<PathBuf, String> {
    Ok(join(runtime, &names(resolved)?))
}

/// Returns the directory below `runtime` that `names` names.
fn join(runtime: &Path, names: &[String; 4]) -> PathBuf {
    runtime.join(names.iter().collect::<PathBuf>())
}

/// Returns the names of the directories from the runtime directory to the mount
/// directory of `resolved`.
fn names(resolved: &Resolved) -> Result<[String; 4], String> {
    let repo = resolved.repo();
    RepoPlan::new(repo).map_err(|e| e.to_string())?;
    let fsverity = repo.config().fsverity().map_err(|e| e.to_string())?;
    let objects = fstat(repo.objects_dir())
        .map_err(|e| format!("read the objects directory of the repository: {e}"))?;
    Ok([
        NAME.to_owned(),
        format!("{}-{}", objects.st_dev, objects.st_ino),
        format!("{}-{}", repo.mode().as_mode_str(), fsverity.format()),
        resolved.commit().to_hex(),
    ])
}

/// Asks the mount daemon for a read-only mount of the commit of `resolved` on
/// [`mount_dir`], in `namespaces`.
///
/// `source` is the result of [`Resolved::image_source`] for `resolved`, and
/// `namespaces` is the result of [`namespaces::discover`](crate::namespaces::discover).
/// If the directory already has the mount in these namespaces, the daemon makes
/// no new one.
///
/// The function creates and checks the directories below `runtime`, as
/// [`dirs::ensure`] describes. The mount is not visible in the mount namespace
/// of the launcher, so the check applies to the directory below the mount. The
/// directories stay after a failure and after a success.
///
/// The function holds a lock on the mount directory during the request. Without
/// it, the daemon can make two mounts, one on the other, for two launchers that
/// start at the same time. The function blocks until the daemon replies and ends
/// the connection, and has no time limit of its own. It closes each descriptor
/// that it opens, and the descriptors of `namespaces`.
///
/// # Errors
///
/// The text for the user, if a directory fails the check, if the launcher cannot
/// connect to the daemon, or if the daemon refuses the request.
pub fn mount(
    resolved: &Resolved,
    source: ImageSource,
    namespaces: Namespaces,
    runtime: &Path,
) -> Result<(), String> {
    let names = names(resolved)?;
    let dir = dirs::ensure(
        runtime,
        &names.each_ref().map(String::as_str),
        geteuid().as_raw(),
    )?;
    let target = join(runtime, &names);
    // The close of the descriptor at the return releases the lock.
    flock(&dir, FlockOperation::LockExclusive)
        .map_err(|e| format!("lock the directory {}: {e}", target.display()))?;

    // The daemon follows no symlink in the last component of the path.
    let path = resolved.repo().path();
    let repo = path
        .canonicalize()
        .map_err(|e| format!("the repository path {}: {e}", path.display()))?;
    let commit = resolved.commit();
    let mut opts = MountOptions::default();
    opts.source = Some(commit.to_hex());
    let helper = Helper::with_namespaces(namespaces.user, namespaces.mount);
    match source {
        ImageSource::Named(..) => helper.mount_stored(&repo, &commit, &target, &opts),
        ImageSource::Built => helper.mount_built(&repo, &commit, &target, &opts),
    }
    .map(drop)
    .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    /// A directory with the mode 0700 that the drop removes.
    struct Base(PathBuf);

    impl Base {
        fn new() -> Base {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!("ostrya-container-runtime-{}-{n}", std::process::id());
            let path = std::env::temp_dir().join(name);
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            let base = Base(path);
            base.dir("", 0o700);
            base
        }

        fn dir(&self, name: impl AsRef<OsStr>, mode: u32) -> PathBuf {
            let path = self.0.join(name.as_ref());
            std::fs::create_dir_all(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn check(path: &Path) -> Result<PathBuf, String> {
        runtime_dir(Some(path.as_os_str()))
    }

    #[test]
    fn a_directory_that_only_the_user_can_write_is_accepted() {
        let base = Base::new();
        for (name, mode) in [
            (OsStr::new("plain"), 0o700),
            (OsStr::new("readable"), 0o755),
            (OsStr::new("a:O"), 0o700),
            (OsStr::from_bytes(b"\xff"), 0o700),
        ] {
            let path = base.dir(name, mode);
            assert_eq!(check(&path), Ok(path));
        }
        let link = base.0.join("link");
        symlink("plain", &link).unwrap();
        assert_eq!(check(&link), Ok(link));
    }

    #[test]
    fn an_absent_or_relative_value_is_refused() {
        for value in [None, Some(OsStr::new(""))] {
            let error = runtime_dir(value).unwrap_err();
            assert!(
                error.starts_with("XDG_RUNTIME_DIR is not set or is empty, "),
                "{error}"
            );
        }
        assert_eq!(
            check(Path::new("run/user")).unwrap_err(),
            "XDG_RUNTIME_DIR is run/user: the path is not absolute"
        );
    }

    #[test]
    fn a_directory_that_the_user_does_not_control_is_refused() {
        let base = Base::new();
        let refused = |path: &Path, text: &str| {
            let error = check(path).unwrap_err();
            let start = format!("XDG_RUNTIME_DIR is {}: {text}", path.display());
            assert!(error.starts_with(&start), "{error}");
        };
        refused(&base.0.join("absent"), "No such file or directory");
        let file = base.0.join("file");
        std::fs::write(&file, b"").unwrap();
        refused(&file, "the path is not a directory");
        for (name, mode) in [("group", 0o720), ("other", 0o702), ("sticky", 0o1777)] {
            let text =
                format!("another user can write the directory, which has the mode {mode:04o}");
            refused(&base.dir(name, mode), &text);
        }
        // The user of the test can be the owner of the root directory.
        let root = Path::new("/");
        let owner = root.metadata().unwrap().uid();
        if owner != geteuid().as_raw() {
            refused(root, &format!("the directory has the owner {owner}, "));
        }
    }
}
