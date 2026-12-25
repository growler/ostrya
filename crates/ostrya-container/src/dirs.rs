//! The directories of the launcher.
//!
//! The launcher mounts a commit on a directory of its own. Only the owner can
//! enter the directories, so no other user can replace a mount directory or
//! read the mounted tree through it.

use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{CWD, Mode, OFlags, fstat, mkdirat, openat};
use rustix::io::Errno;

/// The first directory of the launcher, which holds the other ones.
pub(crate) const NAME: &str = "ostrya-container";

/// The mode of each directory of the launcher.
const MODE: u32 = 0o700;

/// Creates the launcher directories `names`, each one in the one before it,
/// under the directory `base`, and checks each of them.
///
/// Each name is one path component. A directory that exists must be a
/// directory and not a symlink, have the owner `owner`, and have the mode 0700
/// exactly. The function changes no owner and no mode, because a directory that
/// exists can be the root of a mount. The umask of the process applies to a new
/// directory, so a umask that clears a bit of the owner gives a refusal. A new
/// directory takes the set-group-ID bit of the directory that holds it, so a
/// `base` with that bit also gives a refusal.
///
/// More than one launcher can create the same directories at the same time. A
/// directory stays after a failure.
///
/// The function follows a symlink in `base` and does not check `base`, because
/// `base` does not belong to the launcher.
///
/// Returns the descriptor of the last directory, or of `base` if `names` is
/// empty. The descriptor closes at an exec.
///
/// The error is the text for the user.
pub fn ensure(base: &Path, names: &[&str], owner: u32) -> Result<OwnedFd, String> {
    let flags = OFlags::DIRECTORY | OFlags::RDONLY | OFlags::CLOEXEC;
    let mut path = base.to_owned();
    let mut dir = openat(CWD, base, flags, Mode::empty()).map_err(|e| open_failure(&path, e))?;
    for name in names {
        path.push(name);
        match mkdirat(&dir, *name, Mode::from_raw_mode(MODE)) {
            Ok(()) | Err(Errno::EXIST) => {}
            Err(e) => return Err(format!("create the directory {}: {e}", path.display())),
        }
        dir = openat(&dir, *name, flags | OFlags::NOFOLLOW, Mode::empty())
            .map_err(|e| open_failure(&path, e))?;
        check(&path, dir.as_fd(), owner)?;
    }
    Ok(dir)
}

/// Refuses the directory `dir` at `path` if its owner is not `owner` or its
/// mode is not [`MODE`].
fn check(path: &Path, dir: BorrowedFd<'_>, owner: u32) -> Result<(), String> {
    let stat = fstat(dir).map_err(|e| open_failure(path, e))?;
    if stat.st_uid != owner {
        return Err(format!(
            "the directory {} has the owner {}, and the launcher needs the owner {owner}",
            path.display(),
            stat.st_uid
        ));
    }
    let mode = stat.st_mode & 0o7777;
    if mode != MODE {
        return Err(format!(
            "the directory {} has the mode {mode:04o}, and the launcher needs the mode {MODE:04o}",
            path.display()
        ));
    }
    Ok(())
}

/// Returns the text of a failed open of the directory at `path`.
fn open_failure(path: &Path, e: Errno) -> String {
    match e {
        Errno::NOTDIR => format!("{} is not a directory", path.display()),
        e => format!("open the directory {}: {e}", path.display()),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use rustix::io::{FdFlags, fcntl_getfd};

    use super::*;

    /// A directory below the temp directory that the drop removes. Its mode is
    /// 0700, so it does not keep a set-group-ID bit of the temp directory.
    struct Base(PathBuf);

    impl Base {
        fn new() -> Base {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("ostrya-container-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Base(path)
        }

        /// The user of the process, which owns each file that a test makes.
        fn owner(&self) -> u32 {
            self.0.metadata().unwrap().uid()
        }

        fn ensure(&self) -> Result<(), String> {
            ensure(&self.0, &["outer", "inner"], self.owner()).map(drop)
        }

        /// Creates the directory `name` with the mode `mode`.
        fn dir(&self, name: &str, mode: u32) -> PathBuf {
            let path = self.0.join(name);
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl Drop for Base {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn mode(path: &Path) -> u32 {
        path.symlink_metadata().unwrap().mode() & 0o7777
    }

    #[test]
    fn new_directories_get_the_mode_0700_and_a_second_call_accepts_them() {
        let base = Base::new();
        let outer = base.0.join("outer");
        let inner = outer.join("inner");
        for _ in 0..2 {
            base.ensure().unwrap();
            assert_eq!((mode(&outer), mode(&inner)), (0o700, 0o700));
        }
    }

    #[test]
    fn the_result_is_the_last_directory_and_closes_at_an_exec() {
        let base = Base::new();
        let dir = ensure(&base.0, &["outer", "inner"], base.owner()).unwrap();
        let inner = base.0.join("outer/inner").metadata().unwrap();
        let stat = fstat(&dir).unwrap();
        assert_eq!((stat.st_dev, stat.st_ino), (inner.dev(), inner.ino()));
        assert!(fcntl_getfd(&dir).unwrap().contains(FdFlags::CLOEXEC));
    }

    /// The kernel gives `ENOTDIR` for a symlink, because the open takes a
    /// directory alone and does not follow the symlink.
    #[test]
    fn a_symlink_or_a_file_in_place_of_a_directory_is_refused() {
        let base = Base::new();
        let real = base.dir("real", 0o700);
        std::fs::create_dir(real.join("inner")).unwrap();
        let outer = base.0.join("outer");
        for target in [real.as_path(), Path::new("absent")] {
            symlink(target, &outer).unwrap();
            let e = openat(
                CWD,
                &outer,
                OFlags::DIRECTORY | OFlags::NOFOLLOW,
                Mode::empty(),
            )
            .unwrap_err();
            assert_eq!(e, Errno::NOTDIR);
            assert_eq!(
                base.ensure().unwrap_err(),
                format!("{} is not a directory", outer.display())
            );
            std::fs::remove_file(&outer).unwrap();
        }
        assert!(!base.0.join("absent").exists());

        base.dir("outer", 0o700);
        let inner = outer.join("inner");
        let refused = Err(format!("{} is not a directory", inner.display()));
        symlink(&real, &inner).unwrap();
        assert_eq!(base.ensure(), refused);
        std::fs::remove_file(&inner).unwrap();
        std::fs::write(&inner, b"").unwrap();
        assert_eq!(base.ensure(), refused);
        assert!(inner.is_file());
    }

    #[test]
    fn another_mode_is_refused_and_does_not_change() {
        for bits in [0o755, 0o750, 0o701, 0o500, 0o1700, 0o2700] {
            for name in ["outer", "outer/inner"] {
                let base = Base::new();
                if name == "outer/inner" {
                    base.dir("outer", 0o700);
                }
                let path = base.dir(name, bits);
                assert_eq!(
                    base.ensure().unwrap_err(),
                    format!(
                        "the directory {} has the mode {bits:04o}, and the launcher needs the \
                         mode 0700",
                        path.display()
                    )
                );
                assert_eq!(mode(&path), bits);
                // The check of a directory comes before the create in it.
                if name == "outer" {
                    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
                }
            }
        }
    }

    #[test]
    fn another_owner_is_refused() {
        let base = Base::new();
        let outer = base.dir("outer", 0o700);
        let owner = base.owner();
        let wanted = owner + 1;
        assert_eq!(
            ensure(&base.0, &["outer", "inner"], wanted).unwrap_err(),
            format!(
                "the directory {} has the owner {owner}, and the launcher needs the owner {wanted}",
                outer.display()
            )
        );
        assert_eq!(std::fs::read_dir(&outer).unwrap().count(), 0);
    }

    /// The base follows a symlink, keeps its mode, and is not created.
    #[test]
    fn the_base_gets_no_check_and_no_create() {
        let base = Base::new();
        let real = base.dir("real", 0o755);
        let link = base.0.join("link");
        symlink(&real, &link).unwrap();
        ensure(&link, &["outer"], base.owner()).unwrap();
        assert_eq!(mode(&real), 0o755);
        assert!(real.join("outer").is_dir());

        let absent = base.0.join("absent");
        assert_eq!(
            ensure(&absent, &["outer"], base.owner()).unwrap_err(),
            format!("open the directory {}: {}", absent.display(), Errno::NOENT)
        );
        assert!(!absent.exists());
    }

    /// A failed create names the directory. The name is longer than the limit
    /// of the file system, which also stops a privileged process.
    #[test]
    fn a_failed_create_gives_the_path_and_the_error() {
        let base = Base::new();
        let long = "x".repeat(300);
        assert_eq!(
            ensure(&base.0, &[&long], base.owner()).unwrap_err(),
            format!(
                "create the directory {}: {}",
                base.0.join(&long).display(),
                Errno::NAMETOOLONG
            )
        );
    }

    #[test]
    fn concurrent_calls_on_new_directories_all_succeed() {
        for _ in 0..50 {
            let base = Base::new();
            let barrier = std::sync::Barrier::new(8);
            std::thread::scope(|scope| {
                let calls: Vec<_> = (0..8)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            base.ensure()
                        })
                    })
                    .collect();
                for call in calls {
                    assert_eq!(call.join().unwrap(), Ok(()));
                }
            });
        }
    }
}
