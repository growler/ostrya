//! The directory primitives: the open and the create of a directory, the temp
//! directories, the listing, the removal of a tree, and the directory sync.
//!
//! Each open of a path below a [`RepoDir`] is one `openat2` with
//! `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS` on Linux, and one `openat` with
//! `O_NOFOLLOW_ANY|O_RESOLVE_BENEATH` on macOS. The kernel refuses a symlink
//! at each component with `ELOOP`. Each primitive refuses a `..`, `.`, or
//! empty component, and an absolute path, before the call. The opens of a
//! tree removal also use `RESOLVE_NO_XDEV` on Linux. On macOS an `fstat` of
//! each opened directory compares its device with the device of the handle,
//! which one `fstat` reads before the removal. A different device gives
//! `EXDEV`. The removal thus does not go into a mount.
//!
//! A primitive that changes the names in a directory takes `fsync`. With
//! `fsync`, it syncs the directory that it changed with `fsync` before it
//! returns. A caller that changes the names in many directories keeps their
//! paths, and syncs each one at the end with [`RepoDir::sync_dir`].

use std::ffi::{CStr, OsStr};
use std::io;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::Arc;

use ostrya_core::RepoMode;
use rustix::fs::{AtFlags, FileType, Mode, OFlags};
use rustix::io::Errno;

use super::{DirPath, Entry, FsError, Reason, RepoContext, RepoDir, RepoLayout, os};
use crate::raw_stat::mode_from_u32;

/// The flags of each directory open.
pub(super) const DIR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// The size of the stack buffer that joins the path of a nested handle. A
/// longer path costs one more allocation.
const JOIN_BUF_LEN: usize = 512;

/// The character set of the random suffix of a temp name (the alphabet of
/// `mkdtemp`).
const SUFFIX_ALPHABET: &[u8; 62] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

/// The length of the random suffix of a temp name.
pub(super) const SUFFIX_LEN: usize = 6;

/// The maximum number of names that the create of a temp directory, a temp
/// file, or a temp symlink tries.
pub(super) const TEMP_ATTEMPTS: u32 = 128;

/// The device and the inode of a directory.
type Identity = (u64, u64);

/// A directory on the path of a tree removal, from the top of the tree down
/// to the directory that the removal reads.
struct Level {
    /// The name of the directory in its parent.
    name: Vec<u8>,
    /// The device and inode of the directory. The removal reads them when it
    /// descends below the directory, and compares them when it goes up again.
    id: Option<Identity>,
    /// The names of the subdirectories that the removal did not remove yet.
    subdirs: Vec<Vec<u8>>,
}

/// The failure of the read of one directory in a tree removal: the errno, and
/// the name of the entry that failed, or `None` for the directory itself.
type ClearError = (Errno, Option<Vec<u8>>);

impl RepoDir {
    /// Opens the repository root at `path` relative to `base`, and returns a
    /// handle of kind [`RepoLayout::Root`] with no repository mode.
    ///
    /// The open is one `openat`. It follows a symlink at each component of
    /// `path`, because the caller names the root. An absolute `path` ignores
    /// `base`.
    ///
    /// `ENOENT` gives [`FsError::Absent`] and `ENOTDIR` gives
    /// [`Reason::NotDirectory`], each with `path` as the caller gives it. Each
    /// other errno gives [`FsError::Io`].
    pub(crate) fn open_root(base: impl AsFd, path: &Path) -> Result<RepoDir, FsError> {
        let fd = rustix::fs::openat(base, path, DIR_OPEN, Mode::empty())
            .map_err(|e| root_error(e, path))?;
        Ok(RepoDir::from_root_fd(fd))
    }

    /// Creates the repository root at `path` relative to `base` if it does
    /// not exist, opens it, and returns a handle of kind [`RepoLayout::Root`]
    /// with the repository mode `mode`.
    ///
    /// The `mkdirat` requests the directory mode of the root kind. In a
    /// `bare-user-shared` repository it requests the shared mode with no
    /// special bits, and an `fchmod` forces the shared mode when the function
    /// created the directory. If the `fchmod` fails, the function removes the
    /// directory that it created. An existing directory keeps its mode. The
    /// open and its errors are those of [`open_root`](RepoDir::open_root).
    ///
    /// With `fsync`, the function syncs the parent directory of a root that
    /// it created. It opens the parent with one `openat` of `..` relative to
    /// the new root, so the sync reaches the directory that holds the new
    /// entry, also when `path` passes through a symlink. An existing root
    /// syncs nothing. An error of the open or of the sync gives
    /// [`FsError::Io`], and the new root stays.
    pub(crate) fn create_root(
        base: impl AsFd,
        path: &Path,
        mode: RepoMode,
        fsync: bool,
    ) -> Result<RepoDir, FsError> {
        let base = base.as_fd();
        let (request, force) = dir_modes(
            Some(mode),
            RepoLayout::Root,
            RepoLayout::Root.rules().dir_mode,
        );
        let created = match rustix::fs::mkdirat(base, path, mode_from_u32(request)) {
            Ok(()) => true,
            Err(Errno::EXIST) => false,
            Err(e) => return Err(root_error(e, path)),
        };
        let root = RepoDir::open_root(base, path)?.with_repo_mode(mode);
        if let Some(force) = force.filter(|_| created) {
            force_new_dir_mode(base, path, root.as_fd(), force).map_err(io_error)?;
        }
        if created && fsync {
            let parent =
                rustix::fs::openat(&root, "..", DIR_OPEN, Mode::empty()).map_err(io_error)?;
            fsync_dir(parent.as_fd()).map_err(io_error)?;
        }
        Ok(root)
    }

    /// Opens the directory of the layout kind `kind` on the root handle, and
    /// returns a handle of that kind.
    ///
    /// The open is one `openat2` of the path of the kind. `kind` must be a kind
    /// with a fixed path, so not [`RepoLayout::Root`] and not
    /// [`RepoLayout::Staging`]. A call on a handle other than the root, or
    /// with such a kind, is a defect of the caller: it fails a debug assertion,
    /// and gives an `InvalidInput` error in a release build.
    pub(crate) fn open_layout(&self, kind: RepoLayout) -> Result<RepoDir, FsError> {
        let path = self.layout_path(kind)?;
        let fd = open_beneath(self.as_fd(), path).map_err(|e| FsError::at(e, path.to_owned()))?;
        Ok(self.handle(fd, kind, DirPath::Fixed(path)))
    }

    /// Opens the directory at `path` below this handle, and returns a handle
    /// of the same kind.
    ///
    /// `path` is relative to this directory. The open is one `openat2`. A
    /// symlink at a component gives [`Reason::Symlink`], a file at a
    /// component gives [`Reason::NotDirectory`], and a `..`, `.`, or empty
    /// component or an absolute path gives [`Reason::Escape`]. The path of an
    /// error is the full `path`, relative to the repository root.
    ///
    /// A call on the root handle is a defect of the caller, because the root
    /// has no kind for the directories below it. Use
    /// [`open_layout`](RepoDir::open_layout) there.
    pub(crate) fn open_dir(&self, path: &str) -> Result<RepoDir, FsError> {
        require(
            (self.kind != RepoLayout::Root).then_some(()),
            "open_dir needs a handle other than the root",
        )?;
        self.check_path(path)?;
        let fd =
            open_beneath(self.as_fd(), path).map_err(|e| FsError::at(e, self.err_path(path)))?;
        Ok(self.nested(fd, path))
    }

    /// Makes the directory of the layout kind `kind` and its initial children
    /// if they do not exist, and returns a handle of that kind. The call is on
    /// the root handle, and `kind` is a kind with a fixed path.
    ///
    /// The directory of the kind gets the directory mode of the kind, and each
    /// child in `init_children` gets the same mode. The function makes each
    /// child that is missing, also when the directory of the kind exists. One
    /// `statx` with no follow checks each child that exists: a symlink gives
    /// [`Reason::Symlink`], and an entry that is not a directory gives
    /// [`Reason::NotDirectory`].
    ///
    /// The rules of [`ensure_dir`](RepoDir::ensure_dir) for the shared mode
    /// apply to each new directory. With `fsync`, the function syncs the root
    /// when it makes the directory of the kind, and syncs the directory of the
    /// kind one time when it makes one or more children.
    pub(crate) fn ensure_layout(&self, kind: RepoLayout, fsync: bool) -> Result<RepoDir, FsError> {
        let path = self.layout_path(kind)?;
        let rules = kind.rules();
        let (request, force) = dir_modes(self.ctx.mode, kind, rules.dir_mode);
        let (fd, _) = ensure_component(self.as_fd(), path, request, force, fsync)
            .map_err(|e| FsError::at(e, path.to_owned()))?;
        let dir = self.handle(fd, kind, DirPath::Fixed(path));
        let mut made = false;
        for child in rules.init_children {
            made |= ensure_child(dir.as_fd(), child, request, force)
                .map_err(|e| FsError::at(e, dir.err_path(child)))?;
        }
        if made && fsync {
            fsync_dir(dir.as_fd()).map_err(io_error)?;
        }
        Ok(dir)
    }

    /// Makes the directory at `path` below this handle and each missing
    /// directory on the way, and returns a handle of the same kind.
    ///
    /// Each new directory gets the mode below the kind (`below_mode`). A call
    /// on a kind with no mode below is a defect of the caller.
    ///
    /// The function first opens the full path with one `openat2`. If a
    /// component is missing, it goes through the components. It opens each
    /// component before the first missing one. It makes the first missing
    /// component, each component below it, and the last component with
    /// `mkdirat`, and then opens each one. An entry that another process
    /// makes at the same time is used as it is. The path rules and the errors
    /// are those of [`open_dir`](RepoDir::open_dir). A file at a component,
    /// also at the last one, gives [`Reason::NotDirectory`]. An error in the
    /// walk gives the path up to the component that failed.
    ///
    /// In a `bare-user-shared` repository the `mkdirat` requests the shared
    /// mode of the kind with no special bits, and an `fchmod` forces the
    /// shared mode on each new directory. If the `fchmod` fails, the function
    /// removes that directory. An existing directory keeps its mode. Outside
    /// that mode, the umask reduces the mode of each new directory.
    ///
    /// With `fsync`, the function syncs the parent of each new directory at
    /// once. It syncs no other directory, so an existing path syncs nothing.
    ///
    /// On a handle of [`RepoLayout::Refs`], the function also checks the
    /// stored name of each existing component, from the top down. A
    /// component whose stored name differs from its name in `path`, in
    /// letter case or in Unicode normalization, gives
    /// [`FsError::Collision`], and the function makes no directory below
    /// it. The function also checks the stored name of each directory that
    /// it makes. A file system such as HFS+ stores a name in another
    /// Unicode normalization. A stored name that is not the component makes
    /// the function remove that directory, sync its parent with `fsync`, and
    /// give [`FsError::OtherForm`]. On Linux the checks make no call. On
    /// macOS an existing `path` costs one `F_GETPATH` on the opened
    /// directory, and the walk one `F_GETPATH` on each existing component
    /// and on each new directory, as [`os::other_component`],
    /// [`os::other_name`], and [`os::other_dir_name`] state. For a path
    /// longer than `MAXPATHLEN`, 1024 bytes, `F_GETPATH` fails, and each
    /// check reads the stored name of the component with one
    /// `getattrlistat` in its place, and one `fstatat` more for a component
    /// whose stored name differs. A check reads the directory of the
    /// component only after an unexpected error of `getattrlistat`. A writer
    /// that makes such a component after the check is not detected.
    pub(crate) fn ensure_dir(&self, path: &str, fsync: bool) -> Result<RepoDir, FsError> {
        let below = require(
            self.kind.rules().below_mode,
            "ensure_dir needs a kind with a mode below it",
        )?;
        self.check_path(path)?;
        match open_beneath(self.as_fd(), path) {
            Ok(fd) => {
                self.check_names(self.as_fd(), path, 0..path.len(), fd.as_fd())?;
                return Ok(self.nested(fd, path));
            }
            Err(Errno::NOENT) => {}
            Err(e) => return Err(FsError::at(e, self.err_path(path))),
        }
        #[cfg(test)]
        run_hook(super::HookPoint::Walk, path.as_bytes());
        let (request, force) = dir_modes(self.ctx.mode, self.kind, below);
        let mut parent: Option<OwnedFd> = None;
        let mut made = false;
        let mut end = 0;
        let mut components = path.split('/').peekable();
        while let Some(component) = components.next() {
            end += component.len();
            let at = parent.as_ref().map_or(self.as_fd(), AsFd::as_fd);
            // The open before the first missing component found that a
            // component is missing. Below a new directory, and at the last
            // component, `mkdirat` comes first.
            let result = if made || components.peek().is_none() {
                make_component(at, component, request, force, fsync)
            } else {
                ensure_component(at, component, request, force, fsync)
            };
            let (fd, created) = result.map_err(|e| FsError::at(e, self.err_path(&path[..end])))?;
            if !created {
                self.check_names(at, path, end - component.len()..end, fd.as_fd())?;
            } else if self.checks_names() {
                self.check_new_dir(at, &path[..end], component, fd.as_fd(), fsync)?;
            }
            made |= created;
            parent = Some(fd);
            end += 1;
        }
        let Some(fd) = parent else {
            unreachable!("a checked path has a component");
        };
        Ok(self.nested(fd, path))
    }

    /// Returns a handle of `tmp/`. The first call for a context makes `tmp/`
    /// and its initial children as [`ensure_layout`](RepoDir::ensure_layout)
    /// does, with `fsync`, and keeps the descriptor in the context. Each later
    /// call, from each handle of the context, gives a handle on the same
    /// descriptor and syncs nothing.
    pub(crate) fn tmp_dir(&self, fsync: bool) -> Result<RepoDir, FsError> {
        let fd = match self.ctx.tmp.get() {
            Some(fd) => Arc::clone(fd),
            None => {
                let root = RepoDir {
                    fd: Arc::clone(&self.ctx.root),
                    kind: RepoLayout::Root,
                    ctx: Arc::clone(&self.ctx),
                    path: DirPath::Fixed(""),
                };
                let tmp = root.ensure_layout(RepoLayout::Tmp, fsync)?;
                // A concurrent call can set the descriptor first. Its
                // descriptor is then the descriptor of the context.
                Arc::clone(self.ctx.tmp.get_or_init(|| tmp.fd))
            }
        };
        Ok(self.handle_on(fd, RepoLayout::Tmp, DirPath::Fixed("tmp")))
    }

    /// Makes a new directory with a unique name in this `tmp/` handle, and
    /// gives its name, a handle of kind [`RepoLayout::Staging`] on it, and the
    /// claim of the name.
    ///
    /// The name is `prefix` and a random suffix of six characters from
    /// `[A-Za-z0-9]`. Before the `mkdirat` of each name, the function calls
    /// `claim` with the name. `None` makes the function draw a new name. A
    /// name that exists also makes it draw a new name, and the claim of that
    /// name drops. The function tries 128 names at most, and then gives an
    /// `AlreadyExists` error.
    ///
    /// The `mkdirat` requests the directory mode of the staging kind. In a
    /// `bare-user-shared` repository it requests the shared mode with no
    /// special bits, and an `fchmod` forces the shared mode. If a step after
    /// the `mkdirat` fails, the function removes the new directory, then drops
    /// the claim, and gives the error of the step.
    ///
    /// The function syncs no directory. The sync of the file system at the
    /// commit of a transaction covers the content of a staging directory, and
    /// a staging directory that a crash loses does no harm.
    ///
    /// A call on a handle other than `tmp/` is a defect of the caller.
    pub(crate) fn make_temp_dir<G>(
        &self,
        prefix: &str,
        mut claim: impl FnMut(&str) -> Option<G>,
    ) -> Result<(String, RepoDir, G), FsError> {
        require(
            (self.kind == RepoLayout::Tmp).then_some(()),
            "make_temp_dir needs the tmp/ handle",
        )?;
        if prefix.contains('/') {
            return Err(FsError::Invalid {
                path: self.err_path(prefix),
                reason: Reason::Escape,
            });
        }
        let (request, force) = dir_modes(
            self.ctx.mode,
            RepoLayout::Staging,
            RepoLayout::Staging.rules().dir_mode,
        );
        let pid = std::process::id();
        for _ in 0..TEMP_ATTEMPTS {
            let mut name = String::with_capacity(prefix.len() + SUFFIX_LEN);
            name.push_str(prefix);
            push_random_suffix(&mut name, pid);
            let Some(guard) = claim(&name) else {
                continue;
            };
            match mkdir_temp(self.as_fd(), &name, request) {
                Ok(()) => {}
                Err(Errno::EXIST) => continue,
                Err(e) => return Err(FsError::at(e, self.err_path(&name))),
            }
            match open_temp_dir(self.as_fd(), &name, force) {
                Ok(fd) => {
                    let dir = self.handle(fd, RepoLayout::Staging, self.child_path(&name));
                    return Ok((name, dir, guard));
                }
                Err(e) => {
                    let _ = rustix::fs::unlinkat(self, name.as_str(), AtFlags::REMOVEDIR);
                    return Err(FsError::at(e, self.err_path(&name)));
                }
            }
        }
        Err(FsError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "could not allocate a unique temp directory",
        )))
    }

    /// Calls `visit` with the name and the type of each entry of the
    /// directory, with no `.` and no `..`, until `visit` gives
    /// [`ControlFlow::Break`].
    ///
    /// The function opens `.` of the directory again, so it needs search
    /// permission on the directory. A listing of a clone of the handle thus
    /// does not share the read position. On Linux it uses one `getdents`
    /// buffer of 32 KiB, and makes no allocation for each entry. On macOS it
    /// reads with `readdir`, and each entry costs one allocation of its name.
    /// A name stays as bytes, also a name that is not UTF-8. The type comes
    /// from `getdents`. For an entry of unknown type, one `statx` with no
    /// follow gives the type, and an entry that is gone at that `statx` is
    /// left out. A directory that is removed after its open gives no more
    /// entries.
    pub(crate) fn for_each_entry(
        &self,
        visit: impl FnMut(&CStr, FileType) -> ControlFlow<()>,
    ) -> Result<(), FsError> {
        reopen_and_visit(self.as_fd(), visit).map_err(|e| FsError::at(e, self.err_path("")))
    }

    /// Returns the entries of the directory, with no `.` and no `..`.
    ///
    /// The rules of [`for_each_entry`](RepoDir::for_each_entry) apply. The
    /// listing thus needs search permission on the directory.
    pub(crate) fn list(&self) -> Result<Vec<Entry>, FsError> {
        let mut entries = Vec::new();
        self.for_each_entry(|name, file_type| push_entry(&mut entries, name, file_type))?;
        Ok(entries)
    }

    /// Removes the directory `name` of this directory and each entry below
    /// it. It gives `true` if the directory existed.
    ///
    /// `name` is one component. A `..`, `.`, empty, or multi-component name
    /// gives [`Reason::Escape`]. A symlink at `name` gives
    /// [`Reason::Symlink`], and a file at `name` gives
    /// [`Reason::NotDirectory`]. Each of them stays. An absent `name` gives
    /// `false`.
    ///
    /// The removal follows no symlink. It reads each directory with one
    /// `getdents` buffer for all levels, unlinks each entry that is not a
    /// directory at once, and keeps the names of the subdirectories alone. On
    /// macOS `readdir` can skip an entry while entries are unlinked, so the
    /// removal reads each directory again until a read removes no entry. It
    /// unlinks a symlink as a link, so the target stays. It removes a
    /// subdirectory that has no subdirectory of its own from the parent that
    /// it holds. It descends into each other subdirectory, and holds two
    /// directory descriptors of its own at most. It goes up with an open of
    /// `..`, and compares the device and inode of that directory with the
    /// parent that it left. A difference means that a directory moved during
    /// the removal: the removal stops with an error, and does not follow the
    /// directory. An entry that is gone before the removal gets to it is
    /// skipped.
    ///
    /// Each open of the removal uses `RESOLVE_NO_XDEV` on Linux. On macOS an
    /// `fstat` of each opened directory compares its device with the device
    /// of this directory, which one `fstat` reads before the removal. A
    /// different device gives `EXDEV`. Thus the removal does
    /// not go into a mount. A mount on the directory `name` or on a directory
    /// below it gives [`Reason::Escape`] with the path of the mount point.
    /// The removal then stops. The mount point and its content stay. The
    /// entries that the removal did not get to yet also stay. The removal
    /// reads each directory before it descends, so the entries of the parent
    /// of the mount point that are not directories are already gone.
    ///
    /// With `fsync`, the function syncs this directory after it removes the
    /// directory `name`. It syncs nothing after an error.
    pub(crate) fn remove_tree(&self, name: &OsStr, fsync: bool) -> Result<bool, FsError> {
        let bytes = name.as_bytes();
        let err_path = || self.err_path(&String::from_utf8_lossy(bytes));
        if !is_component(bytes) {
            return Err(FsError::Invalid {
                path: err_path(),
                reason: Reason::Escape,
            });
        }
        let dev = os::device(self.as_fd()).map_err(io_error)?;
        let top = match open_same_mount(self.as_fd(), name, dev) {
            Ok(fd) => fd,
            Err(Errno::NOENT) => return Ok(false),
            Err(e) => return Err(FsError::at(e, err_path())),
        };
        self.clear_tree(bytes, top, dev)?;
        unlink_entry(self.as_fd(), name, AtFlags::REMOVEDIR)
            .map_err(|e| FsError::at(e, err_path()))?;
        if fsync {
            fsync_dir(self.as_fd()).map_err(io_error)?;
        }
        Ok(true)
    }

    /// Removes each entry below the directory `name`, open at `top`. The
    /// directory `name` stays. `dev` is the device of `top`.
    fn clear_tree(&self, name: &[u8], top: OwnedFd, dev: os::Device) -> Result<(), FsError> {
        let mut buf = os::ReadBuf::new();
        let mut levels = vec![Level {
            name: name.to_vec(),
            id: None,
            subdirs: Vec::new(),
        }];
        // The directory of the last level.
        let mut level_dir =
            os::DirReader::new(top).map_err(|e| self.clear_error(&levels, None, (e, None)))?;
        clear_level(&mut level_dir, &mut buf, &mut levels[0].subdirs)
            .map_err(|e| self.clear_error(&levels, None, e))?;

        loop {
            let level_fd = level_dir.fd().map_err(io_error)?;
            let Some(level) = levels.last_mut() else {
                unreachable!("a level is in hand within the loop");
            };
            let Some(child) = level.subdirs.pop() else {
                // The level is clear. Go up, and remove it.
                let Some(cleared) = levels.pop() else {
                    unreachable!("a level is in hand within the loop");
                };
                let Some(parent) = levels.last() else {
                    return Ok(());
                };
                // `..` is never a symlink. The device and inode check below
                // guards the open.
                let up =
                    rustix::fs::openat(level_fd, c"..", DIR_OPEN, Mode::empty()).map_err(|e| {
                        FsError::at(e, self.tree_path(&levels, &[cleared.name.as_slice()]))
                    })?;
                if Some(identity(up.as_fd())?) != parent.id {
                    return Err(FsError::Io(io::Error::other(
                        "a directory moved during the removal",
                    )));
                }
                unlink_entry(up.as_fd(), cleared.name.as_slice(), AtFlags::REMOVEDIR).map_err(
                    |e| FsError::at(e, self.tree_path(&levels, &[cleared.name.as_slice()])),
                )?;
                level_dir = os::DirReader::new(up).map_err(io_error)?;
                continue;
            };
            let child_fd = match open_same_mount(level_fd, child.as_slice(), dev) {
                Ok(fd) => fd,
                Err(Errno::NOENT) => continue,
                Err(e) => {
                    return Err(FsError::at(e, self.tree_path(&levels, &[child.as_slice()])));
                }
            };
            let mut child_dir = os::DirReader::new(child_fd)
                .map_err(|e| self.clear_error(&levels, Some(child.as_slice()), (e, None)))?;
            let mut subdirs = Vec::new();
            clear_level(&mut child_dir, &mut buf, &mut subdirs)
                .map_err(|e| self.clear_error(&levels, Some(child.as_slice()), e))?;
            #[cfg(test)]
            run_hook(super::HookPoint::Descend, &child);
            if subdirs.is_empty() {
                drop(child_dir);
                unlink_entry(level_fd, child.as_slice(), AtFlags::REMOVEDIR)
                    .map_err(|e| FsError::at(e, self.tree_path(&levels, &[child.as_slice()])))?;
                continue;
            }
            // The removal descends, and drops the descriptor of this level.
            // The way up again compares the device and inode of `..` with this
            // level.
            if let Some(level) = levels.last_mut()
                && level.id.is_none()
            {
                level.id = Some(identity(level_fd)?);
            }
            level_dir = child_dir;
            levels.push(Level {
                name: child,
                id: None,
                subdirs,
            });
        }
    }

    /// Syncs the directory at `path` below this handle with `fsync`.
    ///
    /// The open is one `openat2`. The path rules and the errors of the open
    /// are those of [`open_dir`](RepoDir::open_dir). An error of the `fsync`
    /// gives [`FsError::Io`]. The call is also correct on the root handle.
    pub(crate) fn sync_dir(&self, path: &str) -> Result<(), FsError> {
        self.check_path(path)?;
        let fd =
            open_beneath(self.as_fd(), path).map_err(|e| FsError::at(e, self.err_path(path)))?;
        fsync_dir(fd.as_fd()).map_err(io_error)
    }

    /// Syncs the directory of this handle with `fsync`. The call opens
    /// nothing. An error of the `fsync` gives [`FsError::Io`].
    pub(crate) fn sync(&self) -> Result<(), FsError> {
        fsync_dir(self.as_fd()).map_err(io_error)
    }

    /// Flushes the drive cache after the syncs of the file system that holds
    /// the directory, with [`flush_drive`] on this handle.
    pub(crate) fn flush_drive(&self) -> Result<(), FsError> {
        flush_drive(self.as_fd())
    }

    /// Returns the fixed path of `kind`, after the check that this is the root
    /// handle and that `kind` has a fixed path.
    fn layout_path(&self, kind: RepoLayout) -> Result<&'static str, FsError> {
        require(
            kind.rules().path.filter(|_| self.kind == RepoLayout::Root),
            "a layout kind opens on the root handle and has a fixed path",
        )
    }

    /// Refuses a `path` that is empty or absolute, or that has a `..`, `.`,
    /// or empty component, with [`Reason::Escape`].
    pub(super) fn check_path(&self, path: &str) -> Result<(), FsError> {
        if path.split('/').all(|c| is_component(c.as_bytes())) {
            return Ok(());
        }
        Err(FsError::Invalid {
            path: self.err_path(path),
            reason: Reason::Escape,
        })
    }

    /// Returns `true` if the primitives check the stored names of the
    /// entries of the directory: on a handle of [`RepoLayout::Refs`].
    pub(super) fn checks_names(&self) -> bool {
        self.kind == RepoLayout::Refs
    }

    /// On a handle that [`checks_names`](RepoDir::checks_names), checks the
    /// stored name of each component of `path[range]` with
    /// [`os::other_component`]. `path` is a path below this handle,
    /// `path[range]` is its part below the directory `at`, and `opened` is
    /// the directory at `path[..range.end]`. Each other handle makes no call.
    pub(super) fn check_names(
        &self,
        at: BorrowedFd<'_>,
        path: &str,
        range: std::ops::Range<usize>,
        opened: BorrowedFd<'_>,
    ) -> Result<(), FsError> {
        if !self.checks_names() {
            return Ok(());
        }
        let start = range.start;
        match os::other_component(at, &path[range], opened).map_err(io_error)? {
            Some((end, stored)) => Err(self.collision(&path[..start + end], &stored)),
            None => Ok(()),
        }
    }

    /// Checks the stored name of the directory `name` of `at`, open at
    /// `dir`, which the caller has just made at `rel` below this handle,
    /// with [`os::other_dir_name`]. A stored name that is not `name` makes
    /// the function remove the directory, sync `at` with `fsync`, and give
    /// [`FsError::OtherForm`].
    fn check_new_dir(
        &self,
        at: BorrowedFd<'_>,
        rel: &str,
        name: &str,
        dir: BorrowedFd<'_>,
        fsync: bool,
    ) -> Result<(), FsError> {
        let Some(stored) = os::other_dir_name(at, name, dir).map_err(io_error)? else {
            return Ok(());
        };
        let _ = rustix::fs::unlinkat(at, name, AtFlags::REMOVEDIR);
        if fsync {
            fsync_dir(at).map_err(io_error)?;
        }
        Err(self.other_form(rel, &stored))
    }

    /// Returns the [`FsError::Collision`] of the entry `rel` below this
    /// handle, whose stored name is `stored`.
    pub(super) fn collision(&self, rel: &str, stored: &str) -> FsError {
        FsError::Collision {
            path: self.err_path(rel),
            existing: self.stored_path(rel, stored),
        }
    }

    /// Returns the [`FsError::OtherForm`] of the new entry `rel` below this
    /// handle, whose stored name is `stored`.
    pub(super) fn other_form(&self, rel: &str, stored: &str) -> FsError {
        FsError::OtherForm {
            path: self.err_path(rel),
            stored: self.stored_path(rel, stored),
        }
    }

    /// Returns the path of the entry `rel` below this handle with the stored
    /// name `stored` in place of its last component, relative to the
    /// repository root.
    fn stored_path(&self, rel: &str, stored: &str) -> String {
        match rel.rsplit_once('/') {
            Some((parent, _)) => self.err_path(&format!("{parent}/{stored}")),
            None => self.err_path(stored),
        }
    }

    /// Returns a handle of the kind `kind` on `fd`, in the context of this
    /// handle.
    fn handle(&self, fd: OwnedFd, kind: RepoLayout, path: DirPath) -> RepoDir {
        self.handle_on(Arc::new(fd), kind, path)
    }

    /// Returns a handle of the kind `kind` on the shared descriptor `fd`, in
    /// the context of this handle.
    fn handle_on(&self, fd: Arc<OwnedFd>, kind: RepoLayout, path: DirPath) -> RepoDir {
        RepoDir {
            fd,
            kind,
            ctx: Arc::clone(&self.ctx),
            path,
        }
    }

    /// Returns a handle of the same kind on `fd`, the directory at `path`
    /// below this handle.
    fn nested(&self, fd: OwnedFd, path: &str) -> RepoDir {
        self.handle(fd, self.kind, self.child_path(path))
    }

    /// Returns the path of the directory `rel` below this handle. The path
    /// costs one allocation, or two for a joined path longer than 512 bytes.
    fn child_path(&self, rel: &str) -> DirPath {
        match &self.path {
            DirPath::Fixed(base) => DirPath::Nested {
                base,
                rel: Arc::from(rel),
            },
            DirPath::Nested { base, rel: head } => DirPath::Nested {
                base,
                rel: join_arc(head, rel),
            },
        }
    }

    /// Returns the path of an error at `rel`, relative to this directory, as
    /// a path relative to the repository root. An empty `rel` gives the path
    /// of this directory. The root itself shows as `.`.
    pub(crate) fn err_path(&self, rel: &str) -> String {
        let (base, mid) = match &self.path {
            DirPath::Fixed(base) => (*base, ""),
            DirPath::Nested { base, rel } => (*base, &**rel),
        };
        let parts = [base, mid, rel];
        let mut path = String::with_capacity(parts.iter().map(|p| p.len() + 1).sum());
        for part in parts.into_iter().filter(|p| !p.is_empty()) {
            if !path.is_empty() {
                path.push('/');
            }
            path.push_str(part);
        }
        if path.is_empty() {
            path.push('.');
        }
        path
    }

    /// Returns the path of an error at the names `tail` below the last level
    /// of `levels`. The first level is a directory of this handle.
    fn tree_path(&self, levels: &[Level], tail: &[&[u8]]) -> String {
        let mut rel = String::new();
        for name in levels
            .iter()
            .map(|level| level.name.as_slice())
            .chain(tail.iter().copied())
        {
            if !rel.is_empty() {
                rel.push('/');
            }
            rel.push_str(&String::from_utf8_lossy(name));
        }
        self.err_path(&rel)
    }

    /// Returns the error of the read of a directory in a tree removal. The
    /// directory is `child` of the last level of `levels`, or the last level
    /// itself for `None`.
    fn clear_error(
        &self,
        levels: &[Level],
        child: Option<&[u8]>,
        (errno, entry): ClearError,
    ) -> FsError {
        let tail: Vec<&[u8]> = child.into_iter().chain(entry.as_deref()).collect();
        FsError::at(errno, self.tree_path(levels, &tail))
    }
}

impl RepoContext {
    /// Returns `true` if the repository mode is `bare-user-shared`.
    pub(super) fn is_shared(&self) -> bool {
        self.mode == Some(RepoMode::BareUserShared)
    }
}

/// Calls `visit` with the name and the type of each entry of the directory
/// open at `dir`, with no `.` and no `..`. The rules of
/// [`RepoDir::for_each_entry`] apply.
///
/// The function lists a directory that is not a handle of a repository, for
/// example a directory that a config names. It opens `.` of `dir` again, so
/// it needs search permission on the directory, and the read position of
/// `dir` does not change. Each error gives [`FsError::Io`].
pub(crate) fn for_each_entry_fd(
    dir: BorrowedFd<'_>,
    visit: impl FnMut(&CStr, FileType) -> ControlFlow<()>,
) -> Result<(), FsError> {
    reopen_and_visit(dir, visit).map_err(io_error)
}

/// Flushes the drive cache after the syncs of the file or the directory open
/// at `fd`. An error gives [`FsError::Io`].
///
/// On macOS it is one full fsync (`F_FULLFSYNC`) of `fd`, which drains the
/// drive cache and orders the writes before it. A file system that does not
/// support the full fsync gets a plain `fsync` of `fd`. On Linux the call
/// makes no syscall.
pub(crate) fn flush_drive(fd: BorrowedFd<'_>) -> Result<(), FsError> {
    #[cfg(test)]
    test_flushes::record(fd);
    os::flush_drive(fd).map_err(io_error)
}

/// The calls of [`flush_drive`], for the unit tests. Each call has one
/// entry, a failed call too. The entry holds the `(device, inode)` of the
/// file or the directory that the call flushed.
#[cfg(test)]
pub(crate) mod test_flushes {
    use std::os::fd::BorrowedFd;
    use std::path::Path;
    use std::sync::Mutex;

    static FLUSHES: Mutex<Vec<(u64, u64)>> = Mutex::new(Vec::new());

    /// Records one call on `fd`. If the stat of `fd` fails, the call records
    /// nothing.
    pub(crate) fn record(fd: BorrowedFd<'_>) {
        if let Ok(key) = super::identity(fd) {
            FLUSHES.lock().unwrap().push(key);
        }
    }

    /// Returns the number of calls on the directory at `root`.
    pub(crate) fn count(root: &Path) -> usize {
        let stat = rustix::fs::stat(root).unwrap();
        let key = (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino);
        FLUSHES
            .lock()
            .unwrap()
            .iter()
            .filter(|k| **k == key)
            .count()
    }
}

/// Returns the entries of the directory open at `dir`, with no `.` and no
/// `..`. The rules of [`for_each_entry_fd`] apply. The listing thus needs
/// search permission on the directory.
pub(crate) fn list_fd(dir: BorrowedFd<'_>) -> Result<Vec<Entry>, FsError> {
    let mut entries = Vec::new();
    for_each_entry_fd(dir, |name, file_type| {
        push_entry(&mut entries, name, file_type)
    })?;
    Ok(entries)
}

/// Adds the entry `name` of type `file_type` to `entries`, and continues the
/// listing.
fn push_entry(entries: &mut Vec<Entry>, name: &CStr, file_type: FileType) -> ControlFlow<()> {
    entries.push(Entry {
        name: name.to_bytes().to_vec(),
        file_type,
    });
    ControlFlow::Continue(())
}

/// Opens `.` of `dir`, and calls `visit` with each entry of it.
fn reopen_and_visit(
    dir: BorrowedFd<'_>,
    mut visit: impl FnMut(&CStr, FileType) -> ControlFlow<()>,
) -> Result<(), Errno> {
    let fd = rustix::fs::openat(dir, c".", DIR_OPEN, Mode::empty())?;
    let mut dir = os::DirReader::new(fd)?;
    read_entries(&mut dir, &mut os::ReadBuf::new(), |_, name, file_type| {
        Ok(visit(name, file_type))
    })
}

/// Reads the directory `dir` from its read position with
/// [`os::DirReader::read`], with `buf` as the buffer of the read, and calls
/// `visit` with the descriptor of the directory and the name and the type of
/// each entry until `visit` gives [`ControlFlow::Break`] or an error.
///
/// The function skips `.` and `..`. [`entry_type`] gives the type, and the
/// function skips an entry that is gone at its `statx`. The read of a
/// directory that was removed after its open gives no more entries.
fn read_entries(
    dir: &mut os::DirReader,
    buf: &mut os::ReadBuf,
    mut visit: impl FnMut(BorrowedFd<'_>, &CStr, FileType) -> Result<ControlFlow<()>, Errno>,
) -> Result<(), Errno> {
    #[cfg(test)]
    let unknown_type = super::FAULTS.with(|faults| faults.borrow().unknown_type);
    #[cfg(test)]
    run_hook(super::HookPoint::Getdents, b"");
    dir.read(buf, |fd, name, d_type| {
        if matches!(name.to_bytes(), b"." | b"..") {
            return Ok(ControlFlow::Continue(()));
        }
        #[cfg(test)]
        let d_type = if unknown_type {
            FileType::Unknown
        } else {
            d_type
        };
        #[cfg(test)]
        run_hook(super::HookPoint::Entry, name.to_bytes());
        let Some(file_type) = entry_type(fd, name, d_type)? else {
            return Ok(ControlFlow::Continue(()));
        };
        visit(fd, name, file_type)
    })
}

/// Reads the directory `dir` from its start in a tree removal. The function
/// unlinks each entry that is not a directory, and adds the name of each
/// subdirectory to the empty `subdirs`.
///
/// An `unlinkat` with no flag removes a symlink itself, and never follows
/// it. An entry that is gone at its unlink is skipped.
///
/// Where a directory read can skip an entry while entries are unlinked
/// (macOS), the function rewinds `dir` and reads it again until a read
/// removes no entry. An entry that is gone at its unlink is not a removal.
/// A later read adds a name to `subdirs` only if an earlier read did not
/// add it.
fn clear_level(
    dir: &mut os::DirReader,
    buf: &mut os::ReadBuf,
    subdirs: &mut Vec<Vec<u8>>,
) -> Result<(), ClearError> {
    loop {
        // The names of the earlier reads, in sorted order.
        let known = subdirs.len();
        let mut failed = None;
        let mut removed = false;
        read_entries(dir, buf, |fd, name, file_type| {
            let bytes = name.to_bytes();
            if file_type == FileType::Directory {
                if subdirs[..known]
                    .binary_search_by(|seen| seen.as_slice().cmp(bytes))
                    .is_err()
                {
                    subdirs.push(bytes.to_vec());
                }
                return Ok(ControlFlow::Continue(()));
            }
            match rustix::fs::unlinkat(fd, name, AtFlags::empty()) {
                Ok(()) => removed = true,
                Err(Errno::NOENT) => {}
                Err(e) => {
                    failed = Some(bytes.to_vec());
                    return Err(e);
                }
            }
            Ok(ControlFlow::Continue(()))
        })
        .map_err(|e| (e, failed.take()))?;
        if !(os::REREAD_AFTER_UNLINK && removed) {
            return Ok(());
        }
        subdirs.sort_unstable();
        dir.rewind().map_err(|e| (e, None))?;
    }
}

/// Returns the type of the entry `name` of `dir`, with the type `d_type` from
/// `getdents`.
///
/// A known `d_type` is the type, with no syscall. For
/// [`FileType::Unknown`], one `statx` with no follow gives the type. `None`
/// means that the entry is gone.
fn entry_type(
    dir: BorrowedFd<'_>,
    name: &CStr,
    d_type: FileType,
) -> Result<Option<FileType>, Errno> {
    if d_type != FileType::Unknown {
        return Ok(Some(d_type));
    }
    match os::file_type_at(dir, name, false) {
        Ok(file_type) => Ok(Some(file_type)),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Opens the directory `path` below `dir` with one open below a handle
/// ([`os::open_beneath`]). The open refuses a symlink at each component, and
/// a path that leaves `dir`.
pub(super) fn open_beneath<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
) -> Result<OwnedFd, Errno> {
    os::open_beneath(dir, path, DIR_OPEN, Mode::empty())
}

/// Opens the directory `path` below `dir` as [`open_beneath`] does. The open
/// also refuses a mount point with `EXDEV` ([`os::open_beneath_same_dev`]).
/// `dev` is the device of `dir`. The callers give a `path` of one component.
fn open_same_mount<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    dev: os::Device,
) -> Result<OwnedFd, Errno> {
    os::open_beneath_same_dev(dir, path, DIR_OPEN, dev)
}

/// Opens the directory `name` of `parent`, and makes it if it is missing. It
/// gives the descriptor and `true` if the function made the directory.
///
/// The function makes a missing directory as [`make_component`] does.
fn ensure_component(
    parent: BorrowedFd<'_>,
    name: &str,
    request: u32,
    force: Option<u32>,
    fsync: bool,
) -> Result<(OwnedFd, bool), Errno> {
    match open_beneath(parent, name) {
        Ok(fd) => Ok((fd, false)),
        Err(Errno::NOENT) => make_component(parent, name, request, force, fsync),
        Err(e) => Err(e),
    }
}

/// Makes the directory `name` of `parent` with the mode `request`, and opens
/// it. It gives the descriptor and `true` if the function made the
/// directory.
///
/// A directory that exists, also one that another process makes at the same
/// time, is used as it is. On a new directory, an `fchmod` sets the mode
/// `force`, and the function removes the directory if the `fchmod` fails.
/// With `fsync`, the function then syncs `parent`.
fn make_component(
    parent: BorrowedFd<'_>,
    name: &str,
    request: u32,
    force: Option<u32>,
    fsync: bool,
) -> Result<(OwnedFd, bool), Errno> {
    let created = match rustix::fs::mkdirat(parent, name, mode_from_u32(request)) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(e),
    };
    let fd = open_beneath(parent, name)?;
    if created {
        if let Some(force) = force {
            force_new_dir_mode(parent, name, fd.as_fd(), force)?;
        }
        if fsync {
            fsync_dir(parent)?;
        }
    }
    Ok((fd, created))
}

/// Makes the initial child `name` of `parent` with the mode `request` if it is
/// missing. It gives `true` if the function made the directory.
///
/// One `statx` with no follow checks an existing child. The function opens
/// the child only to force the mode `force` on a directory that it made. If
/// the `fchmod` fails, the function removes the directory.
fn ensure_child(
    parent: BorrowedFd<'_>,
    name: &str,
    request: u32,
    force: Option<u32>,
) -> Result<bool, Errno> {
    match check_dir_entry(parent, name) {
        Ok(()) => return Ok(false),
        Err(Errno::NOENT) => {}
        Err(e) => return Err(e),
    }
    match rustix::fs::mkdirat(parent, name, mode_from_u32(request)) {
        Ok(()) => {}
        Err(Errno::EXIST) => return check_dir_entry(parent, name).map(|()| false),
        Err(e) => return Err(e),
    }
    if let Some(force) = force {
        let fd = open_beneath(parent, name)?;
        force_new_dir_mode(parent, name, fd.as_fd(), force)?;
    }
    Ok(true)
}

/// Checks the entry `name` of `parent` with one `statx` with no follow. A
/// directory gives `Ok`, a symlink gives `ELOOP`, and each other type gives
/// `ENOTDIR`.
fn check_dir_entry(parent: BorrowedFd<'_>, name: &str) -> Result<(), Errno> {
    match os::file_type_at(parent, name, false)? {
        FileType::Directory => Ok(()),
        FileType::Symlink => Err(Errno::LOOP),
        _ => Err(Errno::NOTDIR),
    }
}

/// Forces the mode `force` on the new directory `name` of `parent`, open at
/// `fd`. If the `fchmod` fails, the function removes the directory, and gives
/// the error of the `fchmod`.
pub(super) fn force_new_dir_mode<P: rustix::path::Arg + Copy>(
    parent: BorrowedFd<'_>,
    name: P,
    fd: BorrowedFd<'_>,
    force: u32,
) -> Result<(), Errno> {
    fchmod_new(fd, force).inspect_err(|_| {
        let _ = rustix::fs::unlinkat(parent, name, AtFlags::REMOVEDIR);
    })
}

/// Sets the mode `force` on the new directory or the new file open at `fd`
/// with `fchmod`.
pub(super) fn fchmod_new(fd: BorrowedFd<'_>, force: u32) -> Result<(), Errno> {
    #[cfg(test)]
    fault_after_mkdir(super::FaultStep::Fchmod)?;
    rustix::fs::fchmod(fd, mode_from_u32(force))
}

/// Syncs the directory open at `fd` with `fsync`.
pub(super) fn fsync_dir(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    #[cfg(test)]
    record_sync(fd);
    rustix::fs::fsync(fd)
}

/// Returns the mode that a `mkdirat` of a directory of `kind` requests, and
/// the mode that an `fchmod` forces after the create.
///
/// In a `bare-user-shared` repository the request is the shared mode of the
/// kind with no special bits, and the forced mode is the shared mode. In each
/// other mode, and with no mode, the request is `plain` and nothing is
/// forced.
fn dir_modes(mode: Option<RepoMode>, kind: RepoLayout, plain: u32) -> (u32, Option<u32>) {
    if mode == Some(RepoMode::BareUserShared) {
        let shared = kind.rules().shared_dir_mode;
        (shared & 0o777, Some(shared))
    } else {
        (plain, None)
    }
}

/// Makes the temp directory `name` of `tmp`.
fn mkdir_temp(tmp: BorrowedFd<'_>, name: &str, request: u32) -> Result<(), Errno> {
    #[cfg(test)]
    if super::FAULTS.with(|faults| faults.borrow().force_eexist) {
        return Err(Errno::EXIST);
    }
    rustix::fs::mkdirat(tmp, name, mode_from_u32(request))
}

/// Opens the new temp directory `name` of `tmp`, and forces the mode `force`
/// on it.
fn open_temp_dir(tmp: BorrowedFd<'_>, name: &str, force: Option<u32>) -> Result<OwnedFd, Errno> {
    #[cfg(test)]
    fault_after_mkdir(super::FaultStep::Open)?;
    let fd = open_beneath(tmp, name)?;
    if let Some(force) = force {
        fchmod_new(fd.as_fd(), force)?;
    }
    Ok(fd)
}

/// Gives the errno of a test fault at `step`.
#[cfg(test)]
pub(super) fn fault_after_mkdir(step: super::FaultStep) -> Result<(), Errno> {
    match super::FAULTS.with(|faults| faults.borrow().fail_after_mkdir) {
        Some((at, errno)) if at == step => Err(errno),
        _ => Ok(()),
    }
}

/// Runs the test hook at `point`, if the thread has one, with `name`.
#[cfg(test)]
pub(super) fn run_hook(point: super::HookPoint, name: &[u8]) {
    let taken = super::FAULTS.with(|faults| {
        let mut faults = faults.borrow_mut();
        let at = faults.hooks.iter().position(|(p, _)| *p == point)?;
        Some(faults.hooks.swap_remove(at))
    });
    if let Some((point, mut hook)) = taken {
        hook(name);
        super::FAULTS.with(|faults| faults.borrow_mut().hooks.push((point, hook)));
    }
}

/// Records the device and inode of the directory open at `fd`, if the test
/// records the syncs of its thread.
#[cfg(test)]
fn record_sync(fd: BorrowedFd<'_>) {
    super::FAULTS.with(|faults| {
        if let Some(synced) = faults.borrow_mut().synced.as_mut() {
            synced.push(identity(fd).expect("the identity of a synced directory"));
        }
    });
}

/// Appends a six-character `[A-Za-z0-9]` suffix to the temp name `name`, from
/// a seed of the time, the process id `pid`, and a counter of the process.
/// The temp name is the name of a temp directory, a temp file, or a temp
/// symlink.
///
/// The name must be unique on the host only. A collision causes a new attempt.
pub(super) fn push_random_suffix(name: &mut String, pid: u32) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);

    let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut state = nanos ^ (u64::from(pid) << 32) ^ counter.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    for _ in 0..SUFFIX_LEN {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        name.push(SUFFIX_ALPHABET[(state % 62) as usize] as char);
    }
}

/// Unlinks `name` of `dir` with `flags`. An entry that is already gone is a
/// success.
fn unlink_entry<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    name: P,
    flags: AtFlags,
) -> Result<(), Errno> {
    match rustix::fs::unlinkat(dir, name, flags) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Returns `true` if `name` is one path component: not empty, not `.`, not
/// `..`, and with no `/`.
pub(super) fn is_component(name: &[u8]) -> bool {
    !matches!(name, b"" | b"." | b"..") && !name.contains(&b'/')
}

/// Returns `head/tail` with one allocation when the joined path fits in a
/// stack buffer of 512 bytes.
fn join_arc(head: &str, tail: &str) -> Arc<str> {
    let len = head.len() + 1 + tail.len();
    let mut buf = [0u8; JOIN_BUF_LEN];
    if let Some(out) = buf.get_mut(..len) {
        let (left, right) = out.split_at_mut(head.len());
        left.copy_from_slice(head.as_bytes());
        right[0] = b'/';
        right[1..].copy_from_slice(tail.as_bytes());
        // The join of two strings is UTF-8, so the check always passes.
        if let Ok(joined) = std::str::from_utf8(out) {
            return Arc::from(joined);
        }
    }
    Arc::from(format!("{head}/{tail}"))
}

/// Returns the device and inode of the directory open at `fd`, from one
/// stat ([`os::dev_ino`]).
fn identity(fd: BorrowedFd<'_>) -> Result<Identity, FsError> {
    os::dev_ino(fd).map_err(io_error)
}

/// Maps the error of the open or the create of the root, or of a path that a
/// caller or a config names, at `path`. The path of the error is `path` as
/// the caller gives it.
pub(super) fn root_error(errno: Errno, path: &Path) -> FsError {
    match errno {
        Errno::NOENT => FsError::Absent {
            path: path.display().to_string(),
        },
        Errno::NOTDIR => FsError::Invalid {
            path: path.display().to_string(),
            reason: Reason::NotDirectory,
        },
        other => io_error(other),
    }
}

/// Returns an errno as [`FsError::Io`].
pub(super) fn io_error(errno: Errno) -> FsError {
    FsError::Io(errno.into())
}

/// Gives the value of `value`, which a correct caller always supplies.
///
/// `None` is a defect of the caller, and `what` states the rule. It fails a
/// debug assertion, and gives an `InvalidInput` error in a release build.
pub(super) fn require<T>(value: Option<T>, what: &'static str) -> Result<T, FsError> {
    debug_assert!(value.is_some(), "{what}");
    value.ok_or_else(|| FsError::Io(io::Error::new(io::ErrorKind::InvalidInput, what)))
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::rc::Rc;

    use super::super::{
        FaultStep, HookPoint, TestDir, id_of, invalid, io_err, is_symlink, mkfifo, mode_of,
        names_with, record_syncs, reference_mode, root, set_faults, set_hook, take_synced,
    };
    use super::*;

    /// An entry name that the file system keeps byte for byte, and that a
    /// list gives as raw bytes. On Linux, the name is not valid UTF-8. APFS
    /// refuses such a name, so on macOS the name is the decomposed form of
    /// `é`, which APFS does not normalize.
    #[cfg(target_os = "linux")]
    const RAW_NAME: &[u8] = b"\xff\xfe";
    #[cfg(target_os = "macos")]
    const RAW_NAME: &[u8] = b"e\xcc\x81";

    fn set_mode(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A claim of a temp directory name. Its drop records whether the
    /// directory existed at that time.
    #[derive(Debug)]
    struct Claim {
        path: PathBuf,
        existed_at_drop: Rc<Cell<Option<bool>>>,
    }

    impl Drop for Claim {
        fn drop(&mut self) {
            self.existed_at_drop.set(Some(self.path.exists()));
        }
    }

    #[test]
    fn open_layout_gives_symlink_for_a_symlinked_kind() {
        for dangling in [false, true] {
            let dir = TestDir::new("layout-link");
            std::fs::create_dir(dir.path().join("real")).unwrap();
            let target = if dangling { "nowhere" } else { "real" };
            symlink(target, dir.path().join("objects")).unwrap();
            let repo = root(&dir);
            let (path, reason) = invalid(repo.open_layout(RepoLayout::Objects));
            assert_eq!(path, "objects");
            assert!(matches!(reason, Reason::Symlink), "{reason:?}");
            let _reset = record_syncs();
            let (path, reason) = invalid(repo.ensure_layout(RepoLayout::Objects, true));
            assert_eq!(path, "objects");
            assert!(matches!(reason, Reason::Symlink), "{reason:?}");
            assert!(take_synced().is_empty());
            assert!(is_symlink(&dir.path().join("objects")));
        }
    }

    #[test]
    fn a_symlink_at_each_component_gives_symlink_with_the_full_path() {
        let components = ["a", "b", "c"];
        for at in 0..components.len() {
            for dangling in [false, true] {
                let dir = TestDir::new("component-link");
                let objects = dir.path().join("objects");
                std::fs::create_dir(&objects).unwrap();
                let mut path = objects.clone();
                for component in &components[..at] {
                    path.push(component);
                    std::fs::create_dir(&path).unwrap();
                }
                path.push(components[at]);
                // A real target holds the rest of the path, so a follow of
                // the link would succeed.
                let mut real = dir.path().join("real");
                std::fs::create_dir(&real).unwrap();
                for component in &components[at + 1..] {
                    real.push(component);
                    std::fs::create_dir(&real).unwrap();
                }
                let target = if dangling {
                    PathBuf::from("nowhere")
                } else {
                    dir.path().join("real")
                };
                symlink(&target, &path).unwrap();

                let objects_dir = root(&dir).open_layout(RepoLayout::Objects).unwrap();
                let case = format!("link at {at}, dangling {dangling}");
                let (err_path, reason) = invalid(objects_dir.open_dir("a/b/c"));
                assert_eq!(err_path, "objects/a/b/c", "{case}");
                assert!(matches!(reason, Reason::Symlink), "{case}: {reason:?}");
                let _reset = record_syncs();
                let (err_path, reason) = invalid(objects_dir.ensure_dir("a/b/c", true));
                assert_eq!(err_path, "objects/a/b/c", "{case}");
                assert!(matches!(reason, Reason::Symlink), "{case}: {reason:?}");
                assert!(take_synced().is_empty(), "{case}");
                let (err_path, reason) = invalid(objects_dir.sync_dir("a/b/c"));
                assert_eq!(err_path, "objects/a/b/c", "{case}");
                assert!(matches!(reason, Reason::Symlink), "{case}: {reason:?}");
                assert!(take_synced().is_empty(), "{case}");
                assert!(is_symlink(&path), "{case}");
            }
        }
    }

    #[test]
    fn a_dot_dot_an_absolute_path_or_an_empty_component_gives_escape() {
        let dir = TestDir::new("escape");
        std::fs::create_dir_all(dir.path().join("objects/a")).unwrap();
        let repo = root(&dir);
        let objects = repo.open_layout(RepoLayout::Objects).unwrap();
        let cases = [
            "..",
            "../x",
            "../objects",
            "a/../b",
            "a/..",
            "/etc",
            "/",
            "",
            "a//b",
            "./a",
            "a/.",
            "a/",
        ];
        let _reset = record_syncs();
        for path in cases {
            let (err_path, reason) = invalid(objects.open_dir(path));
            assert_eq!(err_path, objects.err_path(path), "{path}");
            assert!(matches!(reason, Reason::Escape), "{path}: {reason:?}");
            let (_, reason) = invalid(objects.ensure_dir(path, true));
            assert!(matches!(reason, Reason::Escape), "{path}: {reason:?}");
            let (err_path, reason) = invalid(objects.sync_dir(path));
            assert_eq!(err_path, objects.err_path(path), "{path}");
            assert!(matches!(reason, Reason::Escape), "{path}: {reason:?}");
            let (_, reason) = invalid(repo.sync_dir(path));
            assert!(matches!(reason, Reason::Escape), "{path}: {reason:?}");
        }
        assert!(take_synced().is_empty());
        assert_eq!(objects.err_path("../x"), "objects/../x");
        assert!(!dir.path().join("objects/b").exists());
        assert!(!dir.path().join("x").exists());
    }

    #[test]
    fn a_file_at_a_component_before_the_last_gives_not_directory() {
        let dir = TestDir::new("not-dir");
        std::fs::create_dir_all(dir.path().join("objects/a")).unwrap();
        std::fs::write(dir.path().join("objects/a/file"), b"x").unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
        let (path, reason) = invalid(objects.open_dir("a/file/c"));
        assert_eq!(path, "objects/a/file/c");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        let _reset = record_syncs();
        let (path, reason) = invalid(objects.ensure_dir("a/file/c", true));
        assert_eq!(path, "objects/a/file/c");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        let (path, reason) = invalid(objects.sync_dir("a/file/c"));
        assert_eq!(path, "objects/a/file/c");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        assert!(take_synced().is_empty());
        assert_eq!(
            std::fs::read(dir.path().join("objects/a/file")).unwrap(),
            b"x"
        );
    }

    #[test]
    fn ensure_dir_at_a_file_gives_not_directory_and_at_a_directory_gives_it() {
        let dir = TestDir::new("ensure-existing");
        let a = dir.path().join("objects/a");
        std::fs::create_dir_all(a.join("d")).unwrap();
        set_mode(&a.join("d"), 0o700);
        std::fs::write(a.join("f"), b"x").unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
        let _reset = record_syncs();

        let (path, reason) = invalid(objects.ensure_dir("a/f", true));
        assert_eq!(path, "objects/a/f");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        assert!(a.join("f").is_file());

        let d = objects.ensure_dir("a/d", true).unwrap();
        assert_eq!(identity(d.as_fd()).unwrap(), id_of(&a.join("d")));
        assert_eq!(d.kind(), RepoLayout::Objects);
        assert_eq!(d.err_path(""), "objects/a/d");
        assert!(take_synced().is_empty());
        assert_eq!(mode_of(&a.join("d")), 0o700);
    }

    #[test]
    fn ensure_dir_in_bare_user_shared_forces_the_shared_mode_on_new_directories_alone() {
        let dir = TestDir::new("ensure-shared");
        let heads = dir.path().join("refs/heads");
        std::fs::create_dir_all(&heads).unwrap();
        set_mode(&heads, 0o700);
        let repo = root(&dir).with_repo_mode(RepoMode::BareUserShared);
        let refs = repo.open_layout(RepoLayout::Refs).unwrap();
        let _reset = record_syncs();

        let y = refs.ensure_dir("heads/x/y", true).unwrap();
        assert_eq!(y.err_path(""), "refs/heads/x/y");
        assert_eq!(identity(y.as_fd()).unwrap(), id_of(&heads.join("x/y")));
        assert_eq!(mode_of(&heads), 0o700);
        assert_eq!(mode_of(&heads.join("x")), 0o2770);
        assert_eq!(mode_of(&heads.join("x/y")), 0o2770);
        assert_eq!(take_synced(), [id_of(&heads), id_of(&heads.join("x"))]);

        // An existing path syncs nothing.
        refs.ensure_dir("heads/x/y", true).unwrap();
        assert!(take_synced().is_empty());
    }

    #[test]
    fn ensure_dir_in_bare_user_requests_the_mode_below_the_kind() {
        let dir = TestDir::new("ensure-plain");
        let heads = dir.path().join("refs/heads");
        std::fs::create_dir_all(&heads).unwrap();
        let repo = root(&dir).with_repo_mode(RepoMode::BareUser);
        let refs = repo.open_layout(RepoLayout::Refs).unwrap();
        let _reset = record_syncs();

        refs.ensure_dir("heads/x/y", true).unwrap();
        assert_eq!(mode_of(&heads.join("x")), reference_mode(&heads, 0o777));
        let x = heads.join("x");
        assert_eq!(mode_of(&x.join("y")), reference_mode(&x, 0o777));
        assert_eq!(take_synced(), [id_of(&heads), id_of(&x)]);

        // With no `fsync`, a new path syncs nothing.
        refs.ensure_dir("heads/x/z/w", false).unwrap();
        assert!(x.join("z/w").is_dir());
        refs.ensure_dir("heads/v", false).unwrap();
        assert!(heads.join("v").is_dir());
        assert!(take_synced().is_empty());
    }

    #[test]
    fn ensure_dir_removes_a_new_directory_when_its_fchmod_fails() {
        let dir = TestDir::new("ensure-fchmod");
        let heads = dir.path().join("refs/heads");
        std::fs::create_dir_all(&heads).unwrap();
        let repo = root(&dir).with_repo_mode(RepoMode::BareUserShared);
        let refs = repo.open_layout(RepoLayout::Refs).unwrap();
        let _reset = set_faults(|f| f.fail_after_mkdir = Some((FaultStep::Fchmod, Errno::IO)));
        let _record = record_syncs();

        let err = io_err(refs.ensure_dir("heads/x/y", true));
        assert_eq!(err.raw_os_error(), Some(Errno::IO.raw_os_error()));
        assert!(!heads.join("x").exists());
        assert!(take_synced().is_empty());
    }

    #[test]
    fn ensure_dir_reports_an_error_of_the_walk_at_the_component_that_failed() {
        // Each case plants an entry after the first open of the full path,
        // so the walk meets it. The path names the component that failed.
        type Plant = fn(&Path);
        let symlink_to_real: Plant = |at| symlink("real", at).unwrap();
        let dangling: Plant = |at| symlink("nowhere", at).unwrap();
        let file: Plant = |at| std::fs::write(at, b"x").unwrap();
        let cases: [(&str, Plant, Reason); 6] = [
            // A component before the last: the walk opens it first.
            ("a/b", symlink_to_real, Reason::Symlink),
            ("a/b", dangling, Reason::Symlink),
            ("a/b", file, Reason::NotDirectory),
            // The last component: `mkdirat` gives `EEXIST`, and the open
            // gives the error.
            ("a", symlink_to_real, Reason::Symlink),
            ("a", dangling, Reason::Symlink),
            ("a", file, Reason::NotDirectory),
        ];
        for (path, plant, reason) in cases {
            let dir = TestDir::new("ensure-walk");
            let objects_path = dir.path().join("objects");
            std::fs::create_dir_all(objects_path.join("real")).unwrap();
            let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
            let at = objects_path.join("a");
            let planted = at.clone();
            let _reset = set_hook(HookPoint::Walk, move |_| plant(&planted));
            let _record = record_syncs();
            let (err_path, got) = invalid(objects.ensure_dir(path, true));
            let case = format!("{path} {reason:?}");
            assert_eq!(err_path, "objects/a", "{case}");
            assert_eq!(got.to_string(), reason.to_string(), "{case}");
            assert!(take_synced().is_empty(), "{case}");
            assert!(!objects_path.join("nowhere").exists(), "{case}");
            assert!(!objects_path.join("real/b").exists(), "{case}");
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ensure_dir_on_refs_refuses_a_component_that_differs_in_letter_case_alone() {
        use super::super::{assert_case_insensitive, refs};

        let dir = TestDir::new("dir-ensure-case");
        assert_case_insensitive(&dir);
        let refs = refs(&dir);
        let heads = dir.path().join("refs/heads");
        std::fs::create_dir(heads.join("A")).unwrap();
        for path in ["heads/a", "heads/a/b", "heads/a/b/c", "Heads/A"] {
            let (want_path, want_existing) = match path {
                "Heads/A" => ("refs/Heads", "refs/heads"),
                _ => ("refs/heads/a", "refs/heads/A"),
            };
            match refs.ensure_dir(path, false) {
                Err(FsError::Collision { path: p, existing }) => {
                    assert_eq!((p.as_str(), existing.as_str()), (want_path, want_existing));
                }
                other => panic!("{path}: {other:?}"),
            }
        }
        assert!(std::fs::read_dir(heads.join("A")).unwrap().next().is_none());
        refs.ensure_dir("heads/A/b", false).unwrap();
        assert!(heads.join("A/b").is_dir());

        // The objects kind does not check the names.
        let objects = root(&dir)
            .ensure_layout(RepoLayout::Objects, false)
            .unwrap();
        std::fs::create_dir(dir.path().join("objects/AB")).unwrap();
        objects.ensure_dir("ab", false).unwrap();
        objects.ensure_dir("ab/cd", false).unwrap();
        assert!(dir.path().join("objects/AB/cd").is_dir());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn ensure_dir_on_refs_removes_a_new_directory_stored_in_another_form() {
        use super::super::{keeps_composed_names, refs};

        let dir = TestDir::new("dir-ensure-form");
        let refs = refs(&dir);
        let heads = dir.path().join("refs/heads");
        let composed = "\u{AC00}";
        let decomposed = "\u{1100}\u{1161}";
        // A decomposed name keeps its bytes on APFS and on HFS+.
        refs.ensure_dir(&format!("heads/{decomposed}/a"), true)
            .unwrap();
        assert_eq!(names_with(&heads, ""), [decomposed]);
        std::fs::remove_dir_all(heads.join(decomposed)).unwrap();

        let _record = record_syncs();
        let result = refs.ensure_dir(&format!("heads/{composed}/a"), true);
        if keeps_composed_names(&dir) {
            result.unwrap();
            assert_eq!(names_with(&heads, ""), [composed]);
            return;
        }
        match result {
            Err(FsError::OtherForm { path, stored }) => {
                assert_eq!(path, format!("refs/heads/{composed}"));
                assert_eq!(stored, format!("refs/heads/{decomposed}"));
            }
            other => panic!("{other:?}"),
        }
        assert!(names_with(&heads, "").is_empty());
        // The parent is synced after the make and after the removal.
        assert_eq!(take_synced().len(), 2);
    }

    #[test]
    fn ensure_layout_makes_the_kind_and_its_children() {
        for mode in [None, Some(RepoMode::BareUserShared)] {
            let dir = TestDir::new("ensure-layout");
            let mut repo = root(&dir);
            if let Some(mode) = mode {
                repo = repo.with_repo_mode(mode);
            }
            let _reset = record_syncs();
            let refs = repo.ensure_layout(RepoLayout::Refs, true).unwrap();
            assert_eq!(refs.kind(), RepoLayout::Refs);
            assert_eq!(refs.err_path(""), "refs");
            let path = dir.path().join("refs");
            assert_eq!(identity(refs.as_fd()).unwrap(), id_of(&path));
            let (kind_mode, child_mode) = match mode {
                Some(_) => (0o2770, 0o2770),
                None => (
                    reference_mode(dir.path(), 0o775),
                    reference_mode(&path, 0o775),
                ),
            };
            assert_eq!(mode_of(&path), kind_mode, "{mode:?}");
            for child in ["heads", "remotes", "mirrors"] {
                assert_eq!(mode_of(&path.join(child)), child_mode, "{child} {mode:?}");
            }
            assert_eq!(take_synced(), [id_of(dir.path()), id_of(&path)]);

            // A missing child is made also when the kind exists.
            std::fs::remove_dir(path.join("mirrors")).unwrap();
            repo.ensure_layout(RepoLayout::Refs, true).unwrap();
            assert_eq!(mode_of(&path.join("mirrors")), child_mode);
            assert_eq!(take_synced(), [id_of(&path)]);

            repo.ensure_layout(RepoLayout::Refs, true).unwrap();
            assert!(take_synced().is_empty());

            // With no `fsync`, a new child syncs nothing.
            std::fs::remove_dir(path.join("heads")).unwrap();
            repo.ensure_layout(RepoLayout::Refs, false).unwrap();
            assert!(path.join("heads").is_dir());
            assert!(take_synced().is_empty());
        }
    }

    #[test]
    fn ensure_layout_refuses_a_child_that_is_a_symlink_or_a_file() {
        let dir = TestDir::new("ensure-layout-child");
        let refs = dir.path().join("refs");
        std::fs::create_dir_all(refs.join("real")).unwrap();
        symlink("real", refs.join("heads")).unwrap();
        let repo = root(&dir);
        let (path, reason) = invalid(repo.ensure_layout(RepoLayout::Refs, true));
        assert_eq!(path, "refs/heads");
        assert!(matches!(reason, Reason::Symlink), "{reason:?}");
        assert!(is_symlink(&refs.join("heads")));

        std::fs::remove_file(refs.join("heads")).unwrap();
        std::fs::write(refs.join("remotes"), b"x").unwrap();
        let (path, reason) = invalid(repo.ensure_layout(RepoLayout::Refs, true));
        assert_eq!(path, "refs/remotes");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        assert!(refs.join("remotes").is_file());
    }

    #[test]
    fn ensure_layout_removes_a_new_directory_when_its_fchmod_fails() {
        let dir = TestDir::new("layout-fchmod");
        let repo = root(&dir).with_repo_mode(RepoMode::BareUserShared);
        let _reset = set_faults(|f| f.fail_after_mkdir = Some((FaultStep::Fchmod, Errno::IO)));
        let _record = record_syncs();

        // The directory of the kind.
        let err = io_err(repo.ensure_layout(RepoLayout::Refs, true));
        assert_eq!(err.raw_os_error(), Some(Errno::IO.raw_os_error()));
        assert!(!dir.path().join("refs").exists());

        // An initial child.
        std::fs::create_dir(dir.path().join("refs")).unwrap();
        let err = io_err(repo.ensure_layout(RepoLayout::Refs, true));
        assert_eq!(err.raw_os_error(), Some(Errno::IO.raw_os_error()));
        assert_eq!(
            names_with(&dir.path().join("refs"), ""),
            Vec::<String>::new()
        );
        assert!(take_synced().is_empty());
    }

    #[test]
    fn sync_dir_syncs_the_directory_at_the_path() {
        let dir = TestDir::new("sync-dir");
        let ab = dir.path().join("objects/ab");
        std::fs::create_dir_all(&ab).unwrap();
        let repo = root(&dir);
        let objects = repo.open_layout(RepoLayout::Objects).unwrap();
        let _reset = record_syncs();
        objects.sync_dir("ab").unwrap();
        repo.sync_dir("objects/ab").unwrap();
        repo.sync_dir("objects").unwrap();
        assert_eq!(
            take_synced(),
            [id_of(&ab), id_of(&ab), id_of(&dir.path().join("objects"))]
        );
        match objects.sync_dir("cd") {
            Err(FsError::Absent { path }) => assert_eq!(path, "objects/cd"),
            other => panic!("{other:?}"),
        }
        assert!(take_synced().is_empty());
    }

    #[test]
    fn sync_syncs_the_directory_of_the_handle() {
        let dir = TestDir::new("sync-self");
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        let repo = root(&dir);
        let objects = repo.open_layout(RepoLayout::Objects).unwrap();
        let _reset = record_syncs();
        repo.sync().unwrap();
        objects.sync().unwrap();
        assert_eq!(
            take_synced(),
            [id_of(dir.path()), id_of(&dir.path().join("objects"))]
        );
    }

    #[test]
    fn make_temp_dir_gives_a_staging_handle_with_a_unique_name() {
        for mode in [None, Some(RepoMode::BareUserShared)] {
            let dir = TestDir::new("temp-dir");
            let mut repo = root(&dir);
            if let Some(mode) = mode {
                repo = repo.with_repo_mode(mode);
            }
            let tmp = repo.tmp_dir(false).unwrap();
            let _reset = record_syncs();
            let (name, staging, ()) = tmp.make_temp_dir("staging-", |_| Some(())).unwrap();
            assert!(take_synced().is_empty());
            let suffix = name.strip_prefix("staging-").unwrap();
            assert_eq!(suffix.len(), SUFFIX_LEN, "{name}");
            assert!(
                suffix.bytes().all(|b| SUFFIX_ALPHABET.contains(&b)),
                "{name}"
            );
            assert_eq!(staging.kind(), RepoLayout::Staging);
            assert_eq!(staging.err_path(""), format!("tmp/{name}"));
            let tmp_path = dir.path().join("tmp");
            let path = tmp_path.join(&name);
            assert_eq!(identity(staging.as_fd()).unwrap(), id_of(&path));
            let expected = match mode {
                Some(_) => 0o2770,
                None => reference_mode(&tmp_path, 0o775),
            };
            assert_eq!(mode_of(&path), expected, "{mode:?}");
        }
    }

    #[test]
    fn make_temp_dir_removes_the_new_directory_when_a_later_step_fails() {
        let cases = [
            (None, FaultStep::Open),
            (Some(RepoMode::BareUserShared), FaultStep::Open),
            (Some(RepoMode::BareUserShared), FaultStep::Fchmod),
        ];
        for (mode, step) in cases {
            let dir = TestDir::new("temp-fault");
            let mut repo = root(&dir);
            if let Some(mode) = mode {
                repo = repo.with_repo_mode(mode);
            }
            let tmp = repo.tmp_dir(false).unwrap();
            let _reset = set_faults(|f| f.fail_after_mkdir = Some((step, Errno::IO)));
            let existed_at_drop = Rc::new(Cell::new(None));
            let tmp_path = dir.path().join("tmp");
            let result = tmp.make_temp_dir("pfx-", |name| {
                Some(Claim {
                    path: tmp_path.join(name),
                    existed_at_drop: Rc::clone(&existed_at_drop),
                })
            });
            let err = io_err(result);
            assert_eq!(
                err.raw_os_error(),
                Some(Errno::IO.raw_os_error()),
                "{step:?}"
            );
            assert_eq!(existed_at_drop.get(), Some(false), "{step:?}");
            assert!(names_with(&tmp_path, "pfx-").is_empty(), "{step:?}");
        }
    }

    #[test]
    fn make_temp_dir_gives_already_exists_after_128_names() {
        let dir = TestDir::new("temp-exhaust");
        let tmp = root(&dir).tmp_dir(false).unwrap();
        let _reset = set_faults(|f| f.force_eexist = true);
        let claims = Cell::new(0);
        let drops = Rc::new(Cell::new(None));
        let result = tmp.make_temp_dir("pfx-", |name| {
            claims.set(claims.get() + 1);
            Some(Claim {
                path: dir.path().join("tmp").join(name),
                existed_at_drop: Rc::clone(&drops),
            })
        });
        let err = io_err(result);
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            err.to_string(),
            "could not allocate a unique temp directory"
        );
        assert_eq!(claims.get(), TEMP_ATTEMPTS);
        assert_eq!(drops.get(), Some(false));
        assert!(names_with(&dir.path().join("tmp"), "pfx-").is_empty());
    }

    #[test]
    fn make_temp_dir_draws_a_new_name_when_the_claim_refuses() {
        let dir = TestDir::new("temp-claim");
        let tmp = root(&dir).tmp_dir(false).unwrap();
        let names = RefCell::new(Vec::new());
        let (name, _, guard) = tmp
            .make_temp_dir("pfx-", |name| {
                let mut names = names.borrow_mut();
                names.push(name.to_owned());
                (names.len() == 4).then_some(7u8)
            })
            .unwrap();
        let names = names.into_inner();
        assert_eq!(guard, 7);
        assert_eq!(names.len(), 4);
        assert_eq!(name, names[3]);
        let mut distinct = names.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), 4, "{names:?}");
        assert_eq!(names_with(&dir.path().join("tmp"), "pfx-"), [name]);
    }

    /// Makes one entry of each type, and an entry named `RAW_NAME`.
    fn make_entries(dir: &TestDir) -> Vec<(Vec<u8>, FileType)> {
        std::fs::write(dir.path().join("file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("dir")).unwrap();
        symlink("dir", dir.path().join("link")).unwrap();
        mkfifo(&dir.path().join("fifo"));
        // The socket file stays after the listener closes.
        drop(UnixListener::bind(dir.path().join("sock")).unwrap());
        let raw = OsStr::from_bytes(RAW_NAME);
        std::fs::write(dir.path().join(raw), b"y").unwrap();
        let mut expected = vec![
            (b"file".to_vec(), FileType::RegularFile),
            (b"dir".to_vec(), FileType::Directory),
            (b"link".to_vec(), FileType::Symlink),
            (b"fifo".to_vec(), FileType::Fifo),
            (b"sock".to_vec(), FileType::Socket),
            (RAW_NAME.to_vec(), FileType::RegularFile),
        ];
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        expected
    }

    fn sorted(entries: Vec<Entry>) -> Vec<(Vec<u8>, FileType)> {
        let mut entries: Vec<_> = entries.into_iter().map(|e| (e.name, e.file_type)).collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    #[test]
    fn list_skips_dot_entries_keeps_raw_names_and_types_each_entry() {
        let dir = TestDir::new("list");
        let expected = make_entries(&dir);
        let repo = root(&dir);
        assert_eq!(sorted(repo.list().unwrap()), expected);
        assert_eq!(sorted(repo.list().unwrap()), expected);
        let clone = repo.clone();
        assert_eq!(sorted(clone.list().unwrap()), expected);
        assert_eq!(sorted(repo.list().unwrap()), expected);
        assert_eq!(sorted(list_fd(dir.fd()).unwrap()), expected);
        assert_eq!(sorted(list_fd(dir.fd()).unwrap()), expected);
    }

    #[test]
    fn list_reads_a_directory_larger_than_one_buffer() {
        let dir = TestDir::new("list-large");
        let mut expected = Vec::new();
        for n in 0..1000 {
            let name = format!("{n:04}-{}", "x".repeat(100));
            std::fs::write(dir.path().join(&name), b"").unwrap();
            expected.push((name.into_bytes(), FileType::RegularFile));
        }
        expected.sort_by(|a, b| a.0.cmp(&b.0));
        assert_eq!(sorted(root(&dir).list().unwrap()), expected);
    }

    #[test]
    fn list_types_unknown_entries_and_leaves_out_an_entry_gone_at_its_statx() {
        let dir = TestDir::new("list-unknown");
        let expected = make_entries(&dir);
        let gone = dir.path().join("gone");
        std::fs::write(&gone, b"x").unwrap();
        let _reset = set_faults(|f| f.unknown_type = true);
        // `getdents` reads each entry of the small directory with its first
        // call, so the entry is in the buffer when the hook removes it.
        let _hook = set_hook(HookPoint::Entry, move |_| {
            let _ = std::fs::remove_file(&gone);
        });
        assert_eq!(sorted(root(&dir).list().unwrap()), expected);
        std::fs::write(dir.path().join("gone"), b"x").unwrap();
        assert_eq!(sorted(list_fd(dir.fd()).unwrap()), expected);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn getdents_of_a_directory_removed_after_its_open_gives_enoent() {
        let dir = TestDir::new("getdents-removed");
        let ab = dir.path().join("objects/ab");
        std::fs::create_dir_all(&ab).unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
        let handle = objects.open_dir("ab").unwrap();
        let mut buf: Box<[std::mem::MaybeUninit<u8>]> = Box::new_uninit_slice(os::LIST_BUF_LEN);
        std::fs::remove_dir(&ab).unwrap();
        let mut raw = rustix::fs::RawDir::new(handle.as_fd(), &mut buf);
        assert!(matches!(raw.next(), Some(Err(Errno::NOENT))));
    }

    #[test]
    fn list_of_a_directory_removed_after_its_open_is_empty() {
        let dir = TestDir::new("list-removed");
        let ab = dir.path().join("objects/ab");
        std::fs::create_dir_all(&ab).unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();

        let removed = ab.clone();
        let _reset = set_hook(HookPoint::Getdents, move |_| {
            let _ = std::fs::remove_dir(&removed);
        });
        let handle = objects.open_dir("ab").unwrap();
        assert!(handle.list().unwrap().is_empty());
        assert!(!ab.exists());
        std::fs::create_dir(&ab).unwrap();
        let fd = rustix::fs::open(&ab, DIR_OPEN, Mode::empty()).unwrap();
        assert!(list_fd(fd.as_fd()).unwrap().is_empty());
        assert!(!ab.exists());
    }

    #[test]
    fn for_each_entry_stops_when_the_visitor_breaks() {
        let dir = TestDir::new("visit-stop");
        for n in 0..5 {
            std::fs::write(dir.path().join(format!("f{n}")), b"").unwrap();
        }
        let repo = root(&dir);
        let mut seen = Vec::new();
        repo.for_each_entry(|name, file_type| {
            assert_eq!(file_type, FileType::RegularFile);
            seen.push(name.to_bytes().to_vec());
            if seen.len() == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        })
        .unwrap();
        assert_eq!(seen.len(), 2);

        let mut count = 0;
        for_each_entry_fd(dir.fd(), |_, _| {
            count += 1;
            ControlFlow::Break(())
        })
        .unwrap();
        assert_eq!(count, 1);

        let mut count = 0;
        repo.for_each_entry(|_, _| {
            count += 1;
            ControlFlow::Continue(())
        })
        .unwrap();
        assert_eq!(count, 5);
    }

    #[test]
    fn entry_type_types_an_unknown_entry_with_statx() {
        let dir = TestDir::new("entry-type");
        make_entries(&dir);
        let cases = [
            (c"file", FileType::RegularFile),
            (c"dir", FileType::Directory),
            (c"link", FileType::Symlink),
            (c"fifo", FileType::Fifo),
            (c"sock", FileType::Socket),
        ];
        for (name, file_type) in cases {
            assert_eq!(
                entry_type(dir.fd(), name, FileType::Unknown).unwrap(),
                Some(file_type),
                "{name:?}"
            );
        }
        assert_eq!(
            entry_type(dir.fd(), c"gone", FileType::Unknown).unwrap(),
            None
        );
        // A known type costs no syscall, so a gone entry keeps it.
        assert_eq!(
            entry_type(dir.fd(), c"gone", FileType::RegularFile).unwrap(),
            Some(FileType::RegularFile)
        );
    }

    #[test]
    fn remove_tree_unlinks_symlinks_and_keeps_their_targets() {
        for unknown_type in [false, true] {
            let dir = TestDir::new("remove-tree");
            let victim = dir.path().join("victim");
            std::fs::create_dir_all(victim.join("a/b/c")).unwrap();
            std::fs::create_dir(victim.join("empty")).unwrap();
            std::fs::write(victim.join("a/b/file"), b"x").unwrap();
            std::fs::write(victim.join("a/b/c/file"), b"x").unwrap();
            #[cfg(target_os = "linux")]
            let raw = b"\xff";
            #[cfg(target_os = "macos")]
            let raw = RAW_NAME;
            std::fs::write(victim.join("a").join(OsStr::from_bytes(raw)), b"x").unwrap();
            let outside = dir.path().join("outside");
            std::fs::create_dir(&outside).unwrap();
            std::fs::write(outside.join("kept"), b"x").unwrap();
            symlink(&outside, victim.join("link")).unwrap();
            symlink(&outside, victim.join("a/b/c/dlink")).unwrap();
            symlink(outside.join("kept"), victim.join("a/flink")).unwrap();
            // A directory with no search permission and no entries goes too.
            std::fs::create_dir(victim.join("a/closed")).unwrap();
            set_mode(&victim.join("a/closed"), 0o400);

            let _reset = set_faults(|f| f.unknown_type = unknown_type);
            let _record = record_syncs();
            let repo = root(&dir);
            assert!(repo.remove_tree(OsStr::new("victim"), true).unwrap());
            assert!(!victim.exists(), "{unknown_type}");
            assert!(outside.join("kept").is_file(), "{unknown_type}");
            assert_eq!(take_synced(), [id_of(dir.path())], "{unknown_type}");
        }
    }

    #[test]
    fn remove_tree_with_no_fsync_syncs_nothing() {
        let dir = TestDir::new("remove-no-sync");
        std::fs::create_dir_all(dir.path().join("victim/a")).unwrap();
        let _record = record_syncs();
        assert!(root(&dir).remove_tree(OsStr::new("victim"), false).unwrap());
        assert!(!dir.path().join("victim").exists());
        assert!(take_synced().is_empty());
    }

    #[test]
    fn remove_tree_of_an_absent_name_gives_false() {
        let dir = TestDir::new("remove-absent");
        let _record = record_syncs();
        assert!(!root(&dir).remove_tree(OsStr::new("gone"), true).unwrap());
        assert!(take_synced().is_empty());
    }

    #[test]
    fn remove_tree_refuses_a_file_a_symlink_and_a_bad_name() {
        let dir = TestDir::new("remove-refuse");
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        std::fs::write(dir.path().join("objects/file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("objects/target")).unwrap();
        symlink("target", dir.path().join("objects/link")).unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
        let _record = record_syncs();

        let (path, reason) = invalid(objects.remove_tree(OsStr::new("file"), true));
        assert_eq!(path, "objects/file");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
        let (path, reason) = invalid(objects.remove_tree(OsStr::new("link"), true));
        assert_eq!(path, "objects/link");
        assert!(matches!(reason, Reason::Symlink), "{reason:?}");
        for name in ["", ".", "..", "target/x", "/target"] {
            let (_, reason) = invalid(objects.remove_tree(OsStr::new(name), true));
            assert!(matches!(reason, Reason::Escape), "{name}: {reason:?}");
        }
        assert!(take_synced().is_empty());
        assert!(dir.path().join("objects/file").is_file());
        assert!(is_symlink(&dir.path().join("objects/link")));
        assert!(dir.path().join("objects/target").is_dir());
    }

    #[test]
    fn remove_tree_stops_when_a_directory_moves() {
        let dir = TestDir::new("remove-moved");
        let victim = dir.path().join("victim");
        std::fs::create_dir_all(victim.join("a/b")).unwrap();
        std::fs::write(victim.join("a/b/file"), b"x").unwrap();
        let elsewhere = dir.path().join("elsewhere");
        let (from, to) = (victim.join("a"), elsewhere.clone());
        let _reset = set_hook(HookPoint::Descend, move |name| {
            if name == b"a" {
                std::fs::rename(&from, &to).unwrap();
                std::fs::write(to.join("planted"), b"p").unwrap();
            }
        });
        let _record = record_syncs();

        let err = io_err(root(&dir).remove_tree(OsStr::new("victim"), true));
        assert_eq!(err.to_string(), "a directory moved during the removal");
        assert!(take_synced().is_empty());
        assert!(victim.is_dir());
        assert!(elsewhere.is_dir());
        assert_eq!(std::fs::read(elsewhere.join("planted")).unwrap(), b"p");
    }

    /// The variable that holds the base directory of
    /// `remove_tree_stops_at_a_mount_point_and_keeps_it` in its child
    /// process.
    #[cfg(target_os = "linux")]
    const MOUNT_BASE_VAR: &str = "OSTRYA_TEST_REMOVE_TREE_MOUNT_BASE";

    /// Mounts a tmpfs at `below/mnt` and at `top` of a base directory, and
    /// runs the removal in a child process in a new user and mount
    /// namespace. The test skips when the child cannot make the namespace or
    /// the mounts.
    #[cfg(target_os = "linux")]
    #[test]
    fn remove_tree_stops_at_a_mount_point_and_keeps_it() {
        if let Some(base) = std::env::var_os(MOUNT_BASE_VAR) {
            let base = PathBuf::from(base);
            std::fs::write(base.join("below/mnt/inside"), b"x").unwrap();
            std::fs::write(base.join("top/inside"), b"x").unwrap();
            let repo = RepoDir::open_root(rustix::fs::CWD, &base).unwrap();

            let (path, reason) = invalid(repo.remove_tree(OsStr::new("below"), false));
            assert_eq!(path, "below/mnt");
            assert!(matches!(reason, Reason::Escape), "{reason:?}");
            assert!(base.join("below/mnt/inside").is_file());
            assert!(!base.join("below/file").exists());

            let (path, reason) = invalid(repo.remove_tree(OsStr::new("top"), false));
            assert_eq!(path, "top");
            assert!(matches!(reason, Reason::Escape), "{reason:?}");
            assert!(base.join("top/inside").is_file());
            std::fs::write(base.join("ran"), b"").unwrap();
            return;
        }

        let dir = TestDir::new("remove-mount");
        std::fs::create_dir_all(dir.path().join("below/mnt")).unwrap();
        std::fs::write(dir.path().join("below/file"), b"x").unwrap();
        std::fs::create_dir(dir.path().join("top")).unwrap();
        let module = module_path!().split_once("::").unwrap().1;
        let name = format!("{module}::remove_tree_stops_at_a_mount_point_and_keeps_it");
        let script = "mount -t tmpfs tmpfs \"$1/below/mnt\" && \
                      mount -t tmpfs tmpfs \"$1/top\" || exit 77; \
                      exec \"$2\" --exact \"$3\" --test-threads=1";
        let output = std::process::Command::new("unshare")
            .args(["--user", "--map-root-user", "--mount", "--", "sh", "-c"])
            .arg(script)
            .arg("sh")
            .arg(dir.path())
            .arg(std::env::current_exe().unwrap())
            .arg(&name)
            .env(MOUNT_BASE_VAR, dir.path())
            .output();
        let output = match output {
            Ok(output) => output,
            Err(e) => {
                eprintln!("skipped: unshare does not run: {e}");
                return;
            }
        };
        let log = || {
            format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
        };
        match output.status.code() {
            Some(0) => {}
            // libtest exits with 101 when a test fails.
            Some(101) | None => panic!("the child test failed: {}\n{}", output.status, log()),
            Some(_) => {
                eprintln!(
                    "skipped: no user and mount namespace with a tmpfs:\n{}",
                    log()
                );
                return;
            }
        }
        assert!(dir.path().join("ran").is_file(), "the child ran no test");
        assert!(dir.path().join("below/mnt").is_dir());
        assert!(dir.path().join("top").is_dir());
    }

    /// A disk image that `hdiutil` attaches at a mount point. The drop
    /// detaches it.
    #[cfg(target_os = "macos")]
    struct Attached {
        /// The mount point.
        point: PathBuf,
    }

    #[cfg(target_os = "macos")]
    impl Attached {
        /// Makes a disk image of 2 MiB at `image`, and attaches it at the
        /// existing directory `point`. It gives `None` with a note if
        /// `hdiutil` fails.
        fn new(image: &Path, point: &Path) -> Option<Attached> {
            let run = |args: &[&std::ffi::OsStr]| {
                std::process::Command::new("hdiutil")
                    .args(args)
                    .output()
                    .map_err(|e| e.to_string())
                    .and_then(|output| {
                        if output.status.success() {
                            Ok(())
                        } else {
                            Err(String::from_utf8_lossy(&output.stderr).into_owned())
                        }
                    })
            };
            let os = |s: &'static str| OsStr::new(s);
            let created = run(&[
                os("create"),
                os("-quiet"),
                os("-size"),
                os("2m"),
                os("-fs"),
                os("HFS+"),
                os("-volname"),
                os("ostrya-test"),
                image.as_os_str(),
            ]);
            let attached = created.and_then(|()| {
                run(&[
                    os("attach"),
                    os("-quiet"),
                    os("-nobrowse"),
                    os("-mountpoint"),
                    point.as_os_str(),
                    image.as_os_str(),
                ])
            });
            match attached {
                Ok(()) => Some(Attached {
                    point: point.to_owned(),
                }),
                Err(e) => {
                    eprintln!("skipped: hdiutil does not attach a disk image: {e}");
                    None
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    impl Drop for Attached {
        fn drop(&mut self) {
            let _ = std::process::Command::new("hdiutil")
                .args([
                    OsStr::new("detach"),
                    OsStr::new("-quiet"),
                    OsStr::new("-force"),
                ])
                .arg(&self.point)
                .output();
        }
    }

    /// Attaches a disk image at `below/mnt` and at `top`, and runs the
    /// removal. The test skips when `hdiutil` cannot attach the images.
    #[cfg(target_os = "macos")]
    #[test]
    fn remove_tree_stops_at_a_disk_image_mount_point_and_keeps_it() {
        let dir = TestDir::new("remove-image");
        let images = TestDir::new("remove-image-files");
        let base = dir.path();
        std::fs::create_dir_all(base.join("below/mnt")).unwrap();
        std::fs::write(base.join("below/file"), b"x").unwrap();
        std::fs::create_dir(base.join("top")).unwrap();
        let Some(_below) = Attached::new(&images.path().join("below.dmg"), &base.join("below/mnt"))
        else {
            return;
        };
        let Some(_top) = Attached::new(&images.path().join("top.dmg"), &base.join("top")) else {
            return;
        };
        std::fs::write(base.join("below/mnt/inside"), b"x").unwrap();
        std::fs::write(base.join("top/inside"), b"x").unwrap();
        let repo = root(&dir);

        let (path, reason) = invalid(repo.remove_tree(OsStr::new("below"), false));
        assert_eq!(path, "below/mnt");
        assert!(matches!(reason, Reason::Escape), "{reason:?}");
        assert!(base.join("below/mnt/inside").is_file());
        assert!(!base.join("below/file").exists());

        let (path, reason) = invalid(repo.remove_tree(OsStr::new("top"), false));
        assert_eq!(path, "top");
        assert!(matches!(reason, Reason::Escape), "{reason:?}");
        assert!(base.join("top/inside").is_file());
    }

    #[test]
    fn open_root_follows_a_symlink_and_maps_its_errors() {
        let dir = TestDir::new("open-root");
        std::fs::create_dir(dir.path().join("repo")).unwrap();
        symlink("repo", dir.path().join("link")).unwrap();
        std::fs::write(dir.path().join("file"), b"x").unwrap();

        let repo = RepoDir::open_root(dir.fd(), Path::new("link")).unwrap();
        assert_eq!(repo.kind(), RepoLayout::Root);
        assert_eq!(repo.repo_mode(), None);
        assert_eq!(
            identity(repo.as_fd()).unwrap(),
            id_of(&dir.path().join("repo"))
        );
        let repo = RepoDir::open_root(dir.fd(), &dir.path().join("repo")).unwrap();
        assert_eq!(
            identity(repo.as_fd()).unwrap(),
            id_of(&dir.path().join("repo"))
        );

        match RepoDir::open_root(dir.fd(), Path::new("missing/repo")) {
            Err(FsError::Absent { path }) => assert_eq!(path, "missing/repo"),
            other => panic!("{other:?}"),
        }
        let (path, reason) = invalid(RepoDir::open_root(dir.fd(), Path::new("file")));
        assert_eq!(path, "file");
        assert!(matches!(reason, Reason::NotDirectory), "{reason:?}");
    }

    #[test]
    fn create_root_makes_the_root_with_its_mode() {
        let dir = TestDir::new("create-root");
        let repo =
            RepoDir::create_root(dir.fd(), Path::new("plain"), RepoMode::BareUser, false).unwrap();
        assert_eq!(repo.kind(), RepoLayout::Root);
        assert_eq!(repo.repo_mode(), Some(RepoMode::BareUser));
        assert_eq!(
            mode_of(&dir.path().join("plain")),
            reference_mode(dir.path(), 0o775)
        );

        let repo = RepoDir::create_root(
            dir.fd(),
            Path::new("shared"),
            RepoMode::BareUserShared,
            true,
        )
        .unwrap();
        assert_eq!(repo.repo_mode(), Some(RepoMode::BareUserShared));
        assert_eq!(mode_of(&dir.path().join("shared")), 0o2770);

        // An existing root keeps its mode.
        std::fs::create_dir(dir.path().join("old")).unwrap();
        set_mode(&dir.path().join("old"), 0o700);
        let repo = RepoDir::create_root(dir.fd(), Path::new("old"), RepoMode::BareUserShared, true)
            .unwrap();
        assert_eq!(
            identity(repo.as_fd()).unwrap(),
            id_of(&dir.path().join("old"))
        );
        assert_eq!(mode_of(&dir.path().join("old")), 0o700);

        match RepoDir::create_root(dir.fd(), Path::new("missing/repo"), RepoMode::Archive, true) {
            Err(FsError::Absent { path }) => assert_eq!(path, "missing/repo"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn create_root_removes_the_new_root_when_its_fchmod_fails() {
        let dir = TestDir::new("create-root-fchmod");
        let _reset = set_faults(|f| f.fail_after_mkdir = Some((FaultStep::Fchmod, Errno::IO)));
        let err = io_err(RepoDir::create_root(
            dir.fd(),
            Path::new("shared"),
            RepoMode::BareUserShared,
            true,
        ));
        assert_eq!(err.raw_os_error(), Some(Errno::IO.raw_os_error()));
        assert!(!dir.path().join("shared").exists());
    }

    #[test]
    fn create_root_with_fsync_syncs_the_parent_of_a_new_root_alone() {
        let dir = TestDir::new("create-root-sync");
        std::fs::create_dir(dir.path().join("real")).unwrap();
        symlink("real", dir.path().join("link")).unwrap();
        let _reset = record_syncs();

        RepoDir::create_root(dir.fd(), Path::new("plain"), RepoMode::BareUser, true).unwrap();
        assert_eq!(take_synced(), [id_of(dir.path())]);
        RepoDir::create_root(dir.fd(), Path::new("link/repo"), RepoMode::Archive, true).unwrap();
        assert_eq!(take_synced(), [id_of(&dir.path().join("real"))]);

        // An existing root syncs nothing, and no fsync syncs nothing.
        RepoDir::create_root(dir.fd(), Path::new("plain"), RepoMode::BareUser, true).unwrap();
        RepoDir::create_root(dir.fd(), Path::new("quiet"), RepoMode::BareUser, false).unwrap();
        assert!(take_synced().is_empty());
        assert!(dir.path().join("quiet").is_dir());
    }

    #[test]
    fn a_nested_handle_keeps_its_kind_and_gives_the_full_path_in_an_error() {
        let dir = TestDir::new("nested");
        std::fs::create_dir_all(dir.path().join("objects/ab")).unwrap();
        let repo = root(&dir);
        assert_eq!(repo.err_path(""), ".");
        let objects = repo.open_layout(RepoLayout::Objects).unwrap();
        assert_eq!(objects.err_path(""), "objects");
        let ab = objects.open_dir("ab").unwrap();
        assert_eq!(ab.kind(), RepoLayout::Objects);
        assert_eq!(ab.err_path(""), "objects/ab");
        match ab.open_dir("cd") {
            Err(FsError::Absent { path }) => assert_eq!(path, "objects/ab/cd"),
            other => panic!("{other:?}"),
        }
        let _record = record_syncs();
        let ef = ab.ensure_dir("cd/ef", true).unwrap();
        assert_eq!(ef.kind(), RepoLayout::Objects);
        assert_eq!(ef.err_path(""), "objects/ab/cd/ef");
        assert_eq!(ef.err_path("gh"), "objects/ab/cd/ef/gh");
        assert_eq!(
            take_synced(),
            [
                id_of(&dir.path().join("objects/ab")),
                id_of(&dir.path().join("objects/ab/cd"))
            ]
        );
        assert_eq!(
            identity(ef.as_fd()).unwrap(),
            id_of(&dir.path().join("objects/ab/cd/ef"))
        );
    }

    #[test]
    fn a_nested_handle_keeps_a_long_path() {
        let dir = TestDir::new("nested-long");
        let names = ["a".repeat(250), "b".repeat(250), "c".repeat(250)];
        let mut path = dir.path().join("objects");
        for name in &names {
            path.push(name);
        }
        std::fs::create_dir_all(&path).unwrap();
        let objects = root(&dir).open_layout(RepoLayout::Objects).unwrap();
        let a = objects.open_dir(&names[0]).unwrap();
        let ab = a.open_dir(&names[1]).unwrap();
        let abc = ab.open_dir(&names[2]).unwrap();
        assert_eq!(
            ab.err_path(""),
            format!("objects/{}/{}", names[0], names[1])
        );
        assert_eq!(
            abc.err_path("d"),
            format!("objects/{}/{}/{}/d", names[0], names[1], names[2])
        );
        assert_eq!(identity(abc.as_fd()).unwrap(), id_of(&path));
        assert_eq!(&*join_arc("x", "y"), "x/y");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn syncfs_syncs_the_file_system_of_a_handle() {
        let dir = TestDir::new("syncfs");
        root(&dir).syncfs().unwrap();
    }

    #[test]
    fn flush_drive_flushes_the_drive_of_a_handle() {
        let dir = TestDir::new("flush-drive");
        root(&dir).flush_drive().unwrap();
    }

    #[test]
    fn tmp_dir_makes_tmp_once_for_each_context() {
        let dir = TestDir::new("tmp-once");
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        let repo = root(&dir);
        let _record = record_syncs();
        let tmp = repo.tmp_dir(true).unwrap();
        assert_eq!(tmp.kind(), RepoLayout::Tmp);
        assert_eq!(tmp.err_path(""), "tmp");
        assert!(dir.path().join("tmp/cache").is_dir());
        assert_eq!(
            take_synced(),
            [id_of(dir.path()), id_of(&dir.path().join("tmp"))]
        );

        let again = repo.tmp_dir(true).unwrap();
        assert!(Arc::ptr_eq(&tmp.fd, &again.fd));
        let objects = repo.open_layout(RepoLayout::Objects).unwrap();
        let from_objects = objects.tmp_dir(true).unwrap();
        assert!(Arc::ptr_eq(&tmp.fd, &from_objects.fd));
        assert!(take_synced().is_empty());
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "open_dir needs a handle other than the root")]
    fn open_dir_on_the_root_fails_a_debug_assertion() {
        let dir = TestDir::new("misuse-open-dir");
        std::fs::create_dir(dir.path().join("objects")).unwrap();
        let _ = root(&dir).open_dir("objects");
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "a layout kind opens on the root handle and has a fixed path")]
    fn open_layout_of_staging_fails_a_debug_assertion() {
        let dir = TestDir::new("misuse-layout");
        let _ = root(&dir).open_layout(RepoLayout::Staging);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "ensure_dir needs a kind with a mode below it")]
    fn ensure_dir_on_a_kind_with_no_mode_below_fails_a_debug_assertion() {
        let dir = TestDir::new("misuse-ensure");
        std::fs::create_dir(dir.path().join("state")).unwrap();
        let state = root(&dir).open_layout(RepoLayout::State).unwrap();
        let _ = state.ensure_dir("x", false);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "make_temp_dir needs the tmp/ handle")]
    fn make_temp_dir_on_another_handle_fails_a_debug_assertion() {
        let dir = TestDir::new("misuse-temp");
        let _ = root(&dir).make_temp_dir("pfx-", |_| Some(()));
    }
}
