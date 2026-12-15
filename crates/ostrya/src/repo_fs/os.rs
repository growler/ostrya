//! The platform layer: each call of the module that is different on Linux and
//! on macOS.
//!
//! Each function has one Linux body and one macOS body with the same
//! contract. A call that Linux alone has, such as `syncfs`, has a Linux body
//! alone. The other files of the module call these functions, and have no
//! platform code of their own.
//!
//! The open below a handle refuses a symlink at each component with `ELOOP`,
//! and refuses a path that leaves the handle:
//!
//! - On Linux it is one `openat2` with `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`.
//!   A path that leaves the handle gives `EXDEV`.
//! - On macOS it is one `openat` with `O_NOFOLLOW_ANY|O_RESOLVE_BENEATH`, and
//!   with no `O_NOFOLLOW`, because the kernel refuses `O_NOFOLLOW` together
//!   with `O_NOFOLLOW_ANY` with `EINVAL`. The kernel refuses a path that
//!   leaves the handle with `EACCES` on macOS 15.4 to 15.6, and with
//!   `ENOTCAPABLE` from macOS 26.0. The open gives `ENOTCAPABLE` as `EXDEV`,
//!   as on Linux. `EACCES` stays as it is, because a permission denial also
//!   gives it.
//!
//! The callers refuse a `..`, `.`, or empty component and an absolute path
//! before the open, so the refusal of the kernel is a second guard.

use std::ffi::CStr;
use std::marker::PhantomData;
use std::ops::ControlFlow;
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;

use rustix::fs::{FileType, Mode, OFlags};
use rustix::io::Errno;

use super::Stat;

/// The flags of the open of a directory in a walk. On Linux the open has
/// `O_PATH|O_DIRECTORY`, and needs no permission on the directory itself. A
/// lookup through the descriptor needs search permission on the directory,
/// as `mkdir -p` does.
#[cfg(target_os = "linux")]
pub(super) const WALK_OPEN: OFlags = OFlags::PATH.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// The flags of the open of a directory in a walk. On macOS the open has
/// `O_SEARCH`, which is `O_EXEC|O_DIRECTORY`. It needs search permission on
/// the directory itself, and no read permission, as `mkdir -p` does.
#[cfg(target_os = "macos")]
pub(super) const WALK_OPEN: OFlags = O_EXEC.union(OFlags::DIRECTORY).union(OFlags::CLOEXEC);

/// `true` where a directory read can skip an entry while the reader unlinks
/// entries of the same directory. A tree removal then reads each directory
/// again until a read removes no entry.
#[cfg(target_os = "linux")]
pub(super) const REREAD_AFTER_UNLINK: bool = false;

/// `true` where a directory read can skip an entry while the reader unlinks
/// entries of the same directory. A tree removal then reads each directory
/// again until a read removes no entry. `readdir` on macOS can skip an entry
/// while entries are unlinked.
#[cfg(target_os = "macos")]
pub(super) const REREAD_AFTER_UNLINK: bool = true;

/// The size of the `getdents` buffer of a directory read.
#[cfg(target_os = "linux")]
pub(super) const LIST_BUF_LEN: usize = 32 * 1024;

/// The resolve flags of each open below a handle.
#[cfg(target_os = "linux")]
const BENEATH: rustix::fs::ResolveFlags =
    rustix::fs::ResolveFlags::BENEATH.union(rustix::fs::ResolveFlags::NO_SYMLINKS);

/// The flags of the open of an entry itself. With `O_PATH|O_NOFOLLOW`, a
/// symlink at the leaf opens as the symlink, also with
/// `RESOLVE_NO_SYMLINKS`.
#[cfg(target_os = "linux")]
const LINK_OPEN: OFlags = OFlags::PATH.union(OFlags::NOFOLLOW).union(OFlags::CLOEXEC);

/// The flags of the open of an anonymous temp file.
#[cfg(target_os = "linux")]
const TMPFILE_OPEN: OFlags = OFlags::RDWR.union(OFlags::TMPFILE).union(OFlags::CLOEXEC);

/// The flags of the open of an entry for its extended attributes.
/// `O_SYMLINK` opens a symlink at the leaf as the symlink itself, and each
/// other entry as the entry. `O_NONBLOCK` keeps the open of a FIFO from
/// waiting for a writer, and `O_NOCTTY` keeps a terminal from becoming the
/// controlling terminal. An open of a symlink with `O_SYMLINK|O_NOFOLLOW`
/// gives `ELOOP`, so the flags have no `O_NOFOLLOW`.
#[cfg(target_os = "macos")]
const LINK_XATTR_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::SYMLINK)
    .union(OFlags::NONBLOCK)
    .union(OFlags::NOCTTY)
    .union(OFlags::CLOEXEC);

/// The flags of the open of a directory for a read of its entries in
/// [`other_name`].
#[cfg(target_os = "macos")]
const LIST_OPEN: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::CLOEXEC);

/// The message of an `ENOENT` from the set of an extended attribute of a temp
/// symlink with [`LinkEntry::set`].
#[cfg(target_os = "linux")]
pub(super) const LINK_XATTR_ENOENT: &str = "an lsetxattr through /proc/self/fd gives ENOENT: the \
     temp symlink or its directory is gone, or /proc/self/fd is not available";

/// The message of an `ENOENT` from the set of an extended attribute of a temp
/// symlink with [`link_entry`] and [`LinkEntry::set`].
#[cfg(target_os = "macos")]
pub(super) const LINK_XATTR_ENOENT: &str = "the open of the temp symlink for an fsetxattr gives \
     ENOENT: the temp symlink or its directory is gone";

/// The end of the message of an xattr read of an entry that gives `ENOENT`,
/// while a stat of the entry finds it. The message starts with the path of
/// the entry.
#[cfg(target_os = "linux")]
pub(super) const LINK_XATTR_HIDDEN: &str = "through /proc/self/fd gives ENOENT, but the entry \
     exists: /proc is not mounted or is of another PID namespace";

/// The end of the message of an xattr read of an entry that gives `ENOENT`,
/// while a stat of the entry finds it. The message starts with the path of
/// the entry.
#[cfg(target_os = "macos")]
pub(super) const LINK_XATTR_HIDDEN: &str = "gives ENOENT, but the entry exists: an entry was \
     made at the name during the read";

/// The `statx` fields that [`stat_fd`], [`stat_entry`], and [`stat_at`]
/// read.
#[cfg(target_os = "linux")]
const STAT_FIELDS: rustix::fs::StatxFlags = rustix::fs::StatxFlags::TYPE
    .union(rustix::fs::StatxFlags::MODE)
    .union(rustix::fs::StatxFlags::UID)
    .union(rustix::fs::StatxFlags::GID)
    .union(rustix::fs::StatxFlags::SIZE)
    .union(rustix::fs::StatxFlags::INO)
    .union(rustix::fs::StatxFlags::MTIME)
    .union(rustix::fs::StatxFlags::CTIME);

/// `O_RESOLVE_BENEATH`, the value in `sys/fcntl.h` on macOS. `rustix` does
/// not name the flag on Apple targets.
#[cfg(target_os = "macos")]
const O_RESOLVE_BENEATH: OFlags = OFlags::from_bits_retain(0x0000_1000);

/// `O_EXEC`, the value in `sys/fcntl.h` on macOS. `O_SEARCH` is
/// `O_EXEC|O_DIRECTORY`. `rustix` names neither flag on Apple targets.
#[cfg(target_os = "macos")]
const O_EXEC: OFlags = OFlags::from_bits_retain(0x4000_0000);

/// `ENOTCAPABLE`, the value in `sys/errno.h` on macOS. `rustix` does not name
/// the errno on Apple targets.
#[cfg(target_os = "macos")]
const NOT_CAPABLE: Errno = Errno::from_raw_os_error(107);

/// The errno of the read of an extended attribute that the file does not
/// have. On Linux it is `ENODATA`.
#[cfg(target_os = "linux")]
pub(super) const NO_ATTR: Errno = Errno::NODATA;

/// The errno of the read of an extended attribute that the file does not
/// have. On macOS it is `ENOATTR`. `ENODATA` is a STREAMS errno on macOS.
#[cfg(target_os = "macos")]
pub(super) const NO_ATTR: Errno = Errno::NOATTR;

/// The name of the extended attribute that the kernel adds to each file, or
/// `None`. Each xattr list read of the module leaves out this name.
///
/// On Linux there is no such name, and each list read gives each name.
#[cfg(target_os = "linux")]
pub(crate) const KERNEL_XATTR: Option<&CStr> = None;

/// The name of the extended attribute that the kernel adds to each file, or
/// `None`. Each xattr list read of the module leaves out this name.
///
/// On macOS the name is `com.apple.provenance`. The kernel adds it to each
/// new file, directory, and symlink of a process, for a root process and a
/// non-root process, and for a process that a `launchd` job starts. The name
/// is on the file directly after an `openat` with `O_CREAT`, before a write.
/// An `fsetxattr` of the name with another value gives success, and the
/// kernel value stays. An `fremovexattr` of the name gives success, and the
/// name stays. An `fsetxattr` with `XATTR_CREATE` gives `EEXIST`. Thus each
/// object that a store writes has the name, whatever xattrs its header
/// records. These results come from macOS 27.0.1, xnu-13432.1.9, on an APFS
/// volume. Each other `com.apple.*` name is a normal xattr, and the list
/// reads give it.
#[cfg(target_os = "macos")]
pub(crate) const KERNEL_XATTR: Option<&CStr> = Some(c"com.apple.provenance");

/// Returns `true` if `errno` tells that the file system does not support the
/// call. The errno is `ENOTSUP` or `EOPNOTSUPP`. The two names have one value
/// on Linux, and two values on macOS.
pub(super) fn is_unsupported(errno: Errno) -> bool {
    errno == Errno::NOTSUP || errno == Errno::OPNOTSUPP
}

/// Returns `true` if `errno` of an open tells that the entry is of a type
/// that the open cannot open. On Linux a socket and a device with no driver
/// give `ENXIO` or `ENODEV`.
#[cfg(target_os = "linux")]
pub(super) fn not_openable(errno: Errno) -> bool {
    matches!(errno, Errno::NXIO | Errno::NODEV)
}

/// Returns `true` if `errno` of an open tells that the entry is of a type
/// that the open cannot open. On macOS a device with no driver gives `ENXIO`
/// or `ENODEV`, and a socket gives `EOPNOTSUPP`.
#[cfg(target_os = "macos")]
pub(super) fn not_openable(errno: Errno) -> bool {
    matches!(errno, Errno::NXIO | Errno::NODEV | Errno::OPNOTSUPP)
}

/// Returns `true` if `errno` of a rename with `RENAME_NOREPLACE` tells that
/// the kernel or the file system does not support the flag. On Linux the
/// errno is `EINVAL` or `ENOSYS`.
#[cfg(target_os = "linux")]
pub(super) fn noreplace_unsupported(errno: Errno) -> bool {
    matches!(errno, Errno::INVAL | Errno::NOSYS)
}

/// Returns `true` if `errno` of a rename with `RENAME_NOREPLACE` tells that
/// the kernel or the file system does not support the flag. On macOS the
/// errno is `EINVAL` or `ENOSYS`. A file system without `RENAME_EXCL`, such
/// as exFAT, gives `ENOTSUP`. `EOPNOTSUPP` is read as `ENOTSUP`.
#[cfg(target_os = "macos")]
pub(super) fn noreplace_unsupported(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::INVAL | Errno::NOSYS | Errno::NOTSUP | Errno::OPNOTSUPP
    )
}

/// Unlinks the entry `name` of the directory open at `dir`. The entry is not
/// a directory: a directory gives `EISDIR`.
///
/// On Linux it is one `unlinkat`.
#[cfg(target_os = "linux")]
pub(super) fn unlink_file(dir: BorrowedFd<'_>, name: &str) -> Result<(), Errno> {
    rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty())
}

/// Unlinks the entry `name` of the directory open at `dir`. The entry is not
/// a directory: a directory gives `EISDIR`.
///
/// On macOS it is one `unlinkat`. The unlink of a directory gives `EPERM`,
/// so for `EPERM` one `fstatat` with `AT_SYMLINK_NOFOLLOW` reads the type of
/// the entry. A directory gives `EISDIR`, and each other result keeps
/// `EPERM`.
#[cfg(target_os = "macos")]
pub(super) fn unlink_file(dir: BorrowedFd<'_>, name: &str) -> Result<(), Errno> {
    match rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty()) {
        Err(Errno::PERM) if matches!(file_type_at(dir, name, false), Ok(FileType::Directory)) => {
            Err(Errno::ISDIR)
        }
        other => other,
    }
}

/// Opens `path` below `dir` with `flags` and the create mode `mode`. The open
/// refuses a symlink at each component with `ELOOP`, also at the leaf, and a
/// path that leaves `dir`.
///
/// On Linux the open is one `openat2` with
/// `RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS`.
#[cfg(target_os = "linux")]
pub(super) fn open_beneath<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    rustix::fs::openat2(dir, path, flags, mode, BENEATH)
}

/// Opens `path` below `dir` with `flags` and the create mode `mode`. The open
/// refuses a symlink at each component with `ELOOP`, also at the leaf, and a
/// path that leaves `dir`.
///
/// On macOS the open is one `openat` with `flags`, with no `O_NOFOLLOW`, and
/// with `O_NOFOLLOW_ANY|O_RESOLVE_BENEATH`. With `O_SYMLINK` in `flags`, as
/// [`link_entry`] gives, a symlink at the leaf opens as the symlink itself,
/// and the open does not refuse it.
///
/// A path that leaves `dir` gives `EXDEV` from macOS 26.0, where the kernel
/// gives `ENOTCAPABLE`. On macOS 15.4 to 15.6 the kernel gives `EACCES`, and
/// the open gives it as it is.
#[cfg(target_os = "macos")]
pub(super) fn open_beneath<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    flags: OFlags,
    mode: Mode,
) -> Result<OwnedFd, Errno> {
    let flags = flags
        .difference(OFlags::NOFOLLOW)
        .union(OFlags::NOFOLLOW_ANY)
        .union(O_RESOLVE_BENEATH);
    match rustix::fs::openat(dir, path, flags, mode) {
        Err(NOT_CAPABLE) => Err(Errno::XDEV),
        other => other,
    }
}

/// The device that [`open_beneath_same_dev`] compares each opened entry
/// with. On Linux the kernel makes the check, so the value holds nothing.
#[cfg(target_os = "linux")]
#[derive(Clone, Copy)]
pub(super) struct Device;

/// The device that [`open_beneath_same_dev`] compares each opened entry
/// with. On macOS it is the `st_dev` of a directory.
#[cfg(target_os = "macos")]
#[derive(Clone, Copy)]
pub(super) struct Device(rustix::fs::Dev);

/// Returns the device of the directory open at `dir`, for
/// [`open_beneath_same_dev`].
///
/// On Linux it makes no call.
#[cfg(target_os = "linux")]
pub(super) fn device(dir: BorrowedFd<'_>) -> Result<Device, Errno> {
    let _ = dir;
    Ok(Device)
}

/// Returns the device of the directory open at `dir`, for
/// [`open_beneath_same_dev`].
///
/// On macOS it is one `fstat`.
#[cfg(target_os = "macos")]
pub(super) fn device(dir: BorrowedFd<'_>) -> Result<Device, Errno> {
    Ok(Device(rustix::fs::fstat(dir)?.st_dev))
}

/// Opens `path` below `dir` as [`open_beneath`] does, and refuses a mount
/// point with `EXDEV`. `dev` is the [`device`] of `dir`, or of a directory
/// on the same device.
///
/// On Linux the open also has `RESOLVE_NO_XDEV`, so a mount point at each
/// component gives `EXDEV`. The function does not read `dev`.
#[cfg(target_os = "linux")]
pub(super) fn open_beneath_same_dev<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    flags: OFlags,
    dev: Device,
) -> Result<OwnedFd, Errno> {
    let _ = dev;
    let resolve = BENEATH.union(rustix::fs::ResolveFlags::NO_XDEV);
    rustix::fs::openat2(dir, path, flags, Mode::empty(), resolve)
}

/// Opens `path` below `dir` as [`open_beneath`] does, and refuses a mount
/// point with `EXDEV`. `dev` is the [`device`] of `dir`, or of a directory
/// on the same device.
///
/// On macOS one `fstat` of the opened entry gives its device, and a device
/// other than `dev` gives `EXDEV`. The check compares the end point of
/// `path` alone, so the caller gives a `path` of one component.
#[cfg(target_os = "macos")]
pub(super) fn open_beneath_same_dev<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    flags: OFlags,
    dev: Device,
) -> Result<OwnedFd, Errno> {
    let fd = open_beneath(dir, path, flags, Mode::empty())?;
    if rustix::fs::fstat(&fd)?.st_dev != dev.0 {
        return Err(Errno::XDEV);
    }
    Ok(fd)
}

/// The entry that [`open_entry`] opens: a descriptor and a name relative to
/// it. The pair names the entry for [`stat_entry`] and for a `readlinkat`.
///
/// On Linux the descriptor is the entry itself, and the name is empty.
#[cfg(target_os = "linux")]
pub(super) struct OpenEntry<'p> {
    /// The descriptor.
    pub(super) fd: OwnedFd,
    /// The name relative to `fd`.
    pub(super) leaf: &'p str,
}

/// The entry that [`open_entry`] opens: a descriptor and a name relative to
/// it. The pair names the entry for [`stat_entry`] and for a `readlinkat`.
///
/// On macOS the descriptor is the parent directory of the entry, and the
/// name is the leaf.
#[cfg(target_os = "macos")]
pub(super) struct OpenEntry<'p> {
    /// The descriptor.
    pub(super) fd: OwnedFd,
    /// The name relative to `fd`.
    pub(super) leaf: &'p str,
    /// The status of the leaf, from the `fstatat` of the open.
    stat: Stat,
}

/// Opens the entry at `path` below `dir` itself, with no follow of a symlink
/// at the leaf. The caller checks `path`.
///
/// The open gives the errors of [`open_beneath`] for each component before
/// the leaf, and `ENOENT` for an absent leaf.
///
/// On Linux the open is one `openat2` of `path` with `O_PATH|O_NOFOLLOW`, and
/// the name is empty. The close of the descriptor drops no record lock.
#[cfg(target_os = "linux")]
pub(super) fn open_entry<'p>(dir: BorrowedFd<'_>, path: &'p str) -> Result<OpenEntry<'p>, Errno> {
    let fd = open_beneath(dir, path, LINK_OPEN, Mode::empty())?;
    Ok(OpenEntry { fd, leaf: "" })
}

/// Opens the entry at `path` below `dir` itself, with no follow of a symlink
/// at the leaf. The caller checks `path`.
///
/// The open gives the errors of [`open_beneath`] for each component before
/// the leaf, and `ENOENT` for an absent leaf.
///
/// On macOS the descriptor is of the parent directory of the leaf, open below
/// `dir` with [`WALK_OPEN`], and the name is the leaf. A `path` of one
/// component opens `.` of `dir`. One `fstatat` of the leaf with
/// `AT_SYMLINK_NOFOLLOW` then gives the errors and the status of the leaf.
/// The leaf does not open, so the close of the descriptor drops no record
/// lock of the leaf.
#[cfg(target_os = "macos")]
pub(super) fn open_entry<'p>(dir: BorrowedFd<'_>, path: &'p str) -> Result<OpenEntry<'p>, Errno> {
    let (parent, leaf) = path.rsplit_once('/').unwrap_or((".", path));
    let fd = open_beneath(dir, parent, WALK_OPEN, Mode::empty())?;
    let stat = stat_at(fd.as_fd(), leaf, false)?;
    Ok(OpenEntry { fd, leaf, stat })
}

/// Returns the status of the inode open at `fd`.
///
/// On Linux it is one `statx` with `AT_EMPTY_PATH`.
#[cfg(target_os = "linux")]
pub(super) fn stat_fd(fd: BorrowedFd<'_>) -> Result<Stat, Errno> {
    let stx = rustix::fs::statx(fd, c"", rustix::fs::AtFlags::EMPTY_PATH, STAT_FIELDS)?;
    Ok(stat_from_statx(&stx))
}

/// Returns the status of the inode open at `fd`.
///
/// On macOS it is one `fstat`.
#[cfg(target_os = "macos")]
pub(super) fn stat_fd(fd: BorrowedFd<'_>) -> Result<Stat, Errno> {
    Ok(stat_from_stat(&rustix::fs::fstat(fd)?))
}

/// Returns the status of the entry that [`open_entry`] opened. A symlink
/// gives the status of the symlink itself.
///
/// On Linux it is one `statx` with `AT_EMPTY_PATH` on the descriptor of the
/// entry.
#[cfg(target_os = "linux")]
pub(super) fn stat_entry(entry: &OpenEntry<'_>) -> Result<Stat, Errno> {
    debug_assert!(
        entry.leaf.is_empty(),
        "the entry of an O_PATH open has no leaf"
    );
    stat_fd(entry.fd.as_fd())
}

/// Returns the status of the entry that [`open_entry`] opened. A symlink
/// gives the status of the symlink itself.
///
/// On macOS it is the status that the `fstatat` of the open read, and the
/// function makes no call.
#[cfg(target_os = "macos")]
pub(super) fn stat_entry(entry: &OpenEntry<'_>) -> Result<Stat, Errno> {
    Ok(entry.stat)
}

/// Returns the device and the inode of the inode open at `fd`.
///
/// On Linux it is one `statx` with `AT_EMPTY_PATH` that asks for the inode
/// alone. The kernel always fills the device.
#[cfg(target_os = "linux")]
pub(super) fn dev_ino(fd: BorrowedFd<'_>) -> Result<(u64, u64), Errno> {
    let stx = rustix::fs::statx(
        fd,
        c"",
        rustix::fs::AtFlags::EMPTY_PATH,
        rustix::fs::StatxFlags::INO,
    )?;
    Ok((
        rustix::fs::makedev(stx.stx_dev_major, stx.stx_dev_minor),
        stx.stx_ino,
    ))
}

/// Returns the device and the inode of the inode open at `fd`.
///
/// On macOS it is one `fstat`. The device number has the encoding of
/// [`Stat::dev`].
#[cfg(target_os = "macos")]
pub(super) fn dev_ino(fd: BorrowedFd<'_>) -> Result<(u64, u64), Errno> {
    let st = rustix::fs::fstat(fd)?;
    Ok((crate::raw_stat::dev_u64(st.st_dev), st.st_ino))
}

/// Returns the stored name of the entry that the lookup of `name` in the
/// directory `parent` finds, if that name is not `name` byte for byte. `ty`
/// and `ino` are the type and the inode of the entry, from a stat of `name`
/// with no follow. `None` tells that the entry has the name `name`, or that
/// the entry is gone.
///
/// A lookup in a file system that does not tell apart names that differ
/// only in letter case or in Unicode normalization finds an entry of such a
/// name. On Linux the function makes no call and gives `None`.
#[cfg(target_os = "linux")]
pub(super) fn other_name(
    parent: BorrowedFd<'_>,
    name: &str,
    ty: FileType,
    ino: u64,
) -> Result<Option<String>, Errno> {
    let _ = (parent, name, ty, ino);
    Ok(None)
}

/// Returns the stored name of the entry that the lookup of `name` in the
/// directory `parent` finds, if that name is not `name` byte for byte. `ty`
/// and `ino` are the type and the inode of the entry, from a stat of `name`
/// with no follow. `None` tells that the entry has the name `name`, or that
/// the entry is gone.
///
/// A lookup in a file system that does not tell apart names that differ
/// only in letter case or in Unicode normalization finds an entry of such a
/// name. On macOS the function reads the stored name of the entry at `name`
/// with [`read_stored`]: one `getattrlistat`, which opens no entry. So the
/// check does not drop a record lock of the process on the entry, needs no
/// permission on the entry, and works on each type of entry and on a path
/// of each length. A stored name that is `name` gives `None`, and the
/// function makes no other call. An absent entry also gives `None`. For a
/// directory, a stored name that is not `name` is the result, and the
/// function makes no other call: a directory of a repository has one name.
///
/// For each other type, a stored name that is not `name` is not the answer
/// yet. An inode with more than one name (a hard link) can give another
/// name of the inode. Some volumes, for example exFAT and msdos, give the
/// name of the first lookup of the entry since the mount, and not the name
/// on the disk. So the function reads the directory with `readdir` to
/// confirm the name, as [`settle_name`] states. It also reads the directory
/// after each error of `getattrlistat` other than `ENOENT`.
///
/// A name with a NUL byte gives `EINVAL`, and the function makes no call.
///
/// The cost of a check is one `getattrlistat`. Only an entry that is not a
/// directory and whose stored name differs adds a read of `parent`, which
/// has a cost that increases with the number of entries of `parent`.
#[cfg(target_os = "macos")]
pub(super) fn other_name(
    parent: BorrowedFd<'_>,
    name: &str,
    ty: FileType,
    ino: u64,
) -> Result<Option<String>, Errno> {
    let mut buf = ostrya_sys::NameBuf::new();
    match read_stored(parent, name, &mut buf)? {
        StoredName::Absent => Ok(None),
        StoredName::Read(stored) => settle_name(parent, name, ty, ino, Some(stored)),
        StoredName::Unknown => settle_name(parent, name, ty, ino, None),
    }
}

/// The result of [`read_stored`].
#[cfg(target_os = "macos")]
enum StoredName<'b> {
    /// No entry has the name.
    Absent,
    /// The name that the volume gave for the entry.
    Read(&'b [u8]),
    /// `getattrlistat` failed with an error other than `ENOENT`.
    Unknown,
}

/// Reads the stored name of the entry `name` of `parent` into `buf`, with
/// one `getattrlistat` with `ATTR_CMN_NAME` and `FSOPT_NOFOLLOW`
/// ([`ostrya_sys::stored_name`]).
///
/// The call needs search permission on `parent` alone. The function makes
/// the C string of a name shorter than 256 bytes on the stack, so it makes
/// no allocation for such a name. A name with a NUL byte gives `EINVAL`,
/// and the function makes no call.
#[cfg(target_os = "macos")]
fn read_stored<'b>(
    parent: BorrowedFd<'_>,
    name: &str,
    buf: &'b mut ostrya_sys::NameBuf,
) -> Result<StoredName<'b>, Errno> {
    use rustix::path::Arg;

    if name.as_bytes().contains(&0) {
        return Err(Errno::INVAL);
    }
    let read = name.into_with_c_str(|c_name| {
        ostrya_sys::stored_name(parent, c_name, buf)
            .map_err(|e| Errno::from_io_error(&e).unwrap_or(Errno::IO))
    });
    Ok(match read {
        Ok(stored) => StoredName::Read(stored),
        Err(Errno::NOENT) => StoredName::Absent,
        Err(_) => StoredName::Unknown,
    })
}

/// Gives the result of [`other_name`] for the entry `name` of `parent`, of
/// the type `ty` and the inode `ino`. `stored` is the name that
/// `getattrlistat` gave for the entry, or `None` if the function has no such
/// name.
///
/// A `stored` that is `name` gives `None`, and a `stored` of a directory is
/// the result. Else the function reads `parent` with `readdir`, and the
/// listing gives the answer. An entry with the name `name` stops the read and
/// gives `None`. Else the name of the entry with the inode `ino` is the
/// result, or `stored` if no entry has that inode. For a directory, the
/// entry with the inode `ino` stops the read: the lookup of `name` found that
/// directory, so an entry with the name `name` is that entry. If the process
/// has no read permission on `parent`, the open of `parent` gives `EACCES`,
/// and `stored` is the result. If neither name is known, one `fstatat` reads
/// `name` again: an absent entry gives `None`, and an entry gives `EAGAIN`.
/// That occurs only if a writer changes the entry during the check. The read
/// keeps one name at a time, and holds no list of the directory.
#[cfg(target_os = "macos")]
fn settle_name(
    parent: BorrowedFd<'_>,
    name: &str,
    ty: FileType,
    ino: u64,
    stored: Option<&[u8]>,
) -> Result<Option<String>, Errno> {
    let is_dir = ty == FileType::Directory;
    match stored {
        Some(stored) if stored == name.as_bytes() => return Ok(None),
        Some(stored) if is_dir => return Ok(Some(lossy(stored))),
        _ => {}
    }
    let fd = match (
        rustix::fs::openat(parent, c".", LIST_OPEN, Mode::empty()),
        stored,
    ) {
        (Ok(fd), _) => fd,
        (Err(Errno::ACCESS), Some(stored)) => return Ok(Some(lossy(stored))),
        (Err(e), _) => return Err(e),
    };
    let mut dir = rustix::fs::Dir::new(fd)?;
    let mut same_inode = None;
    while let Some(entry) = dir.read() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(Errno::NOENT) => break,
            Err(e) => return Err(e),
        };
        let entry_name = entry.file_name().to_bytes();
        if entry_name == name.as_bytes() {
            return Ok(None);
        }
        if same_inode.is_none() && entry.ino() == ino && entry_name != b"." && entry_name != b".." {
            // An entry with the name `name` has the inode `ino`, and a
            // directory has no other entry.
            if is_dir {
                return Ok(Some(lossy(entry_name)));
            }
            same_inode = Some(lossy(entry_name));
        }
    }
    if let Some(found) = same_inode.or_else(|| stored.map(lossy)) {
        return Ok(Some(found));
    }
    match file_type_at(parent, name, false) {
        Err(Errno::NOENT) => Ok(None),
        Ok(_) => Err(Errno::AGAIN),
        Err(e) => Err(e),
    }
}

/// The stored name of the entry at a name, as [`leaf_name`] gives it.
#[derive(Debug, PartialEq, Eq)]
// On Linux, `leaf_name` gives `Same` alone.
#[cfg_attr(target_os = "linux", allow(dead_code))]
pub(super) enum LeafName {
    /// No entry is at the name.
    Absent,
    /// The entry has the name byte for byte, or the entry went away during
    /// the check. On Linux, where [`leaf_name`] makes no call, each result is
    /// `Same`.
    Same,
    /// The entry has this stored name, which is not the name.
    Other(String),
}

/// Returns the stored name of the entry `name` of the directory `parent`, as
/// [`other_name`] does, after one stat of `name` with no follow.
///
/// On Linux the function makes no call and gives [`LeafName::Same`].
#[cfg(target_os = "linux")]
pub(super) fn leaf_name(parent: BorrowedFd<'_>, name: &str) -> Result<LeafName, Errno> {
    let _ = (parent, name);
    Ok(LeafName::Same)
}

/// Returns the stored name of the entry `name` of the directory `parent`, as
/// [`other_name`] does. The function reads the type and the inode of the
/// entry with one stat of `name` with no follow when it needs them.
///
/// On macOS the function first reads the stored name with one
/// `getattrlistat`, as [`read_stored`] states. An absent entry gives
/// [`LeafName::Absent`], and a stored name that is `name` gives
/// [`LeafName::Same`], with no other call. Only for a stored name that
/// differs, the stat is one `fstatat` with `AT_SYMLINK_NOFOLLOW`, and the
/// function then gives the answer as [`other_name`] does: a directory gives
/// its stored name, and for each other type one read of `parent` confirms
/// the name. An entry that the `fstatat` does not find went away during the
/// check, and gives [`LeafName::Same`]. After an error of `getattrlistat`
/// other than `ENOENT`, the `fstatat` comes next: an absent entry gives
/// [`LeafName::Absent`], an error of the `fstatat` is the result, and else
/// the function reads `parent`.
#[cfg(target_os = "macos")]
pub(super) fn leaf_name(parent: BorrowedFd<'_>, name: &str) -> Result<LeafName, Errno> {
    let mut buf = ostrya_sys::NameBuf::new();
    let stored = match read_stored(parent, name, &mut buf)? {
        StoredName::Absent => return Ok(LeafName::Absent),
        StoredName::Read(stored) if stored == name.as_bytes() => return Ok(LeafName::Same),
        StoredName::Read(stored) => Some(stored),
        StoredName::Unknown => None,
    };
    let stat = match stat_at(parent, name, false) {
        Ok(stat) => stat,
        Err(Errno::NOENT) if stored.is_some() => return Ok(LeafName::Same),
        Err(Errno::NOENT) => return Ok(LeafName::Absent),
        Err(e) => return Err(e),
    };
    Ok(
        match settle_name(parent, name, stat.file_type, stat.ino, stored)? {
            Some(stored) => LeafName::Other(stored),
            None => LeafName::Same,
        },
    )
}

/// The parent directory that [`named_leaf_name`] opened, and the leaf as a
/// path of one component.
pub(super) type LeafParent<'p> = Option<(OwnedFd, &'p Path)>;

/// Returns the stored name of the leaf of `path` relative to `base`, as
/// [`leaf_name`] does in the parent directory of the leaf, and the parent
/// directory that the check opened. An absolute `path` ignores `base`.
///
/// The second value is the descriptor of the parent directory and the leaf
/// as a path of one component, or `None` if the check opened no directory.
/// For `None`, the caller opens `path` relative to `base`.
///
/// On Linux the function makes no call and gives [`LeafName::Same`] and
/// `None`.
#[cfg(target_os = "linux")]
pub(super) fn named_leaf_name<'p>(
    base: BorrowedFd<'_>,
    path: &'p Path,
) -> Result<(LeafName, LeafParent<'p>), Errno> {
    let _ = (base, path);
    Ok((LeafName::Same, None))
}

/// Returns the stored name of the leaf of `path` relative to `base`, as
/// [`leaf_name`] does in the parent directory of the leaf, and the parent
/// directory that the check opened. An absolute `path` ignores `base`.
///
/// The second value is the descriptor of the parent directory and the leaf
/// as a path of one component, or `None` if the check opened no directory.
/// For `None`, the caller opens `path` relative to `base`.
///
/// On macOS a `path` of one component is checked in `base`, and the second
/// value is `None`. For each other `path`, the function opens the parent
/// directory of the leaf with one `openat` with `O_SEARCH`, which follows a
/// symlink at each component. The errors of that open are the result. The
/// function then calls [`leaf_name`] on the leaf, and gives the descriptor
/// of the parent with each [`LeafName`]. A leaf that is empty, `.`, or `..`,
/// or that is not UTF-8, gives [`LeafName::Same`] and `None` with no call.
#[cfg(target_os = "macos")]
pub(super) fn named_leaf_name<'p>(
    base: BorrowedFd<'_>,
    path: &'p Path,
) -> Result<(LeafName, LeafParent<'p>), Errno> {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;

    let bytes = path.as_os_str().as_bytes();
    let (parent, leaf) = match bytes.iter().rposition(|&b| b == b'/') {
        Some(0) => (Some(&b"/"[..]), &bytes[1..]),
        Some(at) => (Some(&bytes[..at]), &bytes[at + 1..]),
        None => (None, bytes),
    };
    let Ok(leaf) = std::str::from_utf8(leaf) else {
        return Ok((LeafName::Same, None));
    };
    if matches!(leaf, "" | "." | "..") {
        return Ok((LeafName::Same, None));
    }
    match parent {
        Some(parent) => {
            let fd = rustix::fs::openat(base, OsStr::from_bytes(parent), WALK_OPEN, Mode::empty())?;
            let name = leaf_name(fd.as_fd(), leaf)?;
            Ok((name, Some((fd, Path::new(leaf)))))
        }
        None => Ok((leaf_name(base, leaf)?, None)),
    }
}

/// Returns the stored name of the directory `name` of `parent`, open at
/// `dir`, if that name is not `name` byte for byte. The caller has just made
/// the directory with the name `name`.
///
/// A file system that stores each name in one Unicode normalization, such as
/// HFS+, stores a name in another form. On Linux the function makes no call
/// and gives `None`.
#[cfg(target_os = "linux")]
pub(super) fn other_dir_name(
    parent: BorrowedFd<'_>,
    name: &str,
    dir: BorrowedFd<'_>,
) -> Result<Option<String>, Errno> {
    let _ = (parent, name, dir);
    Ok(None)
}

/// Returns the stored name of the directory `name` of `parent`, open at
/// `dir`, if that name is not `name` byte for byte. The caller has just made
/// the directory with the name `name`.
///
/// A file system that stores each name in one Unicode normalization, such as
/// HFS+, stores a name in another form. On macOS the function reads the path
/// of `dir` with one `F_GETPATH`, and its last component gives the answer.
/// If `F_GETPATH` fails, for example for a path longer than `MAXPATHLEN`,
/// 1024 bytes, one `getattrlistat` of `name` in `parent` gives the answer,
/// as [`read_stored`] states. Only after an error of `getattrlistat` other
/// than `ENOENT`, one `fstat` of `dir` reads the inode, and the function
/// reads `parent` as [`settle_name`] does.
#[cfg(target_os = "macos")]
pub(super) fn other_dir_name(
    parent: BorrowedFd<'_>,
    name: &str,
    dir: BorrowedFd<'_>,
) -> Result<Option<String>, Errno> {
    match rustix::fs::getpath(dir) {
        Ok(path) => {
            let stored = last_component(path.to_bytes());
            Ok((stored != name.as_bytes()).then(|| lossy(stored)))
        }
        Err(_) => {
            let mut buf = ostrya_sys::NameBuf::new();
            match read_stored(parent, name, &mut buf)? {
                StoredName::Absent => Ok(None),
                StoredName::Read(stored) => Ok((stored != name.as_bytes()).then(|| lossy(stored))),
                StoredName::Unknown => {
                    let ino = rustix::fs::fstat(dir)?.st_ino;
                    settle_name(parent, name, FileType::Directory, ino, None)
                }
            }
        }
    }
}

/// Finds the first component of `path` whose stored name is not the name in
/// `path` byte for byte. `path` is a checked relative path of one or more
/// components below the directory `base`, and `opened` is the directory at
/// `path`, open. The result is the byte end of that component in `path` and
/// its stored name, or `None` if each component has its name in `path`.
///
/// On Linux the function makes no call and gives `None`.
#[cfg(target_os = "linux")]
pub(super) fn other_component(
    base: BorrowedFd<'_>,
    path: &str,
    opened: BorrowedFd<'_>,
) -> Result<Option<(usize, String)>, Errno> {
    let _ = (base, path, opened);
    Ok(None)
}

/// Finds the first component of `path` whose stored name is not the name in
/// `path` byte for byte. `path` is a checked relative path of one or more
/// components below the directory `base`, and `opened` is the directory at
/// `path`, open. The result is the byte end of that component in `path` and
/// its stored name, or `None` if each component has its name in `path`.
///
/// On macOS the function reads the path of `opened` with one `F_GETPATH`,
/// and compares its last components with the components of `path`. Each
/// component is a directory, and a directory of a repository has one name,
/// so the path gives the answer, and the function makes no other call. If
/// `F_GETPATH` fails, for example for a path longer than `MAXPATHLEN`, 1024
/// bytes, the function goes through the components from the first. It opens
/// each parent below `base` as [`open_beneath`] does, and checks each
/// component with [`leaf_name`]: one `getattrlistat` for each component,
/// and one `fstatat` more for the component whose stored name differs. A
/// component is a directory, so the check reads no directory.
#[cfg(target_os = "macos")]
pub(super) fn other_component(
    base: BorrowedFd<'_>,
    path: &str,
    opened: BorrowedFd<'_>,
) -> Result<Option<(usize, String)>, Errno> {
    if let Ok(full) = rustix::fs::getpath(opened) {
        let mut stored = full.to_bytes().rsplit(|&b| b == b'/');
        let mut end = path.len();
        let mut first = None;
        let mut complete = true;
        for component in path.rsplit('/') {
            match stored.next() {
                Some(name) if name == component.as_bytes() => {}
                Some(name) => first = Some((end, name)),
                None => {
                    complete = false;
                    break;
                }
            }
            end = end.saturating_sub(component.len() + 1);
        }
        if complete {
            return Ok(first.map(|(end, name)| (end, lossy(name))));
        }
    }
    let mut parent: Option<OwnedFd> = None;
    let mut end = 0;
    let mut components = path.split('/').peekable();
    while let Some(component) = components.next() {
        end += component.len();
        let at = parent.as_ref().map_or(base, AsFd::as_fd);
        if let LeafName::Other(stored) = leaf_name(at, component)? {
            return Ok(Some((end, stored)));
        }
        if components.peek().is_some() {
            parent = Some(open_beneath(at, component, WALK_OPEN, Mode::empty())?);
            end += 1;
        }
    }
    Ok(None)
}

/// Returns the last component of the path `path`.
#[cfg(target_os = "macos")]
fn last_component(path: &[u8]) -> &[u8] {
    path.rsplit(|&b| b == b'/').next().unwrap_or(path)
}

/// Returns the name `name` as text. A byte sequence that is not UTF-8 gives
/// U+FFFD.
#[cfg(target_os = "macos")]
fn lossy(name: &[u8]) -> String {
    String::from_utf8_lossy(name).into_owned()
}

/// Returns the status of the entry `path` relative to `dir`. With `follow`,
/// a symlink at the leaf gives the status of its target. Without `follow`, it
/// gives the status of the symlink itself.
///
/// On Linux it is one `statx`.
#[cfg(target_os = "linux")]
pub(super) fn stat_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    follow: bool,
) -> Result<Stat, Errno> {
    let stx = rustix::fs::statx(dir, path, at_flags(follow), STAT_FIELDS)?;
    Ok(stat_from_statx(&stx))
}

/// Returns the status of the entry `path` relative to `dir`. With `follow`,
/// a symlink at the leaf gives the status of its target. Without `follow`, it
/// gives the status of the symlink itself.
///
/// On macOS it is one `fstatat`.
#[cfg(target_os = "macos")]
pub(super) fn stat_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    follow: bool,
) -> Result<Stat, Errno> {
    Ok(stat_from_stat(&rustix::fs::statat(
        dir,
        path,
        at_flags(follow),
    )?))
}

/// Returns the file type of the entry `path` relative to `dir`. `follow` is
/// that of [`stat_at`].
///
/// On Linux it is one `statx` that reads the type alone.
#[cfg(target_os = "linux")]
pub(super) fn file_type_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    follow: bool,
) -> Result<FileType, Errno> {
    let stx = rustix::fs::statx(dir, path, at_flags(follow), rustix::fs::StatxFlags::TYPE)?;
    Ok(FileType::from_raw_mode(u32::from(stx.stx_mode)))
}

/// Returns the file type of the entry `path` relative to `dir`. `follow` is
/// that of [`stat_at`].
///
/// On macOS it is one `fstatat`.
#[cfg(target_os = "macos")]
pub(super) fn file_type_at<P: rustix::path::Arg>(
    dir: BorrowedFd<'_>,
    path: P,
    follow: bool,
) -> Result<FileType, Errno> {
    let stat = rustix::fs::statat(dir, path, at_flags(follow))?;
    Ok(FileType::from_raw_mode(stat.st_mode))
}

/// The buffer of a directory read. One buffer can serve the reads of many
/// directories.
///
/// On Linux it is the `getdents` buffer of [`LIST_BUF_LEN`] bytes.
#[cfg(target_os = "linux")]
pub(super) struct ReadBuf(Box<[std::mem::MaybeUninit<u8>]>);

/// The buffer of a directory read. One buffer can serve the reads of many
/// directories.
///
/// On macOS it holds nothing, because each `DIR` stream has its own buffer.
#[cfg(target_os = "macos")]
pub(super) struct ReadBuf;

impl ReadBuf {
    /// Returns a new buffer. On Linux it allocates [`LIST_BUF_LEN`] bytes.
    #[cfg(target_os = "linux")]
    pub(super) fn new() -> ReadBuf {
        ReadBuf(Box::new_uninit_slice(LIST_BUF_LEN))
    }

    /// Returns a new buffer. On macOS it allocates nothing.
    #[cfg(target_os = "macos")]
    pub(super) fn new() -> ReadBuf {
        ReadBuf
    }
}

/// A directory open for a read of its entries.
///
/// On Linux it is the descriptor, and each read is `getdents` from the read
/// position of the descriptor.
#[cfg(target_os = "linux")]
pub(super) struct DirReader(OwnedFd);

/// A directory open for a read of its entries.
///
/// On macOS it is a `DIR` stream that owns the descriptor, and each read is
/// `readdir`.
#[cfg(target_os = "macos")]
pub(super) struct DirReader(rustix::fs::Dir);

impl DirReader {
    /// Takes the directory open at `fd` for a read.
    ///
    /// On Linux it makes no call.
    #[cfg(target_os = "linux")]
    pub(super) fn new(fd: OwnedFd) -> Result<DirReader, Errno> {
        Ok(DirReader(fd))
    }

    /// Takes the directory open at `fd` for a read.
    ///
    /// On macOS it is one `fdopendir`, which takes `fd` and does not open
    /// the directory again.
    #[cfg(target_os = "macos")]
    pub(super) fn new(fd: OwnedFd) -> Result<DirReader, Errno> {
        rustix::fs::Dir::new(fd).map(DirReader)
    }

    /// Returns the descriptor of the directory. A call on the descriptor
    /// must not move its read position.
    #[cfg(target_os = "linux")]
    pub(super) fn fd(&self) -> Result<BorrowedFd<'_>, Errno> {
        Ok(self.0.as_fd())
    }

    /// Returns the descriptor of the directory. A call on the descriptor
    /// must not move its read position.
    #[cfg(target_os = "macos")]
    pub(super) fn fd(&self) -> Result<BorrowedFd<'_>, Errno> {
        self.0.fd()
    }

    /// Reads the directory from its read position, and calls `visit` with
    /// the descriptor of the directory and the name and the type of each
    /// entry, also `.` and `..`, until `visit` gives [`ControlFlow::Break`]
    /// or an error. The type is the type that the directory read gives, and
    /// can be [`FileType::Unknown`]. The read of a directory that is removed
    /// after its open gives no more entries.
    ///
    /// On Linux the read is `getdents` into `buf`, with no allocation for
    /// each entry. `ENOENT` from `getdents` means that the directory was
    /// removed, and ends the read.
    #[cfg(target_os = "linux")]
    pub(super) fn read(
        &mut self,
        buf: &mut ReadBuf,
        mut visit: impl FnMut(BorrowedFd<'_>, &CStr, FileType) -> Result<ControlFlow<()>, Errno>,
    ) -> Result<(), Errno> {
        let dir = self.0.as_fd();
        let mut raw = rustix::fs::RawDir::new(dir, &mut buf.0);
        while let Some(entry) = raw.next() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(Errno::NOENT) => break,
                Err(e) => return Err(e),
            };
            if visit(dir, entry.file_name(), entry.file_type())?.is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Reads the directory from its read position, and calls `visit` with
    /// the descriptor of the directory and the name and the type of each
    /// entry, also `.` and `..`, until `visit` gives [`ControlFlow::Break`]
    /// or an error. The type is the type that the directory read gives, and
    /// can be [`FileType::Unknown`]. The read of a directory that is removed
    /// after its open gives no more entries.
    ///
    /// On macOS the read is `readdir`, and `buf` is not used. Each entry
    /// costs one allocation of its name. `ENOENT` from `readdir` ends the
    /// read.
    #[cfg(target_os = "macos")]
    pub(super) fn read(
        &mut self,
        buf: &mut ReadBuf,
        mut visit: impl FnMut(BorrowedFd<'_>, &CStr, FileType) -> Result<ControlFlow<()>, Errno>,
    ) -> Result<(), Errno> {
        let _ = buf;
        while let Some(entry) = self.0.read() {
            let entry = match entry {
                Ok(entry) => entry,
                Err(Errno::NOENT) => break,
                Err(e) => return Err(e),
            };
            if visit(self.0.fd()?, entry.file_name(), entry.file_type())?.is_break() {
                break;
            }
        }
        Ok(())
    }

    /// Moves the read position to the start of the directory.
    ///
    /// On Linux it is one `lseek`.
    #[cfg(target_os = "linux")]
    pub(super) fn rewind(&mut self) -> Result<(), Errno> {
        rustix::fs::seek(&self.0, rustix::fs::SeekFrom::Start(0)).map(drop)
    }

    /// Moves the read position to the start of the directory.
    ///
    /// On macOS it is `rewinddir`.
    #[cfg(target_os = "macos")]
    pub(super) fn rewind(&mut self) -> Result<(), Errno> {
        self.0.rewind();
        Ok(())
    }
}

/// Shares the extents of the file open at `src` with the file open at `dst`.
///
/// On Linux it is the `FICLONE` ioctl.
#[cfg(target_os = "linux")]
pub(super) fn reflink(dst: BorrowedFd<'_>, src: BorrowedFd<'_>) -> Result<(), Errno> {
    rustix::fs::ioctl_ficlone(dst, src)
}

/// Shares the extents of the file open at `src` with the file open at `dst`.
///
/// macOS has no call that clones into an open file, so the function gives
/// `EOPNOTSUPP` and makes no call.
#[cfg(target_os = "macos")]
pub(super) fn reflink(dst: BorrowedFd<'_>, src: BorrowedFd<'_>) -> Result<(), Errno> {
    let _ = (dst, src);
    Err(Errno::OPNOTSUPP)
}

/// Makes the new entry `name` in the directory open at `dir` as a clone of
/// the file open at `src`. The clone shares the blocks of `src`.
///
/// Linux has no call that makes a clone by name, so the function gives
/// `EOPNOTSUPP` and makes no call.
#[cfg(target_os = "linux")]
pub(super) fn clone_file(
    src: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
    name: &str,
) -> Result<(), Errno> {
    let _ = (src, dir, name);
    Err(Errno::OPNOTSUPP)
}

/// Makes the new entry `name` in the directory open at `dir` as a clone of
/// the file open at `src`. The clone shares the blocks of `src`.
///
/// On macOS it is one `fclonefileat` with `CLONE_NOFOLLOW|CLONE_NOOWNERCOPY`.
/// The clone gets the owner of the process, and the group of a new file in
/// `dir`. It keeps the permission bits of `src` with no setuid and no setgid
/// bit, the times, the file flags, and each xattr of `src`. The caller does
/// not clone an immutable or append-only `src`: the clone gets the flag, and
/// the kernel then refuses the change and the unlink of the clone with
/// `EPERM`. An existing entry
/// at `name` gives `EEXIST`. A `dir` on another volume gives `EXDEV`, and a
/// file system with no clone support gives `ENOTSUP`.
#[cfg(target_os = "macos")]
pub(super) fn clone_file(
    src: BorrowedFd<'_>,
    dir: BorrowedFd<'_>,
    name: &str,
) -> Result<(), Errno> {
    use rustix::fs::CloneFlags;
    rustix::fs::fclonefileat(
        src,
        dir,
        name,
        CloneFlags::NOFOLLOW | CloneFlags::NOOWNERCOPY,
    )
}

/// `UF_IMMUTABLE` of `<sys/stat.h>`: the owner does not let the file change.
#[cfg(target_os = "macos")]
const UF_IMMUTABLE: u32 = 0x0000_0002;

/// `UF_APPEND` of `<sys/stat.h>`: the owner lets a write only append to the
/// file.
#[cfg(target_os = "macos")]
const UF_APPEND: u32 = 0x0000_0004;

/// `SF_IMMUTABLE` of `<sys/stat.h>`: the super-user does not let the file
/// change.
#[cfg(target_os = "macos")]
const SF_IMMUTABLE: u32 = 0x0002_0000;

/// `SF_APPEND` of `<sys/stat.h>`: the super-user lets a write only append to
/// the file.
#[cfg(target_os = "macos")]
const SF_APPEND: u32 = 0x0004_0000;

/// Returns `true` if the file open at `fd` is immutable or append-only.
///
/// On Linux it makes no call and returns `false`.
#[cfg(target_os = "linux")]
pub(super) fn is_immutable_or_append_only(fd: BorrowedFd<'_>) -> Result<bool, Errno> {
    let _ = fd;
    Ok(false)
}

/// Returns `true` if the file open at `fd` is immutable or append-only.
///
/// On macOS it is one `fstat`. The function returns `true` if `st_flags` has
/// `UF_IMMUTABLE`, `UF_APPEND`, `SF_IMMUTABLE`, or `SF_APPEND`.
#[cfg(target_os = "macos")]
pub(super) fn is_immutable_or_append_only(fd: BorrowedFd<'_>) -> Result<bool, Errno> {
    let flags = rustix::fs::fstat(fd)?.st_flags;
    Ok(flags & (UF_IMMUTABLE | UF_APPEND | SF_IMMUTABLE | SF_APPEND) != 0)
}

/// Flushes the drive cache after the syncs of the file open at `fd`.
///
/// On Linux it makes no call: `fsync` and `syncfs` drain the drive cache
/// there.
#[cfg(target_os = "linux")]
pub(super) fn flush_drive(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    let _ = fd;
    Ok(())
}

/// Flushes the drive cache after the syncs of the file open at `fd`.
///
/// On macOS it is one `fcntl` with `F_FULLFSYNC`, which drains the drive
/// cache to the device and orders the writes before it. A plain `fsync`
/// leaves the data in the drive cache. A file system that does not support
/// `F_FULLFSYNC` gives `ENOTSUP`, `EOPNOTSUPP`, `ENOTTY`, or `EINVAL`, and
/// the function then calls `fsync` on `fd`. Each other errno is the result.
#[cfg(target_os = "macos")]
pub(super) fn flush_drive(fd: BorrowedFd<'_>) -> Result<(), Errno> {
    match rustix::fs::fcntl_fullfsync(fd) {
        Err(Errno::NOTSUP | Errno::OPNOTSUPP | Errno::NOTTY | Errno::INVAL) => {
            rustix::fs::fsync(fd)
        }
        other => other,
    }
}

/// Sets the permission bits `mode` on the symlink `name` of the directory
/// `dir`, with no follow of the symlink.
///
/// On Linux it makes no call. Linux gives each symlink the mode 0777, and
/// `fchmodat` with `AT_SYMLINK_NOFOLLOW` gives `EOPNOTSUPP` on a symlink.
#[cfg(target_os = "linux")]
pub(super) fn set_link_mode(dir: BorrowedFd<'_>, name: &str, mode: Mode) -> Result<(), Errno> {
    let _ = (dir, name, mode);
    Ok(())
}

/// Sets the permission bits `mode` on the symlink `name` of the directory
/// `dir`, with no follow of the symlink.
///
/// On macOS it is one `fchmodat` with `AT_SYMLINK_NOFOLLOW`, which sets the
/// mode of the symlink itself and does not change its target.
#[cfg(target_os = "macos")]
pub(super) fn set_link_mode(dir: BorrowedFd<'_>, name: &str, mode: Mode) -> Result<(), Errno> {
    rustix::fs::chmodat(dir, name, mode, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
}

#[cfg(target_os = "linux")]
impl super::RepoDir {
    /// Syncs the file system that holds the directory, with `syncfs`.
    pub(crate) fn syncfs(&self) -> Result<(), super::FsError> {
        rustix::fs::syncfs(self).map_err(super::dir::io_error)
    }
}

/// The reason that the platform cannot seal a file with fs-verity, or `None`.
#[cfg(target_os = "linux")]
pub(crate) const NO_VERITY: Option<&str> = None;

/// The reason that the platform cannot seal a file with fs-verity, or `None`.
#[cfg(target_os = "macos")]
pub(crate) const NO_VERITY: Option<&str> = Some("macOS has no fs-verity");

/// Opens an anonymous temp file in the directory `dir`, for read and write,
/// with the create mode `mode`. A file system with no anonymous temp files
/// gives `EOPNOTSUPP`, `EISDIR`, or `EINVAL`.
///
/// On Linux it is one `openat` of `.` with `O_TMPFILE`.
#[cfg(target_os = "linux")]
pub(super) fn open_tmpfile(dir: BorrowedFd<'_>, mode: Mode) -> Result<OwnedFd, Errno> {
    rustix::fs::openat(dir, c".", TMPFILE_OPEN, mode)
}

/// Opens an anonymous temp file in the directory `dir`, for read and write,
/// with the create mode `mode`. A file system with no anonymous temp files
/// gives `EOPNOTSUPP`, `EISDIR`, or `EINVAL`.
///
/// macOS has no `O_TMPFILE`, so the function gives `EOPNOTSUPP` and makes no
/// call.
#[cfg(target_os = "macos")]
pub(super) fn open_tmpfile(dir: BorrowedFd<'_>, mode: Mode) -> Result<OwnedFd, Errno> {
    let _ = (dir, mode);
    Err(Errno::OPNOTSUPP)
}

/// An entry for a read and a set of its extended attributes, from
/// [`link_entry`]. A symlink at the leaf is the symlink itself.
///
/// On Linux it is the path `/proc/self/fd/<dir>/<name>`, and each method is
/// one `l*xattr` call on the path. The path holds the descriptor number of
/// `dir`, so the entry borrows `dir`.
#[cfg(target_os = "linux")]
pub(super) struct LinkEntry<'fd>(std::path::PathBuf, PhantomData<BorrowedFd<'fd>>);

/// An entry for a read and a set of its extended attributes, from
/// [`link_entry`]. A symlink at the leaf is the symlink itself.
///
/// On macOS it is a descriptor of the entry from an open with `O_SYMLINK`,
/// and each method is one `f*xattr` call on the descriptor. The entry
/// borrows `dir`, as on Linux.
#[cfg(target_os = "macos")]
pub(super) struct LinkEntry<'fd>(OwnedFd, PhantomData<BorrowedFd<'fd>>);

/// Returns the entry `name` relative to `dir` for its extended attributes,
/// with no follow of a symlink at the leaf.
///
/// With `beneath`, `name` is one component, and the caller checks it.
/// Without `beneath`, `name` can have more than one component, and the
/// kernel follows a symlink at a component before the leaf.
///
/// On Linux the function makes no call, and an error of the path comes from
/// the methods of [`LinkEntry`]. `beneath` changes nothing. The calls do not
/// check the mode of a symlink at the leaf.
#[cfg(target_os = "linux")]
pub(super) fn link_entry<'fd>(
    dir: BorrowedFd<'fd>,
    name: &Path,
    beneath: bool,
) -> Result<LinkEntry<'fd>, Errno> {
    use std::fmt::Write;

    const PREFIX: &str = "/proc/self/fd/";
    let _ = beneath;
    // Ten digits hold each descriptor number, and `/` comes before `name`, so
    // the path needs one allocation.
    let len = PREFIX.len() + 10 + 1 + name.as_os_str().len();
    let mut path = std::ffi::OsString::with_capacity(len);
    let _ = write!(path, "{PREFIX}{}", dir.as_raw_fd());
    let mut path = std::path::PathBuf::from(path);
    path.push(name);
    Ok(LinkEntry(path, PhantomData))
}

/// Returns the entry `name` relative to `dir` for its extended attributes,
/// with no follow of a symlink at the leaf.
///
/// With `beneath`, `name` is one component, and the caller checks it.
/// Without `beneath`, `name` can have more than one component, and the
/// kernel follows a symlink at a component before the leaf.
///
/// On macOS the function opens the entry with `O_SYMLINK`, `O_RDONLY`,
/// `O_NONBLOCK`, and `O_NOCTTY`, and an error of the path comes from the
/// open. With `beneath`, the open is that of [`open_beneath`], which adds
/// `O_NOFOLLOW_ANY|O_RESOLVE_BENEATH`. Without `beneath`, it is one `openat`.
/// The open has the limits of an open for read: a socket gives
/// `EOPNOTSUPP`, an entry with no read permission gives `EACCES`, and the
/// open of a device node opens its device driver. For a symlink at the leaf,
/// the mode of the symlink itself counts, so a symlink with no read
/// permission for the process gives `EACCES`. Linux does not check the mode
/// of a symlink.
#[cfg(target_os = "macos")]
pub(super) fn link_entry<'fd>(
    dir: BorrowedFd<'fd>,
    name: &Path,
    beneath: bool,
) -> Result<LinkEntry<'fd>, Errno> {
    let fd = if beneath {
        open_beneath(dir, name, LINK_XATTR_OPEN, Mode::empty())?
    } else {
        rustix::fs::openat(dir, name, LINK_XATTR_OPEN, Mode::empty())?
    };
    Ok(LinkEntry(fd, PhantomData))
}

impl LinkEntry<'_> {
    /// Reads the list of the attribute names into `buf`, and gives the
    /// length of the list. A `buf` that is too small gives `ERANGE`.
    ///
    /// On Linux it is one `llistxattr`.
    #[cfg(target_os = "linux")]
    pub(super) fn list(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        rustix::fs::llistxattr(self.0.as_path(), buf)
    }

    /// Reads the list of the attribute names into `buf`, and gives the
    /// length of the list. A `buf` that is too small gives `ERANGE`.
    ///
    /// On macOS it is one `flistxattr`.
    #[cfg(target_os = "macos")]
    pub(super) fn list(&self, buf: &mut [u8]) -> Result<usize, Errno> {
        rustix::fs::flistxattr(&self.0, buf)
    }

    /// Returns the length of the list of the attribute names.
    ///
    /// On Linux it is one `llistxattr` with no buffer.
    #[cfg(target_os = "linux")]
    pub(super) fn list_query(&self) -> Result<usize, Errno> {
        rustix::fs::llistxattr_query(self.0.as_path())
    }

    /// Returns the length of the list of the attribute names.
    ///
    /// On macOS it is one `flistxattr` with no buffer.
    #[cfg(target_os = "macos")]
    pub(super) fn list_query(&self) -> Result<usize, Errno> {
        rustix::fs::flistxattr_query(&self.0)
    }

    /// Reads the value of the attribute `name` into `buf`, and gives the
    /// length of the value. A `buf` that is too small gives `ERANGE`.
    ///
    /// On Linux it is one `lgetxattr`.
    #[cfg(target_os = "linux")]
    pub(super) fn get(&self, name: &CStr, buf: &mut [u8]) -> Result<usize, Errno> {
        rustix::fs::lgetxattr(self.0.as_path(), name, buf)
    }

    /// Reads the value of the attribute `name` into `buf`, and gives the
    /// length of the value. A `buf` that is too small gives `ERANGE`.
    ///
    /// On macOS it is one `fgetxattr`.
    #[cfg(target_os = "macos")]
    pub(super) fn get(&self, name: &CStr, buf: &mut [u8]) -> Result<usize, Errno> {
        rustix::fs::fgetxattr(&self.0, name, buf)
    }

    /// Returns the length of the value of the attribute `name`.
    ///
    /// On Linux it is one `lgetxattr` with no buffer.
    #[cfg(target_os = "linux")]
    pub(super) fn get_query(&self, name: &CStr) -> Result<usize, Errno> {
        rustix::fs::lgetxattr_query(self.0.as_path(), name)
    }

    /// Returns the length of the value of the attribute `name`.
    ///
    /// On macOS it is one `fgetxattr` with no buffer.
    #[cfg(target_os = "macos")]
    pub(super) fn get_query(&self, name: &CStr) -> Result<usize, Errno> {
        rustix::fs::fgetxattr_query(&self.0, name)
    }

    /// Sets the attribute `name` to `value`.
    ///
    /// On Linux it is one `lsetxattr`.
    #[cfg(target_os = "linux")]
    pub(super) fn set(&self, name: &CStr, value: &[u8]) -> Result<(), Errno> {
        rustix::fs::lsetxattr(
            self.0.as_path(),
            name,
            value,
            rustix::fs::XattrFlags::empty(),
        )
    }

    /// Sets the attribute `name` to `value`.
    ///
    /// On macOS it is one `fsetxattr`.
    #[cfg(target_os = "macos")]
    pub(super) fn set(&self, name: &CStr, value: &[u8]) -> Result<(), Errno> {
        rustix::fs::fsetxattr(&self.0, name, value, rustix::fs::XattrFlags::empty())
    }
}

/// Returns the `AT_*` flags of a stat: no flag with `follow`, and
/// `AT_SYMLINK_NOFOLLOW` without it.
fn at_flags(follow: bool) -> rustix::fs::AtFlags {
    if follow {
        rustix::fs::AtFlags::empty()
    } else {
        rustix::fs::AtFlags::SYMLINK_NOFOLLOW
    }
}

/// Returns the [`Stat`] of the result `stx` of a `statx` call with the fields
/// [`STAT_FIELDS`].
///
/// The verity flag comes from the attributes word alone. The function does not
/// read the attribute mask, because btrfs sets the attribute and leaves it out
/// of the mask.
#[cfg(target_os = "linux")]
fn stat_from_statx(stx: &rustix::fs::Statx) -> Stat {
    let mode = u32::from(stx.stx_mode);
    Stat {
        file_type: FileType::from_raw_mode(mode),
        mode,
        uid: stx.stx_uid,
        gid: stx.stx_gid,
        size: stx.stx_size,
        dev: rustix::fs::makedev(stx.stx_dev_major, stx.stx_dev_minor),
        ino: stx.stx_ino,
        mtime_sec: stx.stx_mtime.tv_sec,
        mtime_nsec: stx.stx_mtime.tv_nsec,
        ctime_sec: stx.stx_ctime.tv_sec,
        ctime_nsec: stx.stx_ctime.tv_nsec,
        verity: stx
            .stx_attributes
            .contains(rustix::fs::StatxAttributes::VERITY),
    }
}

/// Returns the [`Stat`] of the result `st` of an `fstat` or `fstatat` call.
///
/// The device number is zero-extended from the 32 bits of `dev_t`, as
/// [`crate::raw_stat::dev_u64`] states. macOS has no fs-verity, so the verity
/// flag is `false`.
#[cfg(target_os = "macos")]
fn stat_from_stat(st: &rustix::fs::Stat) -> Stat {
    Stat {
        file_type: FileType::from_raw_mode(st.st_mode),
        mode: crate::raw_stat::mode_u32(st.st_mode),
        uid: st.st_uid,
        gid: st.st_gid,
        size: st.st_size.cast_unsigned(),
        dev: crate::raw_stat::dev_u64(st.st_dev),
        ino: st.st_ino,
        mtime_sec: st.st_mtime,
        mtime_nsec: nsec(st.st_mtime_nsec),
        ctime_sec: st.st_ctime,
        ctime_nsec: nsec(st.st_ctime_nsec),
        verity: false,
    }
}

/// Returns the nanoseconds `value` of a time of `struct stat` as a `u32`. The
/// kernel gives a value from 0 to 999,999,999, and each other value gives 0.
#[cfg(target_os = "macos")]
fn nsec(value: i64) -> u32 {
    u32::try_from(value).unwrap_or(0)
}

/// The tests of the macOS bodies.
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::os::fd::AsFd;

    use super::*;

    /// Makes `a/f`, a symlink `l_dir` to `a`, a symlink `l_file` to `a/f`,
    /// a symlink `a/l_leaf` to `f`, and a symlink `l_out` to an absolute path
    /// outside `dir`.
    fn make_links(dir: &super::super::TestDir) {
        use std::os::unix::fs::symlink;

        let base = dir.path();
        std::fs::create_dir(base.join("a")).unwrap();
        std::fs::write(base.join("a/f"), b"x").unwrap();
        symlink("a", base.join("l_dir")).unwrap();
        symlink("a/f", base.join("l_file")).unwrap();
        symlink("f", base.join("a/l_leaf")).unwrap();
        symlink(std::env::temp_dir(), base.join("l_out")).unwrap();
    }

    /// The flags of a read-only open of a file in these tests.
    const READ: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::CLOEXEC);

    #[test]
    fn open_beneath_refuses_a_symlink_at_an_inner_component_and_at_the_leaf() {
        use super::super::{FsError, Reason, TestDir, root};

        let dir = TestDir::new("os-links");
        make_links(&dir);
        let create = OFlags::RDWR
            .union(OFlags::CREATE)
            .union(OFlags::EXCL)
            .union(OFlags::NOFOLLOW)
            .union(OFlags::CLOEXEC);
        let cases = [
            ("l_dir/f", READ),
            ("l_file", READ),
            ("a/l_leaf", READ),
            ("l_out", READ.union(OFlags::DIRECTORY)),
            ("l_dir/new", create),
        ];
        for (path, flags) in cases {
            let result = open_beneath(dir.fd(), path, flags, Mode::from_raw_mode(0o600));
            assert!(matches!(result, Err(Errno::LOOP)), "{path}: {result:?}");
            assert!(
                matches!(
                    FsError::at(Errno::LOOP, path.to_owned()),
                    FsError::Invalid {
                        reason: Reason::Symlink,
                        ..
                    }
                ),
                "{path}"
            );
        }
        assert!(!dir.path().join("a/new").exists());
        assert!(open_beneath(dir.fd(), "a/f", READ, Mode::empty()).is_ok());

        let repo = root(&dir);
        for path in ["l_dir/f", "l_file"] {
            match repo.open_regular(path) {
                Err(FsError::Invalid {
                    reason: Reason::Symlink,
                    ..
                }) => {}
                other => panic!("{path}: {other:?}"),
            }
        }
        for path in ["l_dir/f", "l_dir/l_leaf"] {
            let results = [
                repo.lstat(path).map(drop),
                repo.exists(path).map(drop),
                repo.read_link(path, 64).map(drop),
            ];
            for result in results {
                match result {
                    Err(FsError::Invalid {
                        reason: Reason::Symlink,
                        ..
                    }) => {}
                    other => panic!("{path}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn open_beneath_refuses_a_path_that_leaves_the_handle() {
        use super::super::TestDir;

        let dir = TestDir::new("os-escape");
        make_links(&dir);
        for path in ["..", "../x", "a/../..", "a/../../x", "/", "/usr"] {
            let result = open_beneath(
                dir.fd(),
                path,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                Mode::empty(),
            );
            // The errno is `EACCES` on macOS 15.4 to 15.6, and `EXDEV` from
            // macOS 26.0.
            assert!(
                matches!(result, Err(e) if e == Errno::ACCESS || e == Errno::XDEV),
                "{path}: {result:?}"
            );
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        assert!(open_beneath(dir.fd(), "a/../a", flags, Mode::empty()).is_ok());
        assert!(open_beneath(dir.fd(), ".", flags, Mode::empty()).is_ok());
    }

    #[test]
    fn open_entry_gives_the_parent_and_the_leaf() {
        use super::super::TestDir;

        let dir = TestDir::new("os-entry");
        make_links(&dir);

        let entry = open_entry(dir.fd(), "a/l_leaf").unwrap();
        assert_eq!(entry.leaf, "l_leaf");
        assert_eq!(stat_entry(&entry).unwrap().file_type, FileType::Symlink);
        let entry = open_entry(dir.fd(), "l_file").unwrap();
        assert_eq!(entry.leaf, "l_file");
        assert_eq!(stat_entry(&entry).unwrap().file_type, FileType::Symlink);
        let entry = open_entry(dir.fd(), "a/f").unwrap();
        assert_eq!(stat_entry(&entry).unwrap().file_type, FileType::RegularFile);
        assert!(matches!(open_entry(dir.fd(), "l_dir/f"), Err(Errno::LOOP)));
        assert!(matches!(open_entry(dir.fd(), "a/none"), Err(Errno::NOENT)));
        assert!(matches!(open_entry(dir.fd(), "a/f/x"), Err(Errno::NOTDIR)));
    }

    #[test]
    fn walk_open_needs_search_permission_alone() {
        use std::os::unix::fs::PermissionsExt;

        use super::super::TestDir;

        let dir = TestDir::new("os-walk");
        let only_search = dir.path().join("x");
        std::fs::create_dir(&only_search).unwrap();
        std::fs::write(only_search.join("f"), b"x").unwrap();
        std::fs::set_permissions(&only_search, std::fs::Permissions::from_mode(0o100)).unwrap();
        let found = rustix::fs::openat(dir.fd(), "x", WALK_OPEN, Mode::empty())
            .and_then(|fd| file_type_at(fd.as_fd(), "f", false));
        // The removal of the test directory needs read permission on `x`.
        std::fs::set_permissions(&only_search, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(found.unwrap(), FileType::RegularFile);
    }

    /// Returns the stored name that [`leaf_name`] gives for `name` of `dir`
    /// if it is not `name`.
    fn other(dir: &super::super::TestDir, name: &str) -> Option<String> {
        match leaf_name(dir.fd(), name).unwrap() {
            LeafName::Other(stored) => Some(stored),
            LeafName::Same | LeafName::Absent => None,
        }
    }

    /// Returns the stored name of the one entry of `dir` that is not a
    /// directory.
    fn stored_file_name(dir: &super::super::TestDir) -> String {
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(Result::unwrap)
            .filter(|entry| !entry.file_type().unwrap().is_dir())
            .map(|entry| entry.file_name().into_string().unwrap())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        names.into_iter().next().unwrap()
    }

    #[test]
    fn other_name_gives_the_stored_name_of_a_case_or_normalization_variant() {
        use std::os::unix::fs::symlink;

        use super::super::{TestDir, assert_case_insensitive};

        let dir = TestDir::new("os-other-name");
        assert_case_insensitive(&dir);
        let base = dir.path();
        let composed = "\u{AC00}";
        let decomposed = "\u{1100}\u{1161}";
        // APFS keeps the composed name. HFS+ stores the decomposed form.
        std::fs::write(base.join(composed), b"x").unwrap();
        let stored = stored_file_name(&dir);
        assert!(stored == composed || stored == decomposed, "{stored:?}");
        let other_than = |name: &str| (stored != name).then(|| stored.clone());
        assert_eq!(other(&dir, composed), other_than(composed));
        assert_eq!(other(&dir, decomposed), other_than(decomposed));
        std::fs::remove_file(base.join(&stored)).unwrap();

        std::fs::write(base.join("Foo"), b"x").unwrap();
        std::fs::create_dir(base.join("Dir")).unwrap();
        symlink("absent", base.join("Link")).unwrap();
        for name in ["Foo", "Dir", "Link", "absent"] {
            assert_eq!(other(&dir, name), None, "{name}");
        }
        assert_eq!(leaf_name(dir.fd(), "absent").unwrap(), LeafName::Absent);
        assert_eq!(leaf_name(dir.fd(), "Foo").unwrap(), LeafName::Same);
        assert_eq!(other(&dir, "foo").as_deref(), Some("Foo"));
        assert_eq!(other(&dir, "FOO").as_deref(), Some("Foo"));
        assert_eq!(other(&dir, "dir").as_deref(), Some("Dir"));
        assert_eq!(other(&dir, "link").as_deref(), Some("Link"));
    }

    #[test]
    fn other_dir_name_gives_the_stored_name_of_a_new_directory() {
        use super::super::TestDir;

        let dir = TestDir::new("os-other-dir");
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let made = |name: &str| {
            rustix::fs::mkdirat(dir.fd(), name, Mode::from_raw_mode(0o755)).unwrap();
            let fd = open_beneath(dir.fd(), name, flags, Mode::empty()).unwrap();
            other_dir_name(dir.fd(), name, fd.as_fd()).unwrap()
        };
        assert_eq!(made("Dir"), None);
        // APFS keeps the composed name. HFS+ stores the decomposed form.
        let composed = "\u{AC00}";
        let found = made(composed);
        let listed: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .filter(|name| name != "Dir")
            .collect();
        assert_eq!(listed.len(), 1, "{listed:?}");
        assert_eq!(found, (listed[0] != composed).then(|| listed[0].clone()));
    }

    #[test]
    fn other_name_reads_the_directory_for_a_hard_link() {
        use super::super::{TestDir, assert_case_insensitive};

        let dir = TestDir::new("os-other-list");
        assert_case_insensitive(&dir);
        let base = dir.path();
        std::fs::write(base.join("Foo"), b"x").unwrap();
        std::fs::hard_link(base.join("Foo"), base.join("bar")).unwrap();

        // `getattrlistat` can give the other name of the inode. The read of
        // the directory finds the name of the lookup.
        assert_eq!(other(&dir, "bar"), None);
        assert_eq!(other(&dir, "Foo"), None);
        let found = other(&dir, "foo").unwrap();
        assert!(found == "Foo" || found == "bar", "{found}");

        // A symlink with two names, a temp name and the final name. A publish
        // that keeps an existing entry renames with `RENAME_EXCL`. On a volume
        // that refuses the flag, it puts the entry in place with `linkat`, and
        // the two names share the inode until the unlink of the temp name.
        // A writer out of band can also make such a link.
        std::os::unix::fs::symlink("target", base.join("tmp-link")).unwrap();
        rustix::fs::linkat(
            dir.fd(),
            "tmp-link",
            dir.fd(),
            "Link",
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();
        assert_eq!(leaf_name(dir.fd(), "Link").unwrap(), LeafName::Same);
        assert_eq!(leaf_name(dir.fd(), "tmp-link").unwrap(), LeafName::Same);
        let found = other(&dir, "link").unwrap();
        assert!(found == "Link" || found == "tmp-link", "{found}");
    }

    /// Opens the directory `name` of `dir` for a walk.
    fn walk_open(dir: BorrowedFd<'_>, name: &str) -> OwnedFd {
        rustix::fs::openat(dir, name, WALK_OPEN, Mode::empty()).unwrap()
    }

    /// Sets the mode of the entry `name` of `dir`.
    fn set_mode(dir: BorrowedFd<'_>, name: &str, mode: rustix::fs::RawMode) {
        rustix::fs::chmodat(
            dir,
            name,
            Mode::from_raw_mode(mode),
            rustix::fs::AtFlags::empty(),
        )
        .unwrap();
    }

    #[test]
    fn other_name_needs_no_permission_on_the_entry_and_no_read_of_the_parent() {
        use std::os::unix::net::UnixListener;

        use super::super::{TestDir, assert_case_insensitive};

        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: the root user reads a directory whatever its mode");
            return;
        }
        let dir = TestDir::new("os-other-locked");
        assert_case_insensitive(&dir);
        let base = dir.path().join("x");
        std::fs::create_dir(&base).unwrap();
        std::fs::write(base.join("Foo"), b"x").unwrap();
        std::fs::create_dir(base.join("Dir")).unwrap();
        crate::test_support::mkfifo(&base.join("Fifo"));
        // The path of a socket has a short length limit, so the bind uses a
        // short path and a rename moves the socket into place.
        let short = dir.path().join("s");
        let _socket = UnixListener::bind(&short).unwrap();
        std::fs::rename(&short, base.join("Sock")).unwrap();
        let x = walk_open(dir.fd(), "x");
        set_mode(x.as_fd(), "Foo", 0o000);
        set_mode(x.as_fd(), "Dir", 0o000);
        // Search permission alone: a read of the directory fails.
        set_mode(dir.fd(), "x", 0o100);

        let names = ["Foo", "Dir", "Fifo", "Sock"];
        let found: Vec<_> = names
            .iter()
            .map(|name| {
                let lower = name.to_lowercase();
                (leaf_name(x.as_fd(), name), leaf_name(x.as_fd(), &lower))
            })
            .collect();
        let absent = leaf_name(x.as_fd(), "absent");
        set_mode(dir.fd(), "x", 0o700);
        set_mode(x.as_fd(), "Foo", 0o600);
        set_mode(x.as_fd(), "Dir", 0o700);

        for (name, (same, lower)) in names.iter().zip(found) {
            assert_eq!(same, Ok(LeafName::Same), "{name}");
            assert_eq!(lower, Ok(LeafName::Other((*name).to_owned())), "{name}");
        }
        assert_eq!(absent, Ok(LeafName::Absent));
    }

    /// Makes a chain of directories below `dir` whose path is longer than
    /// `MAXPATHLEN`, 1024 bytes, and returns the last directory, open.
    fn long_chain(dir: &super::super::TestDir) -> OwnedFd {
        let component = "d".repeat(200);
        let mut at = walk_open(dir.fd(), ".");
        for _ in 0..6 {
            rustix::fs::mkdirat(&at, component.as_str(), Mode::from_raw_mode(0o755)).unwrap();
            at = walk_open(at.as_fd(), &component);
        }
        assert!(rustix::fs::getpath(&at).is_err());
        at
    }

    #[test]
    fn the_name_checks_work_below_a_path_longer_than_maxpathlen() {
        use super::super::{TestDir, assert_case_insensitive};

        let dir = TestDir::new("os-other-long");
        assert_case_insensitive(&dir);
        let deep = long_chain(&dir);
        let deep = deep.as_fd();
        let fd = rustix::fs::openat(
            deep,
            "Foo",
            OFlags::CREATE | OFlags::WRONLY,
            Mode::from_raw_mode(0o644),
        )
        .unwrap();
        drop(fd);
        rustix::fs::mkdirat(deep, "A", Mode::from_raw_mode(0o755)).unwrap();
        rustix::fs::mkdirat(
            walk_open(deep, "A").as_fd(),
            "B",
            Mode::from_raw_mode(0o755),
        )
        .unwrap();

        assert_eq!(leaf_name(deep, "Foo").unwrap(), LeafName::Same);
        assert_eq!(
            leaf_name(deep, "foo").unwrap(),
            LeafName::Other("Foo".to_owned())
        );
        assert_eq!(leaf_name(deep, "absent").unwrap(), LeafName::Absent);

        let a = walk_open(deep, "A");
        assert!(rustix::fs::getpath(&a).is_err());
        assert_eq!(other_dir_name(deep, "A", a.as_fd()).unwrap(), None);
        assert_eq!(
            other_dir_name(deep, "a", a.as_fd()).unwrap().as_deref(),
            Some("A")
        );

        let check = |path: &str| {
            let opened = rustix::fs::openat(deep, path, WALK_OPEN, Mode::empty()).unwrap();
            other_component(deep, path, opened.as_fd()).unwrap()
        };
        assert_eq!(check("A/B"), None);
        assert_eq!(check("A"), None);
        assert_eq!(check("a/B"), Some((1, "A".to_owned())));
        assert_eq!(check("A/b"), Some((3, "B".to_owned())));
    }

    #[test]
    fn other_component_gives_the_first_component_with_another_name() {
        use super::super::{TestDir, assert_case_insensitive};

        let dir = TestDir::new("os-other-component");
        assert_case_insensitive(&dir);
        std::fs::create_dir_all(dir.path().join("a/B/c")).unwrap();
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
        let check = |path: &str| {
            let opened = open_beneath(dir.fd(), path, flags, Mode::empty()).unwrap();
            other_component(dir.fd(), path, opened.as_fd()).unwrap()
        };
        assert_eq!(check("a/B/c"), None);
        assert_eq!(check("a/B"), None);
        assert_eq!(check("a"), None);
        assert_eq!(check("a/b/c"), Some((3, "B".to_owned())));
        assert_eq!(check("a/b"), Some((3, "B".to_owned())));
        assert_eq!(check("A/b/C"), Some((1, "a".to_owned())));
        assert_eq!(check("a/B/C"), Some((5, "c".to_owned())));
    }

    /// An exFAT disk image that `hdiutil` attaches at the directory `mnt` of
    /// a temp directory. The drop detaches it.
    struct ExfatImage {
        /// The directory of the image file and of the mount point.
        dir: super::super::TestDir,
        /// The device node of the attached image, for example `/dev/disk4`.
        device: Option<String>,
    }

    impl ExfatImage {
        /// Makes an exFAT disk image of 32 MiB and attaches it. If `hdiutil`
        /// fails, the function writes a note and gives `None`, and the
        /// caller skips the test. If `OSTRYA_REQUIRE_HDIUTIL` is set, a
        /// failure of `hdiutil` fails the test.
        fn new() -> Option<ExfatImage> {
            let dir = super::super::TestDir::new("os-exfat");
            std::fs::create_dir(dir.path().join("mnt")).unwrap();
            let image = dir.path().join("image.dmg");
            let mut made = ExfatImage { dir, device: None };
            let created = hdiutil(
                &[
                    "create",
                    "-quiet",
                    "-size",
                    "32m",
                    "-fs",
                    "ExFAT",
                    "-volname",
                    "ostrya-test",
                ],
                &image,
            );
            created.and_then(|_| made.attach()).map_or_else(
                |e| {
                    assert!(
                        std::env::var_os("OSTRYA_REQUIRE_HDIUTIL").is_none(),
                        "OSTRYA_REQUIRE_HDIUTIL is set and hdiutil fails: {e}"
                    );
                    eprintln!("skipped: hdiutil does not attach a disk image: {e}");
                    None
                },
                |()| Some(made),
            )
        }

        /// Attaches the image at the mount point.
        fn attach(&mut self) -> Result<(), String> {
            let point = self.point();
            let out = hdiutil(
                &[
                    "attach",
                    "-nobrowse",
                    "-mountpoint",
                    point.to_str().unwrap(),
                ],
                &self.dir.path().join("image.dmg"),
            )?;
            // The first word of the output is the device node of the image.
            self.device = out.split_whitespace().next().map(str::to_owned);
            Ok(())
        }

        /// Detaches the image and attaches it again, so that the kernel
        /// keeps no name of an entry of the volume.
        fn remount(&mut self) {
            assert!(self.detach(), "hdiutil does not detach the image");
            if let Err(e) = self.attach() {
                panic!("hdiutil does not attach the image again: {e}");
            }
        }

        /// Unmounts the volume and detaches the image. The result is `false`
        /// if the image stays attached.
        fn detach(&mut self) -> bool {
            let Some(device) = self.device.take() else {
                return true;
            };
            let ok = |command: &mut std::process::Command| {
                command.output().is_ok_and(|o| o.status.success())
            };
            (ok(std::process::Command::new("umount").arg(self.point()))
                && ok(std::process::Command::new("hdiutil").args(["detach", &device])))
                || ok(std::process::Command::new("hdiutil").args(["detach", "-force", &device]))
        }

        /// Returns the mount point.
        fn point(&self) -> std::path::PathBuf {
            self.dir.path().join("mnt")
        }
    }

    impl Drop for ExfatImage {
        fn drop(&mut self) {
            if !self.detach() {
                eprintln!("note: hdiutil does not detach {}", self.point().display());
            }
        }
    }

    /// Runs `hdiutil` with the arguments `args` and then `path`, and gives
    /// its standard output, or its standard error after a failure.
    fn hdiutil(args: &[&str], path: &Path) -> Result<String, String> {
        let output = std::process::Command::new("hdiutil")
            .args(args)
            .arg(path)
            .output()
            .map_err(|e| e.to_string())?;
        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).into_owned())
        } else {
            Err(String::from_utf8_lossy(&output.stderr).into_owned())
        }
    }

    #[test]
    fn the_name_checks_read_the_directory_on_a_volume_that_keeps_the_name_of_the_first_lookup() {
        let Some(mut image) = ExfatImage::new() else {
            return;
        };
        std::fs::write(image.point().join("Bar"), b"x").unwrap();
        std::fs::create_dir(image.point().join("Dir")).unwrap();
        image.remount();
        let point = image.point();
        let fd = rustix::fs::open(&point, WALK_OPEN, Mode::empty()).unwrap();
        // The first lookup after the mount uses the name in lower case. The
        // volume then gives that name for the entry until the unmount, and
        // the listing of the directory gives the name on disk.
        rustix::fs::statat(&fd, "bar", rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();
        let stat = rustix::fs::statat(&fd, "Bar", rustix::fs::AtFlags::SYMLINK_NOFOLLOW).unwrap();

        assert_eq!(leaf_name(fd.as_fd(), "Bar").unwrap(), LeafName::Same);
        assert_eq!(
            other_name(fd.as_fd(), "Bar", FileType::RegularFile, stat.st_ino).unwrap(),
            None
        );
        assert_eq!(
            leaf_name(fd.as_fd(), "BAR").unwrap(),
            LeafName::Other("Bar".to_owned())
        );
        assert_eq!(leaf_name(fd.as_fd(), "Dir").unwrap(), LeafName::Same);
        assert_eq!(leaf_name(fd.as_fd(), "absent").unwrap(), LeafName::Absent);
    }

    #[test]
    fn full_fsync_of_a_directory_succeeds() {
        use super::super::TestDir;

        // A full fsync works on the file system of the temp directory, so
        // the fallback to `fsync` does not hide a lost flush there.
        let dir = TestDir::new("os-fullfsync");
        rustix::fs::fcntl_fullfsync(dir.fd()).unwrap();
    }
}
