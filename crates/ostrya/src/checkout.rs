//! The checkout of a committed tree into a directory on the file system.
//!
//! [`Repo::checkout_at`] writes the tree of a commit, or a subpath of it, into
//! a destination directory. It applies the metadata that the repository mode
//! records. [`CheckoutOptions`] holds the options: a [`CheckoutMode`], an
//! [`OverwriteMode`], a subpath, the hardlink and whiteout switches, a
//! [`DevInoCache`] to fill, and a [`CheckoutFilterFn`].

use std::future::Future;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;

use futures_lite::AsyncReadExt;
use ostrya_core::{Checksum, Commit, DirMeta, ObjectType, RepoMode, Xattrs, loose_path};
use ostrya_rt::{File as RtFile, FileReader};
use rustix::fs::{AtFlags, Dir, FileType, Gid, Mode, OFlags, RenameFlags, Uid};
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::file::{FileKind, FileObject, Payload};
use crate::ingest::join_path;
use crate::modifier::{DevInoCache, FilterResult};
use crate::raw_stat;
use crate::read::{CommitState, object_path_error};
use crate::repo::Repo;
use crate::repo_fs::{self, FsError, Published};
use crate::tree::{Comp, RepoTree, TreeEntry};
use crate::write::{FileMeta, TempKind};

/// The permission-and-special-bit mask of an `st_mode` (`perm & 0o7777`).
const PERM_MASK: u32 = 0o7777;
/// The permission mask that a [`User`](CheckoutMode::User) checkout applies to
/// a regular file that it writes (`perm & 0o1777`).
///
/// The mask drops the setuid and setgid bits. It keeps the sticky bit and the
/// rwx bits, group write and other write included. Observed with a tree of
/// assorted special-bit modes, checked out with
/// `ostree checkout -U --force-copy` in each repository mode.
const USER_PERM_MASK: u32 = 0o1777;
/// The mask that [`bareuseronly_dirs`](CheckoutOptions::bareuseronly_dirs)
/// applies to the mode of a created directory.
///
/// Observed with a tree of thirteen directory modes, checked out with
/// `ostree checkout -M`: each result is `mode & 0o775`.
const BAREUSERONLY_DIR_MASK: u32 = 0o775;
/// The chunk size in which the identity comparison reads a destination file,
/// so that no whole file is in memory.
const HASH_CHUNK: usize = 64 * 1024;
/// The mode of a new directory while the checkout writes its children. The
/// final logical mode goes on after the children.
const TRANSIENT_DIR_MODE: u32 = 0o700;
/// The overlayfs opaque-directory marker. This entry clears the existing
/// content of the destination directory before the checkout writes the
/// committed entries.
const OPAQUE_MARKER: &str = ".wh..wh..opq";
/// The prefix of a Docker-style whiteout name. `.wh.<name>` removes `<name>`
/// from the destination directory.
const WHITEOUT_PREFIX: &str = ".wh.";
/// The prefix of an overlayfs passthrough whiteout name.
/// `.ostree-wh.<name>` becomes a character device 0:0 at `<name>`.
const PASSTHROUGH_PREFIX: &str = ".ostree-wh.";

/// The way a checkout applies ownership, permission bits, and xattrs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckoutMode {
    /// The checkout that applies all recorded metadata (`ostree checkout`).
    ///
    /// It sets the owner to the logical uid and gid, sets all logical
    /// permission bits, and applies the logical xattrs.
    ///
    /// On macOS, the checkout applies each logical xattr as a plain name,
    /// `security.*` and `trusted.*` names included. The macOS kernel gives
    /// these names no meaning. For example, `security.selinux` sets no label,
    /// and `security.capability` gives no capability.
    ///
    /// On macOS, the kernel adds the xattr `com.apple.provenance` to each
    /// entry that the checkout creates, and keeps its own value. The checkout
    /// does not apply a value of this xattr that the commit records, so each
    /// entry keeps the value of the kernel. A commit of the checkout tree does
    /// not record this xattr. Thus a commit of the checkout tree gives the
    /// checksums of the source commit only if the source commit does not
    /// record this xattr.
    ///
    /// On macOS, a symlink has its own permission bits. The checkout sets the
    /// logical permission bits on each symlink that it creates, with two
    /// exceptions:
    ///
    /// - In a `bare` repository, each symlink of the checkout has the mode of
    ///   the stored object. The store sets the logical permission bits on a
    ///   symlink object, and the checkout reads the mode of the object from
    ///   its inode.
    /// - In a `bare-user-only` repository, the checkout applies
    ///   [`User`](CheckoutMode::User), so it sets no symlink mode.
    #[default]
    None,
    /// The unprivileged checkout (`ostree checkout -U`), with no owner change
    /// and no xattrs.
    ///
    /// A regular file that the checkout writes loses the setuid and setgid
    /// bits and keeps the sticky bit. A directory keeps all three bits.
    ///
    /// A regular file that the checkout hardlinks keeps the mode of the object
    /// inode. In `bare-user`, that mode holds no special bit, so the file has
    /// no sticky bit. The `ostree` command gives the same result for the same
    /// commit.
    User,
}

/// The policy of a checkout for an existing destination entry.
///
/// [`Repo::checkout_at`] states the rules for type conflicts and for symlinks
/// at directory names.
///
/// On macOS, a file system can find one entry for names that differ only in
/// letter case or in Unicode normalization. APFS does this by default. Under
/// [`UnionFiles`](OverwriteMode::UnionFiles),
/// [`AddFiles`](OverwriteMode::AddFiles), and
/// [`UnionIdentical`](OverwriteMode::UnionIdentical), the checkout makes sure
/// that an existing entry has the name of the tree entry byte for byte. If the
/// names differ, the checkout fails with [`Error::Checkout`], before it
/// changes the entry. The message names the tree entry, and the existing
/// entry if the checkout can tell its name. The rule applies to a file, a symlink, and a directory, and to
/// these cases:
///
/// - Two names of one tree directory find one entry, for example `Aa` and
///   `aa`.
/// - A tree name finds an entry that was in the destination before the
///   checkout, for example `Aa` finds `aa`.
/// - The name that a whiteout marker of
///   [`process_whiteouts`](CheckoutOptions::process_whiteouts) removes finds
///   an entry of another name, for example `.wh.aa` finds `Aa`. The checkout
///   does not remove that entry.
///
/// On a volume that stores names in another form, such as HFS+, a union
/// checkout refuses an existing entry whose stored name differs from the
/// name of the tree entry byte for byte.
///
/// To compare the names, the checkout reads the names of a destination
/// directory when it first finds an existing entry in that directory. So the
/// checkout needs read permission on each destination directory that it
/// reuses. If a reused directory gives no read permission, the checkout
/// fails with [`Error::Io`] (`EACCES`) at the first existing entry in it.
/// The rule does not apply to the destination root and to the destination
/// directory of a file [`subpath`](CheckoutOptions::subpath), because the
/// caller names these paths. [`None`](OverwriteMode::None) refuses each
/// existing entry, so it reads no names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OverwriteMode {
    /// Each collision with an existing entry is an error (`ostree checkout`).
    #[default]
    None,
    /// Existing files are overwritten and new entries are added
    /// (`ostree checkout --union`).
    ///
    /// Existing directories stay and the checkout writes into them. An
    /// existing entry that the tree does not hold stays in place.
    UnionFiles,
    /// Only absent entries are added (`ostree checkout --union-add`).
    ///
    /// Existing files and directories stay as they are.
    AddFiles,
    /// New entries are added, and existing entries must match the tree.
    ///
    /// This mode is `ostree checkout --union-identical`.
    ///
    /// An existing entry that matches stays in place. An existing entry that
    /// does not match is an [`Error::Checkout`]. An entry matches by these
    /// rules, observed with the `ostree` command:
    ///
    /// - A regular file matches if it is the inode of the loose object. It also
    ///   matches if its file-object checksum equals the checksum of the object
    ///   and its permission bits equal those of the loose object inode.
    /// - A symlink matches if its target is the same.
    /// - A directory stays with no comparison, as under the other union modes.
    /// - At the name of a passthrough whiteout device, the checkout keeps an
    ///   existing entry of any type, with no comparison. This is the one place
    ///   where the rules do not run.
    /// - An entry of another type than the tree entry does not match.
    ///
    /// The checksum reduces the metadata of the destination as the repository
    /// mode reduces an ingested entry. In `bare-user-only`, it drops the owner
    /// and the xattrs and masks the permission bits. The comparison does not
    /// read the modification time or the link count.
    ///
    /// This mode needs
    /// [`require_hardlinks`](CheckoutOptions::require_hardlinks). If the flag
    /// is clear, the checkout fails with [`Error::Checkout`] before it touches
    /// the destination. The `ostree` command demands the same pairing.
    UnionIdentical,
}

/// A filter that decides which paths a checkout writes.
///
/// The path starts at the checkout root, has a leading slash, and has no
/// trailing slash. The root itself is `/`. The [`FileMeta`] holds the recorded
/// metadata of the entry: the dirmeta of a directory, or the file object of a
/// file or a symlink. Its `mode` gives the type of the entry.
///
/// The checkout loads the metadata object before it calls the filter, so a
/// pruned entry still costs the load of its own metadata.
///
/// The filter decides the checkout root, each directory entry, and each file
/// and symlink entry of the walk. A [`Skip`](FilterResult::Skip) on the root
/// writes nothing and creates no destination. A [`Skip`](FilterResult::Skip)
/// on a directory prunes its whole subtree.
///
/// Two sites do not call the filter:
///
/// - the single file or symlink that a
///   [`subpath`](CheckoutOptions::subpath) names
/// - the clear of the opaque whiteout marker, which is a pass of the directory
///   walk over the names in the destination
///
/// The filter decides a file entry before the whiteout verdict. A
/// [`Skip`](FilterResult::Skip) on the path of a marker entry removes nothing
/// and writes no device.
pub type CheckoutFilterFn = Box<dyn FnMut(&Path, &FileMeta) -> FilterResult + Send>;

/// The options of [`Repo::checkout_at`].
///
/// A caller creates the options with [`new`](CheckoutOptions::new) or
/// [`Default`] and sets the fields. `checkout_at` takes the options by `&mut`.
/// The filter runs through this exclusive borrow, and the checkout fills the
/// devino cache in place.
pub struct CheckoutOptions {
    /// The checkout mode.
    pub mode: CheckoutMode,
    /// The policy for an existing destination entry.
    pub overwrite: OverwriteMode,
    /// A path in the commit tree to check out as the destination root.
    ///
    /// A path with no name component names the whole tree. A path with a name
    /// component and a `..` component names nothing, because no directory
    /// holds a `..` entry. The checkout refuses such a path with
    /// [`Error::SubpathNotFound`]. If a component before the first `..` names
    /// a file or a symlink, the refusal is [`Error::SubpathNotADirectory`].
    pub subpath: Option<PathBuf>,
    /// `true` to fsync each directory and each new regular file of the checkout.
    ///
    /// A hardlinked file, a symlink, and a whiteout device get no fsync. The
    /// default is `false`. `ostrya checkout` reads the value from
    /// `[core] fsync` of the repository, narrowed by `--fsync`.
    pub enable_fsync: bool,
    /// `true` to copy each object and make no hardlink.
    ///
    /// Outside an `archive` repository, the copy still tries a clone of the
    /// loose object first: a `FICLONE` reflink on Linux, and an `fclonefileat`
    /// clone on macOS. [`Repo::checkout_at`] states the copy.
    pub force_copy: bool,
    /// `true` to refuse each entry that the checkout must copy
    /// (`ostree checkout -H`).
    ///
    /// The refusal comes at the entry, so a tree that holds no such entry is
    /// written whole. A directory never needs a copy. A zero-length regular
    /// file needs no copy either, because each mode writes it as a new file.
    ///
    /// The checkout refuses each destination directory on another file system
    /// than the repository, before it writes an entry into that directory. The
    /// two refusals are [`Error::RequireHardlinks`] and
    /// [`Error::HardlinkAcrossDevices`].
    /// [`Repo::checkout_at`] states the cases that need a copy.
    ///
    /// This flag and [`force_copy`](CheckoutOptions::force_copy) exclude each
    /// other. If both are set, the checkout fails with [`Error::Checkout`]
    /// before it touches the destination. [`OverwriteMode::UnionIdentical`]
    /// needs this flag.
    pub require_hardlinks: bool,
    /// `true` to reduce each directory that the checkout creates to
    /// `mode & 0o775` (`ostree checkout -M`).
    ///
    /// A directory that the checkout reuses keeps its own mode. The flag has
    /// no effect on regular files and symlinks.
    pub bareuseronly_dirs: bool,
    /// `true` to process Docker-style whiteouts (`.wh.<name>` and
    /// `.wh..wh..opq`).
    ///
    /// If the flag is `false`, the checkout writes them as ordinary files. If
    /// the flag is `true`:
    ///
    /// - `.wh.<name>` removes `<name>` and its subtree from the destination
    ///   directory. A `.wh.` with no name is an [`Error::Checkout`]. On macOS,
    ///   under a union mode, an entry whose name differs from `<name>` in
    ///   letter case or in Unicode normalization is an [`Error::Checkout`],
    ///   and the entry stays. [`OverwriteMode`] states this rule.
    /// - `.wh..wh..opq` clears the existing content of the destination
    ///   directory before the checkout writes the committed entries.
    /// - The checkout does not write a marker under its own name.
    ///
    /// Only a regular-file entry acts as a marker. The checkout writes an
    /// entry of another type with a marker name as it is, as the `ostree`
    /// command does. The clear checks the names of all file entries, so a
    /// symlink named `.wh..wh..opq` clears the directory and is then written.
    ///
    /// A [`subpath`](CheckoutOptions::subpath) that names a marker gets the
    /// same verdict, so the checkout never writes the marker under its own
    /// name. A subpath that names `.wh..wh..opq` drops the entry and clears
    /// nothing. The `ostree` command gives the same result.
    ///
    /// Under [`OverwriteMode::UnionFiles`], this flag also replaces an
    /// existing entry whose type differs from the tree entry.
    /// [`Repo::checkout_at`] states this rule.
    pub process_whiteouts: bool,
    /// `true` to process overlayfs passthrough whiteouts.
    ///
    /// A regular-file entry named `.ostree-wh.<name>` becomes a character
    /// device 0:0 at `<name>`. The checkout does not write the entry under its
    /// own name. A `.ostree-wh.` with no name is an [`Error::Checkout`].
    ///
    /// The device gets the permission bits of the marker. Under
    /// [`CheckoutMode::None`], it also gets the owner and the xattrs of the
    /// marker. The process umask reduces the bits at `mknodat`, as it does for
    /// the `ostree` command. [`CheckoutMode::None`] then applies the recorded
    /// mode in full, so the umask stays in effect under
    /// [`CheckoutMode::User`] only.
    ///
    /// macOS has no overlayfs whiteout device, so on macOS
    /// [`Repo::checkout_at`] refuses this flag with [`Error::Unsupported`].
    pub process_passthrough_whiteouts: bool,
    /// A devino cache to fill.
    ///
    /// For each regular file, the checkout records the `(st_dev, st_ino)` of
    /// the destination against the checksum, when it writes or links the file.
    /// A later commit under
    /// [`DEVINO_CANONICAL`](crate::modifier::CommitModifierFlags::DEVINO_CANONICAL)
    /// reads the cache.
    pub devino_cache: Option<DevInoCache>,
    /// A filter that includes or prunes entries by path.
    ///
    /// [`CheckoutFilterFn`] states the paths that the filter gets and the sites
    /// that it does not reach.
    pub filter: Option<CheckoutFilterFn>,
}

impl Default for CheckoutOptions {
    fn default() -> CheckoutOptions {
        CheckoutOptions {
            mode: CheckoutMode::None,
            overwrite: OverwriteMode::None,
            subpath: None,
            enable_fsync: false,
            force_copy: false,
            require_hardlinks: false,
            bareuseronly_dirs: false,
            process_whiteouts: false,
            process_passthrough_whiteouts: false,
            devino_cache: None,
            filter: None,
        }
    }
}

impl CheckoutOptions {
    /// Creates options for the given checkout mode, with all other fields at
    /// their defaults.
    pub fn new(mode: CheckoutMode) -> CheckoutOptions {
        CheckoutOptions {
            mode,
            ..CheckoutOptions::default()
        }
    }
}

/// Methods that check out the tree of a commit.
impl Repo {
    /// Checks out the tree of `commit` into `dest_path` under `dest_dir`.
    ///
    /// `opts` holds the checkout mode, the overwrite policy, and the other
    /// options.
    ///
    /// `dest_path` names the destination root relative to `dest_dir`. Its
    /// parent components must exist. If `dest_path` is `.` or empty, the
    /// checkout writes into `dest_dir` itself. It then creates no root
    /// directory and applies no metadata to `dest_dir`.
    ///
    /// The per-file work (metadata, reflink, hardlink, rename) runs on the
    /// blocking pool.
    ///
    /// # Subpath
    ///
    /// If [`subpath`](CheckoutOptions::subpath) is `None`, the checkout writes
    /// the whole commit tree. The destination root gets the dirmeta of the
    /// tree root. If the subpath names a directory, the checkout writes that
    /// subtree, and the destination root gets its dirmeta. If the subpath names
    /// a file or a symlink, the checkout creates the destination directory and
    /// puts the object in it under its own name.
    ///
    /// # Hardlinks and copies
    ///
    /// The checkout hardlinks the loose object of a regular file if the object
    /// inode already holds the metadata that the destination needs. Otherwise
    /// it copies the object. A hardlink keeps the mode of the object inode as
    /// it is. A regular file gets a hardlink in these cases:
    ///
    /// - `bare` under [`CheckoutMode::None`]
    /// - `bare-user` under [`CheckoutMode::User`]
    /// - `bare-user-only` under either checkout mode
    ///
    /// A symlink gets a hardlink only in `bare` under [`CheckoutMode::None`].
    /// In all other cases, the checkout creates the symlink again.
    /// [`force_copy`](CheckoutOptions::force_copy) stops all hardlinks. If a
    /// hardlink crosses a file system (`EXDEV`), the checkout copies the
    /// object.
    ///
    /// A `bare-user-only` repository always gets a
    /// [`User`](CheckoutMode::User) checkout, whatever mode `opts` holds. Its
    /// objects carry no owner and no xattrs, and the object inode already holds
    /// the canonical mode.
    ///
    /// The checkout writes a zero-length object as a new file in each mode. The
    /// destination file has its own inode with a link count of 1. The `ostree`
    /// command does the same, so the link counts of both destinations agree
    /// entry for entry.
    ///
    /// A copy streams the payload through [`FileObject::reader`] in bounded
    /// chunks, so no whole object is in memory. For an object that is not in
    /// an `archive` repository, the copy first tries a clone of the loose
    /// object. On Linux the clone is a `FICLONE` reflink into a new temp file.
    /// On macOS it is an `fclonefileat` clone of the object to a new temp
    /// file, which shares the blocks of the object when the destination is on
    /// the volume of the repository. The `fclonefileat` clone keeps the access
    /// and modification times and the file flags of the object. The checkout
    /// removes from it each xattr of the object, such as `user.ostreemeta` of a
    /// `bare-user` object, and then applies the metadata of the checkout mode.
    /// If the clone fails with `EXDEV`, `ENOTSUP`, or `EOPNOTSUPP`, for
    /// example for a destination on another volume, the copy writes the
    /// bytes. The copy also writes the bytes of an object that is immutable or
    /// append-only, such as from `chflags uchg`, and makes no clone of it.
    /// Each other error of the clone fails the checkout.
    ///
    /// The checkout creates each directory with `mkdir` and never links one. A
    /// new directory gets its full logical mode after the checkout writes its
    /// children, so a restrictive mode does not block these writes. A directory
    /// that the checkout reuses keeps its own metadata.
    ///
    /// # Required hardlinks
    ///
    /// Under [`require_hardlinks`](CheckoutOptions::require_hardlinks), the
    /// checkout refuses each entry that it must copy, with
    /// [`Error::RequireHardlinks`]. The refusal comes before the overwrite
    /// policy, so the checkout also refuses an entry that a union mode keeps or
    /// skips. The whiteout verdict comes first, so a marker still removes its
    /// name or writes its device. The `ostree` command uses the same order.
    ///
    /// The refusal tables, observed with a one-byte-file commit and a
    /// symlink-only commit, checked out of each repository mode under both
    /// checkout modes:
    ///
    /// - A regular file of non-zero length is refused in each case that has no
    ///   hardlink.
    /// - A symlink is refused in `archive` under either checkout mode and in
    ///   `bare` under [`User`](CheckoutMode::User). `bare-user` under
    ///   [`None`](CheckoutMode::None) creates the symlink again and does not
    ///   refuse it.
    ///
    /// The `ostree` command does not write `bare-user-shared` and
    /// `bare-user-private`, and the tables do not include these modes. For
    /// them, Ostrya applies its own rules. `bare-user-shared` and
    /// `bare-user-private` store a symlink as `bare-user` does, and the
    /// checkout creates it again. These modes refuse no symlink.
    ///
    /// The checkout also compares the device of each directory that the walk
    /// enters with the device of the object store. This includes the
    /// destination root and each directory below it, new or reused. If the
    /// devices differ, the checkout fails with [`Error::HardlinkAcrossDevices`]
    /// before it reads or writes anything in that directory. An empty directory
    /// fails all the same.
    ///
    /// The check comes after the checkout creates the directory, as in the
    /// `ostree` command, so both leave the same destination. Observed with a
    /// commit whose subtree sits behind a destination symlink to a second file
    /// system, checked out with `-H`. The `ostree` command refuses whatever the
    /// subtree holds, in each repository mode.
    ///
    /// A file or symlink subpath reaches no directory walk, so it gets no
    /// device check. If its link fails with `EXDEV`, the checkout fails with
    /// [`Error::HardlinkAcrossDevices`]. The `ostree` command writes a
    /// zero-length file into a destination on another file system at exit 0,
    /// and refuses the other shapes at the link.
    ///
    /// # Existing destination
    ///
    /// A union mode follows a symlink at a directory name, the destination root
    /// included. The checkout writes into the directory that the link resolves
    /// to, also outside the destination tree. The `ostree` command does the
    /// same. If the link resolves to nothing, to a non-directory, or to itself,
    /// the open fails with an I/O error.
    ///
    /// Where the tree holds a directory, an existing entry of another type is
    /// an [`Error::Checkout`] in each overwrite mode. A symlink that a union
    /// mode follows is the exception. Under
    /// [`OverwriteMode::UnionFiles`], an existing directory where the tree
    /// holds a file or a symlink is an [`Error::Checkout`] too. The `ostree`
    /// command fails there with `renameat(...): Is a directory`.
    ///
    /// If [`process_whiteouts`](CheckoutOptions::process_whiteouts) is set
    /// under [`OverwriteMode::UnionFiles`], the checkout removes such an
    /// entry, with its subtree, and writes the tree entry in its place. For a
    /// symlink at a directory name, it removes the link alone, and the
    /// directory that the link resolves to stays. This rule does not apply to
    /// the destination directory of a file subpath or to a passthrough
    /// whiteout device.
    ///
    /// On macOS, a union mode refuses an existing entry whose name differs
    /// from the name of the tree entry, or from the name that a whiteout
    /// marker removes, in letter case or in Unicode normalization. The
    /// refusal comes before the rules above and before the removal of a
    /// whiteout marker, so the checkout does not replace, keep, follow, or
    /// remove such an entry. [`OverwriteMode`] states this rule.
    ///
    /// # Cancellation
    ///
    /// To cancel the checkout, drop the returned future. The checkout stops at
    /// the point where it waits. The destination keeps each change that the
    /// checkout made before the drop. A step that already runs on the blocking
    /// pool runs to its end. With the `tokio` feature, a step that waits for a
    /// thread of the pool also runs. So one more step can change the
    /// destination after the drop. That step can write, replace, or remove an
    /// entry, clear a directory, or change the metadata of a directory.
    ///
    /// If the file system does not support `O_TMPFILE`, and on macOS, which
    /// has no `O_TMPFILE`, a copy writes a named temp file in the destination
    /// directory. The checkout removes that file when the future drops, or
    /// shortly after on the blocking pool. A process that exits or is killed
    /// before that can leave a file whose name starts with `.ostrya-tmp-` in
    /// the destination.
    ///
    /// # Errors
    ///
    /// - [`Error::Checkout`] if
    ///   [`OverwriteMode::UnionIdentical`] is set with
    ///   [`require_hardlinks`](CheckoutOptions::require_hardlinks) clear, or if
    ///   `require_hardlinks` and [`force_copy`](CheckoutOptions::force_copy)
    ///   are both set. These two checks run before the checkout touches the
    ///   destination.
    /// - [`Error::Unsupported`] on macOS if
    ///   [`process_passthrough_whiteouts`](CheckoutOptions::process_passthrough_whiteouts)
    ///   is set. This check runs before the checkout touches the destination.
    /// - [`Error::Checkout`] if the commit is [`CommitState::Partial`].
    /// - [`Error::Checkout`] if the subpath names a file or a symlink and
    ///   `dest_path` has no final name.
    /// - [`Error::Checkout`] if the final name of `dest_path` is not valid
    ///   UTF-8.
    /// - [`Error::Checkout`] if a destination entry collides under the
    ///   overwrite policy, or has a type that the policy does not replace.
    /// - [`Error::Checkout`] if a destination entry does not match under
    ///   [`OverwriteMode::UnionIdentical`].
    /// - [`Error::Checkout`] on macOS if, under a union mode, an existing
    ///   destination entry has a name that differs from the name of the tree
    ///   entry, or from the name that a whiteout marker removes, only in
    ///   letter case or in Unicode normalization.
    /// - [`Error::Checkout`] if a whiteout marker names no entry, or if an
    ///   xattr of a passthrough whiteout device cannot be set.
    /// - [`Error::SubpathNotFound`] if the subpath names no entry.
    /// - [`Error::SubpathNotADirectory`] if the subpath runs through an entry
    ///   that is not a directory.
    /// - [`Error::RequireHardlinks`] if `require_hardlinks` is set and an entry
    ///   needs a copy.
    /// - [`Error::HardlinkAcrossDevices`] if `require_hardlinks` is set and a
    ///   destination directory or the link of a file subpath is on another
    ///   file system.
    /// - [`Error::ObjectNotFound`] if the commit, a dirtree, a dirmeta, or a
    ///   file object is not in the object store.
    /// - [`Error::Core`] or [`Error::InvalidFormat`] if an object does not
    ///   parse.
    /// - [`Error::InvalidFormat`] if the name of a destination entry to remove
    ///   is not valid UTF-8.
    /// - [`Error::InvalidFormat`] if the name of an xattr that the checkout
    ///   applies to a file, a symlink, or a directory is not valid UTF-8.
    /// - [`Error::Io`] for an I/O error from the file system.
    ///
    /// # Examples
    ///
    /// ```no_run
    /// # async fn run() -> ostrya::Result<()> {
    /// use std::os::fd::AsFd;
    ///
    /// use ostrya::Repo;
    /// use ostrya::checkout::{CheckoutMode, CheckoutOptions};
    ///
    /// let repo = Repo::open("/srv/repo".as_ref()).await?;
    /// let rev = repo.resolve_rev("exampleos/stable", false).await?;
    /// if let Some(commit) = rev {
    ///     let dest = std::fs::File::open("/srv/checkouts")?;
    ///     let mut opts = CheckoutOptions::new(CheckoutMode::User);
    ///     let path = "stable".as_ref();
    ///     repo.checkout_at(&mut opts, dest.as_fd(), path, &commit).await?;
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn checkout_at(
        &self,
        opts: &mut CheckoutOptions,
        dest_dir: BorrowedFd<'_>,
        dest_path: &Path,
        commit: &Checksum,
    ) -> Result<()> {
        let policy = Policy::new(self.mode(), opts);
        // The `ostree` command takes `--union-identical` only together with
        // `--require-hardlinks`, so a checkout under it makes hardlinks. These
        // two refusals read the options alone and do no I/O. The per-entry
        // `require_hardlinks` refusal decides which repository mode and
        // checkout mode can hardlink, as in the `ostree` command. So a tree
        // that holds no entry that needs a copy is written whole under
        // `UnionIdentical`.
        if policy.overwrite == OverwriteMode::UnionIdentical && !policy.require_hardlinks {
            return Err(Error::Checkout(
                "union-identical requires require_hardlinks".into(),
            ));
        }
        if policy.require_hardlinks && policy.force_copy {
            return Err(Error::Checkout(
                "require_hardlinks and force_copy are mutually exclusive".into(),
            ));
        }
        #[cfg(target_os = "macos")]
        if policy.process_passthrough_whiteouts {
            return Err(passthrough_unsupported());
        }
        let (commit_obj, state) = self.load_commit(commit).await?;
        if state == CommitState::Partial {
            return Err(Error::Checkout(format!(
                "commit {} is partial; checkout needs a complete commit",
                commit.to_hex()
            )));
        }
        let target = resolve_target(self, &commit_obj, opts.subpath.as_deref()).await?;

        match target {
            Target::Dir { dirtree, dirmeta } => {
                let dm = self.load_dirmeta(&dirmeta).await?;
                // The filter decides the root before the checkout touches the
                // destination path. A pruned root writes nothing, creates no
                // destination, and reads nothing of the parent of the
                // destination.
                if let Some(filter) = &mut opts.filter {
                    let fm = FileMeta {
                        uid: dm.uid,
                        gid: dm.gid,
                        mode: dm.mode,
                        xattrs: dm.xattrs.clone(),
                    };
                    if filter(Path::new("/"), &fm) == FilterResult::Skip {
                        return Ok(());
                    }
                }
                let (parent_fd, name) = open_dest_parent(dest_dir, dest_path)?;
                // The caller names the destination root, so its name gets no
                // check against the names of the parent.
                let (dir_fd, fresh) = match &name {
                    Some(n) => create_dest_dir(
                        parent_fd.as_fd(),
                        n,
                        policy.overwrite,
                        widens_type_conflict(policy),
                        None,
                    )?,
                    None => (parent_fd.as_fd().try_clone_to_owned()?, false),
                };
                checkout_dir(
                    self,
                    opts,
                    policy,
                    DirNode {
                        dir_fd,
                        dirtree,
                        dirmeta: dm,
                        fresh,
                        base_path: "/".to_owned(),
                    },
                )
                .await?;
            }
            Target::File {
                name: entry_name,
                checksum,
            } => {
                let (parent_fd, name) = open_dest_parent(dest_dir, dest_path)?;
                let dir_name = name.ok_or_else(|| {
                    Error::Checkout("a file subpath needs a named destination directory".into())
                })?;
                // The widening of the whiteout switch does not reach the
                // destination directory of a file target. The caller names
                // that directory, so its name gets no check against the names
                // of the parent.
                let (dir_fd, _fresh) =
                    create_dest_dir(parent_fd.as_fd(), &dir_name, policy.overwrite, false, None)?;
                // The file itself gets the check, over a list of one name.
                let entries = [(entry_name, checksum)];
                let (entry_name, checksum) = &entries[0];
                let mut names = DestNames::new(&entries, &[], "/");
                // A single file or symlink target reaches no directory walk, so
                // it gets no device check before the write. The `ostree`
                // command writes a zero-length file at exit 0 into a
                // destination on another file system. It refuses the other
                // shapes at the link. The `EXDEV` arms of `place_regular` and
                // `place_symlink` make that refusal.
                let (obj, payload) = load_entry(self, policy, checksum).await?;
                let entry = Entry { obj: &obj, payload };
                checkout_entry(
                    self,
                    opts,
                    policy,
                    dir_fd.as_fd(),
                    entry_name,
                    entry,
                    &mut names,
                )
                .await?;
                if policy.enable_fsync {
                    fsync_dir(dir_fd).await?;
                }
            }
        }
        Ok(())
    }
}

/// The resolved node that a checkout writes as its destination root.
enum Target {
    /// A directory subtree: its dirtree and dirmeta checksums.
    Dir {
        dirtree: Checksum,
        dirmeta: Checksum,
    },
    /// A single file or symlink: its name in the tree and its content checksum.
    File { name: String, checksum: Checksum },
}

/// Resolves the checkout target in a commit tree, with an optional subpath.
///
/// An absent subpath or a root subpath selects the whole tree. The function
/// resolves any other subpath through the tree, and a subpath that does not
/// resolve is an error.
///
/// A value that names no entry is [`Error::SubpathNotFound`]. A value that
/// runs through an entry that is not a directory is
/// [`Error::SubpathNotADirectory`]. The `ostree` command makes the same split,
/// and `ostrya checkout --allow-noent` acts on it.
async fn resolve_target(repo: &Repo, commit: &Commit, subpath: Option<&Path>) -> Result<Target> {
    let root = Target::Dir {
        dirtree: commit.root_dirtree,
        dirmeta: commit.root_dirmeta,
    };
    let Some(sub) = subpath else {
        return Ok(root);
    };
    if is_root_path(sub) {
        return Ok(root);
    }
    let tree = RepoTree::from_parts(repo.clone(), commit.root_dirtree, commit.root_dirmeta);
    match tree.lookup(sub).await? {
        Some(TreeEntry::Dir { tree, .. }) => Ok(Target::Dir {
            dirtree: *tree.dirtree_checksum(),
            dirmeta: *tree.dirmeta_checksum(),
        }),
        Some(TreeEntry::File { name, checksum }) => Ok(Target::File { name, checksum }),
        None => Err(unresolved_subpath(&tree, sub).await),
    }
}

/// Returns the refusal for a subpath that resolved to nothing.
///
/// The walk descends the leading components of the value one at a time. If a
/// component names an entry that is not a directory, the value runs through a
/// non-directory. Every other result means that the value names nothing. The
/// walk splits the components as [`RepoTree::lookup`](crate::RepoTree::lookup)
/// does, so the walk stops where the lookup stopped.
async fn unresolved_subpath(tree: &RepoTree, sub: &Path) -> Error {
    let not_found = || Error::SubpathNotFound(sub.to_path_buf());
    let components = crate::tree::normalize(sub);
    let Some(leading) = components.len().checked_sub(1) else {
        return not_found();
    };
    let mut current = tree.clone();
    for component in &components[..leading] {
        let Comp::Normal(component) = component else {
            // A `..` component. No directory holds an entry of this name, so
            // the value names nothing, whatever follows it.
            return not_found();
        };
        match current.lookup(Path::new(component)).await {
            Ok(Some(TreeEntry::Dir { tree, .. })) => current = tree,
            Ok(Some(TreeEntry::File { .. })) => {
                return Error::SubpathNotADirectory(sub.to_path_buf());
            }
            Ok(None) => return not_found(),
            // A failed lookup keeps its own error. If the walk reported it as
            // an absent subpath, `ostrya checkout --allow-noent` can turn a
            // read or decode failure into exit 0.
            Err(e) => return e,
        }
    }
    not_found()
}

/// Returns `true` if a path has no name component, so it names the tree root.
pub(crate) fn is_root_path(p: &Path) -> bool {
    use std::path::Component;
    !p.components().any(|c| matches!(c, Component::Normal(_)))
}

/// Opens the parent directory of `dest_path` relative to `dest_dir`, and
/// returns it with the name of the final component.
///
/// A `.` or empty `dest_path` has no final component, so the function returns
/// `dest_dir` itself with no name.
fn open_dest_parent(
    dest_dir: BorrowedFd<'_>,
    dest_path: &Path,
) -> Result<(OwnedFd, Option<String>)> {
    match dest_path.file_name() {
        Some(name) => {
            let name = name
                .to_str()
                .ok_or_else(|| Error::Checkout("destination name is not valid UTF-8".into()))?
                .to_owned();
            let parent_fd = match dest_path.parent() {
                Some(p) if !p.as_os_str().is_empty() => rustix::fs::openat(
                    dest_dir,
                    p,
                    OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
                    Mode::empty(),
                )?,
                _ => dest_dir.try_clone_to_owned()?,
            };
            Ok((parent_fd, Some(name)))
        }
        None => Ok((dest_dir.try_clone_to_owned()?, None)),
    }
}

/// The boxed future of the recursive directory walk. Async recursion needs
/// indirection, so each level returns a boxed future.
type CheckoutFuture<'a> = Pin<Box<dyn Future<Output = Result<()>> + Send + 'a>>;

/// A destination directory that the checkout writes into.
///
/// It holds the fd of the created directory, the dirtree and the dirmeta to
/// write, and the path for filter calls. `fresh` is `true` if the checkout
/// created the directory, so the checkout applies its metadata. A reused
/// directory keeps its metadata.
struct DirNode {
    dir_fd: OwnedFd,
    dirtree: Checksum,
    dirmeta: DirMeta,
    fresh: bool,
    base_path: String,
}

/// Writes one directory: its files, then its subdirectories, then its own
/// metadata.
fn checkout_dir<'a>(
    repo: &'a Repo,
    opts: &'a mut CheckoutOptions,
    policy: Policy,
    node: DirNode,
) -> CheckoutFuture<'a> {
    Box::pin(async move {
        let DirNode {
            dir_fd,
            dirtree: dirtree_csum,
            dirmeta,
            fresh,
            base_path,
        } = node;
        // The walk checks each destination directory that it enters, new or
        // reused, before it reads or writes anything in it. An empty directory
        // is refused all the same, as in the `ostree` command.
        check_hardlink_device(repo, policy, dir_fd.as_fd())?;
        let dirtree = repo.load_dirtree(&dirtree_csum).await?;

        // An opaque marker clears the destination directory before the
        // checkout writes the committed entries. A new directory holds
        // nothing, so the clear has nothing to do there.
        if !fresh
            && policy.process_whiteouts
            && dirtree.files.iter().any(|(n, _)| n == OPAQUE_MARKER)
        {
            let d = dir_fd.as_fd().try_clone_to_owned()?;
            ostrya_rt::unblock(move || clear_dir(d.as_fd())).await?;
        }

        // The names of the tree entries, for the name check of an existing
        // entry. The clear above runs before the first check.
        let mut names = DestNames::new(&dirtree.files, &dirtree.dirs, &base_path);
        for (name, checksum) in &dirtree.files {
            let (obj, payload) = load_entry(repo, policy, checksum).await?;
            // The filter decides the entry ahead of the whiteout verdict, so a
            // pruned marker removes nothing and writes no device.
            if let Some(filter) = &mut opts.filter {
                let cb_path = join_path(&base_path, name);
                let fm = FileMeta {
                    uid: obj.uid,
                    gid: obj.gid,
                    mode: obj.mode,
                    xattrs: obj.xattrs.clone(),
                };
                if filter(Path::new(&cb_path), &fm) == FilterResult::Skip {
                    continue;
                }
            }
            let entry = Entry { obj: &obj, payload };
            checkout_entry(
                repo,
                &mut *opts,
                policy,
                dir_fd.as_fd(),
                name,
                entry,
                &mut names,
            )
            .await?;
        }

        for (name, sub_dirtree, sub_dirmeta) in &dirtree.dirs {
            let dm = repo.load_dirmeta(sub_dirmeta).await?;
            let cb_path = join_path(&base_path, name);
            if let Some(filter) = &mut opts.filter {
                let fm = FileMeta {
                    uid: dm.uid,
                    gid: dm.gid,
                    mode: dm.mode,
                    xattrs: dm.xattrs.clone(),
                };
                if filter(Path::new(&cb_path), &fm) == FilterResult::Skip {
                    continue;
                }
            }
            let (child_fd, child_fresh) = create_dest_dir(
                dir_fd.as_fd(),
                name,
                policy.overwrite,
                widens_type_conflict(policy),
                Some(&mut names),
            )?;
            checkout_dir(
                repo,
                &mut *opts,
                policy,
                DirNode {
                    dir_fd: child_fd,
                    dirtree: *sub_dirtree,
                    dirmeta: dm,
                    fresh: child_fresh,
                    base_path: cb_path,
                },
            )
            .await?;
        }

        // The final metadata of the directory goes on after its children, so a
        // restrictive mode does not block their writes. A reused directory
        // keeps its metadata.
        if fresh {
            let d = dir_fd.as_fd().try_clone_to_owned()?;
            let effective = policy.effective;
            let masked = policy.bareuseronly_dirs;
            ostrya_rt::unblock(move || apply_dir_metadata(d.as_fd(), effective, masked, &dirmeta))
                .await?;
        }
        if policy.enable_fsync {
            fsync_dir(dir_fd).await?;
        }
        Ok(())
    })
}

/// Loads the file object `checksum` of an entry of the checkout.
///
/// If the checkout copies a regular file, the load keeps its object file
/// open, and the copy reads that file. The second value is that file, or
/// `None`.
async fn load_entry(
    repo: &Repo,
    policy: Policy,
    checksum: &Checksum,
) -> Result<(FileObject, Option<Payload>)> {
    if hardlink_regular(policy) {
        Ok((repo.load_file(checksum).await?, None))
    } else {
        repo.open_file(checksum).await
    }
}

/// A file entry of a tree: its object, and the object file that the load
/// kept open for a copy.
struct Entry<'o> {
    /// The file object.
    obj: &'o FileObject,
    /// The object file of a regular file at the start of its payload, if the
    /// load kept it.
    payload: Option<Payload>,
}

/// Acts on one file entry of a tree.
///
/// If a whiteout switch claims the name, the function applies the whiteout
/// verdict. Otherwise it writes the entry.
///
/// A `--subpath` that names a marker file gets the same verdict, so a subpath
/// never writes a marker under its own name. The clear of the opaque marker is a pass of the directory walk.
/// So a subpath that names `.wh..wh..opq` drops the entry and clears nothing,
/// as in the `ostree` command.
///
/// `names` holds the names of the tree entries of `dir_fd`, for the name
/// check of an existing entry.
async fn checkout_entry(
    repo: &Repo,
    opts: &mut CheckoutOptions,
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    entry: Entry<'_>,
    names: &mut DestNames<'_>,
) -> Result<()> {
    let obj = entry.obj;
    match whiteout_verdict(policy, name, obj)? {
        Some(Whiteout::Drop) => Ok(()),
        Some(Whiteout::Remove(target)) => {
            // The stat runs here, so that a union mode checks the name of the
            // entry before the removal. The removal takes the type from it.
            let st = match rustix::fs::statat(dir_fd, target.as_str(), AtFlags::SYMLINK_NOFOLLOW) {
                Ok(st) => st,
                Err(Errno::NOENT) => return Ok(()),
                Err(e) => return Err(e.into()),
            };
            if policy.overwrite != OverwriteMode::None {
                names.check(dir_fd, &target, &st)?;
            }
            let is_dir = FileType::from_raw_mode(st.st_mode) == FileType::Directory;
            let d = dir_fd.try_clone_to_owned()?;
            let removed = ostrya_rt::unblock(move || {
                if is_dir {
                    remove_subtree(d.as_fd(), &target)
                } else {
                    unlink_entry(d.as_fd(), &target, false)
                }
            })
            .await;
            // The removal changes the names of the directory.
            names.forget();
            removed
        }
        Some(Whiteout::Device(target)) => {
            place_whiteout_device(policy, dir_fd, &target, obj, names).await
        }
        None => checkout_file(repo, opts, policy, dir_fd, name, entry, names).await,
    }
}

/// Writes one file or symlink entry.
///
/// Under [`require_hardlinks`](CheckoutOptions::require_hardlinks), the
/// function refuses the entry here, before the destination disposition. So it
/// also refuses an entry that a union mode keeps or skips. The whiteout verdict
/// comes before this call, so a marker that removes a name and a marker that
/// writes a device both take effect. The `ostree` command uses the same order
/// for both.
async fn checkout_file(
    repo: &Repo,
    opts: &mut CheckoutOptions,
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    entry: Entry<'_>,
    names: &mut DestNames<'_>,
) -> Result<()> {
    let obj = entry.obj;
    if require_hardlinks_refuses(policy, obj) {
        return Err(Error::RequireHardlinks(name.to_owned()));
    }
    match &obj.kind {
        FileKind::Symlink { target } => {
            place_symlink(repo, policy, dir_fd, name, obj, target, names).await
        }
        FileKind::Regular { .. } => {
            place_regular(repo, opts, policy, dir_fd, name, entry, names).await
        }
    }
}

/// The result of the whiteout options for one file entry.
///
/// Both marker sets act on a regular-file entry only. The checkout writes an
/// entry of another type with a marker name as it is, as the `ostree` command
/// does. The clear of the opaque marker is a separate decision, by name over
/// the full list of file entries. So a symlink with that name clears the
/// directory, and the checkout then writes it.
enum Whiteout {
    /// The opaque marker, whose clear already ran: drop the entry.
    Drop,
    /// A per-name marker: remove this name from the destination directory and
    /// write nothing.
    Remove(String),
    /// A passthrough marker: write a character device 0:0 under this name.
    Device(String),
}

/// Returns the whiteout verdict for one file entry, or `None` if the checkout
/// writes the entry as it is. A marker that names nothing is an error.
fn whiteout_verdict(policy: Policy, name: &str, obj: &FileObject) -> Result<Option<Whiteout>> {
    if !matches!(obj.kind, FileKind::Regular { .. }) {
        return Ok(None);
    }
    if policy.process_whiteouts {
        if name == OPAQUE_MARKER {
            return Ok(Some(Whiteout::Drop));
        }
        if let Some(target) = name.strip_prefix(WHITEOUT_PREFIX) {
            if target.is_empty() {
                return Err(Error::Checkout(format!(
                    "{WHITEOUT_PREFIX}: the whiteout names no entry"
                )));
            }
            return Ok(Some(Whiteout::Remove(target.to_owned())));
        }
    }
    if policy.process_passthrough_whiteouts
        && let Some(target) = name.strip_prefix(PASSTHROUGH_PREFIX)
    {
        if target.is_empty() {
            return Err(Error::Checkout(format!(
                "{PASSTHROUGH_PREFIX}: the overlayfs whiteout names no entry"
            )));
        }
        return Ok(Some(Whiteout::Device(target.to_owned())));
    }
    Ok(None)
}

/// Writes an overlayfs passthrough whiteout: a character device 0:0 under the
/// target name of the marker.
///
/// [`CheckoutOptions::process_passthrough_whiteouts`] states the metadata of
/// the device and the effect of the umask.
///
/// [`UnionIdentical`](OverwriteMode::UnionIdentical) keeps an existing entry of
/// any type here, with no comparison. This is the one place where the identity
/// rule does not run. Observed with a passthrough marker, checked out over a
/// destination that holds a regular file, a symlink, a directory, and a device.
#[cfg(target_os = "linux")]
async fn place_whiteout_device(
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    obj: &FileObject,
    names: &mut DestNames<'_>,
) -> Result<()> {
    // The whiteout device keeps its refusal of a destination directory under
    // either switch, so the widening does not reach it.
    let remove_existing = match pre_check(dir_fd, name, policy.overwrite, false, names)? {
        Disposition::Skip | Disposition::Check(_) => return Ok(()),
        Disposition::Error => return Err(collision(name)),
        Disposition::Place => false,
        Disposition::Overwrite => true,
    };

    let plan = PlaceWhiteoutDevice {
        dir: dir_fd.try_clone_to_owned()?,
        name: name.to_owned(),
        effective: policy.effective,
        uid: obj.uid,
        gid: obj.gid,
        mode: obj.mode & PERM_MASK,
        xattrs: obj.xattrs.clone(),
        remove_existing,
    };
    ostrya_rt::unblock(move || place_whiteout_device_blocking(plan)).await
}

/// Writes an overlayfs passthrough whiteout: a character device 0:0 under the
/// target name of the marker.
///
/// macOS has no overlayfs whiteout device, so the function gives
/// [`Error::Unsupported`] and changes no entry. [`Repo::checkout_at`] refuses
/// the flag before the checkout starts, so this refusal is a second guard.
#[cfg(target_os = "macos")]
async fn place_whiteout_device(
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    obj: &FileObject,
    names: &mut DestNames<'_>,
) -> Result<()> {
    let _ = (policy, dir_fd, name, obj, names);
    Err(passthrough_unsupported())
}

/// Returns the refusal of
/// [`CheckoutOptions::process_passthrough_whiteouts`] on macOS.
#[cfg(target_os = "macos")]
fn passthrough_unsupported() -> Error {
    Error::Unsupported(
        "process_passthrough_whiteouts: macOS has no overlayfs whiteout device".into(),
    )
}

/// The data of the blocking half of [`place_whiteout_device`].
#[cfg(target_os = "linux")]
struct PlaceWhiteoutDevice {
    dir: OwnedFd,
    name: String,
    effective: CheckoutMode,
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: Xattrs,
    remove_existing: bool,
}

/// Creates the whiteout device and applies its checkout-mode metadata.
#[cfg(target_os = "linux")]
fn place_whiteout_device_blocking(plan: PlaceWhiteoutDevice) -> Result<()> {
    if plan.remove_existing {
        remove_dir_entry(plan.dir.as_fd(), &plan.name)?;
    }
    match rustix::fs::mknodat(
        plan.dir.as_fd(),
        plan.name.as_str(),
        FileType::CharacterDevice,
        raw_stat::mode_from_u32(plan.mode),
        rustix::fs::makedev(0, 0),
    ) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(collision(&plan.name)),
        Err(e) => return Err(e.into()),
    }
    if plan.effective == CheckoutMode::None {
        // The order is the observed order of the `ostree` command for the
        // marker: the attributes, then the owner, then the mode. `chown` on a
        // device node clears the setuid bit. It also clears the setgid bit if
        // group execute is set, for root too and where the ids do not change.
        // So the recorded mode goes on after the owner.
        //
        // The attributes come first, so if the kernel refuses an attribute of
        // the marker, the device keeps the mode that `mknod` gave it. The
        // `ostree` command gives the same result.
        // `apply_regular_metadata` applies the owner first, so a regular file
        // keeps its `security.capability`. The chown here removes that xattr
        // from the device, which has no use for a file capability.
        crate::write::set_link_xattrs(plan.dir.as_fd(), &plan.name, &plan.xattrs, |name, err| {
            Error::Checkout(format!(
                "{}: setting the extended attribute {}: {}",
                plan.name,
                xattr_name(name),
                reason(err),
            ))
        })?;
        rustix::fs::chownat(
            plan.dir.as_fd(),
            plan.name.as_str(),
            Some(Uid::from_raw(plan.uid)),
            Some(Gid::from_raw(plan.gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        rustix::fs::chmodat(
            plan.dir.as_fd(),
            plan.name.as_str(),
            raw_stat::mode_from_u32(plan.mode),
            AtFlags::empty(),
        )?;
    }
    Ok(())
}

/// Returns the name of an extended attribute for a message, without its
/// terminating NUL. A name that is not UTF-8 gets a lossy conversion.
#[cfg(target_os = "linux")]
fn xattr_name(name: &[u8]) -> String {
    String::from_utf8_lossy(name.strip_suffix(&[0]).unwrap_or(name)).into_owned()
}

/// Returns the text of an error for a message that a caller wraps, without the
/// numeric tail of an I/O error.
#[cfg(target_os = "linux")]
fn reason(err: Error) -> String {
    let text = match &err {
        Error::Io(io) => io.to_string(),
        other => other.to_string(),
    };
    match text.find(" (os error ") {
        Some(cut) => text[..cut].to_owned(),
        None => text,
    }
}

/// Writes a regular file. The function hardlinks the loose object if the object
/// inode is already the target inode. Otherwise it copies the object, with a
/// clone or a reflink if possible.
///
/// A copy makes a temp file in `dir_fd`, as [`copy_object`] states, and then
/// puts it in place under `name`. The guard of a named temp file removes it on
/// each error and when the caller drops the future during the copy. A drop
/// during the step on the blocking pool lets the step run to its end, and the
/// drop of its output removes the file. After the copy, the guard moves into
/// the finish step on the blocking pool and removes the file when that step
/// fails or drops without a run.
async fn place_regular(
    repo: &Repo,
    opts: &mut CheckoutOptions,
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    entry: Entry<'_>,
    names: &mut DestNames<'_>,
) -> Result<()> {
    let Entry { obj, payload } = entry;
    let checksum = obj.checksum();
    let remove_existing = match pre_check(
        dir_fd,
        name,
        policy.overwrite,
        widens_type_conflict(policy),
        names,
    )? {
        Disposition::Skip => return Ok(()),
        Disposition::Error => return Err(collision(name)),
        Disposition::Place => false,
        Disposition::Overwrite => true,
        Disposition::Check(st) => {
            if destination_is_identical(repo, policy, dir_fd, name, &st, obj).await? {
                return Ok(());
            }
            return Err(collision(name));
        }
    };

    // A link across file systems (EXDEV) gives None, and the copy path runs.
    // Under `require_hardlinks`, the switch refuses the copy, so the entry is
    // refused. The device check of the directory walk does not reach a single
    // file or symlink target. This check does.
    if hardlink_regular_object(policy, obj) {
        match try_link_object(repo, dir_fd, name, checksum, remove_existing).await? {
            Some((dev, ino)) => {
                record_devino(opts, dev, ino, checksum);
                return Ok(());
            }
            None if policy.require_hardlinks => {
                return hardlink_across_devices(repo, dir_fd);
            }
            None => {}
        }
    }

    let dir = Arc::new(dir_fd.try_clone_to_owned()?);
    // The drop of `kind` removes a named temp file on each error return below
    // and when the caller drops the future during the copy.
    //
    // A loose object of a bare-family mode holds the raw payload. So a
    // recorded size of zero is the `st_size` of the object, and the empty temp
    // file already holds all bytes of the destination. An `archive` object
    // records the declared uncompressed size of its header. That size is not
    // proof of the payload, so that mode always copies.
    let (temp, kind) = if policy.repo_mode != RepoMode::Archive
        && matches!(obj.kind, FileKind::Regular { size: 0 })
    {
        crate::write::open_temp(&dir)?
    } else {
        copy_object(repo, obj, payload, &dir, policy).await?
    };
    let plan = FinishCopy {
        dir,
        name: name.to_owned(),
        temp,
        kind,
        effective: policy.effective,
        uid: obj.uid,
        gid: obj.gid,
        mode: obj.mode,
        xattrs: obj.xattrs.clone(),
        enable_fsync: policy.enable_fsync,
        remove_existing,
    };
    let (dev, ino) = ostrya_rt::unblock(move || finish_copy_blocking(plan)).await?;
    record_devino(opts, dev, ino, checksum);
    Ok(())
}

/// Writes a symlink. The function hardlinks the loose object only under `bare`
/// and [`None`](CheckoutMode::None). Otherwise it creates the link again.
async fn place_symlink(
    repo: &Repo,
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    obj: &FileObject,
    target: &str,
    names: &mut DestNames<'_>,
) -> Result<()> {
    let checksum = obj.checksum();
    let remove_existing = match pre_check(
        dir_fd,
        name,
        policy.overwrite,
        widens_type_conflict(policy),
        names,
    )? {
        Disposition::Skip => return Ok(()),
        Disposition::Error => return Err(collision(name)),
        Disposition::Place => false,
        Disposition::Overwrite => true,
        Disposition::Check(st) => {
            if destination_is_identical(repo, policy, dir_fd, name, &st, obj).await? {
                return Ok(());
            }
            return Err(collision(name));
        }
    };

    // The `EXDEV` arm makes the same refusal as `place_regular`. Under
    // `require_hardlinks`, the switch refuses a copy, and a new link is a
    // copy.
    if hardlink_symlink(policy) {
        match try_link_object(repo, dir_fd, name, checksum, remove_existing).await? {
            Some(_) => return Ok(()),
            None if policy.require_hardlinks => {
                return hardlink_across_devices(repo, dir_fd);
            }
            None => {}
        }
    }

    let plan = RecreateSymlink {
        dir: dir_fd.try_clone_to_owned()?,
        name: name.to_owned(),
        target: target.to_owned(),
        effective: policy.effective,
        uid: obj.uid,
        gid: obj.gid,
        #[cfg(target_os = "macos")]
        mode: obj.mode,
        xattrs: obj.xattrs.clone(),
        remove_existing,
    };
    ostrya_rt::unblock(move || recreate_symlink_blocking(plan)).await
}

/// Records the destination inode of a written regular file against its
/// checksum, for a later ingest under `DEVINO_CANONICAL`.
fn record_devino(opts: &mut CheckoutOptions, dev: u64, ino: u64, checksum: &Checksum) {
    if let Some(cache) = &mut opts.devino_cache {
        cache.insert(dev, ino, *checksum);
    }
}

/// The overwrite verdict for one destination entry.
enum Disposition {
    /// The entry is absent. The checkout writes it.
    Place,
    /// The entry exists and must be removed before writing.
    Overwrite,
    /// The entry exists and is left in place.
    Skip,
    /// The entry exists, and the checkout must compare it with the object for
    /// that name. The stat is the input of the comparison.
    Check(rustix::fs::Stat),
    /// The entry exists and its presence is a conflict.
    Error,
}

/// Returns the disposition of a destination entry under the overwrite mode.
///
/// Under [`UnionIdentical`](OverwriteMode::UnionIdentical), the caller runs
/// [`destination_is_identical`] on the returned stat.
///
/// `widen_type_conflict` holds [`widens_type_conflict`] for the entry sites
/// that the switch reaches. The whiteout device is not one of them, so it
/// passes `false` and keeps its refusal of a destination directory.
///
/// Under a union mode, an existing entry first gets the name check of
/// `names`. On macOS, an entry whose name is not `name` byte for byte is an
/// [`Error::Checkout`]. [`OverwriteMode`] states this rule.
fn pre_check(
    dir_fd: BorrowedFd<'_>,
    name: &str,
    overwrite: OverwriteMode,
    widen_type_conflict: bool,
    names: &mut DestNames<'_>,
) -> Result<Disposition> {
    let st = match rustix::fs::statat(dir_fd, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => st,
        Err(Errno::NOENT) => return Ok(Disposition::Place),
        Err(e) => return Err(e.into()),
    };
    if overwrite != OverwriteMode::None {
        names.check(dir_fd, name, &st)?;
    }
    Ok(match overwrite {
        OverwriteMode::None => Disposition::Error,
        OverwriteMode::UnionFiles => {
            // The `ostree` command overwrites an existing non-directory in
            // place, with a rename over the name. It cannot rename a file or a
            // symlink over a directory. A directory where the commit holds a
            // non-directory is a conflict, and it fails with
            // `renameat(...): Is a directory`. `--whiteouts` widens the
            // disposition, and the checkout then removes the directory and its
            // whole subtree.
            if FileType::from_raw_mode(st.st_mode) == FileType::Directory && !widen_type_conflict {
                Disposition::Error
            } else {
                Disposition::Overwrite
            }
        }
        OverwriteMode::AddFiles => Disposition::Skip,
        OverwriteMode::UnionIdentical => Disposition::Check(st),
    })
}

/// Returns the `(st_dev, st_ino)` and the permission bits of the inode of a
/// loose content object, for the identity comparison. The `lstat` runs on the
/// blocking pool.
async fn loose_object_stat(repo: &Repo, checksum: &Checksum) -> Result<(u64, u64, u32)> {
    let path = loose_path(checksum, ObjectType::File, repo.mode());
    let repo = repo.clone();
    let checksum = *checksum;
    ostrya_rt::unblock(move || {
        let st = repo
            .objects()
            .lstat(&path)
            .map_err(|e| e.into_object_error(&checksum, ObjectType::File))?;
        Ok((st.dev, st.ino, st.mode & PERM_MASK))
    })
    .await
}

/// Returns `true` if an existing destination entry matches the object, for
/// [`OverwriteMode::UnionIdentical`].
///
/// [`OverwriteMode::UnionIdentical`] states the rules, observed with the
/// `ostree` command.
///
/// The checksum covers the framed header and then the payload. So a
/// destination of a different size, or with a different canonical header, has
/// a different checksum, whatever its bytes hold. The stat and the extended
/// attributes decide both, so the function reads the payload only if a match
/// is still possible.
async fn destination_is_identical(
    repo: &Repo,
    policy: Policy,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    st: &rustix::fs::Stat,
    obj: &FileObject,
) -> Result<bool> {
    match &obj.kind {
        FileKind::Symlink { target } => {
            if FileType::from_raw_mode(st.st_mode) != FileType::Symlink {
                return Ok(false);
            }
            let link = rustix::fs::readlinkat(dir_fd, name, Vec::new())?;
            Ok(link.as_bytes() == target.as_bytes())
        }
        FileKind::Regular { size } => {
            if FileType::from_raw_mode(st.st_mode) != FileType::RegularFile {
                return Ok(false);
            }
            let (dev, ino, obj_perm) = loose_object_stat(repo, obj.checksum()).await?;
            if raw_stat::dev_u64(st.st_dev) == dev && st.st_ino == ino {
                return Ok(true);
            }
            if u64::try_from(st.st_size).ok() != Some(*size) {
                return Ok(false);
            }
            if raw_stat::mode_u32(st.st_mode) & PERM_MASK != obj_perm {
                return Ok(false);
            }
            let fd = rustix::fs::openat(
                dir_fd,
                name,
                OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )?;
            let meta = FileMeta {
                uid: st.st_uid,
                gid: st.st_gid,
                mode: raw_stat::mode_u32(st.st_mode),
                xattrs: crate::ingest::read_all_xattrs(fd.as_fd())?,
            };
            let header = crate::write::canonical_header(policy.repo_mode, meta.regular_header());
            if header != crate::write::canonical_header(policy.repo_mode, obj.header()) {
                return Ok(false);
            }
            let checksum = hash_destination_file(fd, &header, *size).await?;
            Ok(checksum == *obj.checksum())
        }
    }
}

/// Returns the file-object checksum of a destination regular file of `size`
/// bytes, open as `fd`, with `header`. This is the checksum that an ingest of
/// the file gives. The payload streams in bounded chunks, so no whole file is
/// in memory.
async fn hash_destination_file(
    fd: OwnedFd,
    header: &ostrya_core::FileHeader,
    size: u64,
) -> Result<Checksum> {
    let mut hasher = ostrya_core::ContentHasher::new(header)?;
    let mut file = FileReader::with_len_hint(std::fs::File::from(fd), size);
    let mut buf = vec![
        0u8;
        usize::try_from(size)
            .unwrap_or(HASH_CHUNK)
            .clamp(1, HASH_CHUNK)
    ];
    loop {
        let n = file.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hasher.finish())
}

/// Creates the destination directory `name` under `parent`, and returns its fd
/// and `true` if the directory is new.
///
/// The function opens a new directory writable, so the checkout can write its
/// children. An existing directory is an error under [`OverwriteMode::None`].
/// The other modes reuse it.
///
/// A union mode follows a symlink at any directory name, the destination of
/// the checkout included. [`Repo::checkout_at`] states this rule.
///
/// `widen_type_conflict` holds [`widens_type_conflict`] for the directory sites
/// that the switch reaches. These are the destination root of a directory
/// target and each directory of the walk below it.
///
/// The function removes the entry at the name and creates a directory in its
/// place. For a symlink, it removes the link alone, and the directory that the
/// link resolved to stays.
/// The destination directory of a file target is not one of the sites. So it
/// passes `false` and keeps the rule that follows symlinks.
///
/// Under a union mode, an existing entry first gets the name check of
/// `names`, before the function replaces, follows, or reuses the entry.
/// `names` is `None` for a directory that the caller names: the destination
/// root and the destination directory of a file target.
fn create_dest_dir(
    parent: BorrowedFd<'_>,
    name: &str,
    overwrite: OverwriteMode,
    widen_type_conflict: bool,
    names: Option<&mut DestNames<'_>>,
) -> Result<(OwnedFd, bool)> {
    match rustix::fs::mkdirat(parent, name, raw_stat::mode_from_u32(TRANSIENT_DIR_MODE)) {
        Ok(()) => Ok((open_fresh_dir(parent, name)?, true)),
        Err(Errno::EXIST) => {
            // The name is taken. The `ostree` command reuses a directory and
            // merges its subtree. It never changes the type of an entry. A
            // non-directory at the name where the commit holds a directory is a
            // conflict, and it fails in every mode. This function returns a
            // checkout error for that case. The directory open then cannot
            // give a raw ENOTDIR, or ELOOP for a symlink.
            let st = rustix::fs::statat(parent, name, AtFlags::SYMLINK_NOFOLLOW)?;
            if overwrite != OverwriteMode::None
                && let Some(names) = names
            {
                names.check(parent, name, &st)?;
            }
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory && widen_type_conflict {
                unlink_entry(parent, name, false)?;
                rustix::fs::mkdirat(parent, name, raw_stat::mode_from_u32(TRANSIENT_DIR_MODE))?;
                return Ok((open_fresh_dir(parent, name)?, true));
            }
            if overwrite != OverwriteMode::None && is_symlink(st.st_mode) {
                return Ok((open_dir_following(parent, name)?, false));
            }
            if FileType::from_raw_mode(st.st_mode) != FileType::Directory {
                return Err(Error::Checkout(format!(
                    "{name}: destination entry exists and is not a directory"
                )));
            }
            match overwrite {
                OverwriteMode::None => Err(Error::Checkout(format!(
                    "{name}: destination directory already exists"
                ))),
                _ => Ok((open_dir(parent, name)?, false)),
            }
        }
        Err(e) => Err(e.into()),
    }
}

/// Opens a directory just created under `parent`, and sets its mode past the
/// umask, so it is writable while the checkout writes its children.
fn open_fresh_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    let fd = open_dir(parent, name)?;
    rustix::fs::fchmod(&fd, raw_stat::mode_from_u32(TRANSIENT_DIR_MODE))?;
    Ok(fd)
}

/// Returns `true` if an `st_mode` names a symlink.
fn is_symlink(mode: rustix::fs::RawMode) -> bool {
    FileType::from_raw_mode(mode) == FileType::Symlink
}

/// Opens the directory that `name` under `parent` resolves to. The open follows
/// a symlink at the final component.
fn open_dir_following(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    Ok(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Opens an existing directory `name` under `parent`, with no symlink follow.
fn open_dir(parent: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    Ok(rustix::fs::openat(
        parent,
        name,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Tries to hardlink a loose object to its destination name.
///
/// The link is [`repo_fs::link`], so it follows no symlink on the path of the
/// object. Returns the destination `(dev, ino)` if the link succeeds. Returns
/// `None` if the link crossed a file system (`EXDEV`), and the caller must
/// copy. An absent object or fan-out directory gives
/// [`Error::ObjectNotFound`]. An error at the fan-out directory names the
/// object path.
async fn try_link_object(
    repo: &Repo,
    dir_fd: BorrowedFd<'_>,
    name: &str,
    checksum: &Checksum,
    remove_existing: bool,
) -> Result<Option<(u64, u64)>> {
    let objects = repo.objects().clone();
    let dir = dir_fd.try_clone_to_owned()?;
    let loose = loose_path(checksum, ObjectType::File, repo.mode());
    let name = name.to_owned();
    let checksum = *checksum;
    ostrya_rt::unblock(move || {
        if remove_existing {
            remove_dir_entry(dir.as_fd(), &name)?;
        }
        let errno = |e: &std::io::Error| e.raw_os_error().map(Errno::from_raw_os_error);
        match repo_fs::link(&objects, &loose, dir.as_fd(), &name, false) {
            Ok(Published::Created) => {
                let st = rustix::fs::statat(dir.as_fd(), &name, AtFlags::SYMLINK_NOFOLLOW)?;
                Ok(Some((raw_stat::dev_u64(st.st_dev), st.st_ino)))
            }
            Ok(Published::Existed) => Err(collision(&name)),
            Err(FsError::Io(e)) if errno(&e) == Some(Errno::XDEV) => Ok(None),
            Err(FsError::Io(e)) if errno(&e) == Some(Errno::NOENT) => Err(Error::ObjectNotFound {
                checksum,
                ty: ObjectType::File,
            }),
            Err(e) => {
                Err(object_path_error(e, &loose).into_object_error(&checksum, ObjectType::File))
            }
        }
    })
    .await
}

/// Makes a temp file in the destination directory `dir` with the payload of
/// the object, and gives it and its kind.
///
/// `payload` is the object file that the load kept open, if it kept one.
///
/// If the loose object holds the raw payload (the bare family), one step on
/// the blocking pool makes the temp file from the object file. With no kept
/// file, the step opens the object with
/// [`open_regular`](crate::repo_fs::RepoDir::open_regular). An absent object
/// gives [`Error::ObjectNotFound`], and each other error fails the checkout.
/// The step first makes the temp file as a clone of the object with
/// [`clone_temp`](crate::write::clone_temp): on macOS an `fclonefileat`
/// clone, which shares the blocks of the object. Where the file system cannot
/// make the clone, for an immutable or append-only object, and on Linux, the
/// step opens a temp file with
/// [`open_temp`](crate::write::open_temp) and fills it with
/// [`repo_fs::clone_or_copy`]: a `FICLONE` reflink, or a copy in chunks of
/// bounded size.
///
/// Otherwise the function opens a temp file with
/// [`open_temp`](crate::write::open_temp), and streams the bytes into it
/// through the reader of the object, which inflates an archive object while
/// it reads. No whole payload is in memory.
async fn copy_object(
    repo: &Repo,
    obj: &FileObject,
    payload: Option<Payload>,
    dir: &Arc<OwnedFd>,
    policy: Policy,
) -> Result<(OwnedFd, TempKind)> {
    if policy.repo_mode != RepoMode::Archive {
        let objects = repo.objects().clone();
        let checksum = *obj.checksum();
        let loose = loose_path(&checksum, ObjectType::File, policy.repo_mode);
        let dir = Arc::clone(dir);
        return ostrya_rt::unblock(move || {
            let src = match payload {
                Some((file, _)) => file,
                None => {
                    objects
                        .open_regular(&loose)
                        .map_err(|e| e.into_object_error(&checksum, ObjectType::File))?
                        .file
                }
            };
            if let Some(cloned) = crate::write::clone_temp(&dir, &src)? {
                return Ok(cloned);
            }
            let (temp, kind) = crate::write::open_temp(&dir)?;
            let dst = std::fs::File::from(temp);
            repo_fs::clone_or_copy(&src, &dst)?;
            Ok((OwnedFd::from(dst), kind))
        })
        .await;
    }
    let (temp, kind) = crate::write::open_temp(dir)?;
    let reader = match payload {
        Some(payload) => obj.reader_over(Some(payload)),
        None => obj.reader().await?,
    };
    let mut writer = RtFile::from(temp.as_fd().try_clone_to_owned()?);
    crate::write::copy_stream(reader, &mut writer).await?;
    crate::write::flush(&mut writer).await?;
    Ok((temp, kind))
}

/// The data that the blocking pool needs to finish a copied regular file.
///
/// The plan owns the temp file. A drop of a plan that has a named temp file
/// removes that file, unless the rename put it in place.
struct FinishCopy {
    dir: Arc<OwnedFd>,
    name: String,
    temp: OwnedFd,
    kind: TempKind,
    effective: CheckoutMode,
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: Xattrs,
    enable_fsync: bool,
    remove_existing: bool,
}

/// Applies the metadata to the temp inode of a copied regular file and links
/// it to its destination name. If the plan says so, it fsyncs the inode first.
///
/// Returns the destination `(dev, ino)`. If a step up to and including the
/// link fails, the drop of the plan removes the named temp file.
fn finish_copy_blocking(mut plan: FinishCopy) -> Result<(u64, u64)> {
    prepare_copy_blocking(&plan)?;
    match &mut plan.kind {
        #[cfg(target_os = "linux")]
        TempKind::Anonymous => link_anonymous(plan.temp.as_fd(), plan.dir.as_fd(), &plan.name)?,
        TempKind::Named(tmp) => {
            // If the copy does not remove an existing entry first, a taken
            // destination name is a collision. The anonymous (linkat) path
            // refuses it with EEXIST. A plain renameat replaces the name in
            // place, with no error, and overwrites an entry that arrived after
            // pre_check. RENAME_NOREPLACE gives the same collision as the
            // anonymous path.
            let result = if !plan.remove_existing {
                match rustix::fs::renameat_with(
                    plan.dir.as_fd(),
                    tmp.name(),
                    plan.dir.as_fd(),
                    &plan.name,
                    RenameFlags::NOREPLACE,
                ) {
                    // On a kernel or file system without RENAME_NOREPLACE, the
                    // function uses a plain rename. That rename cannot guard
                    // against a concurrent writer. A file system without the
                    // flag, such as exFAT on macOS, can give ENOTSUP.
                    Err(e) if noreplace_unsupported(e) => rustix::fs::renameat(
                        plan.dir.as_fd(),
                        tmp.name(),
                        plan.dir.as_fd(),
                        &plan.name,
                    ),
                    other => other,
                }
            } else {
                rustix::fs::renameat(plan.dir.as_fd(), tmp.name(), plan.dir.as_fd(), &plan.name)
            };
            if let Err(e) = result {
                return Err(if e == Errno::EXIST {
                    collision(&plan.name)
                } else {
                    e.into()
                });
            }
            tmp.disarm();
        }
    }
    let st = rustix::fs::statat(plan.dir.as_fd(), &plan.name, AtFlags::SYMLINK_NOFOLLOW)?;
    Ok((raw_stat::dev_u64(st.st_dev), st.st_ino))
}

/// Returns `true` if `errno` of a rename with `RENAME_NOREPLACE` tells that
/// the kernel or the file system does not support the flag. On Linux the
/// errno is `EINVAL` or `ENOSYS`.
#[cfg(target_os = "linux")]
fn noreplace_unsupported(errno: Errno) -> bool {
    matches!(errno, Errno::INVAL | Errno::NOSYS)
}

/// Returns `true` if `errno` of a rename with `RENAME_NOREPLACE` tells that
/// the kernel or the file system does not support the flag. On macOS the
/// errno is `EINVAL` or `ENOSYS`, or `ENOTSUP` or `EOPNOTSUPP` from a file
/// system with no `RENAME_EXCL`, such as exFAT.
#[cfg(target_os = "macos")]
fn noreplace_unsupported(errno: Errno) -> bool {
    matches!(
        errno,
        Errno::INVAL | Errno::NOSYS | Errno::NOTSUP | Errno::OPNOTSUPP
    )
}

/// Links the anonymous temp inode `temp` to the name `name` of `dir` through
/// `/proc/self/fd`. A taken name is a collision.
#[cfg(target_os = "linux")]
fn link_anonymous(temp: BorrowedFd<'_>, dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    use std::os::fd::AsRawFd;

    let proc = format!("/proc/self/fd/{}", temp.as_raw_fd());
    match rustix::fs::linkat(
        rustix::fs::CWD,
        proc.as_str(),
        dir,
        name,
        AtFlags::SYMLINK_FOLLOW,
    ) {
        Ok(()) => Ok(()),
        Err(Errno::EXIST) => Err(collision(name)),
        Err(e) => Err(e.into()),
    }
}

/// Applies the metadata to the temp inode of a copied regular file. If the plan
/// says so, it then fsyncs the inode and removes the existing destination
/// entry.
fn prepare_copy_blocking(plan: &FinishCopy) -> Result<()> {
    apply_regular_metadata(
        plan.temp.as_fd(),
        plan.effective,
        plan.uid,
        plan.gid,
        plan.mode,
        &plan.xattrs,
    )?;
    if plan.enable_fsync {
        rustix::fs::fsync(plan.temp.as_fd())?;
    }
    if plan.remove_existing {
        remove_dir_entry(plan.dir.as_fd(), &plan.name)?;
    }
    Ok(())
}

/// Applies the checkout-mode metadata of a regular file to its inode fd.
fn apply_regular_metadata(
    fd: BorrowedFd<'_>,
    effective: CheckoutMode,
    uid: u32,
    gid: u32,
    mode: u32,
    xattrs: &Xattrs,
) -> Result<()> {
    match effective {
        CheckoutMode::None => {
            // The owner goes on first. A chown of a regular file removes
            // `security.capability` and clears the set-user-ID bit. It also
            // clears the set-group-ID bit if group execute is set, also when
            // the ids do not change.
            //
            // The xattrs go on before the mode. The kernel checks a `user.*`
            // xattr against the write permission of the inode. A logical mode
            // without owner write (0444, 0555) does not give it.
            rustix::fs::fchown(fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))?;
            for (name, value) in xattrs.iter() {
                crate::write::set_inode_xattr(fd, name, value)?;
            }
            rustix::fs::fchmod(fd, raw_stat::mode_from_u32(mode & PERM_MASK))?;
        }
        CheckoutMode::User => {
            rustix::fs::fchmod(fd, raw_stat::mode_from_u32(mode & USER_PERM_MASK))?;
        }
    }
    Ok(())
}

/// Applies the checkout-mode metadata of a directory to its fd.
///
/// Both checkout modes apply the full logical mode (`mode & 0o7777`, with the
/// special bits). Only the chown and the xattrs differ. The mode goes on last,
/// because a `user.*` xattr needs write permission on the inode. A chown of a
/// directory removes no xattr and keeps the special bits, so the xattrs can go
/// on before the owner.
///
/// If `bareuseronly_dirs` is set, the function applies
/// [`BAREUSERONLY_DIR_MASK`]. The one call site is the fresh arm of the
/// directory walk. So the mask reaches the destination root and each directory
/// that the checkout creates, and no directory that it reuses.
fn apply_dir_metadata(
    fd: BorrowedFd<'_>,
    effective: CheckoutMode,
    bareuseronly_dirs: bool,
    dm: &DirMeta,
) -> Result<()> {
    if effective == CheckoutMode::None {
        for (name, value) in dm.xattrs.iter() {
            crate::write::set_inode_xattr(fd, name, value)?;
        }
        rustix::fs::fchown(fd, Some(Uid::from_raw(dm.uid)), Some(Gid::from_raw(dm.gid)))?;
    }
    let mask = if bareuseronly_dirs {
        BAREUSERONLY_DIR_MASK
    } else {
        PERM_MASK
    };
    rustix::fs::fchmod(fd, raw_stat::mode_from_u32(dm.mode & mask))?;
    Ok(())
}

/// The data that the blocking pool needs to create a symlink again.
struct RecreateSymlink {
    dir: OwnedFd,
    name: String,
    target: String,
    effective: CheckoutMode,
    uid: u32,
    gid: u32,
    /// The logical `st_mode` of the symlink. On macOS a symlink has its own
    /// permission bits.
    #[cfg(target_os = "macos")]
    mode: u32,
    xattrs: Xattrs,
    remove_existing: bool,
}

/// Creates a symlink again and applies its checkout-mode metadata.
fn recreate_symlink_blocking(plan: RecreateSymlink) -> Result<()> {
    if plan.remove_existing {
        remove_dir_entry(plan.dir.as_fd(), &plan.name)?;
    }
    match rustix::fs::symlinkat(plan.target.as_str(), plan.dir.as_fd(), &plan.name) {
        Ok(()) => {}
        Err(Errno::EXIST) => return Err(collision(&plan.name)),
        Err(e) => return Err(e.into()),
    }
    if plan.effective == CheckoutMode::None {
        rustix::fs::chownat(
            plan.dir.as_fd(),
            plan.name.as_str(),
            Some(Uid::from_raw(plan.uid)),
            Some(Gid::from_raw(plan.gid)),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
        crate::write::set_link_xattrs(plan.dir.as_fd(), &plan.name, &plan.xattrs, |_, err| err)?;
        // `symlinkat` gives the symlink the mode that the umask leaves. The
        // mode goes on after the xattrs: a symlink mode without owner write
        // makes the kernel refuse an xattr write of a user who is not root.
        #[cfg(target_os = "macos")]
        rustix::fs::chmodat(
            plan.dir.as_fd(),
            plan.name.as_str(),
            raw_stat::mode_from_u32(plan.mode & PERM_MASK),
            AtFlags::SYMLINK_NOFOLLOW,
        )?;
    }
    Ok(())
}

/// Removes a destination entry, and the subtree of a directory. A missing entry
/// is not an error.
fn remove_dir_entry(dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    match entry_is_dir(dir, name)? {
        None => Ok(()),
        Some(false) => unlink_entry(dir, name, false),
        Some(true) => remove_subtree(dir, name),
    }
}

/// Returns `true` if `name` under `dir` is a directory, or `None` if the name
/// is not taken.
fn entry_is_dir(dir: BorrowedFd<'_>, name: &str) -> Result<Option<bool>> {
    match rustix::fs::statat(dir, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(st) => Ok(Some(
            FileType::from_raw_mode(st.st_mode) == FileType::Directory,
        )),
        Err(Errno::NOENT) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Unlinks `name` under `dir`. A name that is already gone is not an error.
fn unlink_entry(dir: BorrowedFd<'_>, name: &str, is_dir: bool) -> Result<()> {
    let flags = if is_dir {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    match rustix::fs::unlinkat(dir, name, flags) {
        Ok(()) | Err(Errno::NOENT) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// Removes `name` under `dir` and everything below it.
///
/// The removal is a loop over an explicit stack of levels, with one directory
/// descriptor open at a time. A step down replaces the descriptor of the level
/// with that of the child. A step up replaces it with the one that `..` opens.
/// That `..` names the parent, because the empty level is still linked where
/// the walk opened it.
///
/// Each level costs a name and an entry list on the heap. So the function
/// removes a subtree whole, also if it is deeper than the process descriptor
/// limit or the thread stack allows.
fn remove_subtree(dir: BorrowedFd<'_>, name: &str) -> Result<()> {
    let mut level = match open_dir(dir, name) {
        Ok(fd) => fd,
        // The subtree is gone, which is the goal of the removal. The type
        // comes from `getdents64` or from a `statat` of the caller, so the
        // name can disappear between the two calls.
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    // One entry for each level on the path from `name` down to the level in
    // hand. The entry holds the name of the level and what is left to remove
    // in it.
    let mut levels = vec![(name.to_owned(), read_level(level.as_fd())?)];

    while let Some((_, entries)) = levels.last_mut() {
        match entries.pop() {
            Some((child, false)) => unlink_entry(level.as_fd(), &child, false)?,
            Some((child, true)) => {
                let child_fd = match open_dir(level.as_fd(), &child) {
                    Ok(fd) => fd,
                    // The child is gone, which is the goal of the removal.
                    Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(e),
                };
                let child_entries = read_level(child_fd.as_fd())?;
                level = child_fd;
                levels.push((child, child_entries));
            }
            None => {
                let (cleared, _) = levels.pop().expect("a level is in hand within the loop");
                if levels.is_empty() {
                    drop(level);
                    return unlink_entry(dir, &cleared, true);
                }
                level = open_dir(level.as_fd(), "..")?;
                unlink_entry(level.as_fd(), &cleared, true)?;
            }
        }
    }
    Ok(())
}

/// Removes each entry of a directory, with the subtrees of its subdirectories.
/// The function reads all names before the removal, so the unlinks do not
/// change the iteration.
fn clear_dir(dir: BorrowedFd<'_>) -> Result<()> {
    for (name, is_dir) in read_level(dir)? {
        if is_dir {
            remove_subtree(dir, &name)?;
        } else {
            unlink_entry(dir, &name, false)?;
        }
    }
    Ok(())
}

/// Returns the entries of one directory, each with `true` if it is a
/// directory.
///
/// `getdents64` already holds the type, so the function reads the type from
/// the entry and makes no call for each name. If a file system reports
/// [`FileType::Unknown`], one `statat` for that name gives the type. If the
/// name is gone when that call runs, the function leaves the name out.
fn read_level(level: BorrowedFd<'_>) -> Result<Vec<(String, bool)>> {
    let mut entries = Vec::new();
    for entry in Dir::read_from(level)? {
        let entry = entry?;
        let name = entry.file_name();
        if name == c"." || name == c".." {
            continue;
        }
        let name = name
            .to_str()
            .map_err(|_| Error::InvalidFormat("directory entry name is not valid UTF-8".into()))?
            .to_owned();
        let is_dir = match entry.file_type() {
            FileType::Directory => true,
            FileType::Unknown => match entry_is_dir(level, &name)? {
                Some(is_dir) => is_dir,
                None => continue,
            },
            _ => false,
        };
        entries.push((name, is_dir));
    }
    Ok(entries)
}

/// Fsyncs a directory on the blocking pool.
async fn fsync_dir(dir: OwnedFd) -> Result<()> {
    ostrya_rt::unblock(move || rustix::fs::fsync(dir.as_fd()).map_err(Error::from)).await
}

/// Returns the error for a destination collision.
fn collision(name: &str) -> Error {
    Error::Checkout(format!("{name}: destination entry already exists"))
}

/// The names of the tree entries of one destination directory, for the name
/// check of an existing entry under a union mode.
///
/// A file system on macOS can find one entry for names that differ only in
/// letter case or in Unicode normalization, as APFS does by default. A stat
/// of a tree name that finds an entry does not tell if the entry has that
/// name. A directory entry with the exact bytes of the name does.
///
/// The value borrows the sorted file and directory lists of the dirtree, and
/// keeps one flag for each name. So its memory is bounded by the dirtree,
/// and does not depend on the number of entries in the destination
/// directory. The first check in a directory reads the directory once and
/// sets the flag of each tree name that has an entry with its exact bytes.
/// The read keeps one entry at a time, and stops when each tree name has its
/// flag. A later check of a name with a set flag reads the flag alone.
///
/// A clear flag does not prove a collision. The walk can follow a symlink at
/// a directory name into this directory, and write an entry here after the
/// read. So for a name with a clear flag, and for a name that is not a tree
/// name, the check reads the directory once more. If that read finds an
/// entry with the exact bytes of the name, the check sets the flag and
/// accepts the entry. If not, the entry has another name, and the check
/// refuses it. The same read finds the stored name for the message.
///
/// The value reads no names under [`OverwriteMode::None`], which refuses
/// each existing entry.
#[cfg(target_os = "macos")]
struct DestNames<'t> {
    /// The file entries of the dirtree, sorted by name.
    files: &'t [(String, Checksum)],
    /// The directory entries of the dirtree, sorted by name.
    dirs: &'t [(String, Checksum, Checksum)],
    /// The path of the directory from the checkout root, for the messages.
    base: &'t str,
    /// For each name of `files` and then of `dirs`, `true` if the directory
    /// held an entry with the exact bytes of the name when the check read
    /// it. `None` until the first read, and after a removal.
    present: Option<Vec<bool>>,
}

#[cfg(target_os = "macos")]
impl<'t> DestNames<'t> {
    /// Creates the names of a directory at the path `base` from the checkout
    /// root. The function reads nothing.
    fn new(
        files: &'t [(String, Checksum)],
        dirs: &'t [(String, Checksum, Checksum)],
        base: &'t str,
    ) -> DestNames<'t> {
        DestNames {
            files,
            dirs,
            base,
            present: None,
        }
    }

    /// Drops the flags, so the next check reads the directory again. The
    /// checkout calls this after it removes an entry of another name than
    /// the tree name that it writes.
    fn forget(&mut self) {
        self.present = None;
    }

    /// Returns the index of the tree name `name` in the flags, or `None` if
    /// no tree entry has the name.
    fn index(&self, name: &[u8]) -> Option<usize> {
        if let Ok(i) = self.files.binary_search_by(|(n, _)| n.as_bytes().cmp(name)) {
            return Some(i);
        }
        self.dirs
            .binary_search_by(|(n, _, _)| n.as_bytes().cmp(name))
            .ok()
            .map(|i| self.files.len() + i)
    }

    /// Checks that the entry at `name` in `dir` has the name `name` byte for
    /// byte. `st` is the stat of `name` with no follow.
    ///
    /// The first check reads `dir` and sets the flags. A name with a clear
    /// flag, and a name that is not a tree name, gets one more read of `dir`.
    ///
    /// # Errors
    ///
    /// - [`Error::Checkout`] if the entry has another name. The message names
    ///   both entries if the read of `dir` finds the stored name.
    /// - [`Error::Io`] if the read of `dir` fails, for example with `EACCES`
    ///   for a directory with no read permission.
    fn check(&mut self, dir: BorrowedFd<'_>, name: &str, st: &rustix::fs::Stat) -> Result<()> {
        let index = self.index(name.as_bytes());
        if let Some(i) = index {
            if self.present.is_none() {
                self.present = Some(self.read(dir)?);
            }
            if self.present.as_deref().is_some_and(|present| present[i]) {
                return Ok(());
            }
        }
        let stored = match match_name(dir, name, st.st_ino)? {
            NameMatch::Exact => {
                if let (Some(i), Some(present)) = (index, self.present.as_mut()) {
                    present[i] = true;
                }
                return Ok(());
            }
            NameMatch::Other(stored) => stored,
        };
        let path = join_path(self.base, name);
        Err(match stored {
            Some(stored) => Error::Checkout(format!(
                "{path} collides with the existing entry {}: {}",
                join_path(self.base, &stored),
                repo_fs::COLLISION_CAUSE
            )),
            None => Error::Checkout(format!(
                "{path} collides with an existing entry: {}",
                repo_fs::COLLISION_CAUSE
            )),
        })
    }

    /// Reads `dir` and returns the flags: `true` for each tree name that has
    /// an entry with its exact bytes. The read stops when each flag is set.
    fn read(&self, dir: BorrowedFd<'_>) -> Result<Vec<bool>> {
        let total = self.files.len() + self.dirs.len();
        let mut present = vec![false; total];
        let mut found = 0;
        scan_dir(dir, |entry, _| {
            if let Some(i) = self.index(entry)
                && !present[i]
            {
                present[i] = true;
                found += 1;
            }
            found == total
        })?;
        Ok(present)
    }
}

/// The names of the tree entries of one destination directory.
///
/// Outside macOS, the checkout makes no name check. The value holds nothing,
/// and its check accepts each entry with no call.
#[cfg(not(target_os = "macos"))]
struct DestNames<'t>(std::marker::PhantomData<&'t ()>);

#[cfg(not(target_os = "macos"))]
impl<'t> DestNames<'t> {
    /// Creates the value. It keeps nothing.
    fn new(
        _files: &'t [(String, Checksum)],
        _dirs: &'t [(String, Checksum, Checksum)],
        _base: &'t str,
    ) -> DestNames<'t> {
        DestNames(std::marker::PhantomData)
    }

    /// Does nothing.
    fn forget(&mut self) {}

    /// Accepts each entry, with no call.
    fn check(&mut self, _dir: BorrowedFd<'_>, _name: &str, _st: &rustix::fs::Stat) -> Result<()> {
        Ok(())
    }
}

/// Reads the entries of `dir`, one at a time, and gives the name and the
/// inode of each entry other than `.` and `..` to `visit`. The read stops
/// when `visit` returns `true`.
///
/// The read opens `dir` again, so the offset of `dir` does not change.
#[cfg(target_os = "macos")]
fn scan_dir(dir: BorrowedFd<'_>, mut visit: impl FnMut(&[u8], u64) -> bool) -> Result<()> {
    for entry in Dir::read_from(dir)? {
        let entry = entry?;
        let name = entry.file_name().to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if visit(name, entry.ino()) {
            break;
        }
    }
    Ok(())
}

/// The result of [`match_name`].
#[cfg(target_os = "macos")]
#[derive(Debug, PartialEq, Eq)]
enum NameMatch {
    /// The directory holds an entry with the exact bytes of the name.
    Exact,
    /// The directory holds no entry with the exact bytes of the name. The
    /// value is the stored name of the entry that the lookup found, or
    /// `None` if the read cannot tell which entry it is.
    Other(Option<String>),
}

/// Reads `dir` once for the entry with the inode `ino`, which a lookup of
/// `name` found. The read stops at an entry with the exact bytes `name`.
///
/// Else the stored name is the name of an entry with the inode `ino` and
/// with other bytes than `name`. Hard links can give the inode more than one
/// such name in the directory. So the function gives the name that equals
/// `name` in ASCII letter case, if exactly one does, or else the one such
/// name, if there is exactly one. In other cases, it gives no name.
#[cfg(target_os = "macos")]
fn match_name(dir: BorrowedFd<'_>, name: &str, ino: u64) -> Result<NameMatch> {
    let name = name.as_bytes();
    let mut exact = false;
    let mut others = 0_usize;
    let mut other = None;
    let mut folds = 0_usize;
    let mut fold = None;
    scan_dir(dir, |entry, entry_ino| {
        if entry == name {
            exact = true;
            return true;
        }
        if entry_ino != ino {
            return false;
        }
        others += 1;
        if others == 1 {
            other = Some(String::from_utf8_lossy(entry).into_owned());
        }
        if entry.eq_ignore_ascii_case(name) {
            folds += 1;
            if folds == 1 {
                fold = Some(String::from_utf8_lossy(entry).into_owned());
            }
        }
        false
    })?;
    if exact {
        return Ok(NameMatch::Exact);
    }
    Ok(NameMatch::Other(match (folds, others) {
        (1, _) => fold,
        (0, 1) => other,
        _ => None,
    }))
}

/// The checkout decisions that come from the options and the repository mode.
#[derive(Debug, Clone, Copy)]
struct Policy {
    /// The storage mode of the repository.
    repo_mode: RepoMode,
    /// The checkout mode that the caller requested.
    requested: CheckoutMode,
    /// The checkout mode that the checkout applies. `bare-user-only` forces
    /// [`User`](CheckoutMode::User) for each request, because its objects
    /// carry no owner and no xattrs, and the inode already holds the canonical
    /// mode.
    effective: CheckoutMode,
    force_copy: bool,
    require_hardlinks: bool,
    bareuseronly_dirs: bool,
    overwrite: OverwriteMode,
    enable_fsync: bool,
    process_whiteouts: bool,
    process_passthrough_whiteouts: bool,
}

impl Policy {
    fn new(repo_mode: RepoMode, opts: &CheckoutOptions) -> Policy {
        let effective = if repo_mode == RepoMode::BareUserOnly {
            CheckoutMode::User
        } else {
            opts.mode
        };
        Policy {
            repo_mode,
            requested: opts.mode,
            effective,
            force_copy: opts.force_copy,
            require_hardlinks: opts.require_hardlinks,
            bareuseronly_dirs: opts.bareuseronly_dirs,
            overwrite: opts.overwrite,
            enable_fsync: opts.enable_fsync,
            process_whiteouts: opts.process_whiteouts,
            process_passthrough_whiteouts: opts.process_passthrough_whiteouts,
        }
    }
}

/// Returns `true` if the checkout can hardlink the loose object of a regular
/// file. This is the case only if the stored inode already matches the
/// destination, and never under `force_copy`.
fn hardlink_regular(policy: Policy) -> bool {
    if policy.force_copy {
        return false;
    }
    matches!(
        (policy.repo_mode, policy.requested),
        (RepoMode::Bare, CheckoutMode::None)
            | (RepoMode::BareUser, CheckoutMode::User)
            | (RepoMode::BareUserOnly, _)
    )
}

/// Returns `true` if the checkout can hardlink the loose object of a symlink.
/// This is the case only under `bare` and [`None`](CheckoutMode::None), where
/// the object is a real symlink with the logical owner and xattrs.
fn hardlink_symlink(policy: Policy) -> bool {
    !policy.force_copy
        && policy.repo_mode == RepoMode::Bare
        && policy.requested == CheckoutMode::None
}

/// Returns `true` if the checkout can hardlink the loose object of this
/// regular file.
///
/// The checkout writes a zero-length object as a new file in each mode, so its
/// destination has its own inode at link count 1. The `ostree` command gives
/// the same result, so the link counts of both destinations agree entry for
/// entry.
fn hardlink_regular_object(policy: Policy, obj: &FileObject) -> bool {
    hardlink_regular(policy) && !matches!(obj.kind, FileKind::Regular { size: 0 })
}

/// Returns `true` if [`require_hardlinks`](CheckoutOptions::require_hardlinks)
/// refuses this entry.
///
/// A directory reaches no file site, so the switch never refuses it. The
/// checkout writes a zero-length regular file as a new file in each mode, so
/// it is not a copy that the switch refuses. A regular file of non-zero length
/// and a symlink each follow a table of their own.
fn require_hardlinks_refuses(policy: Policy, obj: &FileObject) -> bool {
    if !policy.require_hardlinks {
        return false;
    }
    match obj.kind {
        FileKind::Regular { size } => size != 0 && require_hardlinks_refuses_regular(policy),
        FileKind::Symlink { .. } => require_hardlinks_refuses_symlink(policy),
    }
}

/// Returns `true` if [`require_hardlinks`](CheckoutOptions::require_hardlinks)
/// refuses a regular file of non-zero length.
///
/// The table is the complement of [`hardlink_regular`]. Observed with a
/// one-byte-file commit, checked out of each mode under both checkout modes.
/// [`require_hardlinks_refuses`], the one caller, reads the switch itself.
fn require_hardlinks_refuses_regular(policy: Policy) -> bool {
    !hardlink_regular(policy)
}

/// Returns `true` if [`require_hardlinks`](CheckoutOptions::require_hardlinks)
/// refuses a symlink.
///
/// Observed with a symlink-only commit, checked out of each mode under both
/// checkout modes. The refused set is `archive` under either checkout mode and
/// `bare` under [`User`](CheckoutMode::User). This table differs from the one
/// that [`hardlink_symlink`] follows. `bare-user` under
/// [`None`](CheckoutMode::None) creates the link again and does not refuse it.
///
/// The `ostree` command does not write `bare-user-shared` and
/// `bare-user-private`, and the observation does not include these modes. For
/// them, Ostrya applies its own rules. `bare-user-shared` and
/// `bare-user-private` store a symlink as `bare-user` does, and refuse
/// nothing, as `bare-user` does.
///
/// [`require_hardlinks_refuses`], the one caller, reads the switch itself.
fn require_hardlinks_refuses_symlink(policy: Policy) -> bool {
    matches!(
        (policy.repo_mode, policy.requested),
        (RepoMode::Archive, _) | (RepoMode::Bare, CheckoutMode::User)
    )
}

/// Refuses a [`require_hardlinks`](CheckoutOptions::require_hardlinks) checkout
/// at a destination directory on another file system than the repository.
///
/// No entry of such a directory can be a hardlink. Each directory that the
/// walk enters reaches this check: the destination root and each directory
/// below it, new or reused. The check refuses each one before the walk reads or
/// writes anything in it. The two `fstat` calls are synchronous and cost
/// little.
///
/// The check comes after the walk creates the directory. This is the order of
/// the `ostree` command, so both leave the same destination. Observed with a
/// commit whose subtree sits behind a destination symlink to a second file
/// system, checked out with `-H`. The `ostree` command refuses whatever the
/// subtree holds, a subtree of one empty directory included, in each
/// repository mode.
fn check_hardlink_device(repo: &Repo, policy: Policy, dest: BorrowedFd<'_>) -> Result<()> {
    if !policy.require_hardlinks {
        return Ok(());
    }
    let src = repo_fs::stat_fd(repo.objects_fd())?.dev;
    let dst = raw_stat::dev_u64(rustix::fs::fstat(dest)?.st_dev);
    if src == dst {
        return Ok(());
    }
    Err(Error::HardlinkAcrossDevices { src, dst })
}

/// Returns the cross-device refusal for a `linkat` that returned `EXDEV`, with
/// the device of each side. The caller knows that the link crossed a file
/// system, so this function always returns the error.
fn hardlink_across_devices(repo: &Repo, dest: BorrowedFd<'_>) -> Result<()> {
    let src = repo_fs::stat_fd(repo.objects_fd())?.dev;
    let dst = raw_stat::dev_u64(rustix::fs::fstat(dest)?.st_dev);
    Err(Error::HardlinkAcrossDevices { src, dst })
}

/// Returns `true` if the whiteout switch widens the union-files disposition
/// over a type conflict.
///
/// The checkout then removes a destination entry whose type differs from the
/// tree entry. `process_whiteouts` widens
/// [`UnionFiles`](OverwriteMode::UnionFiles) only.
/// `process_passthrough_whiteouts` widens nothing.
fn widens_type_conflict(policy: Policy) -> bool {
    policy.process_whiteouts && policy.overwrite == OverwriteMode::UnionFiles
}

/// `CheckoutOptions` can move across tasks and threads, so the recursive
/// checkout future stays `Send`.
const _: fn() = || {
    fn assert_send<T: Send>() {}
    assert_send::<CheckoutOptions>();
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::write::NamedTemp;

    fn policy(repo_mode: RepoMode, mode: CheckoutMode, force_copy: bool) -> Policy {
        Policy::new(
            repo_mode,
            &CheckoutOptions {
                mode,
                force_copy,
                ..CheckoutOptions::default()
            },
        )
    }

    /// The same with `require_hardlinks` set.
    fn require_policy(repo_mode: RepoMode, mode: CheckoutMode) -> Policy {
        Policy::new(
            repo_mode,
            &CheckoutOptions {
                mode,
                require_hardlinks: true,
                ..CheckoutOptions::default()
            },
        )
    }

    /// The hardlink matrix: the checkout hardlinks a regular file exactly when
    /// the object inode is already the target inode.
    #[test]
    fn hardlink_regular_matrix() {
        use CheckoutMode::{None, User};
        use RepoMode::{Archive, Bare, BareUser, BareUserOnly, BareUserPrivate, BareUserShared};

        assert!(hardlink_regular(policy(Bare, None, false)));
        assert!(!hardlink_regular(policy(Bare, User, false)));
        assert!(!hardlink_regular(policy(BareUser, None, false)));
        assert!(hardlink_regular(policy(BareUser, User, false)));
        assert!(hardlink_regular(policy(BareUserOnly, None, false)));
        assert!(hardlink_regular(policy(BareUserOnly, User, false)));
        assert!(!hardlink_regular(policy(BareUserShared, None, false)));
        assert!(!hardlink_regular(policy(BareUserShared, User, false)));
        assert!(!hardlink_regular(policy(BareUserPrivate, None, false)));
        assert!(!hardlink_regular(policy(BareUserPrivate, User, false)));
        assert!(!hardlink_regular(policy(Archive, None, false)));
        assert!(!hardlink_regular(policy(Archive, User, false)));

        // force_copy suppresses every hardlink.
        assert!(!hardlink_regular(policy(Bare, None, true)));
        assert!(!hardlink_regular(policy(BareUserOnly, None, true)));
    }

    /// The checkout hardlinks a symlink only under `bare` and `None`. In all
    /// other cases, it creates the symlink again.
    #[test]
    fn hardlink_symlink_matrix() {
        use CheckoutMode::{None, User};
        use RepoMode::{Archive, Bare, BareUser, BareUserOnly, BareUserPrivate};

        assert!(hardlink_symlink(policy(Bare, None, false)));
        assert!(!hardlink_symlink(policy(Bare, User, false)));
        assert!(!hardlink_symlink(policy(Bare, None, true)));
        assert!(!hardlink_symlink(policy(BareUser, None, false)));
        assert!(!hardlink_symlink(policy(BareUserOnly, None, false)));
        assert!(!hardlink_symlink(policy(BareUserPrivate, None, false)));
        assert!(!hardlink_symlink(policy(BareUserPrivate, User, false)));
        assert!(!hardlink_symlink(policy(Archive, None, false)));
    }

    /// The refusal table for regular files. The switch refuses a regular file
    /// of non-zero length wherever the repository mode and the checkout mode
    /// in effect give a copy. `require_hardlinks_refuses` reads the switch
    /// itself. `tests/checkout.rs::require_hardlinks_refuses_at_the_entry`
    /// covers its clear arm.
    #[test]
    fn require_hardlinks_regular_matrix() {
        use CheckoutMode::{None, User};
        use RepoMode::{Archive, Bare, BareUser, BareUserOnly, BareUserPrivate, BareUserShared};

        assert!(!require_hardlinks_refuses_regular(require_policy(
            Bare, None
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            Bare, User
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            BareUser, None
        )));
        assert!(!require_hardlinks_refuses_regular(require_policy(
            BareUser, User
        )));
        assert!(!require_hardlinks_refuses_regular(require_policy(
            BareUserOnly,
            None
        )));
        assert!(!require_hardlinks_refuses_regular(require_policy(
            BareUserOnly,
            User
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            BareUserShared,
            None
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            BareUserShared,
            User
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            BareUserPrivate,
            None
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            BareUserPrivate,
            User
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            Archive, None
        )));
        assert!(require_hardlinks_refuses_regular(require_policy(
            Archive, User
        )));
    }

    /// The refusal table for symlinks, which differs from the table for regular
    /// files. `bare-user` under `None` refuses a regular file and accepts a
    /// symlink. `require_hardlinks_refuses` reads the switch itself.
    /// `tests/checkout.rs::require_hardlinks_refuses_at_the_entry` covers its
    /// clear arm.
    #[test]
    fn require_hardlinks_symlink_matrix() {
        use CheckoutMode::{None, User};
        use RepoMode::{Archive, Bare, BareUser, BareUserOnly, BareUserPrivate, BareUserShared};

        assert!(require_hardlinks_refuses_symlink(require_policy(
            Archive, None
        )));
        assert!(require_hardlinks_refuses_symlink(require_policy(
            Archive, User
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            Bare, None
        )));
        assert!(require_hardlinks_refuses_symlink(require_policy(
            Bare, User
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUser, None
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUser, User
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserOnly,
            None
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserOnly,
            User
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserShared,
            None
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserShared,
            User
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserPrivate,
            None
        )));
        assert!(!require_hardlinks_refuses_symlink(require_policy(
            BareUserPrivate,
            User
        )));
    }

    /// `bare-user-only` forces `User` for each requested mode, so a `None`
    /// request never tries a chown to 0:0 that cannot succeed.
    #[test]
    fn bare_user_only_forces_user_semantics() {
        assert_eq!(
            policy(RepoMode::BareUserOnly, CheckoutMode::None, false).effective,
            CheckoutMode::User
        );
        assert_eq!(
            policy(RepoMode::Bare, CheckoutMode::None, false).effective,
            CheckoutMode::None
        );
    }

    /// A scratch directory removed on drop, for the named-temp copy-path tests.
    struct Scratch(PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("ostrya-{tag}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Returns a named-temp `FinishCopy` that removes nothing first
    /// (`remove_existing == false`). It stages `b"NEW"` as `.ostrya-test-tmp`
    /// and targets `dest` in `scratch`.
    fn named_none_plan(scratch: &Scratch) -> FinishCopy {
        use std::io::Write as _;

        let dir_fd = Arc::new(OwnedFd::from(std::fs::File::open(scratch.path()).unwrap()));
        let tmp_name = ".ostrya-test-tmp".to_owned();
        let mut tmp = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(scratch.path().join(&tmp_name))
            .unwrap();
        tmp.write_all(b"NEW").unwrap();
        FinishCopy {
            dir: Arc::clone(&dir_fd),
            name: "dest".to_owned(),
            temp: tmp.into(),
            kind: TempKind::Named(NamedTemp::adopt(dir_fd, tmp_name)),
            effective: CheckoutMode::User,
            uid: 0,
            gid: 0,
            mode: 0o644,
            xattrs: Xattrs::empty(),
            enable_fsync: false,
            remove_existing: false,
        }
    }

    /// The named-temp path obeys `OverwriteMode::None`. A destination name that
    /// appears before the rename is a collision, and the existing entry stays
    /// as it is. The test needs a file system with `RENAME_NOREPLACE`, which
    /// each file system has since Linux 3.15.
    #[test]
    fn named_temp_none_rejects_a_racing_collision() {
        let scratch = Scratch::new("co-named-collide");
        std::fs::write(scratch.path().join("dest"), b"OLD").unwrap();

        let err = finish_copy_blocking(named_none_plan(&scratch));
        assert!(
            matches!(err, Err(Error::Checkout(_))),
            "a colliding destination is a checkout error, got {err:?}"
        );
        assert_eq!(
            std::fs::read(scratch.path().join("dest")).unwrap(),
            b"OLD",
            "the existing entry is not overwritten"
        );
    }

    /// The same named-temp `OverwriteMode::None` path writes the file if no
    /// destination entry exists.
    #[test]
    fn named_temp_none_places_when_absent() {
        let scratch = Scratch::new("co-named-fresh");

        finish_copy_blocking(named_none_plan(&scratch)).unwrap();
        assert_eq!(std::fs::read(scratch.path().join("dest")).unwrap(), b"NEW");
    }

    /// A drop of a plan that does not run removes the named temp file.
    #[test]
    fn named_temp_removed_when_finish_plan_drops_unrun() {
        let scratch = Scratch::new("co-named-drop");
        let plan = named_none_plan(&scratch);
        assert!(
            scratch.path().join(".ostrya-test-tmp").exists(),
            "the named temp file exists"
        );
        drop(plan);
        assert!(
            !scratch.path().join(".ostrya-test-tmp").exists(),
            "the drop removes the named temp file"
        );
    }

    /// A failed metadata apply removes the named temp file. The plan keeps the
    /// owner of the temp file, so the chown succeeds for each user. The xattr
    /// name is longer than the name limit of the kernel: 255 bytes on Linux,
    /// which gives `ERANGE`, and 127 bytes on macOS, which gives
    /// `ENAMETOOLONG`. The kernel refuses it before it calls the file system,
    /// so the refusal is the same on each file system and for each user.
    #[test]
    fn named_temp_removed_when_metadata_apply_fails() {
        use std::os::unix::fs::MetadataExt as _;

        let scratch = Scratch::new("co-named-meta-fail");
        let mut plan = named_none_plan(&scratch);
        let meta = std::fs::metadata(scratch.path().join(".ostrya-test-tmp")).unwrap();
        plan.effective = CheckoutMode::None;
        plan.uid = meta.uid();
        plan.gid = meta.gid();
        let mut name = format!("user.{}", "x".repeat(256)).into_bytes();
        name.push(0);
        plan.xattrs = Xattrs::new([(name, b"v".to_vec())]).unwrap();

        let err = finish_copy_blocking(plan);
        #[cfg(target_os = "linux")]
        assert!(
            matches!(&err, Err(Error::Io(e)) if e.raw_os_error() == Some(Errno::RANGE.raw_os_error())),
            "the xattr apply fails with ERANGE, got {err:?}"
        );
        #[cfg(target_os = "macos")]
        assert!(
            matches!(&err, Err(Error::Io(e)) if e.raw_os_error() == Some(Errno::NAMETOOLONG.raw_os_error())),
            "the xattr apply fails with ENAMETOOLONG, got {err:?}"
        );
        assert!(
            !scratch.path().join(".ostrya-test-tmp").exists(),
            "the named temp file is removed"
        );
        assert!(
            !scratch.path().join("dest").exists(),
            "no destination is written"
        );
    }

    /// Forces the named temp path of `open_temp` on this thread until the
    /// value drops.
    struct ForceNamedTemp;

    impl ForceNamedTemp {
        fn new() -> ForceNamedTemp {
            crate::write::FORCE_NAMED_TEMP.set(true);
            ForceNamedTemp
        }
    }

    impl Drop for ForceNamedTemp {
        fn drop(&mut self) {
            crate::write::FORCE_NAMED_TEMP.set(false);
        }
    }

    /// The payload size of the test object, 8 MiB.
    const BIG: usize = 8 << 20;

    /// Creates an `archive` repository in `scratch` with one regular file of
    /// `BIG` bytes. Returns the repository and the checksum of the file.
    async fn archive_repo_with_file(scratch: &Scratch) -> (Repo, Checksum) {
        let repo = Repo::create(
            &scratch.path().join("repo"),
            crate::repo::CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let txn = repo.transaction().await.unwrap();
        let meta = FileMeta {
            uid: 0,
            gid: 0,
            mode: 0o100644,
            xattrs: Xattrs::empty(),
        };
        let payload: Vec<u8> = (0..BIG).map(|i| (i % 251) as u8).collect();
        let checksum = txn
            .write_regfile_inline(None, &meta, &payload)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        (repo, checksum)
    }

    /// Returns the names in `dir` that start with `.ostrya-tmp-`.
    fn temp_names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .filter(|n| n.starts_with(".ostrya-tmp-"))
            .collect()
    }

    /// A failed copy removes its named temp file. The test truncates the
    /// `.filez` object, so the inflate of the copy fails.
    #[test]
    fn place_regular_removes_named_temp_when_copy_fails() {
        let scratch = Scratch::new("co-named-copy-fail");
        let dest = scratch.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        let _force = ForceNamedTemp::new();
        ostrya_rt::block_on(async {
            let (repo, checksum) = archive_repo_with_file(&scratch).await;
            let (obj, payload) = repo.open_file(&checksum).await.unwrap();
            let object = scratch.path().join("repo/objects").join(loose_path(
                &checksum,
                ObjectType::File,
                RepoMode::Archive,
            ));
            std::fs::OpenOptions::new()
                .write(true)
                .open(&object)
                .unwrap()
                .set_len(obj.stored_size() / 2)
                .unwrap();
            let mut opts = CheckoutOptions::new(CheckoutMode::User);
            let policy = Policy::new(RepoMode::Archive, &opts);
            let dir_fd = std::fs::File::open(&dest).unwrap();
            let entry = Entry { obj: &obj, payload };
            let mut names = DestNames::new(&[], &[], "/");
            let result = place_regular(
                &repo,
                &mut opts,
                policy,
                dir_fd.as_fd(),
                "file",
                entry,
                &mut names,
            )
            .await;
            assert!(
                matches!(result, Err(Error::Io(_))),
                "the copy of a truncated object fails, got {result:?}"
            );
        });
        assert!(
            temp_names(&dest).is_empty(),
            "the failed copy removes the named temp file"
        );
        assert!(!dest.join("file").exists(), "no destination is written");
    }

    /// A drop of the future during the copy removes the named temp file. The
    /// copy reads a pipe that holds the first 4 KiB of the compressed payload,
    /// and the test keeps the write end open, so the copy cannot end. The test
    /// polls the future for at most 10 seconds until the temp file holds data.
    /// Then it drops the future.
    #[test]
    fn place_regular_removes_named_temp_when_dropped_during_copy() {
        use std::io::{Read, Write};
        use std::time::{Duration, Instant};

        let scratch = Scratch::new("co-named-copy-drop");
        let dest = scratch.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        let _force = ForceNamedTemp::new();
        ostrya_rt::block_on(async {
            let (repo, checksum) = archive_repo_with_file(&scratch).await;
            let (obj, payload) = repo.open_file(&checksum).await.unwrap();
            let (mut object, len) = payload.unwrap();
            let mut head = [0u8; 4096];
            object.read_exact(&mut head).unwrap();
            let (source, mut feed) = std::io::pipe().unwrap();
            feed.write_all(&head).unwrap();
            let payload = Some((std::fs::File::from(OwnedFd::from(source)), len));
            let mut opts = CheckoutOptions::new(CheckoutMode::User);
            let policy = Policy::new(RepoMode::Archive, &opts);
            let dir_fd = std::fs::File::open(&dest).unwrap();
            let entry = Entry { obj: &obj, payload };
            let mut names = DestNames::new(&[], &[], "/");
            let mut fut = Box::pin(place_regular(
                &repo,
                &mut opts,
                policy,
                dir_fd.as_fd(),
                "file",
                entry,
                &mut names,
            ));
            let start = Instant::now();
            loop {
                let poll =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
                assert!(
                    poll.is_pending(),
                    "the copy ended before the end of its source, got {poll:?}"
                );
                if let [name] = temp_names(&dest).as_slice()
                    && std::fs::metadata(dest.join(name)).unwrap().len() > 0
                {
                    break;
                }
                assert!(
                    start.elapsed() < Duration::from_secs(10),
                    "the copy wrote no data in 10 seconds"
                );
            }
            assert!(
                !dest.join("file").exists(),
                "the copy has not put the file in place"
            );
            drop(fut);
            drop(feed);
        });
        assert!(
            temp_names(&dest).is_empty(),
            "the drop removes the named temp file"
        );
    }

    /// A drop of the future during the clone step of a `bare-user` copy
    /// removes the clone. The test polls the future until the clone is in the
    /// destination, and polls it no more, so the finish step does not start.
    /// Then it drops the future. The step on the blocking pool runs to its end,
    /// and the drop of its output removes the clone. The test waits at most 10
    /// seconds for each of the two changes.
    #[cfg(target_os = "macos")]
    #[test]
    fn place_regular_removes_the_clone_when_dropped_during_the_clone_step() {
        use std::time::{Duration, Instant};

        let scratch = Scratch::new("co-clone-drop");
        let dest = scratch.path().join("dest");
        std::fs::create_dir(&dest).unwrap();
        ostrya_rt::block_on(async {
            let repo = Repo::create(
                &scratch.path().join("repo"),
                crate::repo::CreateOptions::new(RepoMode::BareUser),
            )
            .await
            .unwrap();
            let txn = repo.transaction().await.unwrap();
            let meta = FileMeta {
                uid: 0,
                gid: 0,
                mode: 0o100644,
                xattrs: Xattrs::empty(),
            };
            let checksum = txn
                .write_regfile_inline(None, &meta, b"cloned content")
                .await
                .unwrap();
            txn.commit().await.unwrap();
            let (obj, payload) = repo.open_file(&checksum).await.unwrap();
            let mut opts = CheckoutOptions::new(CheckoutMode::User);
            opts.force_copy = true;
            let policy = Policy::new(RepoMode::BareUser, &opts);
            let dir_fd = std::fs::File::open(&dest).unwrap();
            let entry = Entry { obj: &obj, payload };
            let mut names = DestNames::new(&[], &[], "/");
            let mut fut = Box::pin(place_regular(
                &repo,
                &mut opts,
                policy,
                dir_fd.as_fd(),
                "file",
                entry,
                &mut names,
            ));
            let deadline = Instant::now() + Duration::from_secs(10);
            while temp_names(&dest).is_empty() {
                assert!(
                    Instant::now() < deadline,
                    "the clone step made no temp file"
                );
                let poll =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
                assert!(
                    poll.is_pending(),
                    "the copy ended before the test saw its temp file, got {poll:?}"
                );
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(
                !dest.join("file").exists(),
                "the copy has not put the file in place"
            );
            drop(fut);
        });
        let deadline = Instant::now() + Duration::from_secs(10);
        while !temp_names(&dest).is_empty() {
            assert!(
                Instant::now() < deadline,
                "the drop leaves the clone {:?}",
                temp_names(&dest)
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!dest.join("file").exists(), "no destination is written");
    }

    /// Fails the test unless the file system of `dir` finds an entry for a
    /// name in another letter case, as APFS by default.
    #[cfg(target_os = "macos")]
    fn assert_case_insensitive(dir: &Path) {
        let probe = dir.join("case-probe");
        std::fs::write(&probe, b"").unwrap();
        let found = dir.join("CASE-PROBE").exists();
        std::fs::remove_file(&probe).unwrap();
        assert!(
            found,
            "the test needs a file system that does not tell apart names that differ only in \
             letter case, at {}",
            dir.display()
        );
    }

    /// Returns file entries with the names `names`, sorted by name, as a
    /// dirtree holds them.
    #[cfg(target_os = "macos")]
    fn file_entries(names: &[&str]) -> Vec<(String, Checksum)> {
        let mut entries: Vec<(String, Checksum)> = names
            .iter()
            .map(|name| ((*name).to_owned(), Checksum::from_bytes([0; 32])))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    /// Returns directory entries with the names `names`, sorted by name.
    #[cfg(target_os = "macos")]
    fn dir_entries(names: &[&str]) -> Vec<(String, Checksum, Checksum)> {
        let mut entries: Vec<(String, Checksum, Checksum)> = names
            .iter()
            .map(|name| {
                let zero = Checksum::from_bytes([0; 32]);
                ((*name).to_owned(), zero, zero)
            })
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        entries
    }

    /// Runs the check of `names` for the entry that a stat of `name` in `dir`
    /// finds.
    #[cfg(target_os = "macos")]
    fn check_name(names: &mut DestNames<'_>, dir: &std::fs::File, name: &str) -> Result<()> {
        let st = rustix::fs::statat(dir.as_fd(), name, AtFlags::SYMLINK_NOFOLLOW).unwrap();
        names.check(dir.as_fd(), name, &st)
    }

    /// Checks that `result` is the collision of `path` with the entry
    /// `existing`, or with an entry of an unknown name.
    #[cfg(target_os = "macos")]
    fn assert_collision(result: Result<()>, path: &str, existing: Option<&str>) {
        let expected = match existing {
            Some(existing) => format!(
                "{path} collides with the existing entry {existing}: {}",
                repo_fs::COLLISION_CAUSE
            ),
            None => format!(
                "{path} collides with an existing entry: {}",
                repo_fs::COLLISION_CAUSE
            ),
        };
        match result {
            Err(Error::Checkout(message)) => assert_eq!(message, expected),
            other => panic!("{path}: expected a collision, got {other:?}"),
        }
    }

    /// An entry from before the checkout, with a tree name in another letter
    /// case, is a collision. The message names both entries under the path
    /// of the directory.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_refuse_an_entry_of_another_case() {
        let scratch = Scratch::new("co-names-case");
        assert_case_insensitive(scratch.path());
        std::fs::write(scratch.path().join("aa"), b"old").unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let files = file_entries(&["Aa"]);
        let mut names = DestNames::new(&files, &[], "/sub");
        assert_collision(
            check_name(&mut names, &dir, "Aa"),
            "/sub/Aa",
            Some("/sub/aa"),
        );
    }

    /// The exact name passes. A second tree name that finds the same entry
    /// is a collision, from the flags of the first read.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_accept_the_exact_name_and_refuse_a_sibling() {
        let scratch = Scratch::new("co-names-sibling");
        assert_case_insensitive(scratch.path());
        std::fs::write(scratch.path().join("Aa"), b"A").unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let files = file_entries(&["Aa", "aa"]);
        let mut names = DestNames::new(&files, &[], "/");
        check_name(&mut names, &dir, "Aa").unwrap();
        assert_collision(check_name(&mut names, &dir, "aa"), "/aa", Some("/Aa"));
    }

    /// A tree entry that the checkout writes after the read keeps a clear
    /// flag. So a later tree name that finds it is a collision.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_refuse_a_sibling_written_after_the_read() {
        let scratch = Scratch::new("co-names-after");
        assert_case_insensitive(scratch.path());
        std::fs::create_dir(scratch.path().join("b")).unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let files = file_entries(&["Aa", "aa"]);
        let dirs = dir_entries(&["b"]);
        let mut names = DestNames::new(&files, &dirs, "/");
        check_name(&mut names, &dir, "b").unwrap();
        std::fs::write(scratch.path().join("Aa"), b"A").unwrap();
        assert_collision(check_name(&mut names, &dir, "aa"), "/aa", Some("/Aa"));
    }

    /// After `forget`, the next check reads the directory again and sees an
    /// entry that a removal and a new write changed. A set flag stays until
    /// `forget`.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_read_again_after_forget() {
        let scratch = Scratch::new("co-names-forget");
        assert_case_insensitive(scratch.path());
        std::fs::write(scratch.path().join("aa"), b"old").unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let files = file_entries(&["aa"]);
        let mut names = DestNames::new(&files, &[], "/");
        check_name(&mut names, &dir, "aa").unwrap();

        std::fs::remove_file(scratch.path().join("aa")).unwrap();
        std::fs::write(scratch.path().join("AA"), b"new").unwrap();
        assert!(
            check_name(&mut names, &dir, "aa").is_ok(),
            "the flags of the first read stay until forget"
        );
        names.forget();
        assert_collision(check_name(&mut names, &dir, "aa"), "/aa", Some("/AA"));
    }

    /// A name that is not a tree name gets a read of its own.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_check_a_name_outside_the_tree() {
        let scratch = Scratch::new("co-names-outside");
        assert_case_insensitive(scratch.path());
        std::fs::write(scratch.path().join("Aa"), b"A").unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let mut names = DestNames::new(&[], &[], "/");
        check_name(&mut names, &dir, "Aa").unwrap();
        assert_collision(check_name(&mut names, &dir, "aa"), "/aa", Some("/Aa"));
    }

    /// A tree name with a clear flag gets one more read. An entry with the
    /// exact bytes, which the checkout wrote after the first read, passes.
    #[cfg(target_os = "macos")]
    #[test]
    fn dest_names_accept_an_exact_entry_written_after_the_read() {
        let scratch = Scratch::new("co-names-late");
        assert_case_insensitive(scratch.path());
        std::fs::create_dir(scratch.path().join("b")).unwrap();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        let dirs = dir_entries(&["b", "y"]);
        let mut names = DestNames::new(&[], &dirs, "/");
        check_name(&mut names, &dir, "b").unwrap();
        std::fs::create_dir(scratch.path().join("y")).unwrap();
        check_name(&mut names, &dir, "y").unwrap();
    }

    /// The stored name of an inode with hard links in the directory is the
    /// name that equals the looked-up name in ASCII letter case. An exact
    /// entry and an inode with no entry give no stored name.
    #[cfg(target_os = "macos")]
    #[test]
    fn match_name_prefers_the_name_of_the_same_letters() {
        use std::os::unix::fs::MetadataExt as _;

        let scratch = Scratch::new("co-names-stored");
        assert_case_insensitive(scratch.path());
        std::fs::write(scratch.path().join("b"), b"x").unwrap();
        std::fs::hard_link(scratch.path().join("b"), scratch.path().join("Aa")).unwrap();
        let ino = std::fs::metadata(scratch.path().join("b")).unwrap().ino();
        let dir = std::fs::File::open(scratch.path()).unwrap();

        assert_eq!(
            match_name(dir.as_fd(), "aa", ino).unwrap(),
            NameMatch::Other(Some("Aa".to_owned()))
        );
        assert_eq!(
            match_name(dir.as_fd(), "Aa", ino).unwrap(),
            NameMatch::Exact
        );
        assert_eq!(
            match_name(dir.as_fd(), "aa", ino + 1_000_000).unwrap(),
            NameMatch::Other(None)
        );
    }

    /// An inode with one other name gives that name. An inode with more than
    /// one other name, none of which equals the looked-up name in ASCII
    /// letter case, gives no stored name.
    #[cfg(target_os = "macos")]
    #[test]
    fn match_name_gives_no_name_for_an_ambiguous_inode() {
        use std::os::unix::fs::MetadataExt as _;

        let scratch = Scratch::new("co-names-ambiguous");
        assert_case_insensitive(scratch.path());
        let composed = "caf\u{e9}";
        let decomposed = "cafe\u{301}";
        std::fs::write(scratch.path().join(decomposed), b"x").unwrap();
        let ino = std::fs::metadata(scratch.path().join(decomposed))
            .unwrap()
            .ino();
        let dir = std::fs::File::open(scratch.path()).unwrap();
        assert_eq!(
            match_name(dir.as_fd(), composed, ino).unwrap(),
            NameMatch::Other(Some(decomposed.to_owned()))
        );

        std::fs::hard_link(scratch.path().join(decomposed), scratch.path().join("x")).unwrap();
        assert_eq!(
            match_name(dir.as_fd(), composed, ino).unwrap(),
            NameMatch::Other(None)
        );
    }
}
