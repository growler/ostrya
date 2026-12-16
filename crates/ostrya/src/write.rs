//! The write layer of the object store: content streams and staging.
//!
//! The public items are [`FileMeta`], [`ContentWriter`], and the object
//! writers of [`Transaction`]. [`ContentWriter`] holds the
//! storage and identity facts. The staging functions in this module run the
//! per-mode syscalls that the writers end with.
//!
//! The payload of a regular file streams through an `rt::File`. In archive
//! mode the encoder is `ostrya_core::DeflateSink`.
//!
//! The stager seals a regular-file content object with fs-verity before it
//! applies the logical mode and owner, because `FS_IOC_ENABLE_VERITY` needs
//! write permission on the inode. In bare mode the logical xattrs go on after
//! the seal, between the owner and the mode. In `bare-user-private` mode the
//! stager sets `user.ostreemeta`, then seals, and then sets the mode 0400.

use std::ffi::CString;
use std::future::poll_fn;
use std::io::{self, SeekFrom, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_compression::futures::write::DeflateDecoder;
use futures_io::{AsyncRead, AsyncSeek, AsyncWrite};
use ostrya_core::filehdr::frame;
use ostrya_core::{
    Checksum, ContentHasher, DeflateSink, DirMeta, FileHeader, ObjectType, RepoMode, Xattrs,
    loose_path,
};
use ostrya_rt::File as RtFile;
use rustix::fs::{FileType, OFlags, XattrFlags};
use rustix::io::Errno;
use sha2::{Digest, Sha256};

use crate::config::Tristate;
use crate::durability;
use crate::error::{Error, Result};
use crate::read::object_path_error;
use crate::repo_fs::{
    self, Cloned, FsError, Publish, Published, Reason, RepoDir, Stat, TempFile, TempLink,
};
use crate::transaction::Transaction;

/// The regular-file mode bit.
const S_IFREG: u32 = 0o100000;
/// The symlink mode bit.
const S_IFLNK: u32 = 0o120000;
/// The full symlink `st_mode` a content object records for a symlink.
const SYMLINK_MODE: u32 = S_IFLNK | 0o777;
/// The permission-bit mask of an `st_mode`.
const PERM_MASK: u32 = 0o7777;
/// The file-type mask of an `st_mode`.
const S_IFMT: u32 = 0o170000;
/// The permission bits that `bare-user-only` keeps: the owner bits, and the
/// read and execute bits of the group and of others.
const CANONICAL_PERM_MASK: u32 = 0o755;
/// The fixed inode mode of metadata objects, and of archive and
/// `bare-user-shared` content objects.
const FIXED_MODE: u32 = 0o644;
/// The fixed inode mode of a `bare-user-private` content object.
const PRIVATE_MODE: u32 = 0o400;
/// The chunk size of a streaming pass over the payload of a content object.
///
/// [`Transaction::write_content`] copies in chunks of this size, and
/// `Repo::fsck` hashes in them.
pub(crate) const COPY_CHUNK: usize = 64 * 1024;

/// The logical metadata that a writer records for a content object.
///
/// The fields are the uid, the gid, the `st_mode`, and the xattrs of the
/// object header. For a regular file, `mode` holds the `S_IFREG` bits. For a
/// symlink, [`Transaction::write_symlink`] states how it records `mode`.
///
/// A `bare-user-only` repository records no ownership and no xattrs. It
/// reduces the permission bits of a regular file to `perm & 0o755`. The
/// identity of the object covers this reduced header.
#[derive(Debug, Clone)]
pub struct FileMeta {
    /// The logical owning user id.
    pub uid: u32,
    /// The logical owning group id.
    pub gid: u32,
    /// The full logical `st_mode`.
    pub mode: u32,
    /// The logical extended attributes.
    pub xattrs: Xattrs,
}

impl FileMeta {
    /// Creates the metadata of a regular file with an owner, permission bits,
    /// and no xattrs.
    ///
    /// The `mode` field is `S_IFREG` plus the permission bits of `perm`
    /// (`perm & 0o7777`).
    pub fn regular(uid: u32, gid: u32, perm: u32) -> FileMeta {
        FileMeta {
            uid,
            gid,
            mode: S_IFREG | (perm & PERM_MASK),
            xattrs: Xattrs::empty(),
        }
    }

    /// Returns `true` if the mode names a symlink.
    pub(crate) fn is_symlink(&self) -> bool {
        self.mode & S_IFMT == S_IFLNK
    }

    /// Returns the header of a regular-file content object for this metadata.
    pub(crate) fn regular_header(&self) -> FileHeader {
        FileHeader {
            uid: self.uid,
            gid: self.gid,
            mode: self.mode,
            symlink_target: String::new(),
            xattrs: self.xattrs.clone(),
        }
    }

    /// Returns the header of a symlink content object with the target `target`.
    ///
    /// If the mode names a symlink, the header records it unchanged, with its
    /// permission bits. A `--statoverride` entry on a symlink needs this, and
    /// so does a symlink object copied from another repository. If the mode
    /// names a regular file or no file type, the header records
    /// `S_IFLNK | 0o777`. A caller that states only permission bits builds
    /// these forms.
    ///
    /// The header records any other file type unchanged, and the check of the
    /// header refuses it. If a `--statoverride` value gives a symlink a type
    /// that the object model does not hold, the write fails. The write records
    /// no mode that the entry did not ask for.
    fn symlink_header(&self, target: &str) -> FileHeader {
        FileHeader {
            uid: self.uid,
            gid: self.gid,
            mode: match self.mode & S_IFMT {
                0 | S_IFREG => SYMLINK_MODE,
                _ => self.mode,
            },
            symlink_target: target.to_owned(),
            xattrs: self.xattrs.clone(),
        }
    }
}

/// Returns the logical header that a repository of mode `mode` records for a
/// content object.
///
/// Each mode except `bare-user-only` records the header unchanged.
/// `bare-user-only` stores no ownership and no xattrs, and it reduces the
/// permission bits of a regular file to `perm & 0o755`. The header that it
/// records is this reduced form, and the identity of the object covers the
/// reduced header. The object model fixes the mode of a symlink, so the
/// function keeps that mode. A symlink loses its ownership and xattrs as a
/// regular file does.
pub(crate) fn canonical_header(mode: RepoMode, mut header: FileHeader) -> FileHeader {
    if mode == RepoMode::BareUserOnly {
        header.uid = 0;
        header.gid = 0;
        header.xattrs = Xattrs::empty();
        if header.mode & S_IFMT != S_IFLNK {
            header.mode = (header.mode & S_IFMT) | (header.mode & CANONICAL_PERM_MASK);
        }
    }
    header
}

/// Returns the directory metadata that `bare-user-only` records.
///
/// The metadata has no ownership and no xattrs, and its permission bits are
/// reduced as for a regular file.
fn canonical_dirmeta(meta: &DirMeta) -> DirMeta {
    DirMeta {
        uid: 0,
        gid: 0,
        mode: (meta.mode & S_IFMT) | (meta.mode & CANONICAL_PERM_MASK),
        xattrs: Xattrs::empty(),
    }
}

/// How a temp file of [`open_temp`] gets its final name.
#[derive(Debug)]
pub(crate) enum TempKind {
    /// An `O_TMPFILE` anonymous inode, linked into place through
    /// `/proc/self/fd`. The inode goes away when its last fd closes. Linux
    /// alone has this kind.
    #[cfg(target_os = "linux")]
    Anonymous,
    /// A named temp file, renamed into place. The guard removes the name when
    /// it drops.
    Named(NamedTemp),
}

/// A guard on the name of a named temp file of [`open_temp`].
///
/// A drop unlinks the name until [`disarm`](NamedTemp::disarm) is called. The
/// caller disarms the guard after the rename that puts the file in place. A
/// failed or cancelled copy then leaves no temp name in the directory.
#[derive(Debug)]
pub(crate) struct NamedTemp {
    dir: Arc<OwnedFd>,
    name: String,
    armed: bool,
}

impl NamedTemp {
    /// Returns an armed guard on the existing entry `name` in `dir`.
    #[cfg(test)]
    pub(crate) fn adopt(dir: Arc<OwnedFd>, name: String) -> NamedTemp {
        NamedTemp {
            dir,
            name,
            armed: true,
        }
    }

    /// Returns the name of the temp file in its directory.
    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    /// Disarms the guard, because the file is in place under its final name.
    pub(crate) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for NamedTemp {
    /// The unlink runs only on an error path or a drop path. It runs on the
    /// thread that drops the guard, an executor thread or a thread of the
    /// blocking pool, as the inline `statat` and `openat` of the copy path do.
    /// The function ignores an error of the unlink, because a drop cannot
    /// report it.
    fn drop(&mut self) {
        if self.armed {
            let _ = rustix::fs::unlinkat(
                self.dir.as_fd(),
                self.name.as_str(),
                rustix::fs::AtFlags::empty(),
            );
        }
    }
}

/// A writer that streams the payload of one regular file into a transaction.
///
/// [`Transaction::content_writer`] creates the writer, and
/// [`finish`](ContentWriter::finish) stages the object. The writer implements
/// `futures_io::AsyncWrite`. With the `tokio` feature, it also implements the
/// tokio `AsyncWrite`.
///
/// If the caller drops the writer before `finish`, or if `finish` fails before
/// it stages the object, the writer removes its temp file.
///
/// # Identity
///
/// The identity of a content object is the SHA-256 of the framed uncompressed
/// header, followed by the raw payload. The writer seeds the hash with the
/// framed header and hashes each byte that it receives. The identity is
/// complete when the stream ends, for each storage form.
///
/// # Storage
///
/// - The payload goes into a temp file in the staging directory. If the file
///   system supports `O_TMPFILE`, the temp file is an unnamed inode that
///   `linkat` gives a name. Where the file system gives `EOPNOTSUPP`,
///   `EISDIR`, or `EINVAL` for `O_TMPFILE`, and on macOS, which has no
///   `O_TMPFILE`, it is a named temp file `.ostrya-tmp-<pid>-XXXXXX`, where
///   `XXXXXX` is six random characters. Each other error of the create fails
///   the write.
/// - In the bare modes, the temp file receives the raw payload.
/// - In archive mode, the bytes go through a raw-DEFLATE encoder at the level
///   of `[archive] zlib-level`, clamped to the range 1-9. The stored `.filez`
///   is the framed archive header, followed by the DEFLATE output.
///   [`finish`](ContentWriter::finish) writes the uncompressed size into the
///   reserved field of the header.
/// - The inode mode comes from an explicit `fchmod` call, and never from the
///   umask. It is the mode observed on the objects that the `ostree` command
///   writes. In `bare` mode, the owner comes from an explicit `fchown` call.
/// - On macOS with `[ex-integrity] fsverity=yes`, a writer makes no temp file
///   and writes nothing to disk. It hashes the stream alone, in the same way,
///   and keeps no byte of it. [`finish`](ContentWriter::finish) then records
///   the object if `objects/` holds it, and refuses it otherwise. A writer
///   with an expected checksum exists there only for an object that
///   `objects/` holds.
pub struct ContentWriter<'txn> {
    txn: &'txn Transaction,
    hasher: Sha256,
    uncompressed: u64,
    header: FileHeader,
    expected: Option<Checksum>,
    /// The temp file of the object. The sink writes through a second
    /// descriptor of it. `None` with [`Sink::Discard`].
    temp: Option<TempFile>,
    sink: Sink,
    /// `true` if [`content_writer`](Transaction::content_writer) found the
    /// object of `expected` in `objects/`. It is `true` only with
    /// [`Sink::Discard`].
    held: bool,
    /// `true` if the payload adds to
    /// [`content_bytes_unpacked`](crate::TransactionStats::content_bytes_unpacked).
    counted: bool,
}

/// The disk sink under a [`ContentWriter`].
enum Sink {
    /// The temp file receives the raw payload (bare family).
    Plain(RtFile),
    /// The temp file receives a framed archive header then DEFLATE output.
    Archive(DeflateSink<RtFile>),
    /// No file receives the payload. The writer hashes the payload alone,
    /// because the stage of a new object fails before its write (see
    /// [`refuses_seal`]).
    Discard,
}

impl ContentWriter<'_> {
    /// Returns the same writer, with a payload that adds nothing to
    /// [`content_bytes_unpacked`](crate::TransactionStats::content_bytes_unpacked).
    ///
    /// A static delta writes its objects through such a writer.
    pub(crate) fn uncounted(mut self) -> Self {
        self.counted = false;
        self
    }

    /// Finishes the object and returns its checksum.
    ///
    /// The call finalizes the digest. If the caller gave an expected checksum,
    /// the call verifies the digest against it. Then it applies the metadata of
    /// the repository mode and stages the object under its loose name.
    ///
    /// If `objects/` already holds the object, the call removes its temp file
    /// and stages nothing. If the staging set of the transaction already holds
    /// the object, the call keeps the staged copy and adds no second one.
    ///
    /// On macOS with `[ex-integrity] fsverity=yes`, the writer has no temp
    /// file. The call verifies the digest against the expected checksum, if
    /// the caller gave one. Then it records the object if `objects/` holds
    /// it, and refuses it otherwise. The record is the record of an object
    /// that `objects/` holds, as above.
    ///
    /// # Errors
    ///
    /// - [`Error::ChecksumMismatch`] if the computed checksum differs from the
    ///   expected checksum.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails. On macOS, which has no fs-verity, a writer with
    ///   no expected checksum gives this error if `objects/` does not hold the
    ///   object.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` in the
    ///   repository config is malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if the repository is in `bare` mode and an
    ///   xattr name in the header is not valid UTF-8.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a write, a sync, or a syscall of the staging step
    ///   fails.
    pub async fn finish(self) -> Result<Checksum> {
        let ContentWriter {
            txn,
            hasher,
            uncompressed,
            header,
            expected,
            temp,
            sink,
            held,
            counted,
        } = self;

        let file = match sink {
            Sink::Plain(mut file) => {
                flush(&mut file).await?;
                Some(file)
            }
            Sink::Archive(mut enc) => {
                close(&mut enc).await?;
                let mut file = enc.into_inner();
                // Write the reserved uncompressed-size field. The archive header
                // starts after the 4-byte length prefix and the 4-byte NUL pad.
                // Its first member is the big-endian `t` size.
                seek(&mut file, SeekFrom::Start(8)).await?;
                write_all(&mut file, &uncompressed.to_be_bytes()).await?;
                flush(&mut file).await?;
                Some(file)
            }
            Sink::Discard => None,
        };

        let checksum = Checksum::from_bytes(hasher.finalize().into());
        if let Some(expected) = expected
            && expected != checksum
        {
            return Err(Error::ChecksumMismatch {
                expected,
                actual: checksum,
            });
        }

        // The seal needs each writable descriptor of the file closed. The
        // checked flush above leaves the file idle, so the drop closes the
        // descriptor at once.
        drop(file);
        let Some(temp) = temp else {
            // The writer hashed the payload alone, because the stage of a new
            // object fails before its write. An object that `objects/` holds
            // needs no seal. `held` is the check of `content_writer`, and the
            // checksum equals the expected checksum here.
            if held || txn.holds_content(&checksum).await? {
                return txn.record_held_content(checksum, counted);
            }
            return Err(seal_refusal_error());
        };
        txn.stage_regular(checksum, header, temp, uncompressed, counted)
            .await
    }
}

impl AsyncWrite for ContentWriter<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let n = match &mut me.sink {
            Sink::Plain(file) => std::task::ready!(Pin::new(file).poll_write(cx, buf))?,
            Sink::Archive(enc) => std::task::ready!(Pin::new(enc).poll_write(cx, buf))?,
            Sink::Discard => buf.len(),
        };
        me.hasher.update(&buf[..n]);
        me.uncompressed += n as u64;
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.get_mut().sink {
            Sink::Plain(file) => Pin::new(file).poll_flush(cx),
            Sink::Archive(enc) => Pin::new(enc).poll_flush(cx),
            Sink::Discard => Poll::Ready(Ok(())),
        }
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // `finish` ends a ContentWriter. A close only flushes, so a stray
        // close does not truncate the object.
        self.poll_flush(cx)
    }
}

#[cfg(feature = "tokio")]
impl ostrya_rt::tokio_io::AsyncWrite for ContentWriter<'_> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_close(self, cx)
    }
}

/// Methods that stage objects.
impl Transaction {
    /// Creates a streaming writer for the payload of one regular file.
    ///
    /// `meta` holds the logical uid, gid, mode, and xattrs that the object
    /// header records. `meta.mode` must name a regular file. The call refuses
    /// only a mode that names neither a regular file nor a symlink.
    ///
    /// If `expected` is given, [`finish`](ContentWriter::finish) verifies the
    /// computed identity against it. [`ContentWriter`] states the identity and
    /// the storage form.
    ///
    /// On macOS with `[ex-integrity] fsverity=yes`, the seal of a new object
    /// fails, so the call writes no new object. If `expected` is given and
    /// `objects/` does not hold the object, the call fails before it creates
    /// a temp file. In each other case the writer creates no temp file and
    /// hashes the stream alone. An object that `objects/` holds needs no
    /// write.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if `meta`
    ///   records the xattr `com.apple.provenance`. The kernel sets this xattr
    ///   on each file with its own value. The call creates no temp file.
    /// - [`Error::Unsupported`] on macOS if `[ex-integrity] fsverity` is
    ///   `yes`, `expected` is given, and `objects/` does not hold the object.
    ///   The call creates no temp file.
    /// - [`Error::InvalidFormat`] on macOS if `[ex-integrity] fsverity` is
    ///   `yes`, `expected` is given, and `objects/<xx>` of the object is a
    ///   symlink or is not a directory.
    /// - [`Error::Core`] if the file-type bits of `meta.mode` name neither a
    ///   regular file nor a symlink.
    /// - [`Error::Core`] if the repository is in archive mode and
    ///   `[archive] zlib-level` in the repository config is malformed.
    /// - [`Error::Io`] if the temp file cannot be created or written.
    pub async fn content_writer(
        &self,
        expected: Option<&Checksum>,
        meta: &FileMeta,
    ) -> Result<ContentWriter<'_>> {
        let mode = self.repo().mode();
        let header = canonical_header(mode, meta.regular_header());
        match expected {
            Some(c) => {
                check_kernel_xattr(mode, &header.xattrs, format_args!("content object {c}"))?
            }
            None => check_kernel_xattr(mode, &header.xattrs, "regular file object")?,
        }
        // Check the regular-file mode, and seed the identity with the framed
        // uncompressed header.
        let framed = frame(&header.serialize()?)?;
        let mut hasher = Sha256::new();
        hasher.update(&framed);

        // Where the stage of a new object fails before its write, a known
        // object that `objects/` does not hold fails here. The payload of a
        // known object that `objects/` holds, and of an unknown object, goes
        // to the hash alone. On Linux the check reads only a constant.
        let discard = self.refuses_new_seal();
        let mut held = false;
        if discard && let Some(c) = expected {
            if !self.holds_content(c).await? {
                return Err(seal_refusal_error());
            }
            held = true;
        }

        let (temp, sink) = if discard {
            (None, Sink::Discard)
        } else {
            let (temp, mut file) = self.object_temp().await?;
            // The transaction holds a deflate level in archive mode alone.
            let sink = if let Some(level) = self.zlib_level() {
                // Reserve the region of the archive header. `finish` writes the
                // uncompressed size into it. The byte length of the region does
                // not depend on the payload, so the length prefix written here
                // is final.
                let placeholder = frame(&header.serialize_archive(0)?)?;
                write_all(&mut file, &placeholder).await?;
                Sink::Archive(DeflateSink::new(file, level))
            } else {
                Sink::Plain(file)
            };
            (Some(temp), sink)
        };

        Ok(ContentWriter {
            txn: self,
            hasher,
            uncompressed: 0,
            header,
            expected: expected.copied(),
            temp,
            sink,
            held,
            counted: true,
        })
    }

    /// Streams the payload of a regular file from `reader` into a content
    /// object.
    ///
    /// The call copies `reader` into a [`ContentWriter`] in chunks of 64 KiB,
    /// so it never holds the whole payload in memory. `meta` and `expected`
    /// are as for [`content_writer`](Transaction::content_writer). The call
    /// returns the checksum of the object.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if `meta`
    ///   records the xattr `com.apple.provenance`. The kernel sets this xattr
    ///   on each file with its own value. The call writes no object.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails. On macOS, which has no fs-verity, the call gives
    ///   this error for each object that `objects/` does not hold, before it
    ///   writes the payload. If `expected` is given, the call reads no byte of
    ///   `reader`. For an object that `objects/` holds, the call reads and
    ///   hashes `reader`, and writes no byte of it to disk.
    /// - [`Error::ChecksumMismatch`] if `expected` is given and differs from
    ///   the computed checksum.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Core`] if the file-type bits of `meta.mode` name neither a
    ///   regular file nor a symlink.
    /// - [`Error::Core`] if a `[core]` or `[archive]` value in the repository
    ///   config is malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if the repository is in `bare` mode and an
    ///   xattr name in `meta` is not valid UTF-8.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a read from `reader` fails, or if a file system
    ///   operation fails.
    pub async fn write_content(
        &self,
        expected: Option<&Checksum>,
        meta: &FileMeta,
        reader: impl AsyncRead + Unpin,
    ) -> Result<Checksum> {
        let mut writer = self.content_writer(expected, meta).await?;
        copy_stream(reader, &mut writer).await?;
        writer.finish().await
    }

    /// Writes a regular file whose content the caller holds in memory.
    ///
    /// [`write_content`](Transaction::write_content) streams a payload from a
    /// reader. `meta` and `expected` are as for
    /// [`content_writer`](Transaction::content_writer). The call returns the
    /// checksum of the object.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if `meta`
    ///   records the xattr `com.apple.provenance`. The kernel sets this xattr
    ///   on each file with its own value. The call writes no object.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails. On macOS, which has no fs-verity, the call gives
    ///   this error for each object that `objects/` does not hold, before it
    ///   writes the data. For an object that `objects/` holds, the call hashes
    ///   the data and writes no byte of it to disk.
    /// - [`Error::ChecksumMismatch`] if `expected` is given and differs from
    ///   the computed checksum.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Core`] if the file-type bits of `meta.mode` name neither a
    ///   regular file nor a symlink.
    /// - [`Error::Core`] if a `[core]` or `[archive]` value in the repository
    ///   config is malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if the repository is in `bare` mode and an
    ///   xattr name in `meta` is not valid UTF-8.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_regfile_inline(
        &self,
        expected: Option<&Checksum>,
        meta: &FileMeta,
        data: &[u8],
    ) -> Result<Checksum> {
        let mut writer = self.content_writer(expected, meta).await?;
        write_all(&mut writer, data).await?;
        writer.finish().await
    }

    /// Stores a content object whose payload arrives DEFLATE-compressed in the
    /// archive wire form.
    ///
    /// The payload is the `.filez` bytes of an archive remote. The call writes
    /// the fetched bytes to the staging file unchanged. It does not inflate
    /// and compress them again. A deflate costs about ten times an inflate, so
    /// a pull into an archive repository spends no deflate on such an object.
    /// The stored bytes are the bytes of the remote, as the `ostree` command
    /// stores them, so a byte-level compare of two archive repositories finds
    /// no change in the object.
    ///
    /// The call stores `framed_header` exactly as given, with the uncompressed
    /// size that it declares. It does not change that size to the size that
    /// `payload` inflates to. A second branch inflates the payload and
    /// discards the output, to feed the digest that gives the identity of the
    /// object.
    ///
    /// The inflated byte count must be exactly `declared`. The call refuses a
    /// header that states a size larger or smaller than its payload, so it
    /// stores no object with a wrong size.
    ///
    /// The repository must be in archive mode. `header` must not be the
    /// header of a symlink, which has no payload (see
    /// [`write_symlink`](Transaction::write_symlink)).
    ///
    /// On macOS with `[ex-integrity] fsverity=yes`, the seal of a new object
    /// fails. If `objects/` does not hold the object, the call gives
    /// [`Error::Unsupported`] before it creates the temp file, and reads no
    /// byte of `payload`. If `objects/` holds the object, the call creates no
    /// temp file and writes no byte. It reads `payload` with the same checks
    /// of the trailing bytes, the inflated size, and the checksum, and gives
    /// the same errors. Then it records the object as an object that
    /// `objects/` holds.
    pub(crate) async fn write_archive_payload<R: AsyncRead + Unpin>(
        &self,
        expected: &Checksum,
        header: &FileHeader,
        framed_header: &[u8],
        declared: u64,
        payload: R,
        buf: &mut Vec<u8>,
    ) -> Result<Checksum> {
        if !self.repo().mode().is_archive() {
            return Err(Error::Unsupported(
                "write_archive_payload stores an archive-form payload; the destination is not \
                 archive"
                    .into(),
            ));
        }

        // Where the stage of a new object fails before its write, an object
        // that `objects/` does not hold fails here. An object that it holds
        // needs no seal, so the payload goes to the checks alone. On Linux the
        // check reads only a constant.
        if self.refuses_new_seal() {
            if !self.holds_content(expected).await? {
                return Err(seal_refusal_error());
            }
            feed_archive_payload(expected, header, declared, payload, buf, None).await?;
            return self.record_held_content(*expected, true);
        }
        let (temp, mut file) = self.object_temp().await?;
        write_all(&mut file, framed_header).await?;

        feed_archive_payload(expected, header, declared, payload, buf, Some(&mut file)).await?;

        flush(&mut file).await?;
        // The seal needs each writable descriptor of the file closed. The
        // checked flush leaves the file idle, so the drop closes the
        // descriptor at once.
        drop(file);
        self.stage_regular(*expected, header.clone(), temp, declared, true)
            .await
    }

    /// Makes the temp file of a regular-file object in the staging directory,
    /// and gives it and a second descriptor of it to stream the payload into.
    ///
    /// [`TempFile::create`] makes the file. The caller closes the second
    /// descriptor before the stage, because the seal needs each writable
    /// descriptor of the file closed.
    async fn object_temp(&self) -> Result<(TempFile, RtFile)> {
        let staging = self.staging_dir().clone();
        let mut temp = self.unblock(move || TempFile::create(&staging)).await?;
        let file = temp.file_mut().try_clone()?;
        Ok((temp, RtFile::from(file)))
    }

    /// Returns `true` if `objects/` holds the regular-file content object
    /// `checksum`.
    ///
    /// A symlink at `objects/<xx>` and an entry there that is not a directory
    /// fail the check, as in the stage.
    async fn holds_content(&self, checksum: &Checksum) -> Result<bool> {
        let objects = self.repo().objects().clone();
        let dest = loose_path(checksum, ObjectType::File, self.repo().mode());
        Ok(self.unblock(move || objects.exists(&dest)).await?)
    }

    /// Writes a symlink content object and returns its checksum.
    ///
    /// A symlink object has no payload, so its identity is the SHA-256 of the
    /// framed header alone. The storage form follows the repository mode:
    ///
    /// - In `bare` and `bare-user-only`, a symlink.
    /// - In `bare-user` and `bare-user-shared`, a regular file with mode
    ///   `0644` that holds the target and one NUL. The `user.ostreemeta` xattr
    ///   holds the logical metadata.
    /// - In `bare-user-private`, the same regular file with mode `0400`.
    /// - In `archive`, a framed archive header with no payload.
    ///
    /// # Mode
    ///
    /// If `meta.mode` names a symlink, the object records it unchanged, with
    /// its permission bits. If `meta.mode` names a regular file or no file
    /// type, the object records `S_IFLNK | 0o777`. Any other file type fails
    /// the write.
    ///
    /// In `bare` and `bare-user-only` on macOS, the symlink object has the
    /// permission bits and the special bits of the recorded mode. On Linux
    /// each symlink has the mode 0777.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if `meta`
    ///   records the xattr `com.apple.provenance`. The kernel sets this xattr
    ///   on each file with its own value. The call writes no object.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes`, the
    ///   object is stored as a regular file, and the fs-verity seal fails.
    /// - [`Error::Unsupported`] on macOS in `bare` and `bare-user-only` if
    ///   the recorded mode has no owner read bit and the process is not
    ///   root. macOS checks the read permission of a symlink when it reads
    ///   the symlink, so a user who is not root cannot read such an object.
    ///   The call writes no object.
    /// - [`Error::Unsupported`] on macOS in `bare` and `bare-user-only` if
    ///   the recorded mode has the setgid bit and the user is not in the
    ///   group of the new symlink. macOS 26 then refuses the bit, and macOS
    ///   27 clears it. The call removes the staged object.
    /// - [`Error::ChecksumMismatch`] if `expected` is given and differs from
    ///   the computed checksum.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Core`] if `meta.mode` names a file type other than a
    ///   symlink or a regular file, or if `target` holds a NUL byte.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` in the
    ///   repository config is malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if the repository is in `bare` mode and an
    ///   xattr name in `meta` is not valid UTF-8.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_symlink(
        &self,
        target: &str,
        meta: &FileMeta,
        expected: Option<&Checksum>,
    ) -> Result<Checksum> {
        let mode = self.repo().mode();
        let header = canonical_header(mode, meta.symlink_header(target));
        let checksum = Checksum::from_bytes(Sha256::digest(frame(&header.serialize()?)?).into());
        if let Some(expected) = expected
            && *expected != checksum
        {
            return Err(Error::ChecksumMismatch {
                expected: *expected,
                actual: checksum,
            });
        }
        check_kernel_xattr(
            mode,
            &header.xattrs,
            format_args!("symlink object {checksum}"),
        )?;
        check_link_mode_readable(self, &checksum, &header).await?;
        self.stage_symlink(checksum, header).await
    }

    /// Writes a directory-metadata object for `meta` and returns its checksum.
    ///
    /// The object records what the repository mode stores for a directory.
    /// `bare-user-only` discards the ownership and the xattrs, and it reduces
    /// the permission bits as for a regular file. A commit into such a
    /// repository records this canonical form, and the identity of the
    /// dirmeta covers it. Each other mode records `meta` unchanged.
    ///
    /// A commit uses this path for its own directories. A caller that builds a
    /// tree uses it too.
    ///
    /// A caller can serialize a [`DirMeta`] and give the bytes to
    /// [`write_metadata`](Transaction::write_metadata). The object then stores
    /// the form that `meta` states, with the checksum of that form. In a
    /// `bare-user-only` repository, this checksum differs from the checksum
    /// that the repository records for the same directory.
    ///
    /// A dirmeta from another source, for example a pull or a static delta,
    /// keeps the bytes that its checksum names. It goes through
    /// [`write_metadata`](Transaction::write_metadata).
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Core`] if the file-type bits of `meta.mode` are not the
    ///   directory type, or if a `[core]` value in the repository config is
    ///   malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_dirmeta(&self, meta: &DirMeta) -> Result<Checksum> {
        let bytes = self.dirmeta_bytes(meta)?;
        self.write_metadata(ObjectType::DirMeta, None, &bytes).await
    }

    /// Returns the serialized bytes that
    /// [`write_dirmeta`](Transaction::write_dirmeta) records for `meta` under
    /// the mode of this repository.
    fn dirmeta_bytes(&self, meta: &DirMeta) -> Result<Vec<u8>> {
        Ok(if self.repo().mode() == RepoMode::BareUserOnly {
            canonical_dirmeta(meta).serialize()?
        } else {
            meta.serialize()?
        })
    }

    /// Returns the checksum that [`write_dirmeta`](Transaction::write_dirmeta)
    /// records for `meta`, and stages no object.
    ///
    /// A caller compares it with a recorded dirmeta before it decides to
    /// stage.
    pub(crate) fn dirmeta_checksum(&self, meta: &DirMeta) -> Result<Checksum> {
        let bytes = self.dirmeta_bytes(meta)?;
        Ok(Checksum::from_bytes(Sha256::digest(&bytes).into()))
    }

    /// Writes a metadata object from its serialized bytes in normal form.
    ///
    /// The identity is the SHA-256 of `bytes`. The call returns the checksum
    /// of the object.
    ///
    /// The call checks no entry of field 2 of a commit.
    /// [`write_commit`](Transaction::write_commit) checks them, and
    /// [`write_commit_checked`](Transaction::write_commit_checked) writes the
    /// entries that [`check_attachments`](Transaction::check_attachments) checked.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if `ty` is not a metadata object type.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails.
    /// - [`Error::ChecksumMismatch`] if `expected` is given and differs from
    ///   the computed checksum.
    /// - [`Error::InsufficientFreeSpace`] if the object needs more space than
    ///   the free-space budget of the transaction holds.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` in the
    ///   repository config is malformed.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of the object is a symlink
    ///   or is not a directory.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_metadata(
        &self,
        ty: ObjectType,
        expected: Option<&Checksum>,
        bytes: &[u8],
    ) -> Result<Checksum> {
        let checksum = self.check_metadata(ty, expected, bytes)?;
        self.stage_metadata(checksum, ty, bytes.to_vec()).await
    }

    /// Writes a metadata object as [`write_metadata`] does, and stages the
    /// buffer `bytes` with no copy.
    ///
    /// [`write_metadata`]: Transaction::write_metadata
    pub(crate) async fn write_metadata_owned(
        &self,
        ty: ObjectType,
        expected: Option<&Checksum>,
        bytes: Vec<u8>,
    ) -> Result<Checksum> {
        let checksum = self.check_metadata(ty, expected, &bytes)?;
        self.stage_metadata(checksum, ty, bytes).await
    }

    /// Makes the checks of [`write_metadata`] before the write, and returns
    /// the checksum of `bytes`.
    ///
    /// [`write_metadata`]: Transaction::write_metadata
    fn check_metadata(
        &self,
        ty: ObjectType,
        expected: Option<&Checksum>,
        bytes: &[u8],
    ) -> Result<Checksum> {
        if !ty.is_meta() {
            return Err(Error::Unsupported(format!(
                "write_metadata does not handle {ty:?} objects"
            )));
        }
        let checksum = Checksum::from_bytes(Sha256::digest(bytes).into());
        if let Some(expected) = expected
            && *expected != checksum
        {
            return Err(Error::ChecksumMismatch {
                expected: *expected,
                actual: checksum,
            });
        }
        Ok(checksum)
    }
}

/// Reads the archive-form payload of a content object to its end and checks
/// it.
///
/// The function stores nothing. The payload must inflate to exactly
/// `declared` bytes, with no bytes after its DEFLATE end. It must hash to
/// `expected` under `header`. This is the check of an object whose bytes are
/// discarded because the repository already holds the object, and of an
/// object of a bucket repository that the fsck reads.
#[cfg(any(feature = "receive", feature = "s3"))]
pub(crate) async fn check_archive_payload<R: AsyncRead + Unpin>(
    expected: &Checksum,
    header: &FileHeader,
    declared: u64,
    payload: R,
    buf: &mut Vec<u8>,
) -> Result<()> {
    feed_archive_payload(expected, header, declared, payload, buf, None).await
}

/// Reads an archive-form payload to its end, and writes the compressed bytes
/// to `file` if `file` is given.
///
/// A discarded branch inflates the payload to check its size and its
/// checksum.
async fn feed_archive_payload<R: AsyncRead + Unpin>(
    expected: &Checksum,
    header: &FileHeader,
    declared: u64,
    mut payload: R,
    buf: &mut Vec<u8>,
    mut file: Option<&mut RtFile>,
) -> Result<()> {
    let mut inflate = DeflateDecoder::new(InflatedDigest::new(header, *expected, declared)?);
    if buf.len() < COPY_CHUNK {
        buf.resize(COPY_CHUNK, 0);
    }
    // A short write from the decoder means that its DEFLATE stream ended in
    // this chunk. The decoder takes no more input. The loop gives it no more
    // bytes, and only drains the rest to return the connection to the pool.
    // Each byte that stays unconsumed, here or later in the stream, trails
    // the object. A write error is a different case: the sink refused the
    // payload (an inflated-size overrun). `?` passes the message of that
    // failure to the caller.
    let mut trailing = false;
    loop {
        let n = read_some(&mut payload, buf).await?;
        if n == 0 {
            break;
        }
        if let Some(file) = file.as_deref_mut() {
            write_all(file, &buf[..n]).await?;
        }
        if !trailing && write_up_to(&mut inflate, &buf[..n]).await? < n {
            trailing = true;
        }
    }
    if trailing {
        return Err(Error::InvalidFormat(format!(
            "content object {expected}: bytes follow the deflated payload"
        )));
    }
    close(&mut inflate).await?;

    let digest = inflate.into_inner();
    if digest.seen != declared {
        return Err(Error::InvalidFormat(format!(
            "content object {expected}: the payload inflates to {} byte(s), not the \
             {declared} its header declares",
            digest.seen
        )));
    }
    let checksum = digest.hasher.finish();
    if checksum != *expected {
        return Err(Error::ChecksumMismatch {
            expected: *expected,
            actual: checksum,
        });
    }
    Ok(())
}

/// Returns the raw-DEFLATE encoder level for an `[archive] zlib-level` value.
///
/// The level is clamped to the range 1-9 that the `ostree` command accepts.
pub(crate) fn archive_level(zlib_level: i64) -> u8 {
    zlib_level.clamp(1, 9) as u8
}

#[cfg(test)]
thread_local! {
    /// If set, [`open_temp`] on this thread opens a named temp file and does
    /// not try `O_TMPFILE`.
    pub(crate) static FORCE_NAMED_TEMP: std::cell::Cell<bool> =
        const { std::cell::Cell::new(false) };
}

/// Opens a temp file in the directory `dir`.
///
/// The function uses `O_TMPFILE` if the file system supports it, and a named
/// temp file otherwise. On macOS, which has no `O_TMPFILE`, it always opens
/// a named temp file. A [`NamedTemp`] guards the name of a named temp file
/// from its creation. The checkout copy path uses this function to open its
/// temp files in the destination directory.
pub(crate) fn open_temp(dir: &Arc<OwnedFd>) -> Result<(OwnedFd, TempKind)> {
    #[cfg(test)]
    if FORCE_NAMED_TEMP.get() {
        return open_named_temp(dir);
    }
    open_new_temp(dir)
}

/// Makes a temp file in the directory `dir` as a clone of the regular file
/// `src`, and gives it open for read and write, or `None` where the file
/// system cannot make the clone.
///
/// The temp file has a name of [`open_temp`] and an armed [`NamedTemp`]
/// guard. [`repo_fs::clone_file`] makes the clone: on macOS one
/// `fclonefileat`, which shares the blocks of `src`. The clone has the mode
/// `0600` and no xattrs. `EXDEV`, `ENOTSUP`, and `EOPNOTSUPP` give `None`. An
/// immutable or append-only `src` gives `None` with no clone. On Linux the
/// function makes no call and gives `None`. The checkout copy path uses this
/// function before [`open_temp`].
pub(crate) fn clone_temp(
    dir: &Arc<OwnedFd>,
    src: &std::fs::File,
) -> Result<Option<(OwnedFd, TempKind)>> {
    let name = temp_name();
    let Some(file) = repo_fs::clone_file(src, dir.as_fd(), &name)? else {
        return Ok(None);
    };
    Ok(Some((
        OwnedFd::from(file),
        TempKind::Named(NamedTemp {
            dir: Arc::clone(dir),
            name,
            armed: true,
        }),
    )))
}

/// Opens a temp file in the directory `dir` for [`open_temp`].
///
/// On Linux the function tries `O_TMPFILE` first, and opens a named temp file
/// after each failure of that open.
#[cfg(target_os = "linux")]
fn open_new_temp(dir: &Arc<OwnedFd>) -> Result<(OwnedFd, TempKind)> {
    match rustix::fs::openat(
        dir.as_fd(),
        ".",
        OFlags::WRONLY | OFlags::TMPFILE | OFlags::CLOEXEC,
        crate::raw_stat::mode_from_u32(FIXED_MODE),
    ) {
        Ok(fd) => Ok((fd, TempKind::Anonymous)),
        // Each failure of the O_TMPFILE attempt falls back to a named temp. A
        // real error, for example ENOSPC, comes back from that open.
        Err(_) => open_named_temp(dir),
    }
}

/// Opens a temp file in the directory `dir` for [`open_temp`].
///
/// On macOS the function opens a named temp file.
#[cfg(target_os = "macos")]
fn open_new_temp(dir: &Arc<OwnedFd>) -> Result<(OwnedFd, TempKind)> {
    open_named_temp(dir)
}

/// Opens a named temp file in the directory `dir`, with an armed guard on its
/// name.
///
/// The guard shares the descriptor `dir` with the caller.
fn open_named_temp(dir: &Arc<OwnedFd>) -> Result<(OwnedFd, TempKind)> {
    let name = temp_name();
    let fd = rustix::fs::openat(
        dir.as_fd(),
        name.as_str(),
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        crate::raw_stat::mode_from_u32(FIXED_MODE),
    )?;
    Ok((
        fd,
        TempKind::Named(NamedTemp {
            dir: Arc::clone(dir),
            name,
            armed: true,
        }),
    ))
}

/// Returns the uid and gid that a newly staged object in `staging` gets.
///
/// The function creates a temp file there with [`TempFile::create`], as for
/// each staged object, and reads its inode. The drop of the temp file removes
/// it.
///
/// The function measures the pair, because the rule has more than one input.
/// If the directory is setgid, a created inode gets the group of the
/// directory. Otherwise it gets the effective group of the process. A file
/// system mounted with group inheritance gives the group of the directory in
/// both cases.
///
/// One create costs the same syscalls as a read of the inputs of the rule. It
/// also gives the answer for the file system that holds the staging directory.
pub(crate) fn probe_fresh_owner(staging: &RepoDir) -> Result<(u32, u32)> {
    let mut temp = TempFile::create(staging)?;
    let stat = repo_fs::stat_fd(temp.file_mut().as_fd())?;
    Ok((stat.uid, stat.gid))
}

/// Returns a temp file name of [`open_temp`] that is unique in the process.
fn temp_name() -> String {
    format!(".ostrya-tmp-{}-{}", std::process::id(), unique())
}

/// Returns the next value of the process-wide counter for temp file names.
///
/// Each temp-name helper of the crate draws from this one counter, so the
/// suffixes of the names stay unique in the process.
pub(crate) fn unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    COUNTER.fetch_add(1, Ordering::Relaxed)
}

/// The shared context of the blocking staging helpers: the directory
/// handles, the repository mode, and the durability settings.
pub(crate) struct StageCtx<'a> {
    /// The `objects/` directory of the repository, for the dedup check.
    pub(crate) objects: &'a RepoDir,
    /// The staging directory of the transaction, where the helpers stage
    /// objects.
    pub(crate) staging: &'a RepoDir,
    /// The storage mode of the repository.
    pub(crate) mode: RepoMode,
    /// `true` if durability syncs run at all.
    pub(crate) fsync: bool,
    /// `true` if the file of each content object is synced at ingest.
    ///
    /// If `sync_metadata` is not set, metadata objects are not synced. On
    /// macOS the value has no effect, because each staged file is synced
    /// at ingest with fsync on.
    pub(crate) per_object_fsync: bool,
    /// `true` if the file of a metadata object is synced at ingest, with fsync
    /// on.
    ///
    /// A transaction sets it for an object that it stages after a `syncfs`
    /// made the earlier objects durable. Then the publication step needs no
    /// second `syncfs`. On macOS the value has no effect, because each staged
    /// file is synced at ingest with fsync on.
    pub(crate) sync_metadata: bool,
    /// The effective `[ex-integrity] fsverity` setting.
    ///
    /// If this is not [`Tristate::No`], each newly staged regular-file object
    /// is sealed with fs-verity.
    pub(crate) verity: Tristate,
}

impl StageCtx<'_> {
    /// Returns `true` if the stage of a content object syncs its file.
    ///
    /// With fsync on, the stage syncs the file if `per_object_fsync` is set,
    /// and on macOS always. A symlink object in `bare` and `bare-user-only`
    /// and an object imported by hardlink get no sync of their own.
    fn sync_content(&self) -> bool {
        self.fsync && (self.per_object_fsync || durability::SYNC_EACH_STAGED)
    }

    /// Returns `true` if the stage of a metadata object syncs its file.
    ///
    /// With fsync on, the stage syncs the file if `sync_metadata` is set, and
    /// on macOS always.
    fn sync_metadata_file(&self) -> bool {
        self.fsync && (self.sync_metadata || durability::SYNC_EACH_STAGED)
    }
}

/// How the bytes of a staged object reached the staging directory.
///
/// The kind decides if the object uses free space on the file system of the
/// repository.
#[derive(Clone, Copy)]
pub(crate) enum Blocks {
    /// Newly allocated data blocks: a new ingest, or a byte copy of an object
    /// of another repository after a refused clone or reflink.
    ///
    /// The transaction charges them against its free-space budget.
    Written,
    /// The source inode, shared by a hardlink, which allocates no blocks and
    /// no inode.
    Linked,
    /// The source extents, shared by a `FICLONE` reflink on Linux or by an
    /// `fclonefileat` clone on macOS, which allocates no data blocks.
    ///
    /// A write to either copy allocates blocks. No path in ostrya does such a
    /// write, because a loose object is content-addressed and never rewritten
    /// in place.
    Reflinked,
}

/// The outcome of the staging of one object.
pub(crate) struct StageOutcome {
    /// `true` if `objects/` already holds the object (a dedup hit).
    pub(crate) deduped: bool,
    /// The size on disk of the staged file in bytes, if the object is newly
    /// staged.
    ///
    /// In archive mode this is the compressed storage size of the `.filez`.
    pub(crate) on_disk_size: u64,
    /// How the staged bytes reached the staging directory.
    ///
    /// The transaction reads it when it records the object. It charges its
    /// free-space budget for the objects that allocate blocks, and not for the
    /// objects that share them.
    pub(crate) blocks: Blocks,
    /// The logical (unpacked) content size in bytes.
    ///
    /// - For a regular file, the length of the payload before compression.
    /// - For a symlink, the length of the target.
    /// - For a metadata object, zero. The caller fills the size from
    ///   `on_disk_size`.
    ///
    /// This is the `st_size` that the `ostree` command records for the object
    /// in `ostree.sizes`. It goes into the archive size map.
    pub(crate) unpacked: u64,
    /// The flat staging name that the object is linked under, if the object
    /// is newly staged.
    pub(crate) staging_name: String,
    /// The loose path that the object is published to, if the object is newly
    /// staged.
    pub(crate) dest: String,
}

/// Applies the per-mode metadata to a content object and links it under its
/// flat loose name.
///
/// The function first checks `objects/` for the object. A symlink at
/// `objects/<xx>` and an entry there that is not a directory fail the check.
/// It then runs synchronous syscalls on the temp file `temp`, in this order:
///
/// 1. The metadata that needs write permission on the inode goes on.
/// 2. The function seals the inode per `ctx.verity`, with
///    [`TempFile::seal`]. The seal opens the file again read-only and closes
///    the writable descriptor.
/// 3. The mode and the owner go on. In bare mode the logical xattrs also go
///    on, between the owner and the mode.
/// 4. The per-object sync runs.
/// 5. The function publishes the inode in the staging directory with
///    [`Publish::KeepExisting`], so an entry that the transaction staged
///    under the name stays.
///
/// Until the publish, the inode is an anonymous or named temp, so no reader
/// sees the intermediate mode. The drop of `temp` after a failure removes a
/// named temp.
pub(crate) fn stage_content_blocking(
    ctx: &StageCtx<'_>,
    checksum: &Checksum,
    header: &FileHeader,
    mut temp: TempFile,
    unpacked: u64,
) -> Result<StageOutcome> {
    let dest = loose_path(checksum, ObjectType::File, ctx.mode);
    if ctx.objects.exists(&dest)? {
        return Ok(dedup(dest));
    }

    let staging_name = flat_name(checksum, ObjectType::File, ctx.mode);
    // The size does not change with the mode, owner, or xattrs, so one stat
    // gives the create mode and the on-disk size.
    let stat = repo_fs::stat_fd(temp.file_mut().as_fd())?;
    stage_new_content(ctx, header, temp, stat.mode, &staging_name)?;
    Ok(StageOutcome {
        deduped: false,
        on_disk_size: stat.size,
        // The payload arrived in the temp file the caller opened. A caller that
        // filled it by reflink says so on the outcome it returns.
        blocks: Blocks::Written,
        unpacked,
        staging_name,
        dest,
    })
}

/// Runs steps 1 to 5 of [`stage_content_blocking`] on the temp file `temp` of
/// a content object that `objects/` does not hold, and publishes the file as
/// `staging_name` in the staging directory.
///
/// `create_mode` is the inode mode of `temp`, which
/// [`apply_content_pre_seal`] reads. The value 0 makes that function set 0600
/// if `ctx.verity` is not `no`.
fn stage_new_content(
    ctx: &StageCtx<'_>,
    header: &FileHeader,
    mut temp: TempFile,
    create_mode: u32,
    staging_name: &str,
) -> Result<()> {
    apply_content_pre_seal(&mut temp, ctx.mode, ctx.verity, create_mode, header)?;
    seal_temp(&mut temp, ctx.verity)?;
    apply_content_post_seal(&mut temp, ctx.mode, header)?;
    if ctx.sync_content() {
        temp.sync()?;
    }
    temp.publish(ctx.staging, staging_name, Publish::KeepExisting, false)?;
    Ok(())
}

/// Stages a symlink content object.
///
/// - In `bare` and `bare-user-only`, the object is a symlink. The function
///   makes a temp symlink `.ostrya-tmp-<pid>-XXXXXX` in the staging
///   directory and moves it to its staging name. In `bare`, the temp symlink
///   gets the owner and the xattrs before its publish. In the two modes, the
///   temp symlink then gets the permission bits of the recorded mode before
///   its publish. On macOS the load reads this mode with `lstat`. On Linux
///   each symlink has the mode 0777, and this step makes no call. On macOS,
///   `EPERM` of this step for a mode with the setgid bit gives
///   [`Error::Unsupported`] (see [`set_link_mode`]). If the recorded mode has
///   the setgid bit, the function reads the published entry with `lstat`. If
///   the mode of the entry differs from the recorded mode, it removes the
///   entry and gives [`Error::Unsupported`] (see [`check_link_mode_kept`]).
///   On macOS, [`Transaction::write_symlink`] refuses a mode with no owner
///   read bit for a process that is not root, before this function runs.
/// - In `bare-user` and `bare-user-shared`, it is a regular file that holds
///   the target and one NUL.
/// - In `bare-user-private`, it is the same regular file. The function stages
///   it with the steps of [`stage_content_blocking`], which set the mode 0400.
/// - In archive mode, it is a framed archive header with no payload.
///
/// In the modes that store a regular file, a seal that fails before a write
/// ([`refuses_seal`]) gives its error before the function creates the temp
/// file.
///
/// The publish in the staging directory keeps an entry that the transaction
/// staged under the name.
pub(crate) fn stage_symlink_blocking(
    ctx: &StageCtx<'_>,
    checksum: &Checksum,
    header: &FileHeader,
) -> Result<StageOutcome> {
    let dest = loose_path(checksum, ObjectType::File, ctx.mode);
    if ctx.objects.exists(&dest)? {
        return Ok(dedup(dest));
    }
    let staging_name = flat_name(checksum, ObjectType::File, ctx.mode);
    let target = &header.symlink_target;
    let do_fsync = ctx.sync_content();

    let on_disk_size = match ctx.mode {
        RepoMode::Bare => {
            let link = TempLink::create(ctx.staging, target)?;
            link.set_owner(header.uid, header.gid)?;
            link.set_xattrs(
                header
                    .xattrs
                    .iter()
                    .map(|(name, value)| Ok::<_, Error>((xattr_name(name)?, value))),
            )?;
            set_link_mode(&link, checksum, header.mode)?;
            let published =
                link.publish(ctx.staging, &staging_name, Publish::KeepExisting, false)?;
            check_link_mode_kept(ctx.staging, &staging_name, published, checksum, header.mode)?;
            target.len() as u64
        }
        RepoMode::BareUserOnly => {
            let link = TempLink::create(ctx.staging, target)?;
            set_link_mode(&link, checksum, header.mode)?;
            let published =
                link.publish(ctx.staging, &staging_name, Publish::KeepExisting, false)?;
            check_link_mode_kept(ctx.staging, &staging_name, published, checksum, header.mode)?;
            target.len() as u64
        }
        RepoMode::BareUser | RepoMode::BareUserShared => {
            // A regular file: the content is the target and one NUL, the
            // logical metadata is in user.ostreemeta, and the inode is 0644.
            let mut content = target.clone().into_bytes();
            content.push(0);
            stage_named_regular(
                ctx.staging,
                &staging_name,
                &content,
                FIXED_MODE,
                Some(&header.serialize_stat_metadata()?),
                do_fsync,
                ctx.verity,
            )?
        }
        RepoMode::BareUserPrivate => {
            // A regular file that holds the target and one NUL. The content
            // steps set user.ostreemeta, seal, and then set 0400, because the
            // kernel checks a user.* xattr and the seal against the write
            // permission of the inode.
            let mut content = target.clone().into_bytes();
            content.push(0);
            if refuses_seal(ctx.verity) {
                return Err(seal_refusal_error());
            }
            let mut temp = TempFile::create(ctx.staging)?;
            temp.file_mut().write_all(&content)?;
            // The create mode 0 makes the pre-seal step set 0600 if `verity`
            // is not `no`, with no stat. The create requests 0600, and the
            // kernel only removes bits from the request. Thus the inode is
            // 0600 or it has no owner read or no owner write, and the step
            // gives the same inode as with the create mode from a stat.
            stage_new_content(ctx, header, temp, 0, &staging_name)?;
            content.len() as u64
        }
        RepoMode::Archive => {
            // A framed archive header with no payload.
            let body = frame(&header.serialize_archive(0)?)?;
            stage_named_regular(
                ctx.staging,
                &staging_name,
                &body,
                FIXED_MODE,
                None,
                do_fsync,
                ctx.verity,
            )?
        }
    };
    Ok(StageOutcome {
        deduped: false,
        on_disk_size,
        blocks: Blocks::Written,
        // The logical (unpacked) size of a symlink object is the length of
        // its target. This is the `st_size` that the `ostree` command records
        // for it in `ostree.sizes`.
        unpacked: target.len() as u64,
        staging_name,
        dest,
    })
}

/// Refuses the store of `object` with the xattrs `xattrs` of its header in a
/// repository of the mode `mode` if `xattrs` holds the xattr name that the
/// kernel adds to each file ([`repo_fs::KERNEL_XATTR`]).
///
/// On macOS the name is `com.apple.provenance`. In `bare` the store sets each
/// recorded xattr on the object file. The kernel keeps its own value of this
/// name, and each xattr read of the repository leaves out the name, so the
/// load of the object cannot give the recorded value. The function then
/// gives [`Error::Unsupported`], and the store writes no object. The other
/// modes keep the xattrs in the header of the object and accept the name.
/// A push session applies the same rule to each content object before the
/// store, and refuses the object as `mode-refused`.
///
/// On Linux there is no such name, and the function makes no check.
pub(crate) fn check_kernel_xattr(
    mode: RepoMode,
    xattrs: &Xattrs,
    object: impl std::fmt::Display,
) -> Result<()> {
    let Some(name) = repo_fs::KERNEL_XATTR else {
        return Ok(());
    };
    if mode != RepoMode::Bare || !xattrs.iter().any(|(n, _)| n == name.to_bytes_with_nul()) {
        return Ok(());
    }
    Err(Error::Unsupported(format!(
        "{object}: the header records the xattr {}, which the kernel sets on each file; a bare \
         repository cannot store this xattr",
        name.to_string_lossy()
    )))
}

/// Refuses the store of the symlink object `checksum` with the header
/// `header` if a user who is not root cannot read the stored object.
///
/// On Linux the function makes no check. Each symlink there has the mode
/// 0777, and a read of a symlink does not check its mode.
#[cfg(target_os = "linux")]
async fn check_link_mode_readable(
    txn: &Transaction,
    checksum: &Checksum,
    header: &FileHeader,
) -> Result<()> {
    let _ = (txn, checksum, header);
    Ok(())
}

/// Refuses the store of the symlink object `checksum` with the header
/// `header` if a user who is not root cannot read the stored object.
///
/// On macOS, `readlink` and an open of a symlink itself check the read
/// permission of the symlink. In `bare` and `bare-user-only` the object is a
/// symlink with the recorded permission bits. If the recorded mode has no
/// owner read bit and the process is not root, the function gives
/// [`Error::Unsupported`], and the store writes no object.
///
/// The function reads the owner of a new file in the staging directory with
/// [`Transaction::fresh_owner`], and the owner 0 is root. It reads the owner
/// only for a mode with no owner read bit.
#[cfg(target_os = "macos")]
async fn check_link_mode_readable(
    txn: &Transaction,
    checksum: &Checksum,
    header: &FileHeader,
) -> Result<()> {
    if !matches!(txn.repo().mode(), RepoMode::Bare | RepoMode::BareUserOnly)
        || header.mode & 0o400 != 0
        || txn.fresh_owner().await?.0 == 0
    {
        return Ok(());
    }
    Err(Error::Unsupported(format!(
        "symlink object {checksum}: the mode {:04o} has no owner read permission, and macOS \
         checks this permission when it reads a symlink; only root can store this object",
        header.mode & PERM_MASK
    )))
}

/// Sets the recorded mode `mode` on the temp symlink `link` of the symlink
/// object `checksum`, with [`TempLink::set_mode`].
///
/// On Linux an error of the call gives its error.
#[cfg(target_os = "linux")]
fn set_link_mode(link: &TempLink, checksum: &Checksum, mode: u32) -> Result<()> {
    let _ = checksum;
    Ok(link.set_mode(mode)?)
}

/// Sets the recorded mode `mode` on the temp symlink `link` of the symlink
/// object `checksum`, with [`TempLink::set_mode`].
///
/// On macOS 26, `fchmodat` with `AT_SYMLINK_NOFOLLOW` gives `EPERM` if
/// `mode` has the setgid bit and the user is not in the group of the
/// symlink. On macOS 27 it clears the bit and gives no error, and
/// [`check_link_mode_kept`] finds the change. So `EPERM` for a mode with the
/// setgid bit gives [`Error::Unsupported`]. Each other error of the call
/// gives its error.
#[cfg(target_os = "macos")]
fn set_link_mode(link: &TempLink, checksum: &Checksum, mode: u32) -> Result<()> {
    const S_ISGID: u32 = 0o2000;
    link.set_mode(mode).map_err(|e| match e {
        FsError::Io(e)
            if mode & S_ISGID != 0 && e.raw_os_error() == Some(Errno::PERM.raw_os_error()) =>
        {
            Error::Unsupported(format!(
                "symlink object {checksum}: macOS refused the setgid bit of the mode {:04o}, \
                 because the user is not in the group of the symlink",
                mode & PERM_MASK
            ))
        }
        other => other.into(),
    })
}

/// Checks that the symlink object `checksum`, which the store published as
/// `staging_name` in `staging`, has the special bits of the recorded mode
/// `mode`.
///
/// On Linux the function makes no check. Each symlink there has the mode
/// 0777.
#[cfg(target_os = "linux")]
fn check_link_mode_kept(
    staging: &RepoDir,
    staging_name: &str,
    published: Published,
    checksum: &Checksum,
    mode: u32,
) -> Result<()> {
    let _ = (staging, staging_name, published, checksum, mode);
    Ok(())
}

/// Checks that the symlink object `checksum`, which the store published as
/// `staging_name` in `staging`, has the special bits of the recorded mode
/// `mode`.
///
/// On macOS 27, `fchmodat` with `AT_SYMLINK_NOFOLLOW` clears the setgid bit
/// and gives no error if the user is not in the group of the symlink. So if
/// `mode` has the setgid bit and `published` is [`Published::Created`], the
/// function reads the staged entry with `lstat`. If its permission bits
/// differ from those of `mode`, the function removes the entry and gives
/// [`Error::Unsupported`]. Each other mode costs no call. An entry that
/// existed under the name is the same object, which passed this check at
/// its stage.
#[cfg(target_os = "macos")]
fn check_link_mode_kept(
    staging: &RepoDir,
    staging_name: &str,
    published: Published,
    checksum: &Checksum,
    mode: u32,
) -> Result<()> {
    const S_ISGID: u32 = 0o2000;
    if mode & S_ISGID == 0 || !matches!(published, Published::Created) {
        return Ok(());
    }
    if staging.lstat(staging_name)?.mode & PERM_MASK == mode & PERM_MASK {
        return Ok(());
    }
    staging.remove_file(staging_name, false)?;
    Err(Error::Unsupported(format!(
        "symlink object {checksum}: macOS cleared the setgid bit of the mode {:04o}, because \
         the user is not in the group of the symlink",
        mode & PERM_MASK
    )))
}

/// Stages a metadata object.
///
/// The function writes the bytes to a temp file, sets the mode 0644 with
/// `fchmod`, and publishes the file at the flat loose name, as
/// [`stage_named_regular`] states.
pub(crate) fn stage_metadata_blocking(
    ctx: &StageCtx<'_>,
    checksum: &Checksum,
    ty: ObjectType,
    bytes: &[u8],
) -> Result<StageOutcome> {
    let dest = loose_path(checksum, ty, ctx.mode);
    if ctx.objects.exists(&dest)? {
        return Ok(dedup(dest));
    }
    let staging_name = flat_name(checksum, ty, ctx.mode);
    let on_disk_size = stage_named_regular(
        ctx.staging,
        &staging_name,
        bytes,
        FIXED_MODE,
        None,
        // The `syncfs` at the start of publication makes a metadata object
        // durable. The per-object sync covers content objects only. If the
        // transaction ran that `syncfs` before it staged this object, the
        // object is synced here. On macOS each metadata object is synced
        // here.
        ctx.sync_metadata_file(),
        ctx.verity,
    )?;
    Ok(StageOutcome {
        deduped: false,
        on_disk_size,
        blocks: Blocks::Written,
        unpacked: 0,
        staging_name,
        dest,
    })
}

/// Imports one loose object of another repository into the staging directory.
///
/// The function does not read the payload. It hardlinks the object, so the
/// source inode keeps its mode, ownership, and xattrs. A link is allowed only
/// if the source inode is the inode that a write into this repository makes.
/// This is true in two cases:
///
/// - A content object into a `bare` destination, because the header that the
///   checksum covers sets its uid, gid, permission bits, and xattrs.
/// - A source inode that `fresh_owner` already owns, the uid and gid that a
///   newly staged object here gets.
///
/// In each other mode, the header sets the permission bits and the xattrs, and
/// the writer sets the ownership. The second case checks the ownership.
///
/// # Trust in the source inode
///
/// The gate reads only the ownership of the source inode. It trusts the
/// permission bits and the xattrs to match the header of the object, and does
/// not check them. For a content object outside bare mode, this path does not
/// read the header. So an inode changed out of band carries its state across.
///
/// Attributes that the environment of the destination assigns also carry
/// across, for example a default POSIX ACL on its directories or a security
/// label. A new write inherits the attributes of the destination, and a link
/// keeps the attributes of the source.
///
/// # Link owner
///
/// `link_owner` is the uid and gid that a newly staged object here gets, the
/// pair that the second case compares. If it is `None`, the function makes no
/// link attempt. The caller passes `None` for a forced copy and for a
/// repository that seals its objects. The measure of the pair costs a probe of
/// the staging directory, so the caller measures it only where the gate reads
/// it.
///
/// # Return value
///
/// `Ok(None)` reports a content object that is not staged, for one of these
/// causes:
///
/// - The ownership gate refused the link.
/// - `link_owner` is `None`.
/// - The file system refused the link, for one of these causes:
///   - The two repositories are on different file systems.
///   - The source inode is at its link limit.
///   - The file system has no hardlinks.
///   - The protected-hardlink rules of the kernel apply.
///
/// The caller then imports the object through its logical header, the one
/// path that applies the inode policy of this repository. If a link fails for
/// another cause, for example no space, a quota, or an I/O error, the import
/// fails with that errno. A fallback copy fails the same way and reports a
/// less specific cause, so the function makes no copy.
///
/// A metadata object has no header, so this function serves its refused link.
/// It copies the bytes with a `FICLONE` reflink if the file system supports
/// one, and byte by byte otherwise. The copy gets the metadata-object inode of
/// this repository: 0644, no xattrs, and the ownership of the writing process.
///
/// The caller guarantees that the two repositories store this object
/// identically. Metadata objects do not depend on the mode. A content object
/// comes this way only between repositories that store it the same way.
///
/// # fs-verity
///
/// The function makes a link only if the repository seals no object: the
/// value of `[ex-integrity] fsverity` is `no`, or it is `maybe` and the probe
/// of [`Repo::seals_objects`](crate::Repo::seals_objects) gives `false`. The
/// caller states this when it gives no `link_owner`.
/// fs-verity is a property of the inode. So a seal of a hardlinked object also
/// seals the copy in the source repository, and that copy becomes immutable
/// there. An unsealed link breaks the rule of this repository that each object
/// stored as a regular file is sealed. For this reason, a repository that
/// seals its writes copies each object, and seals the copy as it seals each
/// new write.
///
/// A repository with `maybe` on a file system that cannot seal a file thus
/// links each object that the gate allows. The staged object shares the
/// inode of the source object, so a later change of that inode in place is
/// visible in this repository.
///
/// # Source paths
///
/// Each operation on the source is a call of [`repo_fs`] from `src`, the
/// `objects/` handle of the source, in each open mode of the source. The
/// function follows no symlink at `objects/<xx>`, and a symlink there fails
/// the link and the copy. The function links the source object first, and
/// then reads the status of the new staged entry one time, with no follow.
/// The checks of the link run on that status, so they examine the inode
/// that the publish moves. The link refuses a source object that is not the
/// type that the source mode stores, as [`check_leaf_type`] states. An
/// owner of the inode that this repository does not write makes the import
/// fall back to the copy. In both cases the function removes the staged
/// entry first. The link and its removal change the ctime of the source
/// object, also when the import then copies the object. The size of the
/// staged object is the size of that status.
/// An entry that this transaction staged earlier under the name stays, with
/// no check. The copy of a metadata object opens the source with
/// [`RepoDir::open_regular`], so a symlink and a file that is not a regular
/// file fail the copy, and a FIFO does not block it. An absent source object
/// gives [`Error::ObjectNotFound`].
pub(crate) fn stage_import_blocking(
    ctx: &StageCtx<'_>,
    src: &RepoDir,
    checksum: &Checksum,
    ty: ObjectType,
    src_mode: RepoMode,
    link_owner: Option<(u32, u32)>,
) -> Result<Option<StageOutcome>> {
    let dest = loose_path(checksum, ty, ctx.mode);
    if ctx.objects.exists(&dest)? {
        return Ok(Some(dedup(dest)));
    }
    let src_path = loose_path(checksum, ty, src_mode);
    let staging_name = flat_name(checksum, ty, ctx.mode);
    let object_error = |e: FsError| object_path_error(e, &src_path).into_object_error(checksum, ty);

    if let Some(fresh_owner) = link_owner {
        let link = repo_fs::link(src, &src_path, ctx.staging.as_fd(), &staging_name, false);
        let linked_size = match link {
            Ok(Published::Created) => {
                // A hardlink is the inode of the source, so the status of the
                // staged entry gives the type, the owner, and the size.
                let stat = ctx.staging.lstat(&staging_name)?;
                let type_checked = check_leaf_type(&stat, ty, src_mode, &src_path);
                let owned_as_written = (ty == ObjectType::File && ctx.mode == RepoMode::Bare)
                    || (stat.uid, stat.gid) == fresh_owner;
                if type_checked.is_ok() && owned_as_written {
                    Some(stat.size)
                } else {
                    ctx.staging.remove_file(&staging_name, false)?;
                    type_checked?;
                    None
                }
            }
            // An entry already under this name is the same object staged
            // earlier in this transaction. It passed the checks at its stage.
            Ok(Published::Existed) => Some(ctx.staging.lstat(&staging_name)?.size),
            Err(FsError::Io(e)) => {
                link_refused(e, checksum, ty)?;
                None
            }
            Err(e) => return Err(object_error(e)),
        };
        if let Some(on_disk_size) = linked_size {
            return Ok(Some(StageOutcome {
                deduped: false,
                on_disk_size,
                blocks: Blocks::Linked,
                unpacked: 0,
                staging_name,
                dest,
            }));
        }
    }

    // The destination mode decides the inode metadata of a content object. The
    // caller reads the header that this decision uses.
    if ty == ObjectType::File {
        return Ok(None);
    }

    let (on_disk_size, blocks) = clone_metadata(ctx, src, &src_path, &staging_name, checksum, ty)?;
    Ok(Some(StageOutcome {
        deduped: false,
        on_disk_size,
        blocks,
        unpacked: 0,
        staging_name,
        dest,
    }))
}

/// Reads the I/O error `e` of the link of the source object `checksum` of
/// type `ty`, and gives `false` if the link falls back to the copy.
///
/// `ENOENT` gives [`Error::ObjectNotFound`]. A refusal from the file system or
/// the kernel (`EXDEV`, `EMLINK`, `ENOTSUP`, `EOPNOTSUPP`, `EPERM`) leaves the
/// object unstaged and gives `false`. The causes are the same as in the
/// `# Return value` list of [`stage_import_blocking`]. Each other failure
/// belongs to the import and carries its errno out. A copy fails the same way
/// and reports a less specific cause.
fn link_refused(e: io::Error, checksum: &Checksum, ty: ObjectType) -> Result<bool> {
    match Errno::from_io_error(&e) {
        Some(Errno::NOENT) => Err(Error::ObjectNotFound {
            checksum: *checksum,
            ty,
        }),
        // `ENOTSUP` and `EOPNOTSUPP` have one value on Linux, and two values
        // on macOS.
        Some(errno)
            if matches!(
                errno,
                Errno::XDEV | Errno::MLINK | Errno::OPNOTSUPP | Errno::PERM
            ) || errno == Errno::NOTSUP =>
        {
            Ok(false)
        }
        _ => Err(Error::Io(e)),
    }
}

/// Refuses a source object whose file type is not the type that the source
/// mode stores for it.
///
/// A loose object is a regular file. A symlink content object is a symlink
/// in the modes `bare` and `bare-user-only`. Each other symlink gives
/// [`Error::InvalidFormat`] with the reason [`Reason::Symlink`]. Each
/// other file type gives [`Error::InvalidFormat`] with the reason
/// [`Reason::NotRegular`]. The path of the error is `objects/<path>`.
fn check_leaf_type(stat: &Stat, ty: ObjectType, src_mode: RepoMode, path: &str) -> Result<()> {
    let reason = match stat.file_type {
        FileType::RegularFile => return Ok(()),
        FileType::Symlink
            if ty == ObjectType::File
                && matches!(src_mode, RepoMode::Bare | RepoMode::BareUserOnly) =>
        {
            return Ok(());
        }
        FileType::Symlink => Reason::Symlink,
        other => Reason::NotRegular(other),
    };
    Err(FsError::Invalid {
        path: format!("objects/{path}"),
        reason,
    }
    .into())
}

/// Imports one regular-file content object between two modes of the bare
/// family.
///
/// Two modes of the bare family store the payload identically and the inode
/// metadata differently. The function clones the payload, as [`clone_into`]
/// states. It applies the inode policy of the destination from the logical
/// header of the object, so the owner, the mode, and the xattrs of the source
/// inode do not carry over. A clone on macOS keeps the times and the file
/// flags of the source inode.
///
/// The function does not read the payload into memory and does not hash it
/// again. A caller that needs a checksum check hashes the staged object after
/// the call.
///
/// The open of the source object is [`RepoDir::open_regular`] from `src`, the
/// `objects/` handle of the source, in each open mode of the source. A
/// symlink at `objects/<xx>` or at the object path, and a source object that
/// is not a regular file, fail the clone with [`Error::InvalidFormat`]. A
/// FIFO does not block it. An absent source object gives
/// [`Error::ObjectNotFound`].
///
/// Where the seal of a new object fails before a write ([`refuses_seal`]),
/// the function opens no source object and clones nothing. If `objects/`
/// holds the object, it gives the outcome of an object that `objects/`
/// holds, as [`stage_content_blocking`] does. Otherwise it gives the error of
/// the seal.
pub(crate) fn stage_clone_content_blocking(
    ctx: &StageCtx<'_>,
    src: &RepoDir,
    checksum: &Checksum,
    src_mode: RepoMode,
    header: &FileHeader,
    unpacked: u64,
) -> Result<StageOutcome> {
    if refuses_seal(ctx.verity) {
        // An object that `objects/` holds needs no seal and no clone.
        let dest = loose_path(checksum, ObjectType::File, ctx.mode);
        if ctx.objects.exists(&dest)? {
            return Ok(dedup(dest));
        }
        return Err(seal_refusal_error());
    }
    let src_path = loose_path(checksum, ObjectType::File, src_mode);
    // If the source object disappeared between the plan and the import,
    // report it as a missing object, as the link path does.
    let opened = src
        .open_regular(&src_path)
        .map_err(|e| e.into_object_error(checksum, ObjectType::File))?;
    let (temp, blocks) = clone_into(&opened.file, opened.stat.size, ctx.staging)?;
    drop(opened);
    let mut outcome = stage_content_blocking(ctx, checksum, header, temp, unpacked)?;
    outcome.blocks = blocks;
    Ok(outcome)
}

/// Makes a temp file for a write to `dir` with the bytes of the regular file
/// `src` of `size` bytes, and gives it and the way that moved the bytes. The
/// function applies no metadata.
///
/// A `src` of size 0 gets no clone and no copy: the function makes an empty
/// temp file with [`TempFile::create`] and gives [`Blocks::Written`], with
/// no block to charge.
///
/// On macOS, [`TempFile::create_clone`] first makes the temp file as an
/// `fclonefileat` clone of `src`, which shares the blocks of `src`. The clone
/// has the mode `0600` and no xattrs. Where the file system cannot make the
/// clone, with `EXDEV`, `ENOTSUP`, or `EOPNOTSUPP`, for an immutable or
/// append-only `src`, and on Linux, the function makes a temp file with
/// [`TempFile::create`], and [`repo_fs::clone_or_copy`] moves the bytes into
/// it: a `FICLONE` reflink if the file system supports one, and a byte copy
/// where the reflink gives `EOPNOTSUPP`, `EXDEV`, or `EINVAL`. Each other
/// error of the clone or of the reflink fails the import.
///
/// In each case the payload is never buffered, whatever its size. The cost
/// is that the transfer holds one thread of the blocking pool until it ends,
/// and it cannot be cancelled. If the future that awaits it is dropped, the
/// copy runs to completion, and the drop of the temp file then removes it.
fn clone_into(src: &std::fs::File, size: u64, dir: &RepoDir) -> Result<(TempFile, Blocks)> {
    if size == 0 {
        return Ok((TempFile::create(dir)?, Blocks::Written));
    }
    if let Some(temp) = TempFile::create_clone(dir, src)? {
        return Ok((temp, Blocks::Reflinked));
    }
    let mut temp = TempFile::create(dir)?;
    let blocks = match repo_fs::clone_or_copy(src, temp.file_mut())? {
        Cloned::Reflinked => Blocks::Reflinked,
        Cloned::Copied => Blocks::Written,
    };
    Ok((temp, blocks))
}

/// Copies one loose metadata object into the staging directory under
/// `staging_name`.
///
/// The bytes move as [`clone_into`] states. The copy gets the inode of a
/// metadata object that this repository writes, in each mode. That inode has
/// the mode 0644, no xattrs, and the uid and gid of the writing process. The
/// staging temp file has this uid and gid by construction, also as a clone,
/// and a clone has no xattrs. The publish keeps an entry that the transaction
/// staged under the name. The function returns the size on disk and the
/// method that moved the bytes.
///
/// The open of the source object is [`RepoDir::open_regular`] from `src`, the
/// `objects/` handle of the source. A symlink at a component of `src_path`
/// and a source object that is not a regular file fail the copy with
/// [`Error::InvalidFormat`], and a FIFO does not block it. An absent source
/// object gives [`Error::ObjectNotFound`].
///
/// A seal that fails before a write ([`refuses_seal`]) gives its error
/// before the open of the source object. Otherwise the function sets the
/// mode, seals the copy per `ctx.verity`, runs the sync, and then publishes
/// the copy.
fn clone_metadata(
    ctx: &StageCtx<'_>,
    src: &RepoDir,
    src_path: &str,
    staging_name: &str,
    checksum: &Checksum,
    ty: ObjectType,
) -> Result<(u64, Blocks)> {
    if refuses_seal(ctx.verity) {
        return Err(seal_refusal_error());
    }
    let opened = src
        .open_regular(src_path)
        .map_err(|e| e.into_object_error(checksum, ty))?;
    let (mut temp, blocks) = clone_into(&opened.file, opened.stat.size, ctx.staging)?;
    temp.set_mode(FIXED_MODE)?;
    seal_temp(&mut temp, ctx.verity)?;
    // The `syncfs` at the start of publication makes a metadata object
    // durable. The per-object sync covers content objects only. On macOS
    // each metadata object is synced here.
    if ctx.fsync && durability::SYNC_EACH_STAGED {
        temp.sync()?;
    }
    temp.publish(ctx.staging, staging_name, Publish::KeepExisting, false)?;
    Ok((opened.stat.size, blocks))
}

/// Publishes staged objects into `objects/`, in the order of the durability
/// rules.
///
/// 1. If `syncfs` is set, the function makes the staged files durable. On
///    Linux it runs `syncfs` on the repository. On macOS it runs one full
///    fsync of the drive, because each staged file got its `fsync` when its
///    write ended.
/// 2. It moves each object from `staging` into `objects/<xx>/` with
///    [`rename_into_fanout`] and [`Publish::KeepExisting`]. A missing fan-out
///    directory makes the move make it. An object that `objects/` holds
///    stays, and the staged copy stays in the staging directory until its
///    removal. A symlink at `objects/<xx>` and an entry there that is not a
///    directory fail the publish.
/// 3. If `fsync` is set, it runs `fsync` on each fan-out directory that got
///    a new entry. Then, if one or more fan-out directories got a new entry,
///    it runs `fsync` one time on `objects/`. After that sync, if `flush` is
///    set, it flushes the drive cache with [`RepoDir::flush_drive`]. On Linux
///    the flush makes no call.
///
/// A caller clears `syncfs` with fsync on only if a `syncfs` after the staging
/// of the last object already made the objects durable. A caller sets
/// `flush` if no later step of the commit flushes the drive.
///
/// Returns `true` if the function put one or more objects in `objects/`.
pub(crate) fn publish_blocking(
    root: &RepoDir,
    objects: &RepoDir,
    staging: &RepoDir,
    staged: &[(String, String)],
    syncfs: bool,
    fsync: bool,
    flush: bool,
) -> Result<bool> {
    if syncfs {
        durability::sync_staged_files(root)?;
    }
    // The fan-out directories that got a new entry, for the syncs.
    let mut fanouts: Vec<&str> = Vec::new();
    for (staging_name, dest) in staged {
        let fanout = &dest[..2];
        let (placed, _) =
            rename_into_fanout(staging, staging_name, objects, dest, Publish::KeepExisting)?;
        if placed == Published::Created && !fanouts.contains(&fanout) {
            fanouts.push(fanout);
        }
    }
    if fsync && !fanouts.is_empty() {
        for fanout in &fanouts {
            objects.sync_dir(fanout)?;
        }
        root.sync_dir("objects")?;
        if flush {
            root.flush_drive()?;
        }
    }
    Ok(!fanouts.is_empty())
}

/// Moves the entry `src_path` of `src` to the loose path `dest` below
/// `objects` by the rule `how`, with no sync. It gives the result of the move
/// and `true` if the call made the fan-out directory of `dest`.
///
/// The call first runs [`repo_fs::rename`]. If the move gives
/// [`FsError::Absent`] for the fan-out directory `objects/<xx>`, the call
/// makes that directory with [`RepoDir::ensure_dir`], with no sync, and runs
/// the move one more time. Each other error of the move fails the call. A
/// symlink at `objects/<xx>` and an entry there that is not a directory thus
/// fail the move.
pub(crate) fn rename_into_fanout(
    src: &RepoDir,
    src_path: &str,
    objects: &RepoDir,
    dest: &str,
    how: Publish,
) -> std::result::Result<(Published, bool), FsError> {
    let fanout = &dest[..2];
    match repo_fs::rename(src, src_path, objects, dest, how, false) {
        Err(FsError::Absent { path }) if path.strip_prefix("objects/") == Some(fanout) => {
            objects.ensure_dir(fanout, false)?;
            let placed = repo_fs::rename(src, src_path, objects, dest, how, false)?;
            Ok((placed, true))
        }
        other => other.map(|placed| (placed, false)),
    }
}

/// Returns a [`StageOutcome`] for an object that `objects/` already holds.
pub(crate) fn dedup(dest: String) -> StageOutcome {
    StageOutcome {
        deduped: true,
        on_disk_size: 0,
        // Nothing was staged, so nothing moved bytes. The record path returns
        // on `deduped` before it reads either field.
        blocks: Blocks::Written,
        unpacked: 0,
        staging_name: String::new(),
        dest,
    }
}

/// Returns the flat staging name of an object: its full hex checksum and the
/// loose extension.
///
/// The name holds the whole object in one entry of the staging directory.
pub(crate) fn flat_name(checksum: &Checksum, ty: ObjectType, mode: RepoMode) -> String {
    format!("{}.{}", checksum.to_hex(), ty.extension(mode))
}

/// Applies the inode metadata of a regular-file content object that needs
/// write permission on the inode.
///
/// The function runs on the temp file before the seal.
/// `FS_IOC_ENABLE_VERITY` and a `user.*` xattr both need write permission on
/// the inode. `create_mode` is the inode mode of the temp file.
///
/// In the modes that store the logical mode (`bare`, `bare-user`,
/// `bare-user-only`) and in `bare-user-private`, the function can first set
/// the inode to 0600. It does so if `verity` is on and `create_mode` has no
/// owner read or no owner write. Then a umask without owner write does not
/// block the seal, the reopen, or the xattrs. [`apply_content_post_seal`] sets
/// the final mode, and in bare mode the xattrs.
fn apply_content_pre_seal(
    temp: &mut TempFile,
    mode: RepoMode,
    verity: Tristate,
    create_mode: u32,
    header: &FileHeader,
) -> Result<()> {
    if verity != Tristate::No
        && create_mode & 0o600 != 0o600
        && matches!(
            mode,
            RepoMode::Bare
                | RepoMode::BareUser
                | RepoMode::BareUserOnly
                | RepoMode::BareUserPrivate
        )
    {
        // Owner write for the seal and the xattrs, owner read for the
        // read-only reopen. In bare mode the xattrs go on after the seal.
        temp.set_mode(0o600)?;
    }
    match mode {
        RepoMode::Bare => {}
        RepoMode::BareUser | RepoMode::BareUserPrivate => {
            // The xattr goes on before the mode. The kernel checks a `user.*`
            // xattr against the write permission of the inode. The canonical
            // inode mode of `bare-user` has no owner-write bit if the logical
            // mode has none (0444, 0555). The inode mode of
            // `bare-user-private` is 0400.
            set_ostreemeta(temp, header)?;
        }
        RepoMode::BareUserShared => {
            temp.set_mode(FIXED_MODE)?;
            set_ostreemeta(temp, header)?;
        }
        RepoMode::BareUserOnly => {}
        RepoMode::Archive => {
            temp.set_mode(FIXED_MODE)?;
        }
    }
    Ok(())
}

/// Applies the inode mode and the owner of a regular-file content object after
/// the seal.
///
/// In bare mode, the function also applies the logical xattrs. In
/// `bare-user-private` mode, it sets the mode 0400. It runs on the temp file,
/// which holds the read-only descriptor after a seal. The kernel checks the
/// inode owner for `fchmod` and `fchown`, and the inode permission for an
/// xattr. It does not check the access mode of the descriptor. A sealed inode
/// accepts xattr changes.
fn apply_content_post_seal(temp: &mut TempFile, mode: RepoMode, header: &FileHeader) -> Result<()> {
    let perm = header.mode & PERM_MASK;
    match mode {
        RepoMode::Bare => {
            // The owner goes on first. A chown of a regular file removes
            // `security.capability` and clears the set-user-ID bit, also if
            // the ids do not change. If group execute is set, it also clears
            // the set-group-ID bit. The xattrs go on before the mode. The
            // kernel checks a `user.*` xattr against the write permission of
            // the inode. A logical mode without an owner-write bit (0444,
            // 0555) does not give that permission.
            temp.set_owner(header.uid, header.gid)?;
            for (name, value) in header.xattrs.iter() {
                temp.set_xattr(&xattr_name(name)?, value)?;
            }
            temp.set_mode(perm)?;
        }
        RepoMode::BareUser => {
            temp.set_mode((perm & 0o775) | 0o400)?;
        }
        RepoMode::BareUserOnly => {
            // Canonical mode: the owner bits stay, and the group-write and
            // other-write bits are removed. Observed on the objects that the
            // `ostree` command writes.
            temp.set_mode(perm & 0o755)?;
        }
        RepoMode::BareUserPrivate => temp.set_mode(PRIVATE_MODE)?,
        RepoMode::BareUserShared | RepoMode::Archive => {}
    }
    Ok(())
}

/// Writes the `user.ostreemeta` xattr that holds the logical `(uuua(ayay))`.
fn set_ostreemeta(temp: &TempFile, header: &FileHeader) -> Result<()> {
    let meta = header.serialize_stat_metadata()?;
    temp.set_xattr(c"user.ostreemeta", &meta)?;
    Ok(())
}

/// Returns the xattr name `name` of an object header, without its
/// terminating NUL, as a C string.
///
/// A name that is not valid UTF-8 gives [`Error::InvalidFormat`]. A name with
/// a NUL before its end gives [`Error::Io`] with `EINVAL`.
fn xattr_name(name: &[u8]) -> Result<CString> {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    std::str::from_utf8(name)
        .map_err(|_| Error::InvalidFormat("xattr name is not valid UTF-8".into()))?;
    CString::new(name).map_err(|_| Error::Io(Errno::INVAL.into()))
}

/// Tells if the stored xattr name `name`, with or without its terminating
/// NUL, is the name that the kernel adds to each file
/// ([`repo_fs::KERNEL_XATTR`]).
///
/// On Linux there is no such name, and the function gives `false`.
fn is_kernel_xattr(name: &[u8]) -> bool {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    repo_fs::KERNEL_XATTR.is_some_and(|kernel| kernel.to_bytes() == name)
}

/// Sets one inode xattr, without the terminating NUL of the stored name.
///
/// The checkout copy path uses this function to apply the logical xattrs of
/// a file object.
///
/// The function does not set the name that the kernel adds to each file
/// ([`repo_fs::KERNEL_XATTR`]), and gives `Ok(())` for it. On macOS the name
/// is `com.apple.provenance`. The kernel keeps its own value of this name, so
/// the inode keeps the value of the kernel.
pub(crate) fn set_inode_xattr(fd: BorrowedFd<'_>, name: &[u8], value: &[u8]) -> Result<()> {
    if is_kernel_xattr(name) {
        return Ok(());
    }
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let name = std::str::from_utf8(name)
        .map_err(|_| Error::InvalidFormat("xattr name is not valid UTF-8".into()))?;
    rustix::fs::fsetxattr(fd, name, value, XattrFlags::empty())?;
    Ok(())
}

/// Sets the xattrs `xattrs` on a symlink inode of a checkout, in the order of
/// the set, each without the terminating NUL of its stored name.
///
/// The function sets the attributes of the entry `leaf` of `dir` itself, with
/// no follow of a symlink. Before the first set, it reaches the entry with
/// one [`LinkXattrs::open`], and each set uses it. An empty set makes no
/// call. The error of an attribute is the result of `fail` for the stored
/// name of the attribute and the error. The checkout path uses this function
/// to apply the link xattrs of a symlink object.
///
/// The function does not set the name that the kernel adds to each file
/// ([`repo_fs::KERNEL_XATTR`]), and the entry keeps the value of the kernel.
/// On macOS the name is `com.apple.provenance`. A set that holds only this
/// name makes no call.
pub(crate) fn set_link_xattrs(
    dir: BorrowedFd<'_>,
    leaf: &str,
    xattrs: &Xattrs,
    fail: impl Fn(&[u8], Error) -> Error,
) -> Result<()> {
    let mut link = None;
    for (name, value) in xattrs.iter() {
        if is_kernel_xattr(name) {
            continue;
        }
        set_link_xattr(dir, leaf, &mut link, name, value).map_err(|err| fail(name, err))?;
    }
    Ok(())
}

/// Sets one xattr for [`set_link_xattrs`], without the terminating NUL of the
/// stored name. `link` holds the entry from the first call that reaches it.
fn set_link_xattr(
    dir: BorrowedFd<'_>,
    leaf: &str,
    link: &mut Option<LinkXattrs>,
    name: &[u8],
    value: &[u8],
) -> Result<()> {
    let name = name.strip_suffix(&[0]).unwrap_or(name);
    let name = std::str::from_utf8(name)
        .map_err(|_| Error::InvalidFormat("xattr name is not valid UTF-8".into()))?;
    let link = match link {
        Some(link) => link,
        None => link.insert(LinkXattrs::open(dir, leaf)?),
    };
    link.set(name, value)
}

/// An entry of a checkout for a set of its xattrs. A symlink is the symlink
/// itself.
///
/// On Linux a symlink cannot be opened for a descriptor, so it is the
/// `/proc/self/fd` path of the entry.
#[cfg(target_os = "linux")]
struct LinkXattrs(String);

/// An entry of a checkout for a set of its xattrs. A symlink is the symlink
/// itself.
///
/// On macOS it is a descriptor of the entry from an open with `O_SYMLINK`.
#[cfg(target_os = "macos")]
struct LinkXattrs(OwnedFd);

impl LinkXattrs {
    /// Returns the entry `leaf` of `dir`, with no follow of a symlink.
    ///
    /// On Linux the function makes no call, and an error of the path comes
    /// from [`set`](LinkXattrs::set).
    #[cfg(target_os = "linux")]
    fn open(dir: BorrowedFd<'_>, leaf: &str) -> Result<LinkXattrs> {
        use std::os::fd::AsRawFd;

        Ok(LinkXattrs(format!(
            "/proc/self/fd/{}/{}",
            dir.as_raw_fd(),
            leaf
        )))
    }

    /// Returns the entry `leaf` of `dir`, with no follow of a symlink.
    ///
    /// On macOS the function opens the entry with
    /// `O_SYMLINK|O_NOFOLLOW_ANY|O_NONBLOCK|O_NOCTTY` for read. `O_SYMLINK`
    /// opens a symlink as the symlink itself, and `O_NOFOLLOW_ANY` refuses a
    /// symlink at each other component. An open of a symlink with
    /// `O_SYMLINK|O_NOFOLLOW` gives `ELOOP`, so the flags have no
    /// `O_NOFOLLOW`.
    #[cfg(target_os = "macos")]
    fn open(dir: BorrowedFd<'_>, leaf: &str) -> Result<LinkXattrs> {
        let flags = OFlags::RDONLY
            | OFlags::SYMLINK
            | OFlags::NOFOLLOW_ANY
            | OFlags::NONBLOCK
            | OFlags::NOCTTY
            | OFlags::CLOEXEC;
        let fd = rustix::fs::openat(dir, leaf, flags, rustix::fs::Mode::empty())?;
        Ok(LinkXattrs(fd))
    }

    /// Sets the xattr `name` of the entry to `value`.
    ///
    /// On Linux it is one `lsetxattr` on the path.
    #[cfg(target_os = "linux")]
    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        rustix::fs::lsetxattr(self.0.as_str(), name, value, XattrFlags::empty())?;
        Ok(())
    }

    /// Sets the xattr `name` of the entry to `value`.
    ///
    /// On macOS it is one `fsetxattr` on the descriptor.
    #[cfg(target_os = "macos")]
    fn set(&self, name: &str, value: &[u8]) -> Result<()> {
        rustix::fs::fsetxattr(&self.0, name, value, XattrFlags::empty())?;
        Ok(())
    }
}

/// Writes `content` into a new temp file of the staging directory `staging`
/// and publishes it at `staging_name`.
///
/// A seal that fails before a write ([`refuses_seal`]) gives its error
/// before the function creates the temp file.
///
/// The temp file is the file of [`TempFile::create`]. Before the publish, the
/// function does these steps:
///
/// 1. It sets the mode `perm` with `fchmod`.
/// 2. If `ostreemeta` is given, it sets `user.ostreemeta`.
/// 3. It seals the file with fs-verity per `verity`.
/// 4. If `do_fsync` is set, it runs `fsync` on the file.
///
/// The publish keeps an entry that the transaction staged under the name.
/// The function returns the size on disk. It is for small bodies that the
/// caller holds: symlinks stored as regular files, and metadata objects.
fn stage_named_regular(
    staging: &RepoDir,
    staging_name: &str,
    content: &[u8],
    perm: u32,
    ostreemeta: Option<&[u8]>,
    do_fsync: bool,
    verity: Tristate,
) -> Result<u64> {
    if refuses_seal(verity) {
        return Err(seal_refusal_error());
    }
    let mut temp = TempFile::create(staging)?;
    temp.file_mut().write_all(content)?;
    temp.set_mode(perm)?;
    if let Some(meta) = ostreemeta {
        temp.set_xattr(c"user.ostreemeta", meta)?;
    }
    let size = content.len() as u64;
    seal_temp(&mut temp, verity)?;
    if do_fsync {
        temp.sync()?;
    }
    temp.publish(staging, staging_name, Publish::KeepExisting, false)?;
    Ok(size)
}

/// Seals the temp file `temp` with fs-verity per `verity`, with
/// [`TempFile::seal`], and gives `true` if the file is sealed.
///
/// [`Tristate::Maybe`] is best effort and ignores each enable error. With
/// [`Tristate::Yes`], each I/O error of the seal, also of the read-only
/// reopen through `/proc/self/fd`, gives [`Error::Unsupported`] with the
/// errno in its text. On macOS, which has no fs-verity, [`Tristate::Yes`]
/// gives [`Error::Unsupported`] and [`Tristate::Maybe`] gives `false`. The
/// file does not change. A stage path checks [`refuses_seal`] before it
/// creates the temp file of a new object, and gives the same error there
/// ([`seal_refusal_error`]), so it writes no byte of an object that it
/// refuses. The error of this function stays for each path that calls it
/// with [`Tristate::Yes`] on macOS.
fn seal_temp(temp: &mut TempFile, verity: Tristate) -> Result<bool> {
    temp.seal(verity).map_err(|e| match e {
        FsError::Io(e) if verity == Tristate::Yes => seal_error(e),
        other => other.into(),
    })
}

/// Gives the error of a failed fs-verity seal with [`Tristate::Yes`], for the
/// I/O error `e` of the seal.
fn seal_error(e: io::Error) -> Error {
    Error::Unsupported(format!("fsverity required but could not be enabled: {e}"))
}

/// Returns `true` if the seal of each new regular-file object fails, so a
/// stage path refuses the object before its write.
///
/// This is the case on a platform with no fs-verity
/// ([`repo_fs::NO_VERITY`]), such as macOS, with [`Tristate::Yes`]. A stage
/// path calls this function before it creates the temp file of a new object,
/// and then gives [`seal_refusal_error`], so it writes no byte of an object
/// that it refuses. An object that `objects/` holds needs no seal, so its
/// store succeeds. On Linux the function reads only the constant and gives
/// `false`.
pub(crate) fn refuses_seal(verity: Tristate) -> bool {
    repo_fs::NO_VERITY.is_some() && verity == Tristate::Yes
}

/// Gives the error of a stage path where [`refuses_seal`] gives `true`.
///
/// It is the error that [`seal_temp`] gives for the same seal, with the same
/// text: [`TempFile::seal`] gives the reason of [`repo_fs::NO_VERITY`] there.
fn seal_refusal_error() -> Error {
    let reason = repo_fs::NO_VERITY.unwrap_or_default();
    seal_error(io::Error::new(io::ErrorKind::Unsupported, reason))
}

/// Returns `true` if the file system of `tmp/` accepts an fs-verity seal.
///
/// The function makes a temp file with [`TempFile::create`] in the temp home
/// of the root handle `root`, which is the `tmp/` handle that the repository
/// handle opens at its first use and keeps. It writes one byte, and seals the
/// file with [`TempFile::seal`] and [`Tristate::Yes`], with the same
/// `ETXTBSY` retry. Each I/O error of the seal gives `false`. The drop of the
/// temp file removes it.
///
/// On macOS, which has no fs-verity, the function makes no I/O and gives
/// `false`.
///
/// # Errors
///
/// - [`Error::InvalidFormat`] if `tmp` is a symlink or not a directory.
/// - [`Error::Io`] if the create or the write of the temp file fails.
///
/// On macOS the function gives no error.
pub(crate) fn probe_seal_blocking(root: &RepoDir) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        let _ = root;
        Ok(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let mut temp = TempFile::create(root)?;
        temp.file_mut().write_all(&[0])?;
        match temp.seal(Tristate::Yes) {
            Ok(sealed) => Ok(sealed),
            Err(FsError::Io(_)) => Ok(false),
            Err(e) => Err(e.into()),
        }
    }
}

/// The write-side sink into which an archive pass-through inflates its
/// payload.
///
/// The sink hashes and counts the inflated bytes, and stores none of them.
/// When the count passes `declared`, the sink refuses more bytes. This limit
/// stops a payload that inflates past its declared size before it does
/// unbounded work. [`write_archive_payload`](Transaction::write_archive_payload)
/// then checks the final count against `declared`.
struct InflatedDigest {
    hasher: ContentHasher,
    checksum: Checksum,
    declared: u64,
    seen: u64,
}

impl InflatedDigest {
    fn new(header: &FileHeader, checksum: Checksum, declared: u64) -> Result<InflatedDigest> {
        Ok(InflatedDigest {
            hasher: ContentHasher::new(header)?,
            checksum,
            declared,
            seen: 0,
        })
    }
}

impl AsyncWrite for InflatedDigest {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        me.seen += buf.len() as u64;
        if me.seen > me.declared {
            return Poll::Ready(Err(io::Error::other(Error::InvalidFormat(format!(
                "content object {}: the payload outgrew the {} byte(s) its header declares",
                me.checksum, me.declared
            )))));
        }
        me.hasher.update(buf);
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

// --- minimal poll_fn combinators, so the write path needs no futures-lite ---

async fn write_all<W: AsyncWrite + Unpin>(w: &mut W, mut buf: &[u8]) -> io::Result<()> {
    poll_fn(move |cx| {
        while !buf.is_empty() {
            match Pin::new(&mut *w).poll_write(cx, buf) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write returned zero",
                    )));
                }
                Poll::Ready(Ok(n)) => buf = &buf[n..],
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(()))
    })
    .await
}

/// Writes as much of `buf` into `w` as `w` accepts, and stops at the first
/// short write.
///
/// The function does not retry the rest. For the inflating decoder under
/// [`write_archive_payload`](Transaction::write_archive_payload), a short
/// write means that its DEFLATE stream ended in this call. A retry of the rest
/// asks a finished decoder for more bytes. The decoder refuses with a hard
/// error of its own, where many `AsyncWrite` implementations return `Ok(0)`
/// for a write after close.
///
/// That error after a short write is expected. The function counts it as part
/// of the short write, and does not return it. The caller compares the `Ok`
/// value with `buf.len()` to find out if bytes stayed unconsumed.
///
/// An error on the first attempt for `buf`, before any byte of this call is
/// written, is a different case. The inflating sink under
/// [`write_archive_payload`](Transaction::write_archive_payload) fails when it
/// forwards bytes that it buffers. This can occur long after the chunk that
/// overran it, so this error can be the first sign of the failure. The
/// function returns that error, so its own message reaches the caller. A
/// generic "trailing bytes" message does not replace it.
async fn write_up_to<W: AsyncWrite + Unpin>(w: &mut W, buf: &[u8]) -> io::Result<usize> {
    let mut written = 0;
    while written < buf.len() {
        match poll_fn(|cx| Pin::new(&mut *w).poll_write(cx, &buf[written..])).await {
            Ok(0) => break,
            Ok(n) => written += n,
            Err(e) if written == 0 => return Err(e),
            Err(_) => break,
        }
    }
    Ok(written)
}

pub(crate) async fn flush<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *w).poll_flush(cx)).await
}

async fn close<W: AsyncWrite + Unpin>(w: &mut W) -> io::Result<()> {
    poll_fn(|cx| Pin::new(&mut *w).poll_close(cx)).await
}

async fn seek<S: AsyncSeek + Unpin>(s: &mut S, pos: SeekFrom) -> io::Result<u64> {
    poll_fn(|cx| Pin::new(&mut *s).poll_seek(cx, pos)).await
}

async fn read_some<R: AsyncRead + Unpin>(r: &mut R, buf: &mut [u8]) -> io::Result<usize> {
    poll_fn(|cx| Pin::new(&mut *r).poll_read(cx, buf)).await
}

/// Streams `reader` into `writer` in bounded chunks, and buffers no whole
/// blob.
///
/// The chunk size is [`COPY_CHUNK`]. The checkout copy path also uses this
/// function, to stream the payload of a file object into a destination temp
/// file.
pub(crate) async fn copy_stream<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(
    mut reader: R,
    writer: &mut W,
) -> io::Result<()> {
    let mut buf = vec![0u8; COPY_CHUNK];
    loop {
        let n = read_some(&mut reader, &mut buf).await?;
        if n == 0 {
            break;
        }
        write_all(writer, &buf[..n]).await?;
    }
    Ok(())
}

/// A compile-time check that `ContentWriter` and `FileMeta` are `Send + Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<ContentWriter<'static>>();
    assert_send_sync::<FileMeta>();
};

#[cfg(feature = "tokio")]
const _: fn() = || {
    fn assert_tokio_write<T: ostrya_rt::tokio_io::AsyncWrite>() {}
    assert_tokio_write::<ContentWriter<'static>>();
};

#[cfg(test)]
mod verity_tests {
    use crate::{CreateOptions, FileMeta, Repo};
    use ostrya_composefs::FsVerityHasher;
    use ostrya_core::{ObjectType, RepoMode, loose_path};
    use ostrya_rt::block_on;
    use std::os::fd::AsFd;

    /// The fs-verity digest that the kernel measures for a written content
    /// object equals the digest of ostrya's `FsVerityHasher` over the same
    /// payload.
    ///
    /// The test checks the digest parameters that the two share: SHA-256,
    /// 4096-byte blocks, and zero salt. A bare-user-shared `.file` stores the
    /// raw payload on disk, so the digest of the object is the digest of the
    /// payload bytes. If the file system does not support fs-verity, the test
    /// skips the check.
    #[test]
    fn kernel_digest_matches_fsverity_hasher() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verity-measure-{}-{}",
            std::process::id(),
            super::unique()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let root = dir.join("repo");
        // A payload of several verity blocks (> 4096 bytes).
        let payload = b"fs-verity measure cross-check payload\n".repeat(300);

        block_on(async {
            drop(
                Repo::create(&root, CreateOptions::new(RepoMode::BareUserShared))
                    .await
                    .unwrap(),
            );
            let cfg = root.join("config");
            let mut text = std::fs::read_to_string(&cfg).unwrap();
            text.push_str("[ex-integrity]\nfsverity=maybe\n");
            std::fs::write(&cfg, text).unwrap();
            let repo = Repo::open(&root).await.unwrap();

            let txn = repo.transaction().await.unwrap();
            let checksum = txn
                .write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), &payload)
                .await
                .unwrap();
            txn.commit().await.unwrap();

            let object = root.join("objects").join(loose_path(
                &checksum,
                ObjectType::File,
                RepoMode::BareUserShared,
            ));
            let file = std::fs::File::open(&object).unwrap();
            match ostrya_sys::measure_verity(file.as_fd()) {
                Ok(measured) => assert_eq!(
                    measured,
                    FsVerityHasher::hash(&payload),
                    "kernel-measured digest equals the FsVerityHasher digest"
                ),
                // A file system without fs-verity sealed nothing to measure.
                Err(_) => eprintln!("skipping digest check: filesystem lacks fs-verity"),
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod temp_tests {
    use super::{TempKind, open_named_temp};
    use std::os::fd::OwnedFd;
    use std::path::PathBuf;
    use std::sync::Arc;

    /// Creates an empty scratch directory for one test.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-{tag}-{}-{}",
            std::process::id(),
            super::unique()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Opens `dir` as a shared directory descriptor.
    fn open_dir(dir: &std::path::Path) -> Arc<OwnedFd> {
        Arc::new(std::fs::File::open(dir).unwrap().into())
    }

    /// A drop of a named temp file removes its name from the directory.
    #[test]
    #[cfg_attr(target_os = "macos", allow(irrefutable_let_patterns))]
    fn named_temp_removed_on_drop() {
        let dir = scratch("named-temp-drop");
        let (fd, kind) = open_named_temp(&open_dir(&dir)).unwrap();
        let TempKind::Named(temp) = &kind else {
            panic!("the helper gives a named temp, got {kind:?}");
        };
        let path = dir.join(temp.name());
        assert!(path.exists(), "the named temp file exists");
        drop((fd, kind));
        let gone = !path.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(gone, "the drop removes the named temp file");
    }

    /// A drop of a disarmed guard unlinks nothing. After the rename, the test
    /// puts a foreign file at the temp name, and the drop keeps it.
    #[test]
    #[cfg_attr(target_os = "macos", allow(irrefutable_let_patterns))]
    fn named_temp_kept_after_rename_and_disarm() {
        let dir = scratch("named-temp-keep");
        let (fd, kind) = open_named_temp(&open_dir(&dir)).unwrap();
        let TempKind::Named(mut temp) = kind else {
            panic!("the helper gives a named temp, got {kind:?}");
        };
        let foreign = dir.join(temp.name());
        std::fs::rename(&foreign, dir.join("target")).unwrap();
        temp.disarm();
        std::fs::write(&foreign, b"foreign").unwrap();
        drop((fd, temp));
        let target_kept = dir.join("target").exists();
        let foreign_kept = foreign.exists();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(target_kept, "the drop keeps the target");
        assert!(
            foreign_kept,
            "the drop keeps the foreign file at the temp name"
        );
    }
}

#[cfg(test)]
mod kernel_xattr_tests {
    /// The checkout sets of xattrs skip the name that the kernel adds to each
    /// file. A link set that holds only this name opens no entry, so a set on
    /// an absent leaf gives `Ok(())`. An inode set of this name makes no
    /// call: on a socket, where each `fsetxattr` gives an error, the set of
    /// this name gives `Ok(())`, and the set of `user.a` gives an error.
    #[cfg(target_os = "macos")]
    #[test]
    fn checkout_xattr_sets_skip_kernel_xattr() {
        use super::{set_inode_xattr, set_link_xattrs};
        use ostrya_core::Xattrs;
        use rustix::fs::XattrFlags;
        use std::os::fd::{AsFd, OwnedFd};
        use std::os::unix::net::UnixStream;

        const NAME: &str = "com.apple.provenance";
        const VALUE: &[u8] = b"ostrya-test";

        let dir = std::env::temp_dir().join(format!(
            "ostrya-kernel-xattr-{}-{}",
            std::process::id(),
            super::unique()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dir_fd: OwnedFd = std::fs::File::open(&dir).unwrap().into();

        let mut stored = NAME.as_bytes().to_vec();
        stored.push(0);
        let xattrs = Xattrs::new([(stored.clone(), VALUE.to_vec())]).unwrap();
        let link = set_link_xattrs(dir_fd.as_fd(), "absent", &xattrs, |_, err| err);
        let _ = std::fs::remove_dir_all(&dir);

        let (sock, _peer) = UnixStream::pair().unwrap();
        let sock: OwnedFd = sock.into();
        let direct = rustix::fs::fsetxattr(&sock, NAME, VALUE, XattrFlags::empty());
        let other = set_inode_xattr(sock.as_fd(), b"user.a\0", VALUE);
        let inode = set_inode_xattr(sock.as_fd(), &stored, VALUE);

        assert!(
            link.is_ok(),
            "the link set skips the kernel xattr and opens no entry, got {link:?}"
        );
        assert!(
            direct.is_err(),
            "a direct set of {NAME} on a socket gives an error"
        );
        assert!(
            other.is_err(),
            "the inode set of user.a on a socket makes the call, got {other:?}"
        );
        assert!(
            inode.is_ok(),
            "the inode set skips the kernel xattr and makes no call, got {inode:?}"
        );
    }
}

#[cfg(all(test, target_os = "macos"))]
mod refusal_tests {
    use crate::{CreateOptions, Error, FileMeta, Repo, TransactionStats};
    use futures_io::AsyncRead;
    use ostrya_core::{Checksum, ObjectType, RepoMode, loose_path};
    use ostrya_rt::block_on;
    use std::io;
    use std::path::{Path, PathBuf};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// The text of the refusal of `yes` on macOS.
    const REFUSAL: &str = "fsverity required but could not be enabled: macOS has no fs-verity";

    /// Creates an empty scratch directory for one test.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-{tag}-{}-{}",
            std::process::id(),
            super::unique()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// Returns `true` if a temp file is in `root/tmp` or in a staging
    /// directory there.
    fn has_temp(root: &Path) -> bool {
        let tmp = root.join("tmp");
        let mut dirs = vec![tmp.clone()];
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let name = entry.file_name();
                let name = name.to_string_lossy();
                if name.starts_with(".ostrya-tmp-") {
                    return true;
                }
                if dir == tmp && name.starts_with("staging-") {
                    dirs.push(entry.path());
                }
            }
        }
        false
    }

    /// A reader of a byte slice that counts the bytes that it gives. At each
    /// read, it records if a temp file is in `root/tmp`.
    struct ScanReader<'a> {
        data: &'a [u8],
        root: &'a Path,
        read: usize,
        saw_temp: bool,
    }

    impl AsyncRead for ScanReader<'_> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if !self.saw_temp && has_temp(self.root) {
                self.saw_temp = true;
            }
            let n = buf.len().min(self.data.len() - self.read);
            buf[..n].copy_from_slice(&self.data[self.read..self.read + n]);
            self.read += n;
            Poll::Ready(Ok(n))
        }
    }

    /// The `.filez` file of `checksum` in the archive repository at `root`.
    fn filez(root: &Path, checksum: &Checksum) -> Vec<u8> {
        let path = loose_path(checksum, ObjectType::File, RepoMode::Archive);
        std::fs::read(root.join("objects").join(path)).unwrap()
    }

    /// Creates an archive repository at `root` that holds the content objects
    /// of `payloads`, and gives their checksums.
    async fn archive_with(root: &Path, payloads: &[&[u8]]) -> Vec<Checksum> {
        let repo = Repo::create(root, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let txn = repo.transaction().await.unwrap();
        let mut checksums = Vec::new();
        for payload in payloads {
            let meta = FileMeta::regular(0, 0, 0o644);
            checksums.push(
                txn.write_regfile_inline(None, &meta, payload)
                    .await
                    .unwrap(),
            );
        }
        txn.commit().await.unwrap();
        checksums
    }

    /// On macOS with `fsverity=yes`, the store of an archive-form payload
    /// refuses a new object before it reads the payload. For an object that
    /// `objects/` holds, it checks the payload, writes no temp file, and
    /// records the object. A payload that does not hash to the expected
    /// checksum gives the checksum mismatch.
    #[test]
    fn an_archive_payload_with_yes_is_refused_or_checked() {
        let dir = scratch("archive-payload-yes");
        block_on(async {
            let src = dir.join("src");
            let [alpha, omega] = archive_with(&src, &[b"alpha\n", b"omega\n"]).await[..] else {
                unreachable!()
            };
            let root = dir.join("dst");
            archive_with(&root, &[b"alpha\n"]).await;
            let cfg = root.join("config");
            let mut text = std::fs::read_to_string(&cfg).unwrap();
            text.push_str("[ex-integrity]\nfsverity=yes\n");
            std::fs::write(&cfg, text).unwrap();
            let repo = Repo::open(&root).await.unwrap();
            let txn = repo.transaction().await.unwrap();
            let mut buf = Vec::new();

            let mut store = async |expected: &Checksum, bytes: &[u8]| {
                let (header, declared, framed, body) =
                    crate::pull::http::read_archive_header(bytes).await.unwrap();
                let mut reader = ScanReader {
                    data: body,
                    root: &root,
                    read: 0,
                    saw_temp: false,
                };
                let got = txn
                    .write_archive_payload(
                        expected,
                        &header,
                        &framed,
                        declared,
                        &mut reader,
                        &mut buf,
                    )
                    .await;
                (got, reader.read, body.len(), reader.saw_temp)
            };

            let alpha_bytes = filez(&src, &alpha);
            let (got, read, len, saw_temp) = store(&alpha, &alpha_bytes).await;
            assert_eq!(got.unwrap(), alpha);
            assert_eq!(read, len);
            assert!(!saw_temp, "a temp file during the store of a held object");

            let omega_bytes = filez(&src, &omega);
            let (got, read, _, saw_temp) = store(&omega, &omega_bytes).await;
            let err = got.unwrap_err();
            assert!(
                matches!(&err, Error::Unsupported(m) if m == REFUSAL),
                "unexpected error: {err:?}"
            );
            assert_eq!(read, 0);
            assert!(!saw_temp);

            let (got, _, _, saw_temp) = store(&alpha, &omega_bytes).await;
            let err = got.unwrap_err();
            assert!(
                matches!(err, Error::ChecksumMismatch { expected, actual }
                    if expected == alpha && actual == omega),
                "unexpected error: {err:?}"
            );
            assert!(!saw_temp);

            let stats = txn.commit().await.unwrap();
            assert_eq!(
                stats,
                TransactionStats {
                    content_total: 1,
                    ..TransactionStats::default()
                }
            );
        });
        let _ = std::fs::remove_dir_all(&dir);
    }
}
