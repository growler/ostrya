//! Static-delta generation: the writer of the superblock and the part files,
//! and the `delta-indexes/` cache.
//!
//! The rules that a caller sees are on `Repo::generate_static_delta`, under
//! `# Object routes`, `# Memory`, and `# Blocking pool`, and on the fields of
//! `DeltaOptions`. The read side is in [`crate::delta`]. The tests check each
//! side against the other and against the `ostree` command.
//!
//! The private items that carry the rules:
//!
//! - [`BSDIFF_CONTENT_LIMIT`] and [`patch_beats_splicing`] decide if a bspatch
//!   stream replaces a splice.
//! - [`Spill`] holds the data source of a part, on the heap up to
//!   [`MMAP_THRESHOLD`] and in a temp file after it.
//! - [`compress_part`] and [`bsdiff_stream`] run the CPU-bound stages on the
//!   blocking pool. [`PART_XZ_LEVEL`] sets the memory of the xz encoder.
//! - [`Repo::walk_delta_indexes`] reads the `delta-indexes/` cache back from a
//!   set of commits, through the source commit of each delta that it finds.
//!   [`advertised_delta_map`] encodes the deltas that it finds as the
//!   `ostree.static-deltas` value of a summary.

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::io::SeekFrom;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

use rustix::fs::FileType;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use async_compression::Level;
use async_compression::futures::write::XzEncoder;
use futures_lite::AsyncWriteExt;
use ostrya_core::{
    Checksum, ObjectType, Type, Value, Xattrs, choose_offset_size, from_bytes, to_bytes, varint,
    write_offset,
};
use ostrya_rt::File as RtFile;
use sha2::{Digest, Sha256};

use crate::commit::append_dict_entry;
use crate::config::repo;
use crate::delta::{
    Blob, COMMIT_SIG, COMPRESSION_XZ, DeltaEndianness, ENDIANNESS_BIG, ENDIANNESS_KEY,
    ENDIANNESS_LITTLE, IO_CHUNK, MAX_SUPERBLOCK, MAX_TABLE_BYTES, MMAP_THRESHOLD, OP_BSPATCH,
    OP_CLOSE, OP_OPEN, OP_OPEN_SPLICE_CLOSE, OP_SET_READ_SOURCE, OP_UNSET_READ_SOURCE, OP_WRITE,
    SIGNED_MAGIC, SIGNED_SIG, SUPERBLOCK_SIG, read_capped, spill_to_blob,
};
use crate::durability;
use crate::error::{Error, Result};
use crate::file::{FileKind, FileObject};
use crate::hashing::HashingWriter;
use crate::object::MAX_METADATA_SIZE;
use crate::repo::Repo;
use crate::repo_fs::{
    FsError, FsResultExt, Publish, Reason, RepoDir, RepoLayout, TempFile, stat_fd,
};
use crate::rollsum::{self, Run};
use crate::sign::{Signer, append_signed};
use crate::summary::{AdvertisedDelta, check_delta_map_type, parse_delta_map};

/// The format version of a delta part that the meta-entry records.
const PART_VERSION: u32 = 0;

/// The xz preset of each part.
///
/// The value is fixed, so the part bytes do not depend on the default of the
/// compression crate. Preset 8 is not extreme, and it uses the CRC64 check that
/// xz uses by default. Its LZMA2 dictionary is 32 MiB. `xz -8 -T1 -vv` reports
/// 370 MiB of encoder memory for each concurrent part and 33 MiB to decode. The
/// parts of the `ostree` command carry the same dictionary size.
const PART_XZ_LEVEL: i32 = 8;

/// The largest content size for which a bspatch stream is tried. The smaller
/// of this value and [`DeltaOptions::max_bsdiff_size`] applies.
///
/// bsdiff runs only after chunking found no shared chunk. For an object of many
/// chunks, this result means that no chunk-sized window of the target occurs
/// in the source. That is evidence that the two objects are unrelated. A patch
/// against unrelated content is about as long as the target, so it loses to a
/// splice after the cost of a suffix sort.
///
/// An object smaller than [`rollsum::MAX_CHUNK`] is one chunk or a small
/// number of chunks. One edit anywhere in it defeats chunking, so a failure of chunking
/// is no such evidence. The `ostree` command also emits bspatch at this size.
/// It was observed to emit bspatch for a 1,024-byte object with a small edit.
///
/// The limit applies to the source and to the target, because the suffix sort
/// is over the source. Pairing is by path, with no rule on the size ratio, so a
/// small object can pair with a large object that it replaced.
const BSDIFF_CONTENT_LIMIT: u64 = rollsum::MAX_CHUNK as u64;

/// The name of the superblock file in a delta directory.
pub(crate) const SUPERBLOCK_FILE: &str = "superblock";
/// The tree of delta directories, relative to the repository root.
const DELTAS_DIR: &str = "deltas";
/// The tree of delta index files, relative to the repository root.
const DELTA_INDEXES_DIR: &str = "delta-indexes";
/// The suffix of an index file under `delta-indexes/`.
const INDEX_SUFFIX: &str = ".index";
/// The `a{sv}` key under which an index file and the summary store the delta
/// map.
pub(crate) const STATIC_DELTAS_KEY: &str = "ostree.static-deltas";

/// The mode of the delta files and the index files. The `ostree` command gives
/// them this mode whatever the umask is.
const DELTA_FILE_MODE: u32 = 0o644;
/// The mode of a new delta directory. The umask reduces it, as it does for the
/// `ostree` command.
const DELTA_DIR_MODE: u32 = 0o755;

/// The options of [`Repo::generate_static_delta`].
///
/// The three size thresholds are the thresholds of the `ostree static-delta
/// generate` command, in bytes. The `ostree` command takes decimal megabytes:
/// pass `4 * 1_000_000` where the command takes `--min-fallback-size=4`.
#[derive(Clone)]
pub struct DeltaOptions {
    /// The stream size at which an object travels as a loose fallback.
    ///
    /// The stream is the file header and the content, uncompressed. If the
    /// stream of an object is this size or larger, the object is not packed
    /// into a part and is never diffed. The size compared is the serialized
    /// file header, plus 7 bytes, plus the content, as the `ostree` command
    /// compares it.
    ///
    /// Default 4,000,000. Zero turns fallbacks off for content objects, as
    /// `--min-fallback-size=0` of the `ostree` command does. Each content
    /// object is then packed whatever its size, and the memory of a diff has
    /// no bound from this value.
    pub min_fallback_size: u64,
    /// The largest content size for which a bspatch stream is tried.
    ///
    /// The suffix sort of bsdiff costs several times the source size in
    /// memory, on top of the two objects, so this value bounds the peak.
    /// Default 64,000,000. A second bound of 64 KiB comes from the largest
    /// chunk of the chunker, and the smaller bound applies. At the default,
    /// the 64 KiB bound decides. Both bounds apply to the source object and to
    /// the target object.
    pub max_bsdiff_size: u64,
    /// The payload size at which a part closes and the next part starts.
    ///
    /// Default 32,000,000. Zero is refused with [`Error::InvalidFormat`].
    pub max_chunk_size: u64,
    /// The switch that allows bspatch streams.
    ///
    /// If `false`, an object that chunking cannot express is spliced whole.
    /// Default `true`.
    pub bsdiff: bool,
    /// The superblock timestamp, in seconds since the Unix epoch.
    ///
    /// `None` uses the current time, as the `ostree` command does. A fixed
    /// value makes the output reproducible for one liblzma version.
    ///
    /// The generation packs the metadata objects first, by object type and
    /// then by checksum, and then the content objects by checksum. So one
    /// input gives the same parts. Each part is the output of liblzma at xz
    /// preset 8, and another liblzma version can write other bytes.
    pub timestamp: Option<u64>,
    /// A directory that receives the superblock and the part files.
    ///
    /// If set, no file goes into the `deltas/` tree. The generation creates
    /// the directory if it is absent.
    ///
    /// The generation replaces the files that this delta writes and removes
    /// no other file. The extra part files of a longer previous delta stay. A
    /// reader takes only the parts that the superblock lists, so these files
    /// cost disk space and cause no error.
    pub output_dir: Option<PathBuf>,
    /// A file path for the superblock, with the part files in its directory.
    ///
    /// If set, no file goes into the `deltas/` tree. A path with no `/` puts
    /// the superblock and the parts in the working directory. The directory
    /// must exist, and the generation does not create it. `None` by default.
    ///
    /// The generation refuses these paths before it writes a file:
    ///
    /// - a path that names a directory
    /// - a path whose last component is empty, `.`, or `..`
    /// - a path whose last component is a part file name, such as `0` or `1`
    ///
    /// Only the rename that puts the superblock in place replaces a file at
    /// the path. If the generation fails, that file stays as it was. If
    /// [`output_dir`](DeltaOptions::output_dir) is also set, the generation is
    /// refused.
    pub superblock_file: Option<PathBuf>,
    /// The engines that sign the superblock before it is written.
    ///
    /// Each engine signs once, in order. Empty by default, which writes an
    /// unsigned superblock. If a signer fails, the generation fails and writes
    /// no superblock. The X.509 chains and CRLs that
    /// [`Signer::x509_attachments`] of a signer gives go into the signature
    /// dict of the envelope after its signature, with
    /// [`append_x509`](crate::sign::append_x509).
    pub signers: Vec<Arc<dyn Signer>>,
    /// The switch that puts the parts into the superblock.
    ///
    /// If `true`, the metadata dict of the superblock holds each part under
    /// the key `deltas/<fanout>/<rest>/<i>`, as a `(yay)` variant, and no part
    /// file is written. The value holds the bytes that a part file holds. The
    /// key is the repository-relative name, also with
    /// [`output_dir`](DeltaOptions::output_dir) or
    /// [`superblock_file`](DeltaOptions::superblock_file).
    ///
    /// The parts count toward the superblock limit of 128 MiB. If the
    /// superblock passes the limit, the generation fails before it writes
    /// the superblock. A superblock that an earlier delta left at the same
    /// location then stays in place. Default `false`.
    pub inline: bool,
    /// The byte order of the size fields of the superblock.
    ///
    /// The superblock records the order in `ostree.endianness`. The order
    /// applies to the `size` and the `usize` of a meta-entry and to the two
    /// sizes of a fallback. The timestamp, the parts, and the embedded commit
    /// do not change with it. Default [`DeltaEndianness::Little`], on each
    /// host.
    pub endianness: DeltaEndianness,
}

impl std::fmt::Debug for DeltaOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let signers: Vec<&str> = self.signers.iter().map(|signer| signer.name()).collect();
        f.debug_struct("DeltaOptions")
            .field("min_fallback_size", &self.min_fallback_size)
            .field("max_bsdiff_size", &self.max_bsdiff_size)
            .field("max_chunk_size", &self.max_chunk_size)
            .field("bsdiff", &self.bsdiff)
            .field("timestamp", &self.timestamp)
            .field("output_dir", &self.output_dir)
            .field("superblock_file", &self.superblock_file)
            .field("signers", &signers)
            .field("inline", &self.inline)
            .field("endianness", &self.endianness)
            .finish()
    }
}

impl Default for DeltaOptions {
    fn default() -> Self {
        DeltaOptions {
            min_fallback_size: 4_000_000,
            max_bsdiff_size: 64_000_000,
            max_chunk_size: 32_000_000,
            bsdiff: true,
            timestamp: None,
            output_dir: None,
            superblock_file: None,
            signers: Vec::new(),
            inline: false,
            endianness: DeltaEndianness::Little,
        }
    }
}

/// Methods that generate, sign, and index static deltas.
impl Repo {
    /// Generates the static delta from `from` to `to` and returns its directory.
    ///
    /// If `from` is `None`, the delta is a delta from scratch. Both commits and
    /// each object that the delta packs must be present. Set
    /// [`DeltaOptions::signers`] to sign the superblock.
    /// [`sign_static_delta`](Repo::sign_static_delta) adds a signature to a
    /// delta that exists. Call [`reindex_static_deltas`](Repo::reindex_static_deltas)
    /// to publish the new delta in the index cache.
    ///
    /// # Location
    ///
    /// - By default, the files go under `deltas/`, in the fanout directory of
    ///   [`static_delta_relative_dir`]. The `ostree` command uses the same
    ///   directory, except on macOS, where the names are in hex.
    /// - If [`DeltaOptions::output_dir`] is set, the files go in that
    ///   directory.
    /// - If [`DeltaOptions::superblock_file`] is set, the superblock goes at
    ///   that path, and the parts go in the directory that holds it.
    /// - If [`DeltaOptions::inline`] is set, the parts go into the superblock,
    ///   and no part file is written.
    ///
    /// For the default location, the returned path is relative to the
    /// repository root. The caller supplies the root, because a handle holds
    /// descriptors and no path. `root.join(returned)` is the directory that
    /// [`apply_static_delta_offline`](Repo::apply_static_delta_offline) and
    /// [`sign_static_delta`](Repo::sign_static_delta) take. If
    /// [`DeltaOptions::output_dir`] or [`DeltaOptions::superblock_file`] is
    /// set, the returned path is that option as given. A relative path
    /// resolves against the working directory of the process.
    ///
    /// # Write order
    ///
    /// The part files are written before the superblock, so an interrupted
    /// generation leaves no superblock for a reader to trust. The superblock
    /// is signed before it is written, so a failure of a signer writes no
    /// superblock.
    ///
    /// Each file is written to a temp file, and a rename puts it in place. If
    /// a generation fails or is cancelled, the temp file is unlinked, so no
    /// partial file stays in the directory.
    ///
    /// At the default location, the temp file of each part, and of the
    /// superblock, is a file `.ostrya-tmp-<pid>-XXXXXX` in `tmp/` of the
    /// repository. The rename moves it into the delta directory, so
    /// `deltas/`, the fanout directory, and the delta directory must be on
    /// the file system of `tmp/`. A part streams into its temp file. If
    /// `[core] fsync` is `true`, the generation syncs each file before its
    /// rename and syncs the delta directory after it. It also syncs the
    /// parent of each directory that it makes, and the delta directory after
    /// the removal of the old superblock and after the cleanup.
    ///
    /// In a directory that the caller names, the temp file of each file is
    /// `.<name>.tmp-<pid>-<n>` in that directory.
    ///
    /// The generation follows no symlink in the repository: a symlink at
    /// `deltas`, at the fanout directory, at the delta directory, or at
    /// `tmp` fails the call. A new directory under `deltas/` gets mode 0755,
    /// which the umask reduces. In a `bare-user-shared` repository it gets
    /// 02770, and each file gets 0640. A directory that exists keeps its
    /// mode.
    ///
    /// The new parts overwrite the parts of a delta at the same location. For
    /// this reason, the generation unlinks the old superblock before it writes
    /// the first part. The old superblock then cannot describe files that this
    /// run replaced. A file at a [`DeltaOptions::superblock_file`] path
    /// belongs to the caller, and the generation does not unlink it.
    ///
    /// An inline generation replaces no part file. The previous superblock
    /// stays in place until the rename of the new superblock replaces it. If an
    /// inline generation fails, the previous delta stays as it was.
    ///
    /// # Cleanup
    ///
    /// After the new superblock is in place, the generation removes these
    /// files from the delta directory:
    ///
    /// - the part files of a longer previous delta, or each numbered part file
    ///   if the new delta carries its parts inline
    /// - the temp files `.<name>.tmp-<pid>-<n>` that a generation of an older
    ///   version of this crate left in the delta directory, when they are one
    ///   hour old or older
    ///
    /// This pass covers the `deltas/` tree of the repository only. A directory
    /// named through [`DeltaOptions::output_dir`] or
    /// [`DeltaOptions::superblock_file`] belongs to the caller. The generation
    /// removes no other file in it.
    ///
    /// # Concurrency
    ///
    /// Two generations of the same delta at the same time, into one directory,
    /// are not supported. Both runs write the same file names, so each run
    /// overwrites the parts and the superblock of the other. Generations of
    /// different deltas can run concurrently, because each delta has its own
    /// directory.
    ///
    /// # Object routes
    ///
    /// The delta carries the objects that `to` reaches and `from` does not
    /// reach. The superblock holds the commit object of `to`. Each other
    /// object reaches the receiver by one of four routes, chosen for each
    /// object:
    ///
    /// - Loose fallback: if the stream of the object is
    ///   [`DeltaOptions::min_fallback_size`] or larger, the delta names the
    ///   object, and the receiver fetches it whole.
    /// - Rollsum delta: the source object is the object at the same path in
    ///   `from`. If content-defined chunking finds chunks that the two objects
    ///   share, the operation stream copies the unchanged runs from the source
    ///   object. The part holds only the changed runs.
    /// - bspatch stream: if chunking finds no shared chunk, the generation
    ///   tries a bspatch stream against the same source object. Both objects
    ///   must be at most 64 KiB and at most [`DeltaOptions::max_bsdiff_size`].
    ///   The patch stays only if its count of nonzero bytes is less than half
    ///   the content size.
    /// - Splice: in all other cases, the part payload holds the object bytes as
    ///   they are. Metadata objects and symlinks always take this route.
    ///
    /// An object smaller than 64 KiB is one chunk or a small number of chunks,
    /// so one edit defeats chunking. In a patch against unrelated high-entropy
    /// content, about 255 bytes in 256 are nonzero. A patch for a small edit
    /// has a few dozen nonzero bytes. If the source object is not present, the
    /// object is spliced.
    ///
    /// # Memory
    ///
    /// The generation holds a bounded amount of memory:
    ///
    /// - The data source of a part collects in a buffer on the heap. Past
    ///   128 KiB, the buffer moves to an anonymous temp file in `tmp/`.
    /// - Spliced content streams into this buffer in 128 KiB pieces, and the
    ///   generation never holds it whole.
    /// - The part payload streams straight into the xz encoder. Its GVariant
    ///   framing goes around the two large byte arrays, which stream from the
    ///   buffer.
    /// - The xz encoder uses most of the memory: about 370 MiB for each part
    ///   that it compresses.
    ///
    /// A diff needs random access to both objects, so a diff does not stream.
    /// The source object and the target object load on the heap, as in the
    /// read path. If they are large, they load in a read-only mapping of a
    /// temp file. Chunking scans both objects from end to end, so each page of
    /// both is resident while the generation plans the pair. The peak resident
    /// set size follows the sum of the two object sizes, in mapped pages of
    /// temp files.
    ///
    /// [`DeltaOptions::min_fallback_size`] bounds the target object of a diff.
    /// The source object has no bound of its own.
    /// [`DeltaOptions::max_bsdiff_size`] bounds the patch attempt alone.
    ///
    /// # Blocking pool
    ///
    /// The CPU-bound stages run on the blocking pool, off the executor
    /// threads:
    ///
    /// - the chunking and the hashing of both objects of a diff candidate
    /// - the suffix sort of bsdiff
    /// - the compression of each part
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if [`DeltaOptions::max_chunk_size`] is `0`.
    /// - [`Error::InvalidFormat`] if [`DeltaOptions::output_dir`] and
    ///   [`DeltaOptions::superblock_file`] are both set.
    /// - [`Error::ObjectNotFound`] if the commit `to` or the commit `from` is
    ///   not present, or if an object that the delta carries is not present.
    /// - [`Error::Io`] with `EISDIR` if the [`DeltaOptions::superblock_file`]
    ///   path names a directory, or if its last component is empty, `.`, or
    ///   `..`.
    /// - [`Error::InvalidFormat`] if the last component of the
    ///   [`DeltaOptions::superblock_file`] path is not UTF-8 or is a part file
    ///   name.
    /// - [`Error::InvalidFormat`] if the superblock is larger than 128 MiB
    ///   ([`MAX_METADATA_SIZE`]), or if inline parts
    ///   pass this limit.
    /// - [`Error::InvalidFormat`] if the mode table and the xattr table of a
    ///   part are larger than 128 MiB together.
    /// - [`Error::InvalidFormat`] if the temp file of the data source of a part
    ///   holds a byte count other than the count that the generation wrote.
    /// - [`Error::InvalidFormat`] if [`DeltaOptions::timestamp`] is `None` and
    ///   the system clock is before the Unix epoch.
    /// - [`Error::Core`] if the commit or its detached metadata does not parse,
    ///   or if `[core] fsync` in the config is not a boolean.
    /// - [`Error::Signature`] if a signer fails. A signer can also return
    ///   [`Error::InvalidFormat`] or [`Error::Core`].
    /// - [`Error::InvalidFormat`] if a metadata object is larger than 128 MiB
    ///   or is not a regular file, or if a symlink is on its path.
    /// - [`Error::InvalidFormat`] if `deltas`, the fanout directory, the delta
    ///   directory, or `tmp` is a symlink or is not a directory.
    /// - [`Error::Io`] with `EXDEV` if the delta directory is on another file
    ///   system than `tmp/`. The call then removes and writes no file in the
    ///   delta directory. A delta directory on a bind mount of the file
    ///   system of `tmp/` fails with `EXDEV` at the first rename, after the
    ///   removal of the old superblock.
    /// - [`Error::Io`] if a read, a write, or an unlink on the file system
    ///   fails.
    pub async fn generate_static_delta(
        &self,
        from: Option<&Checksum>,
        to: &Checksum,
        opts: &DeltaOptions,
    ) -> Result<PathBuf> {
        self.generate_static_delta_under(from, to, opts, MAX_SUPERBLOCK)
            .await
    }

    /// Runs [`generate_static_delta`](Repo::generate_static_delta) with
    /// `ceiling` as the superblock size for the budget of inline parts.
    ///
    /// The public call gives [`MAX_SUPERBLOCK`]. A test gives a smaller
    /// ceiling to reach the inline refusal without a 128 MiB part.
    async fn generate_static_delta_under(
        &self,
        from: Option<&Checksum>,
        to: &Checksum,
        opts: &DeltaOptions,
        ceiling: u64,
    ) -> Result<PathBuf> {
        if opts.max_chunk_size == 0 {
            return Err(Error::InvalidFormat(
                "static delta max chunk size must be positive".to_owned(),
            ));
        }
        if opts.output_dir.is_some() && opts.superblock_file.is_some() {
            return Err(Error::InvalidFormat(
                "static delta output_dir and superblock_file cannot both be set".to_owned(),
            ));
        }
        // The superblock embeds the whole target commit, so the commit loads,
        // and must be present, before any write. Its detached metadata goes
        // into the superblock beside it, because a verifying pull of the
        // `ostree` command checks the delivered commit against that copy. The
        // two reads run in one call on the blocking pool, the commit first.
        let (commit_bytes, detached) = self.load_commit_and_detached(to).await?;
        let commit = Target {
            bytes: &commit_bytes,
            detached: detached.as_ref(),
        };
        if let Some(from) = from
            && !self.has_object(ObjectType::Commit, from).await?
        {
            return Err(Error::ObjectNotFound {
                checksum: *from,
                ty: ObjectType::Commit,
            });
        }

        // A superblock-file target creates nothing when it opens. It opens
        // before the selection walk, so a refused target costs no walk.
        let superblock_target = match &opts.superblock_file {
            Some(file) => {
                let target = file.clone();
                let (fd, name) =
                    ostrya_rt::unblock(move || open_superblock_parent_blocking(&target)).await?;
                Some((file.clone(), fd, name))
            }
            None => None,
        };

        let mut selection = self.select_objects(from, to, opts).await?;
        let fsync = self.config().get::<repo::Fsync>()?;
        let (dir_path, dest, superblock_name) = match superblock_target {
            Some((path, fd, name)) => (path, DeltaDest::Dir(fd), name),
            None => {
                let (path, dest) = self.open_delta_dir(from, to, opts, fsync).await?;
                (path, dest, SUPERBLOCK_FILE.to_owned())
            }
        };
        let tmp = {
            let root = self.root_dir().clone();
            ostrya_rt::unblock(move || root.tmp_dir(false)).await?
        };

        // The new parts overwrite the old parts in place, so the superblock of
        // the previous delta at this location goes before the first part. A
        // file at a superblock-file path belongs to the caller. Only the final
        // rename replaces it, so a failed generation leaves it as it was. An
        // inline generation overwrites no part file. The previous superblock
        // stays until the rename replaces it, and a failed generation leaves
        // the previous delta whole.
        //
        // At the repository location, each file goes into place by a rename
        // from `tmp/`, and a rename does not cross a file system. A delta
        // directory on another file system than `tmp/` fails before the
        // removal and before each write into it.
        match &dest {
            DeltaDest::Repo(dir) => {
                let (dir, tmp, remove) = (dir.clone(), tmp.clone(), !opts.inline);
                ostrya_rt::unblock(move || -> Result<()> {
                    if stat_fd(dir.as_fd())?.dev != stat_fd(tmp.as_fd())?.dev {
                        return Err(Error::Io(rustix::io::Errno::XDEV.into()));
                    }
                    // On macOS the removal is durable before the first part
                    // overwrites an old part.
                    if remove && dir.remove_file(SUPERBLOCK_FILE, fsync)? && fsync {
                        dir.flush_drive()?;
                    }
                    Ok(())
                })
                .await?;
            }
            DeltaDest::Dir(fd) => {
                if opts.superblock_file.is_none() && !opts.inline {
                    remove_superblock(fd, fsync).await?;
                }
            }
        }

        // The generation holds inline parts until it serializes the
        // superblock, so the parts share the superblock ceiling. Each part
        // compresses into a buffer capped at the space that the rest of the
        // superblock and the earlier parts leave. The count of the rest is its
        // minimum: the embedded commit, 33 bytes for each object in the
        // meta-entries, and 49 bytes for each fallback. A delta whose parts
        // cannot fit is then refused at the part that passes the ceiling. The
        // count leaves out the framing, the copy of the detached metadata, and
        // the signatures. The size check on the serialized superblock refuses
        // a superblock that they push past the ceiling.
        let mut target = if opts.inline {
            let fixed = commit_bytes
                .len()
                .saturating_add(selection.packed.len().saturating_mul(1 + 32))
                .saturating_add(selection.fallbacks.len().saturating_mul(1 + 32 + 8 + 8));
            PartTarget::Inline {
                budget: usize::try_from(ceiling)
                    .unwrap_or(usize::MAX)
                    .saturating_sub(fixed),
            }
        } else {
            match &dest {
                DeltaDest::Repo(dir) => PartTarget::Repo(dir),
                DeltaDest::Dir(fd) => PartTarget::Dir(fd),
            }
        };
        let mut entries: Vec<PartEntry> = Vec::new();
        let mut part = Part::default();
        for item in &mut selection.packed {
            // A part closes if the next object can push its payload past the
            // chunk ceiling. The content size of the object is the estimate. It
            // is exact for a splice and an upper bound for a diffed object. The
            // decision comes before the object goes into the part, so the
            // payload of a part with more than one object never passes the
            // ceiling. An object that rollsums down to a small payload still
            // closes the part that it fits in. The cost is one more xz stream
            // and one more pair of mode and xattr tables, and the ceiling holds.
            if !part.is_empty() && part.payload_len() + item.content_size > opts.max_chunk_size {
                entries.push(write_part(&mut target, entries.len(), part, fsync).await?);
                part = Part::default();
            }
            self.add_object(&mut part, item, opts, &tmp).await?;
        }
        if !part.is_empty() {
            entries.push(write_part(&mut target, entries.len(), part, fsync).await?);
        }
        let part_files = if opts.inline { 0 } else { entries.len() };

        let mut superblock =
            self.build_superblock(from, to, &commit, &mut entries, &selection, opts)?;
        drop(entries);
        if !opts.signers.is_empty() {
            let signers: Vec<&dyn Signer> = opts.signers.iter().map(|s| s.as_ref()).collect();
            superblock = sign_superblock(superblock, Value::Array(Vec::new()), &signers).await?;
        }
        // On macOS the parts are durable before the superblock names them.
        let flush_parts = fsync && part_files > 0;
        match &dest {
            DeltaDest::Repo(dir) => {
                let dir = dir.clone();
                ostrya_rt::unblock(move || -> Result<()> {
                    if flush_parts {
                        dir.flush_drive()?;
                    }
                    dir.write_atomic(SUPERBLOCK_FILE, &superblock, Publish::Replace, fsync)?;
                    Ok(())
                })
                .await?;
            }
            DeltaDest::Dir(fd) => {
                write_delta_file(fd, &superblock_name, &superblock, fsync, flush_parts).await?
            }
        }
        // The sweep finds what it removes by name. This is safe only where
        // this code wrote each entry. An output directory of the caller can
        // hold files with the names of delta files.
        if let DeltaDest::Repo(dir) = &dest {
            clean_delta_dir(dir, part_files, fsync).await?;
        }
        Ok(dir_path)
    }

    /// Signs the superblock of the delta in `dir` with `signer`.
    ///
    /// The signed payload is the raw superblock bytes, and the new superblock
    /// is the signed envelope. If the delta is already signed, the signature
    /// goes at the end of the signature array of the engine. The arrays of the
    /// other engines stay, so one call for each engine collects the signatures.
    ///
    /// The call replaces the superblock atomically. Call
    /// [`reindex_static_deltas`](Repo::reindex_static_deltas) after it,
    /// because the index records the digest of the superblock. The envelope
    /// adds to the superblock size, so the result is held to the 128 MiB
    /// limit of [`generate_static_delta`](Repo::generate_static_delta). If
    /// the signed superblock passes the limit, the call fails. It never
    /// writes a superblock that the read path refuses.
    ///
    /// # Errors
    ///
    /// - [`Error::Io`] if the `superblock` file in `dir` cannot be read, or if
    ///   it is larger than 128 MiB.
    /// - [`Error::Core`] if the superblock starts with the magic of the signed
    ///   envelope and does not parse as one.
    /// - [`Error::Signature`] if the signer fails. A signer can also return
    ///   [`Error::InvalidFormat`] or [`Error::Core`].
    /// - [`Error::InvalidFormat`] if the signed superblock is larger than
    ///   128 MiB.
    /// - [`Error::Core`] if `[core] fsync` in the config is not a boolean.
    /// - [`Error::Io`] if `dir` cannot be opened, or if the write of the
    ///   superblock fails.
    pub async fn sign_static_delta(&self, dir: &Path, signer: &dyn Signer) -> Result<()> {
        let bytes = read_capped(dir.join(SUPERBLOCK_FILE)).await?;
        let (payload, signatures) = split_envelope(bytes)?;
        let encoded = sign_superblock(payload, signatures, &[signer]).await?;

        let dir_fd = open_dir_path(dir).await?;
        let fsync = self.config().get::<repo::Fsync>()?;
        write_delta_file(&dir_fd, SUPERBLOCK_FILE, &encoded, fsync, false).await
    }

    /// Rebuilds the `delta-indexes/` cache from the deltas under `deltas/`.
    ///
    /// Each target commit gets one index file. The file lists each delta that
    /// produces the target, keyed by the delta name, with the SHA-256 of its
    /// superblock. The summary carries the same map. The entries are in
    /// delta-name order, and the `ostree` command writes them in hash-table
    /// order.
    ///
    /// The pass removes the index file of a target that has no delta left, so
    /// a stale entry cannot advertise a delta that is gone. The fanout
    /// directory that this removal empties stays, as it does for the `ostree`
    /// command. The pass skips a delta with no superblock, so a half-written
    /// delta does not fail the pass. The scan of `deltas/` is the scan of
    /// [`list_static_deltas`](Repo::list_static_deltas).
    ///
    /// The pass follows no symlink in the repository. It writes each index
    /// file to a temp file in `tmp/`, and a rename puts it in place. It makes
    /// `delta-indexes/` only if a delta exists. A new directory gets mode
    /// 0755, which the umask reduces, and 02770 in a `bare-user-shared`
    /// repository, where each index file gets 0640. If `[core] fsync` is
    /// `true`, the pass syncs each index file and its fanout directory, the
    /// parent of each directory that it makes, and each fanout directory that
    /// it removes a file from.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if a delta directory that holds a superblock has a
    ///   name that does not decode to a checksum.
    /// - [`Error::Core`] if `[core] fsync` in the config is not a boolean.
    /// - [`Error::InvalidFormat`] if a superblock is larger than 128 MiB or is
    ///   not a regular file.
    /// - [`Error::InvalidFormat`] if `deltas`, `delta-indexes`, `tmp`, a
    ///   `superblock`, or a fanout directory of `delta-indexes/` is a symlink.
    ///   The pass unlinks no file behind a symlinked fanout.
    /// - [`Error::InvalidFormat`] if `deltas`, `delta-indexes`, or an entry of
    ///   `delta-indexes/` that is a regular file is not a directory.
    /// - [`Error::Io`] with `EXDEV` if `delta-indexes/` is on another file
    ///   system than `tmp/`.
    /// - [`Error::Io`] if a scan, a read, a write, or an unlink on the file
    ///   system fails.
    pub async fn reindex_static_deltas(&self) -> Result<()> {
        let fsync = self.config().get::<repo::Fsync>()?;
        let root = self.root_dir().clone();
        ostrya_rt::unblock(move || {
            if reindex_blocking(&root, fsync)? && fsync {
                root.flush_drive()?;
            }
            Ok(())
        })
        .await
    }

    /// Rewrites the index file of the target commit `to` alone.
    ///
    /// The file is `delta-indexes/<fanout>/<rest>.index`. It lists the deltas
    /// under `deltas/` whose target is `to`. The scan rule of
    /// [`reindex_static_deltas`](Repo::reindex_static_deltas) finds the
    /// deltas, and the call reads only the superblocks of `to`.
    ///
    /// If no delta for `to` exists, the call removes the index file. An absent
    /// file, fanout directory, or `delta-indexes/` is no error, and the call
    /// creates no directory for it. The fanout directory that the removal
    /// empties stays. If `[core] fsync` is `true`, the call syncs the fanout
    /// directory after the removal. The write, the modes, and the syncs of
    /// the index file are those of
    /// [`reindex_static_deltas`](Repo::reindex_static_deltas).
    ///
    /// The index files of other targets stay as they are, stale files
    /// included. The call does not check that `to` names a commit object, so a
    /// target that the repository does not hold is valid.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the fanout or `delta-indexes` is not a
    ///   directory, a regular file for example.
    /// - [`Error::InvalidFormat`] if `deltas`, `delta-indexes`, `tmp`, the
    ///   fanout directory of the index file, or a `superblock` of `to` is a
    ///   symlink, also a dangling one. A symlink at a `superblock` of another
    ///   target is no error.
    /// - [`Error::Io`] if a directory is at the path of the index file.
    /// - [`Error::InvalidFormat`] if a superblock of `to` is larger than
    ///   128 MiB or is not a regular file.
    /// - [`Error::Core`] if a delta directory that holds a superblock has a
    ///   name that does not decode to a checksum.
    /// - [`Error::Core`] if `[core] fsync` in the config is not a boolean.
    /// - [`Error::Io`] if a scan, a read, a write, or an unlink on the file
    ///   system fails.
    pub async fn reindex_static_deltas_to(&self, to: &Checksum) -> Result<()> {
        let fsync = self.config().get::<repo::Fsync>()?;
        let root = self.root_dir().clone();
        let to = *to;
        ostrya_rt::unblock(move || {
            let deltas: BTreeMap<String, Checksum> = delta_digests_blocking(&root, Some(&to))?
                .into_iter()
                .map(|entry| (entry.name, entry.digest))
                .collect();
            let (fanout, name) = delta_index_parts(&to);
            if deltas.is_empty() {
                if let Some(indexes) = root.open_layout(RepoLayout::DeltaIndexes).optional()?
                    && indexes.remove_file(&format!("{fanout}/{name}"), fsync)?
                    && fsync
                {
                    root.flush_drive()?;
                }
                return Ok(());
            }
            let index = index_value(&deltas)?;
            root.ensure_layout(RepoLayout::DeltaIndexes, fsync)?
                .ensure_dir(&fanout, fsync)?
                .write_atomic(&name, &index, Publish::Replace, fsync)?;
            if fsync {
                root.flush_drive()?;
            }
            Ok(())
        })
        .await
    }

    /// Returns each delta under `deltas/`, sorted by delta name, with the
    /// SHA-256 of its superblock.
    ///
    /// The `delta-indexes/` cache and the `ostree.static-deltas` map of the
    /// summary both advertise this list, so both are built from it. The scan
    /// lists only a directory that holds a superblock, so a half-written delta
    /// stays unadvertised. If a superblock goes away between the scan and the
    /// read, the call skips it and does not fail.
    pub(crate) async fn static_delta_digests(&self) -> Result<Vec<DeltaDigest>> {
        let root = self.root_dir().clone();
        ostrya_rt::unblock(move || delta_digests_blocking(&root, None)).await
    }

    /// Returns the target commits of the index files in `delta-indexes/`, sorted.
    ///
    /// An index file is a regular file `delta-indexes/<fanout>/<rest>.index`.
    /// Its fanout is a directory with a two-character name, and
    /// `<fanout><rest>` is the target checksum in the form of
    /// [`static_delta_relative_dir`]: 43 characters of modified base64, or on
    /// macOS 64 characters of lowercase hex. On macOS the call reads a fanout
    /// name in another letter case as its lowercase form. The call skips each
    /// other entry, symlinks included.
    ///
    /// The call reads no delta directory, so it lists a target also if no
    /// delta for it exists. A repository with no `delta-indexes/` lists
    /// nothing. The call follows no symlink.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if `delta-indexes` is a symlink, also a
    ///   dangling one, or is not a directory.
    /// - [`Error::Io`] if `delta-indexes/` or a fanout directory cannot be
    ///   opened or read.
    pub async fn list_static_delta_indexes(&self) -> Result<Vec<Checksum>> {
        let root = self.root_dir().clone();
        ostrya_rt::unblock(move || list_delta_indexes_blocking(&root)).await
    }

    /// Returns the deltas that the index files advertise on the paths back
    /// from `commits`, sorted by delta name.
    ///
    /// The walk reads the index file of each commit in `commits`. For each
    /// delta from a source commit, it then reads the index file of that source
    /// commit, and so on. The walk reads the index file of a commit one time
    /// at most, so a cycle of deltas ends the walk. A commit with no index
    /// file adds no delta. An index file is a file that
    /// [`list_static_delta_indexes`](Repo::list_static_delta_indexes) lists.
    ///
    /// An index file lists only the deltas to its own commit, so a delta name
    /// can occur in one index file alone. If an index file lists a delta name
    /// more than one time, the first entry applies, as in a pull.
    ///
    /// The walk reads `delta-indexes/` alone. It does not open `deltas/`, and
    /// it does not check that a commit or a delta exists. It takes no lock.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if an index file is larger than
    ///   [`MAX_METADATA_SIZE`], if it does not decode as an `a{sv}`, if it
    ///   holds no `ostree.static-deltas` map, if the map fails the rules of
    ///   [`Summary::static_deltas`], or if an entry names a delta to another
    ///   commit. The message names the index file.
    /// - [`Error::InvalidFormat`] if `delta-indexes` is a symlink or is not a
    ///   directory.
    /// - [`Error::Io`] if an open or a read fails.
    ///
    /// [`Summary::static_deltas`]: crate::Summary::static_deltas
    pub(crate) async fn walk_delta_indexes(
        &self,
        commits: impl IntoIterator<Item = Checksum>,
    ) -> Result<Vec<AdvertisedDelta>> {
        let root = self.root_dir().clone();
        let commits: Vec<Checksum> = commits.into_iter().collect();
        ostrya_rt::unblock(move || walk_delta_indexes_blocking(&root, commits)).await
    }

    /// Splits the objects that the delta delivers into packed objects and
    /// loose fallbacks.
    ///
    /// Each packed content object pairs with the object at the same path in
    /// the source commit. Objects that `from` reaches are not delivered, and
    /// the superblock carries the target commit object. Metadata objects come
    /// before content objects, and each group is in checksum order, so the
    /// same inputs give the same delta.
    async fn select_objects(
        &self,
        from: Option<&Checksum>,
        to: &Checksum,
        opts: &DeltaOptions,
    ) -> Result<Selection> {
        let mut needed = self.traverse_commit(to, 0).await?;
        if let Some(from) = from {
            for name in self.traverse_commit(from, 0).await? {
                needed.remove(&name);
            }
        }

        let mut metadata: Vec<(ObjectType, Checksum)> = Vec::new();
        let mut content: Vec<Checksum> = Vec::new();
        for name in needed {
            match name.ty {
                // The superblock embeds the target commit, and no other commit
                // object is reachable at depth 0.
                ObjectType::Commit => {}
                ty if ty.is_meta() => metadata.push((ty, name.checksum)),
                _ => content.push(name.checksum),
            }
        }
        metadata.sort_by_key(|(ty, checksum)| (ty.as_u32(), *checksum));
        content.sort();

        let sources = match from {
            Some(from) => self.pair_by_path(from, to).await?,
            None => HashMap::new(),
        };

        let mut selection = Selection::default();
        for (ty, checksum) in metadata {
            // Each repository mode stores metadata objects uncompressed, so
            // the size on disk is the size that the part carries.
            selection.packed.push(PackItem {
                objtype: ty,
                checksum,
                content_size: self.loose_object_size(ty, &checksum).await?,
                source: None,
                file: None,
            });
        }
        for checksum in content {
            let file = self.load_file(&checksum).await?;
            let content_size = content_size(&file);
            if opts.min_fallback_size != 0 && stream_size(&file)? >= opts.min_fallback_size {
                selection.fallbacks.push(FallbackItem {
                    objtype: ObjectType::File,
                    checksum,
                    compressed_size: self.loose_object_size(ObjectType::File, &checksum).await?,
                    content_size,
                });
                continue;
            }
            // A diff needs the source object. If the source object is no
            // longer present, the object is delivered whole.
            let source = match sources.get(&checksum) {
                Some(source) if self.has_object(ObjectType::File, source).await? => Some(*source),
                _ => None,
            };
            selection.packed.push(PackItem {
                objtype: ObjectType::File,
                checksum,
                content_size,
                source,
                file: Some(file),
            });
        }
        Ok(selection)
    }

    /// Maps each content object of `to` to the object at the same path in
    /// `from`.
    ///
    /// Pairing is by path, so a file that moved does not pair with its old
    /// version. An object at more than one path takes the first pairing in
    /// path order.
    async fn pair_by_path(
        &self,
        from: &Checksum,
        to: &Checksum,
    ) -> Result<HashMap<Checksum, Checksum>> {
        let old = self.file_paths(from).await?;
        let mut sources = HashMap::new();
        for (path, new_checksum) in self.file_paths(to).await? {
            if let Some(&old_checksum) = old.get(&path)
                && old_checksum != new_checksum
            {
                sources.entry(new_checksum).or_insert(old_checksum);
            }
        }
        Ok(sources)
    }

    /// Returns each file path in the tree of a commit, with the content object
    /// at that path.
    async fn file_paths(&self, commit: &Checksum) -> Result<BTreeMap<String, Checksum>> {
        let (commit, _) = self.load_commit(commit).await?;
        let mut paths = BTreeMap::new();
        let mut stack = vec![(String::new(), commit.root_dirtree)];
        while let Some((prefix, dirtree)) = stack.pop() {
            let dirtree = self.load_dirtree(&dirtree).await?;
            for (name, checksum) in dirtree.files {
                paths.insert(format!("{prefix}/{name}"), checksum);
            }
            for (name, subtree, _) in dirtree.dirs {
                stack.push((format!("{prefix}/{name}"), subtree));
            }
        }
        Ok(paths)
    }

    /// Adds one object to the part under construction: its bytes go into the
    /// data source, and its operations go onto the stream.
    async fn add_object(
        &self,
        part: &mut Part,
        item: &mut PackItem,
        opts: &DeltaOptions,
        tmp: &RepoDir,
    ) -> Result<()> {
        // Only a content object carries a loaded file object. A metadata
        // object is spliced from its serialized bytes.
        let Some(file) = &item.file else {
            let bytes = self.load_object_bytes(item.objtype, &item.checksum).await?;
            let offset = part.blob.append(&bytes, tmp).await?;
            part.push_op(OP_OPEN_SPLICE_CLOSE, &[bytes.len() as u64, offset]);
            part.finish_object(item.objtype, item.checksum, bytes.len() as u64);
            return Ok(());
        };

        let mode_index = part.mode_index(file.uid, file.gid, file.mode);
        let xattr_index = part.xattr_index(&file.xattrs);

        if let FileKind::Symlink { target } = &file.kind {
            let offset = part.blob.append(target.as_bytes(), tmp).await?;
            part.push_op(
                OP_OPEN_SPLICE_CLOSE,
                &[mode_index, xattr_index, target.len() as u64, offset],
            );
            part.finish_object(item.objtype, item.checksum, target.len() as u64);
            return Ok(());
        }

        // A diff candidate needs random access to both objects, so both load
        // as heap-or-mmap blobs. Without a source, the content streams straight
        // into the data source, and the generation never holds it whole.
        let Some(source) = item.source else {
            let reader = file.reader().await?;
            let (offset, len) = part.blob.append_reader(reader, tmp).await?;
            part.push_op(
                OP_OPEN_SPLICE_CLOSE,
                &[mode_index, xattr_index, len, offset],
            );
            part.finish_object(item.objtype, item.checksum, len);
            return Ok(());
        };

        let target_blob = self.load_content_blob(file, tmp).await?;
        let source_blob = self
            .load_content_blob(&self.load_file(&source).await?, tmp)
            .await?;
        // The chunking and the hashing of both objects from end to end are
        // CPU-bound, so they run on the blocking pool, as the patch attempt
        // does. The blobs are owned values. They move in with the work and
        // come back with the plan.
        let (plan, source_blob, target_blob) = ostrya_rt::unblock(move || {
            let plan = rollsum::plan(source_blob.as_slice(), target_blob.as_slice());
            (plan, source_blob, target_blob)
        })
        .await;
        // The receiver rebuilds the object from these bytes, so its declared
        // output size comes from them. The size in the header is not used.
        let output_size = target_blob.as_slice().len() as u64;

        if plan.copied > 0 {
            part.push_op(OP_OPEN, &[mode_index, xattr_index, output_size]);
            let source_offset = part.blob.append(source.as_bytes(), tmp).await?;
            for run in &plan.runs {
                match *run {
                    Run::Copy {
                        source_offset: from,
                        length,
                    } => {
                        part.push_op(OP_SET_READ_SOURCE, &[source_offset]);
                        part.push_op(OP_WRITE, &[length, from]);
                        part.push_op(OP_UNSET_READ_SOURCE, &[]);
                    }
                    Run::Payload {
                        target_offset,
                        length,
                    } => {
                        let start = target_offset as usize;
                        let end = start + length as usize;
                        let offset = part
                            .blob
                            .append(&target_blob.as_slice()[start..end], tmp)
                            .await?;
                        part.push_op(OP_WRITE, &[length, offset]);
                    }
                }
            }
            part.push_op(OP_CLOSE, &[]);
            part.finish_object(item.objtype, item.checksum, output_size);
            return Ok(());
        }

        // Chunking found nothing shared to copy. If the object is small enough
        // that the failure of chunking says nothing about the relation of the
        // two objects, the code tries a patch. It keeps the patch only if the
        // patch beats a splice of the content. The blobs move into the patch
        // attempt, which gives the target back for the splice.
        let mut target_blob = target_blob;
        // The suffix sort is over the source, so the limit applies to both
        // objects. The limit is the smaller of the chunker bound and the
        // option of the caller.
        let limit = BSDIFF_CONTENT_LIMIT.min(opts.max_bsdiff_size);
        let source_size = source_blob.as_slice().len() as u64;
        if opts.bsdiff && output_size <= limit && source_size <= limit {
            let (stream, returned) = bsdiff_stream(source_blob, target_blob).await?;
            target_blob = returned;
            if patch_beats_splicing(&stream, output_size) {
                part.push_op(OP_OPEN, &[mode_index, xattr_index, output_size]);
                let source_offset = part.blob.append(source.as_bytes(), tmp).await?;
                let stream_offset = part.blob.append(&stream, tmp).await?;
                part.push_op(OP_SET_READ_SOURCE, &[source_offset]);
                part.push_op(OP_BSPATCH, &[stream_offset, stream.len() as u64]);
                part.push_op(OP_UNSET_READ_SOURCE, &[]);
                part.push_op(OP_CLOSE, &[]);
                part.finish_object(item.objtype, item.checksum, output_size);
                return Ok(());
            }
        }

        let offset = part.blob.append(target_blob.as_slice(), tmp).await?;
        part.push_op(
            OP_OPEN_SPLICE_CLOSE,
            &[mode_index, xattr_index, output_size, offset],
        );
        part.finish_object(item.objtype, item.checksum, output_size);
        Ok(())
    }

    /// Loads the payload of a content object for random access.
    ///
    /// A small payload loads on the heap. A large payload loads in a read-only
    /// mapping of a temp file.
    async fn load_content_blob(&self, file: &FileObject, tmp: &RepoDir) -> Result<Blob> {
        let reader = file.reader().await?;
        spill_to_blob(reader, tmp, None).await
    }

    /// Builds the superblock GVariant.
    ///
    /// The metadata dict holds a copy of the detached metadata of the target
    /// commit, under the delta directory with `/commitmeta` added. A pull of
    /// the `ostree` command verifies a commit from a delta against that copy.
    /// A signed commit then reaches a verifying destination only if the copy
    /// is here. A commit with no detached metadata gets no entry.
    ///
    /// The dict entries are in the order of the `ostree` command:
    /// `ostree.endianness`, then each inline part in part order under
    /// `<dir>/<i>`, then `<dir>/commitmeta`. The inline bytes move out of
    /// `entries` into the dict. They are dropped with the dict after the
    /// superblock is serialized.
    fn build_superblock(
        &self,
        from: Option<&Checksum>,
        to: &Checksum,
        target: &Target<'_>,
        entries: &mut [PartEntry],
        selection: &Selection,
        opts: &DeltaOptions,
    ) -> Result<Vec<u8>> {
        let (byte, big_endian) = match opts.endianness {
            DeltaEndianness::Little => (ENDIANNESS_LITTLE, false),
            DeltaEndianness::Big => (ENDIANNESS_BIG, true),
        };
        // The sizes are in host order, which the `ostree.endianness` byte
        // declares. The serializer writes little-endian on each host, so the
        // code swaps a big-endian field here.
        let host = |value: u64| {
            if big_endian {
                value.swap_bytes()
            } else {
                value
            }
        };
        let mut metadata = Value::Array(Vec::new());
        crate::commit::append_dict_entry(
            &mut metadata,
            ENDIANNESS_KEY,
            Value::variant(
                Type::parse("y").map_err(ostrya_core::Error::from)?,
                Value::Byte(byte),
            ),
        )?;
        let inline_ty = Type::parse("(yay)").map_err(ostrya_core::Error::from)?;
        for (index, entry) in entries.iter_mut().enumerate() {
            let Some((compression, body)) = entry.inline.take() else {
                continue;
            };
            crate::commit::append_dict_entry(
                &mut metadata,
                &format!("{}/{index}", delta_format_dir(from, to)),
                Value::variant(
                    inline_ty.clone(),
                    Value::Tuple(vec![Value::Byte(compression), Value::Bytes(body)]),
                ),
            )?;
        }
        if let Some(detached) = target.detached {
            crate::commit::append_dict_entry(
                &mut metadata,
                &format!("{}/commitmeta", delta_format_dir(from, to)),
                Value::variant(
                    Type::parse("a{sv}").map_err(ostrya_core::Error::from)?,
                    detached.clone(),
                ),
            )?;
        }

        let commit_ty = Type::parse(COMMIT_SIG).map_err(ostrya_core::Error::from)?;
        let commit = from_bytes(&commit_ty, target.bytes).map_err(ostrya_core::Error::from)?;

        let meta_entries = entries
            .iter()
            .map(|entry| {
                Value::Tuple(vec![
                    Value::U32(PART_VERSION),
                    Value::Bytes(entry.checksum.as_bytes().to_vec()),
                    Value::U64(host(entry.size)),
                    Value::U64(host(entry.uncompressed_size)),
                    Value::Bytes(object_array(&entry.objects)),
                ])
            })
            .collect();

        let fallbacks = selection
            .fallbacks
            .iter()
            .map(|fallback| {
                Value::Tuple(vec![
                    Value::Byte(fallback.objtype.as_u32() as u8),
                    Value::Bytes(fallback.checksum.as_bytes().to_vec()),
                    Value::U64(host(fallback.compressed_size)),
                    Value::U64(host(fallback.content_size)),
                ])
            })
            .collect();

        let superblock = Value::Tuple(vec![
            metadata,
            // The timestamp is big-endian, whatever the endianness byte is.
            Value::U64(resolve_timestamp(opts.timestamp)?.swap_bytes()),
            Value::Bytes(from.map_or_else(Vec::new, |from| from.as_bytes().to_vec())),
            Value::Bytes(to.as_bytes().to_vec()),
            commit,
            // The recursion array is always empty.
            Value::Bytes(Vec::new()),
            Value::Array(meta_entries),
            Value::Array(fallbacks),
        ]);
        let ty = Type::parse(SUPERBLOCK_SIG).map_err(ostrya_core::Error::from)?;
        let bytes = to_bytes(&ty, &superblock).map_err(ostrya_core::Error::from)?;
        check_superblock_size(bytes.len())?;
        Ok(bytes)
    }

    /// Creates and opens the directory for the files of the delta, and returns
    /// its path with the destination.
    ///
    /// In the repository, the call makes `deltas/`, the fanout directory, and
    /// the delta directory where they are absent, with no symlink followed.
    /// With `fsync`, it syncs the parent of each directory that it makes.
    async fn open_delta_dir(
        &self,
        from: Option<&Checksum>,
        to: &Checksum,
        opts: &DeltaOptions,
        fsync: bool,
    ) -> Result<(PathBuf, DeltaDest)> {
        match &opts.output_dir {
            Some(dir) => {
                let path = dir.clone();
                let target = path.clone();
                let fd = ostrya_rt::unblock(move || create_dir_path_blocking(&target)).await?;
                Ok((path, DeltaDest::Dir(fd)))
            }
            None => {
                let root = self.root_dir().clone();
                let rel = delta_subdir(from, to);
                let dir = ostrya_rt::unblock(move || {
                    root.ensure_layout(RepoLayout::Deltas, fsync)?
                        .ensure_dir(&rel, fsync)
                })
                .await?;
                Ok((
                    PathBuf::from(static_delta_relative_dir(from, to)),
                    DeltaDest::Repo(dir),
                ))
            }
        }
    }
}

/// The target commit as the superblock carries it: the serialized commit
/// object, and its detached metadata if it has any.
struct Target<'a> {
    bytes: &'a [u8],
    detached: Option<&'a Value>,
}

/// The objects that a delta delivers, split by their route.
#[derive(Default)]
struct Selection {
    packed: Vec<PackItem>,
    fallbacks: Vec<FallbackItem>,
}

/// One object that a part carries.
struct PackItem {
    objtype: ObjectType,
    checksum: Checksum,
    /// The payload size of the object: the serialized size of a metadata
    /// object, the content size of a file, or the target length of a symlink.
    content_size: u64,
    /// The object at the same path in the source commit, if one exists for a
    /// diff.
    source: Option<Checksum>,
    /// The content object, loaded once at selection and used again when the
    /// object is packed. `None` for a metadata object, which is packed from
    /// its serialized bytes.
    file: Option<FileObject>,
}

/// One object that the delta names and does not carry: a content object.
struct FallbackItem {
    objtype: ObjectType,
    checksum: Checksum,
    compressed_size: u64,
    content_size: u64,
}

/// A written part, as its meta-entry records it.
struct PartEntry {
    checksum: Checksum,
    /// The size of the part file on disk.
    size: u64,
    /// The sum of the uncompressed payloads of the objects of the part.
    uncompressed_size: u64,
    objects: Vec<(ObjectType, Checksum)>,
    /// The bytes of a part file, if the superblock carries the part inline:
    /// the compression byte, and the body after it. The superblock build takes
    /// them.
    inline: Option<(u8, Vec<u8>)>,
}

/// The directory that takes the files of a delta.
enum DeltaDest {
    /// The delta directory under `deltas/` of the repository.
    Repo(RepoDir),
    /// A directory that the caller names.
    Dir(OwnedFd),
}

/// The destination of the bytes of a part in [`write_part`].
enum PartTarget<'a> {
    /// The numbered part file in this delta directory of the repository.
    Repo(&'a RepoDir),
    /// The numbered part file in this directory that the caller names.
    Dir(&'a OwnedFd),
    /// A buffer that the superblock carries inline. `budget` is the space that
    /// the superblock ceiling leaves for the parts not yet written.
    Inline { budget: usize },
}

/// A part under construction: the mode and xattr tables, the data source, the
/// operation stream, and the objects that the stream produces, in order.
///
/// Each table is a vector in wire order, with a map from entry to index beside
/// it. The lookup of an object then costs one hash, with no scan of the
/// entries.
#[derive(Default)]
struct Part {
    modes: Vec<(u32, u32, u32)>,
    mode_slots: HashMap<(u32, u32, u32), u64>,
    xattrs: Vec<Xattrs>,
    xattr_slots: HashMap<Xattrs, u64>,
    blob: Spill,
    ops: Vec<u8>,
    objects: Vec<(ObjectType, Checksum)>,
    uncompressed_size: u64,
}

impl Part {
    fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// Returns the size of the payload so far, to which the chunk ceiling
    /// applies.
    fn payload_len(&self) -> u64 {
        self.blob.len() + self.ops.len() as u64
    }

    /// Appends one operation: its opcode, then its LEB128 operands.
    fn push_op(&mut self, opcode: u8, operands: &[u64]) {
        self.ops.push(opcode);
        for &operand in operands {
            varint::encode(operand, &mut self.ops);
        }
    }

    /// Records that the operations just emitted complete one object.
    fn finish_object(&mut self, objtype: ObjectType, checksum: Checksum, payload: u64) {
        self.objects.push((objtype, checksum));
        self.uncompressed_size += payload;
    }

    /// Returns the index of `(uid, gid, mode)` in the mode table, and appends
    /// the entry if it is new.
    fn mode_index(&mut self, uid: u32, gid: u32, mode: u32) -> u64 {
        let triple = (uid, gid, mode);
        if let Some(&index) = self.mode_slots.get(&triple) {
            return index;
        }
        let index = self.modes.len() as u64;
        self.modes.push(triple);
        self.mode_slots.insert(triple, index);
        index
    }

    /// Returns the index of an xattr set in the xattr table, and appends the
    /// set if it is new.
    fn xattr_index(&mut self, xattrs: &Xattrs) -> u64 {
        if let Some(&index) = self.xattr_slots.get(xattrs) {
            return index;
        }
        let index = self.xattrs.len() as u64;
        self.xattrs.push(xattrs.clone());
        self.xattr_slots.insert(xattrs.clone(), index);
        index
    }
}

/// An append-only buffer for the data source of a part: on the heap up to
/// [`MMAP_THRESHOLD`], then in an anonymous temp file.
///
/// After the move, the payload of a part costs disk space, and only the
/// streaming window is resident.
enum Spill {
    Ram(Vec<u8>),
    File { file: RtFile, len: u64 },
}

impl Default for Spill {
    fn default() -> Self {
        Spill::Ram(Vec::new())
    }
}

impl Spill {
    fn len(&self) -> u64 {
        match self {
            Spill::Ram(buf) => buf.len() as u64,
            Spill::File { len, .. } => *len,
        }
    }

    /// Appends `bytes` and returns the offset at which they were written.
    async fn append(&mut self, bytes: &[u8], tmp: &RepoDir) -> Result<u64> {
        let offset = self.len();
        if let Spill::Ram(buf) = self
            && buf.len() + bytes.len() > MMAP_THRESHOLD
        {
            self.spill(tmp).await?;
        }
        match self {
            Spill::Ram(buf) => buf.extend_from_slice(bytes),
            Spill::File { file, len } => {
                file.write_all(bytes).await.map_err(Error::Io)?;
                *len += bytes.len() as u64;
            }
        }
        Ok(offset)
    }

    /// Appends all bytes that `reader` yields, and returns the offset and the
    /// length written.
    ///
    /// The reader drains in [`IO_CHUNK`] pieces, so an object of any size goes
    /// through a bounded buffer.
    async fn append_reader<R: futures_io::AsyncRead + Unpin>(
        &mut self,
        mut reader: R,
        tmp: &RepoDir,
    ) -> Result<(u64, u64)> {
        use futures_lite::AsyncReadExt;

        let offset = self.len();
        let mut chunk = vec![0u8; IO_CHUNK];
        let mut total = 0u64;
        loop {
            let n = reader.read(&mut chunk).await.map_err(Error::Io)?;
            if n == 0 {
                break;
            }
            self.append(&chunk[..n], tmp).await?;
            total += n as u64;
        }
        Ok((offset, total))
    }

    /// Moves an in-memory buffer into a temp file.
    async fn spill(&mut self, tmp: &RepoDir) -> Result<()> {
        let Spill::Ram(buf) = self else {
            return Ok(());
        };
        let dir = tmp.clone();
        let file = ostrya_rt::unblock(move || TempFile::create(&dir)?.into_file()).await?;
        let mut file = RtFile::from(file);
        file.write_all(buf).await.map_err(Error::Io)?;
        let len = buf.len() as u64;
        *self = Spill::File { file, len };
        Ok(())
    }

    /// Returns the buffer as a blocking handle at its start, so a blocking-pool
    /// thread can stream the payload of a part.
    async fn into_blocking(self) -> Result<BlockingSpill> {
        match self {
            Spill::Ram(buf) => Ok(BlockingSpill::Ram(buf)),
            Spill::File { mut file, len } => {
                // The async file writes on a background task. The next `flush`
                // reports a failed write, and `write_all` does not. `into_std`
                // completes pending writes and reports no error. This flush
                // turns an `ENOSPC` or `EIO` on the spill file into a failed
                // generation. Without it, the part compresses from a truncated
                // data source, and its framing offsets still count the bytes
                // that the spill accepted.
                file.flush().await.map_err(Error::Io)?;
                // The recovered file shares the open file description. The read
                // starts from an explicit rewind, because the appends moved the
                // offset.
                let mut file = file.into_std().await;
                std::io::Seek::seek(&mut file, SeekFrom::Start(0)).map_err(Error::Io)?;
                Ok(BlockingSpill::File { file, len })
            }
        }
    }
}

/// The data source of a part, ready to stream from a blocking-pool thread, in
/// the same heap or temp-file form that [`Spill`] used.
enum BlockingSpill {
    Ram(Vec<u8>),
    File { file: std::fs::File, len: u64 },
}

impl BlockingSpill {
    /// Streams the contents of the buffer into `out` in [`IO_CHUNK`] pieces, so
    /// a payload of any size goes through a bounded buffer.
    ///
    /// The temp-file form counts the bytes that it streams. It refuses a count
    /// other than the length that the spill recorded, which is the source of
    /// the framing offsets of the part. If the data source lost bytes, the
    /// generation fails, and no part decodes short when it is applied.
    async fn write_into<W: futures_io::AsyncWrite + Unpin>(self, out: &mut W) -> Result<()> {
        match self {
            BlockingSpill::Ram(buf) => out.write_all(&buf).await.map_err(Error::Io),
            BlockingSpill::File { mut file, len } => {
                let mut chunk = vec![0u8; IO_CHUNK];
                let mut streamed = 0u64;
                loop {
                    let n = match std::io::Read::read(&mut file, &mut chunk) {
                        // An interrupted read is retried, as `read_to_end` does.
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        result => result.map_err(Error::Io)?,
                    };
                    if n == 0 {
                        break;
                    }
                    out.write_all(&chunk[..n]).await.map_err(Error::Io)?;
                    streamed += n as u64;
                }
                if streamed != len {
                    return Err(Error::InvalidFormat(format!(
                        "static delta part data source holds {streamed} bytes, not the \
                         {len} its framing counts"
                    )));
                }
                Ok(())
            }
        }
    }
}

/// Writes one part, to its numbered part file or to an inline buffer, and
/// returns its meta-entry.
///
/// The payload GVariant `(a(uuu)aa(ayay)ayay)` goes straight into the xz
/// encoder, in this order:
///
/// 1. The two tables, which are bounded metadata built in memory.
/// 2. The data source, streamed from its spill buffer.
/// 3. The operation stream.
/// 4. The framing offsets of the tuple. Their width follows from the payload
///    length, which is known before the first byte is written.
///
/// The SHA-256 covers the whole file on disk, with the compression byte. The
/// meta-entry records this digest. This function builds the framing and the
/// two tables. [`compress_part`] does the compression and the file write, on
/// the blocking pool.
async fn write_part(
    target: &mut PartTarget<'_>,
    index: usize,
    part: Part,
    fsync: bool,
) -> Result<PartEntry> {
    let modes = mode_table(&part.modes);
    let xattrs = xattr_table(&part.xattrs)?;
    check_table_size(modes.len() + xattrs.len())?;
    let blob_len = part.blob.len();
    let ops_len = part.ops.len() as u64;

    // Field alignments: `a(uuu)` needs 4 and is at offset 0. The xattr table,
    // the data source, and the operation stream align to 1, so no padding
    // falls between the members.
    let body = modes.len() as u64 + xattrs.len() as u64 + blob_len + ops_len;
    let body =
        usize::try_from(body).map_err(|_| Error::InvalidFormat("part payload too large".into()))?;
    let width = choose_offset_size(body, 3);
    let mut offsets = Vec::with_capacity(3 * width);
    // Tuple offsets are the end of each variable-size member except the last,
    // written in reverse member order.
    write_offset(
        &mut offsets,
        modes.len() + xattrs.len() + blob_len as usize,
        width,
    );
    write_offset(&mut offsets, modes.len() + xattrs.len(), width);
    write_offset(&mut offsets, modes.len(), width);

    let dir_fd = match target {
        PartTarget::Repo(dir) => {
            let dir = (*dir).clone();
            let name = index.to_string();
            // The spill buffer gives a blocking handle, so the payload, its
            // compression, the file write, and the publish all run on one
            // blocking-pool thread. The temp file is in `tmp/`, and the
            // publish replaces a part of the same name with one rename.
            let blob = part.blob.into_blocking().await?;
            let ops = part.ops;
            let (checksum, size) = ostrya_rt::unblock(move || {
                let mut temp = TempFile::create_named(&dir)?;
                let written =
                    compress_part(temp.file_mut(), &modes, &xattrs, blob, &ops, &offsets)?;
                let mode = dir
                    .file_mode()
                    .expect("the kind of a delta directory has a file mode");
                temp.set_mode(mode)?;
                if fsync {
                    temp.sync()?;
                }
                temp.publish(&dir, &name, Publish::Replace, fsync)?;
                Ok::<_, Error>(written)
            })
            .await?;
            return Ok(PartEntry {
                checksum,
                size,
                uncompressed_size: part.uncompressed_size,
                objects: part.objects,
                inline: None,
            });
        }
        PartTarget::Dir(dir_fd) => *dir_fd,
        PartTarget::Inline { budget } => {
            let limit = *budget;
            let blob = part.blob.into_blocking().await?;
            let ops = part.ops;
            let (checksum, size, inline) = ostrya_rt::unblock(move || {
                let mut capped = CappedBuf::new(limit);
                match compress_part(&mut capped, &modes, &xattrs, blob, &ops, &offsets) {
                    Ok((checksum, size)) => Ok((checksum, size, capped.into_parts())),
                    Err(_) if capped.len() == limit => Err(inline_ceiling_error()),
                    Err(err) => Err(err),
                }
            })
            .await?;
            *budget -= 1 + inline.1.len();
            return Ok(PartEntry {
                checksum,
                size,
                uncompressed_size: part.uncompressed_size,
                objects: part.objects,
                inline: Some(inline),
            });
        }
    };

    let name = index.to_string();
    let temp = TempGuard::create(dir_fd, &name);
    let fd = {
        let owned = dir_fd.try_clone()?;
        let temp = temp.name().to_owned();
        ostrya_rt::unblock(move || create_file_blocking(owned.as_fd(), &temp)).await?
    };

    // The spill buffer gives a blocking handle, so the payload, its
    // compression, and the file write all run on one blocking-pool thread.
    let blob = part.blob.into_blocking().await?;
    let ops = part.ops;
    let (checksum, size) = ostrya_rt::unblock(move || {
        let file = std::fs::File::from(fd);
        compress_part(file, &modes, &xattrs, blob, &ops, &offsets)
    })
    .await?;

    finish_file(dir_fd, temp.name(), &name, fsync, false, false).await?;
    temp.keep();
    Ok(PartEntry {
        checksum,
        size,
        uncompressed_size: part.uncompressed_size,
        objects: part.objects,
        inline: None,
    })
}

/// A buffer that takes at most `limit` bytes.
///
/// A write past the limit fills the buffer to the limit and then fails, so a
/// caller finds the cause from the length. The buffer holds the first byte, the
/// compression byte of a part, apart from the body after it. The superblock
/// carries the part in this form.
struct CappedBuf {
    compression: Option<u8>,
    body: Vec<u8>,
    limit: usize,
}

impl CappedBuf {
    fn new(limit: usize) -> CappedBuf {
        CappedBuf {
            compression: None,
            body: Vec::new(),
            limit,
        }
    }

    /// Returns the count of bytes taken, with the compression byte.
    fn len(&self) -> usize {
        usize::from(self.compression.is_some()) + self.body.len()
    }

    /// Returns the compression byte and the body. A part always starts with
    /// its compression byte, so a buffer that took no byte reads as
    /// uncompressed.
    fn into_parts(self) -> (u8, Vec<u8>) {
        (self.compression.unwrap_or(0), self.body)
    }
}

impl std::io::Write for CappedBuf {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let room = self.limit - self.len();
        if room == 0 && !bytes.is_empty() {
            return Err(std::io::Error::other(
                "static delta inline part passes the superblock ceiling",
            ));
        }
        let n = bytes.len().min(room);
        let mut taken = &bytes[..n];
        if self.compression.is_none()
            && let Some((&first, rest)) = taken.split_first()
        {
            self.compression = Some(first);
            taken = rest;
        }
        self.body.extend_from_slice(taken);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Returns the refusal of inline parts that do not fit in a superblock that the
/// read path accepts.
fn inline_ceiling_error() -> Error {
    Error::InvalidFormat(format!(
        "static delta inline parts pass the {MAX_SUPERBLOCK}-byte superblock ceiling"
    ))
}

/// Compresses the payload of a part into `out`, a part file or an inline
/// buffer, and returns the SHA-256 and the size of the output.
///
/// This is the expensive half of a part write. xz at [`PART_XZ_LEVEL`] costs
/// seconds of CPU for each tens of megabytes and holds about 370 MiB of encoder
/// state. `XzEncoder` compresses inside `poll_write` and never yields. The
/// callers run this function on the blocking pool, off the executor threads, as
/// [`bsdiff_stream`] does for the other CPU-bound stage.
///
/// The encoder streams in both cases, so the payload is never buffered whole.
/// [`SyncWriter`] and [`BlockingSpill`] complete each I/O call in place. The
/// future never returns `Pending`, so `block_on` drives it to completion on
/// this thread with no executor.
fn compress_part<W: std::io::Write + Unpin>(
    out: W,
    modes: &[u8],
    xattrs: &[u8],
    blob: BlockingSpill,
    ops: &[u8],
    offsets: &[u8],
) -> Result<(Checksum, u64)> {
    let mut hashing = HashingWriter::new(Sha256::new(), SyncWriter(out));
    futures_lite::future::block_on(async {
        hashing
            .write_all(&[COMPRESSION_XZ])
            .await
            .map_err(Error::Io)?;
        let mut encoder = XzEncoder::with_quality(&mut hashing, Level::Precise(PART_XZ_LEVEL));
        encoder.write_all(modes).await.map_err(Error::Io)?;
        encoder.write_all(xattrs).await.map_err(Error::Io)?;
        blob.write_into(&mut encoder).await?;
        encoder.write_all(ops).await.map_err(Error::Io)?;
        encoder.write_all(offsets).await.map_err(Error::Io)?;
        encoder.close().await.map_err(Error::Io)?;
        drop(encoder);
        hashing.flush().await.map_err(Error::Io)
    })?;
    Ok(hashing.finalize())
}

/// A `futures-io` writer over a blocking writer: a file or a buffer.
///
/// Each method does its syscall and returns `Ready`, so a future over it never
/// parks. [`compress_part`] can then drive the async xz encoder to completion
/// on a blocking-pool thread.
struct SyncWriter<W>(W);

impl<W: std::io::Write + Unpin> futures_io::AsyncWrite for SyncWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        // An interrupted write is retried here. The `write_all` that drives
        // this writer is the futures-io one, which returns `Interrupted` as an
        // error. `std::io::Write::write_all` retries it.
        let file = &mut self.get_mut().0;
        loop {
            match std::io::Write::write(file, buf) {
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(std::io::Write::flush(&mut self.get_mut().0))
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.poll_flush(cx)
    }
}

/// Returns the mode table `a(uuu)`: fixed-size 12-byte triples, big-endian on
/// the wire whatever the endianness byte of the superblock is.
fn mode_table(modes: &[(u32, u32, u32)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(modes.len() * 12);
    for &(uid, gid, mode) in modes {
        out.extend_from_slice(&uid.to_be_bytes());
        out.extend_from_slice(&gid.to_be_bytes());
        out.extend_from_slice(&mode.to_be_bytes());
    }
    out
}

/// Returns the xattr table `aa(ayay)`: one entry for each distinct xattr set,
/// in the order in which the objects use them.
fn xattr_table(xattrs: &[Xattrs]) -> Result<Vec<u8>> {
    let entries = xattrs
        .iter()
        .map(|set| {
            Value::Array(
                set.iter()
                    .map(|(name, value)| {
                        Value::Tuple(vec![
                            Value::Bytes(name.to_vec()),
                            Value::Bytes(value.to_vec()),
                        ])
                    })
                    .collect(),
            )
        })
        .collect();
    let ty = Type::parse("aa(ayay)").map_err(ostrya_core::Error::from)?;
    Ok(to_bytes(&ty, &Value::Array(entries)).map_err(ostrya_core::Error::from)?)
}

/// Returns the array of 33-byte entries, an object type and a checksum, that a
/// meta-entry carries.
fn object_array(objects: &[(ObjectType, Checksum)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(objects.len() * 33);
    for (objtype, checksum) in objects {
        out.push(objtype.as_u32() as u8);
        out.extend_from_slice(checksum.as_bytes());
    }
    out
}

/// Generates the bspatch stream that turns `source` into `target`, and gives
/// the target blob back.
///
/// A caller that rejects the patch can then splice from the blob. The patch
/// runs on the blocking pool, because bsdiff sorts the suffixes of the source.
/// The sort is CPU-bound and costs several times the source size in memory.
async fn bsdiff_stream(source: Blob, target: Blob) -> Result<(Vec<u8>, Blob)> {
    ostrya_rt::unblock(move || {
        let mut stream = Vec::new();
        bsdiff::diff(source.as_slice(), target.as_slice(), &mut stream).map_err(Error::Io)?;
        Ok((stream, target))
    })
    .await
}

/// Returns the count of novel bytes in a bspatch stream.
///
/// Most of a patch is its diff stream, which holds the byte-wise difference
/// between target and source. It is zero where the two agree. xz compresses
/// the part as a whole, which reduces those zero runs to almost nothing.
///
/// The size that matters is the count of nonzero bytes. A patch against a
/// near-identical source counts a few dozen bytes, whatever the object size.
fn novel_bytes(stream: &[u8]) -> u64 {
    stream.iter().filter(|&&byte| byte != 0).count() as u64
}

/// Returns `true` if a bspatch stream is worth more than a splice of the
/// content.
///
/// The bound is half the content size. A bound of the full content size does
/// not separate the two cases. A patch against unrelated content has diff and
/// extra blocks about as long as the target. Its bytes are nonzero except where
/// target and source agree, about 1 byte in 256 of high-entropy content.
///
/// For such a patch, [`novel_bytes`] is near 0.996 of the output size, which
/// passes a bound of 1.0. The delta from such a patch is larger than the splice
/// and costs several times the CPU. A real small edit counts a few dozen bytes,
/// so it stays far inside a bound of one half at any object size.
fn patch_beats_splicing(stream: &[u8], output_size: u64) -> bool {
    novel_bytes(stream) * 2 < output_size
}

/// The bytes that the `ostree` command adds to a content size when it compares
/// an object against [`DeltaOptions::min_fallback_size`].
///
/// The size compared is the file header variant, plus this constant, plus the
/// content. The content-stream framing on disk is eight bytes: a big-endian
/// `u32` length and four NUL bytes. The count that the `ostree` command
/// compares is one less.
///
/// The observed switch points at a 1,000,000-byte threshold, for three header
/// shapes:
///
/// - A plain file with no xattr and `uid=gid=0` has an 18-byte header. It packs
///   at a content size of 999,974 and falls back at 999,975.
/// - A file with an 8-byte xattr has a 39-byte header. It switches at 999,954.
/// - A file with a 300-byte xattr has a 334-byte header, past the GVariant
///   offset-width boundary. It switches at 999,659.
///
/// The overhead is 25, 46, and 341 bytes, seven more than the header in each
/// case. The offset table of the header counts, and the constant is flat.
const FALLBACK_FRAMING: u64 = 7;

/// Returns the stream size of a content object, as the fallback threshold
/// compares it: the file header variant, [`FALLBACK_FRAMING`], and the payload.
///
/// A large object travels as a loose object, and the part stays small.
fn stream_size(file: &FileObject) -> Result<u64> {
    let header = file.header();
    Ok(FALLBACK_FRAMING + header.serialize()?.len() as u64 + content_size(file))
}

/// Returns the payload size of a content object: the content length of a
/// regular file, or the target length of a symlink.
fn content_size(file: &FileObject) -> u64 {
    match &file.kind {
        FileKind::Regular { size } => *size,
        FileKind::Symlink { target } => target.len() as u64,
    }
}

/// Splits a superblock file into the payload that signatures cover and the
/// signature dict that it carries (an empty dict if the delta is unsigned).
fn split_envelope(bytes: Vec<u8>) -> Result<(Vec<u8>, Value)> {
    if !bytes.starts_with(SIGNED_MAGIC) {
        return Ok((bytes, Value::Array(Vec::new())));
    }
    let ty = Type::parse(SIGNED_SIG).map_err(ostrya_core::Error::from)?;
    let value = from_bytes(&ty, &bytes).map_err(ostrya_core::Error::from)?;
    let fields = crate::delta::tuple(&value)?;
    let payload = crate::delta::bytes_field(&fields[1], "signed superblock payload")?.to_vec();
    Ok((payload, fields[2].clone()))
}

/// Signs `payload` with each signer in order, adds the signatures to
/// `signatures`, and returns the signed envelope.
///
/// The envelope is held to the superblock ceiling.
async fn sign_superblock(
    payload: Vec<u8>,
    mut signatures: Value,
    signers: &[&dyn Signer],
) -> Result<Vec<u8>> {
    for signer in signers {
        let signature = signer.sign(&payload).await?;
        append_signed(
            &mut signatures,
            signer.metadata_key(),
            signature,
            signer.x509_attachments(),
        )?;
    }
    let envelope = Value::Tuple(vec![
        Value::U64(u64::from_le_bytes(*SIGNED_MAGIC)),
        Value::Bytes(payload),
        signatures,
    ]);
    let ty = Type::parse(SIGNED_SIG).map_err(ostrya_core::Error::from)?;
    let encoded = to_bytes(&ty, &envelope).map_err(ostrya_core::Error::from)?;
    check_superblock_size(encoded.len())?;
    Ok(encoded)
}

/// One delta under `deltas/`: its name, its target commit, and the SHA-256 of
/// its superblock, which both advertisements carry.
pub(crate) struct DeltaDigest {
    /// The name of the delta in hex, as the `ostree` command names it: `<to>`
    /// for a delta from scratch, and `<from>-<to>` for other deltas.
    pub(crate) name: String,
    /// The target commit, which the index files are keyed by.
    pub(crate) to: Checksum,
    /// The SHA-256 of the `superblock` file of the delta.
    pub(crate) digest: Checksum,
}

/// Returns the `a{sv}` map that both advertisements carry: the name of each
/// delta to the 32-byte digest of its superblock.
///
/// The entries keep the order of the input.
fn delta_map_value<'a>(deltas: impl Iterator<Item = (&'a str, &'a Checksum)>) -> Result<Value> {
    let ay = Type::parse("ay").map_err(ostrya_core::Error::from)?;
    let mut map = Value::Array(Vec::new());
    for (name, digest) in deltas {
        append_dict_entry(
            &mut map,
            name,
            Value::variant(ay.clone(), Value::Bytes(digest.as_bytes().to_vec())),
        )?;
    }
    Ok(map)
}

/// Returns the `ostree.static-deltas` value of a summary: the map of
/// [`delta_map_value`] in a variant of type `a{sv}`.
pub(crate) fn summary_delta_map<'a>(
    deltas: impl Iterator<Item = (&'a str, &'a Checksum)>,
) -> Result<Value> {
    let map_ty = Type::parse("a{sv}").map_err(ostrya_core::Error::from)?;
    Ok(Value::variant(map_ty, delta_map_value(deltas)?))
}

/// Returns the `ostree.static-deltas` value of a summary that advertises
/// `deltas`, in the order of the slice.
///
/// The value has the bytes of the value that [`summary_delta_map`] gives
/// for the same deltas in the same order.
pub(crate) fn advertised_delta_map(deltas: &[AdvertisedDelta]) -> Result<Value> {
    let names: Vec<String> = deltas
        .iter()
        .map(|delta| delta_name(delta.from.as_ref(), &delta.to))
        .collect();
    summary_delta_map(
        names
            .iter()
            .map(String::as_str)
            .zip(deltas.iter().map(|delta| &delta.superblock)),
    )
}

/// Builds the `a{sv}` of an index file: the delta map under the shared
/// `ostree.static-deltas` key, with the superblock digest of each delta.
fn index_value(deltas: &BTreeMap<String, Checksum>) -> Result<Vec<u8>> {
    let map = delta_map_value(deltas.iter().map(|(name, digest)| (name.as_str(), digest)))?;
    let mut dict = Value::Array(Vec::new());
    let map_ty = Type::parse("a{sv}").map_err(ostrya_core::Error::from)?;
    append_dict_entry(
        &mut dict,
        STATIC_DELTAS_KEY,
        Value::variant(map_ty.clone(), map),
    )?;
    Ok(to_bytes(&map_ty, &dict).map_err(ostrya_core::Error::from)?)
}

/// Returns the delta map of an index file, with no variant wrapper, or `None`
/// if the file has no [`STATIC_DELTAS_KEY`] entry that holds a variant.
///
/// The file is the `a{sv}` that [`index_value`] writes. If the key occurs
/// more than once, the first entry applies, as for [`Value::dict_get`].
///
/// # Errors
///
/// - [`Error::Core`] if the bytes do not decode as an `a{sv}`.
/// - [`Error::InvalidFormat`] if the variant of the entry holds a type other
///   than `a{sv}`.
pub(crate) fn index_delta_map(bytes: &[u8]) -> Result<Option<Value>> {
    let ty = Type::parse("a{sv}").map_err(ostrya_core::Error::from)?;
    let Value::Array(entries) = from_bytes(&ty, bytes).map_err(ostrya_core::Error::from)? else {
        return Ok(None);
    };
    // The dict is owned, so the map moves out of it with no clone.
    for entry in entries {
        let Value::Tuple(fields) = entry else {
            continue;
        };
        let Ok([key, value]) = <[Value; 2]>::try_from(fields) else {
            continue;
        };
        if key.as_str() != Some(STATIC_DELTAS_KEY) {
            continue;
        }
        return Ok(match value {
            Value::Variant(inner) => {
                let (map_ty, map) = *inner;
                check_delta_map_type(&map_ty)?;
                Some(map)
            }
            _ => None,
        });
    }
    Ok(None)
}

/// Returns the name of a delta, as an advertisement keys it and a message
/// names it.
///
/// The name is the hex of the target commit for a delta from scratch, and
/// `<from>-<to>` for other deltas.
pub(crate) fn delta_name(from: Option<&Checksum>, to: &Checksum) -> String {
    match from {
        Some(from) => format!("{}-{}", from.to_hex(), to.to_hex()),
        None => to.to_hex(),
    }
}

/// Returns the source commit and the target commit of a delta name, the
/// inverse of [`delta_name`].
///
/// The name is `<to>` or `<from>-<to>`, and each checksum is 64 lowercase hex
/// characters. Each other name gives `None`.
pub(crate) fn parse_delta_name(name: &str) -> Option<(Option<Checksum>, Checksum)> {
    let hex = |s: &str| Checksum::from_hex_lower(s).ok();
    match name.split_once('-') {
        Some((from, to)) => Some((Some(hex(from)?), hex(to)?)),
        None => Some((None, hex(name)?)),
    }
}

/// The form of the checksums in the names of the delta directories and of the
/// delta index files.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum DeltaLayout {
    /// Modified base64 of 43 characters, as the format states. The
    /// superblock keys its inline parts by this form, and a client requests
    /// a delta file by it.
    Base64,
    /// Lowercase hex of 64 characters. No two names of this form differ in
    /// case alone.
    Hex,
}

impl DeltaLayout {
    /// The layout of the repositories that this build reads and writes.
    pub(crate) const LOCAL: DeltaLayout = if crate::platform::HEX_DELTA_NAMES {
        DeltaLayout::Hex
    } else {
        DeltaLayout::Base64
    };

    /// Returns `checksum` in the form of this layout.
    fn encode(self, checksum: &Checksum) -> String {
        match self {
            DeltaLayout::Base64 => checksum.to_base64_modified(),
            DeltaLayout::Hex => checksum.to_hex(),
        }
    }

    /// Parses a checksum in the form of this layout. Each checksum has one
    /// accepted spelling.
    pub(crate) fn decode(self, name: &str) -> ostrya_core::Result<Checksum> {
        match self {
            DeltaLayout::Base64 => Checksum::from_base64_modified(name),
            DeltaLayout::Hex => Checksum::from_hex_lower(name),
        }
    }

    /// Returns the fanout name `fanout` of a directory listing as this layout
    /// reads it. In [`DeltaLayout::Hex`] it is the ASCII lowercase form: a
    /// volume that folds case makes no new directory for a hex fanout where a
    /// fanout directory in another letter case exists, so the listing gives
    /// that name. In [`DeltaLayout::Base64`] it is `fanout` as given.
    pub(crate) fn fanout(self, fanout: &str) -> Cow<'_, str> {
        match self {
            DeltaLayout::Base64 => Cow::Borrowed(fanout),
            DeltaLayout::Hex => Cow::Owned(fanout.to_ascii_lowercase()),
        }
    }

    /// Returns the length of a checksum in the form of this layout.
    fn name_len(self) -> usize {
        match self {
            DeltaLayout::Base64 => 43,
            DeltaLayout::Hex => 64,
        }
    }
}

/// Returns the fanout directory under [`DELTA_INDEXES_DIR`] and the file name
/// of the delta index of one target commit, in the layout of this build.
fn delta_index_parts(to: &Checksum) -> (String, String) {
    delta_index_parts_in(DeltaLayout::LOCAL, to)
}

/// Returns the fanout directory under [`DELTA_INDEXES_DIR`] and the file name
/// of the delta index of one target commit, in `layout`.
fn delta_index_parts_in(layout: DeltaLayout, to: &Checksum) -> (String, String) {
    let name = layout.encode(to);
    let (fanout, rest) = name.split_at(2);
    (fanout.to_owned(), format!("{rest}{INDEX_SUFFIX}"))
}

/// Returns the path of the delta index of one target commit, relative to the
/// repository root, in `layout`: `delta-indexes/<fanout>/<rest>.index`.
fn delta_index_path_in(layout: DeltaLayout, to: &Checksum) -> String {
    let (fanout, name) = delta_index_parts_in(layout, to);
    format!("{DELTA_INDEXES_DIR}/{fanout}/{name}")
}

/// Returns the path of the delta index of one target commit in the
/// repository, relative to the repository root, in the layout of this build.
pub(crate) fn delta_index_relative_path(to: &Checksum) -> String {
    delta_index_path_in(DeltaLayout::LOCAL, to)
}

/// Returns the path by which a client requests the delta index of one target
/// commit: `delta-indexes/<fanout>/<rest>.index` in modified base64.
pub(crate) fn delta_index_format_path(to: &Checksum) -> String {
    delta_index_path_in(DeltaLayout::Base64, to)
}

/// Returns the directory of a delta in the repository, relative to the
/// repository root.
///
/// The path is `deltas/<fanout>/<rest>`. For a delta from scratch,
/// `<fanout><rest>` is the form of `to`. For a delta from `from`, it is the
/// form of `from`, then `-`, then the form of `to`. The fanout is the first
/// two characters.
///
/// The form is the form of the repositories that this build reads and
/// writes. On each platform other than macOS it is the modified base64 of
/// the format: 43 characters, with `_` in the place of `/`, and with `+`
/// kept. On macOS it is 64 characters of lowercase hex, because a volume
/// that folds case cannot hold two fanout names that differ in case alone.
/// A client requests the files of a delta by the modified-base64 path on
/// each platform.
pub fn static_delta_relative_dir(from: Option<&Checksum>, to: &Checksum) -> String {
    format!("{DELTAS_DIR}/{}", delta_subdir(from, to))
}

/// Returns the directory of a delta, relative to the repository root, in
/// modified base64 on each platform.
///
/// The superblock keys its inline parts and the detached metadata of the
/// target by this path. A pull requests the files of a delta below it with
/// the names as written. Modified base64 replaces `/` with `_` and keeps `+`,
/// which is a path character, so no escape is added here. The `ostree`
/// command was observed to request these paths with `+` unencoded.
pub(crate) fn delta_format_dir(from: Option<&Checksum>, to: &Checksum) -> String {
    format!(
        "{DELTAS_DIR}/{}",
        delta_subdir_in(DeltaLayout::Base64, from, to)
    )
}

/// Returns the directory of a delta in the repository, relative to
/// `deltas/`: `<fanout>/<rest>`, by the rule of
/// [`static_delta_relative_dir`].
pub(crate) fn delta_subdir(from: Option<&Checksum>, to: &Checksum) -> String {
    delta_subdir_in(DeltaLayout::LOCAL, from, to)
}

/// Returns the directory of a delta, relative to `deltas/`, in `layout`:
/// `<fanout>/<rest>`.
fn delta_subdir_in(layout: DeltaLayout, from: Option<&Checksum>, to: &Checksum) -> String {
    let to_name = layout.encode(to);
    match from {
        Some(from) => {
            let from_name = layout.encode(from);
            let (fanout, rest) = from_name.split_at(2);
            format!("{fanout}/{rest}-{to_name}")
        }
        None => {
            let (fanout, rest) = to_name.split_at(2);
            format!("{fanout}/{rest}")
        }
    }
}

/// Returns the path in the repository of the delta file that a client
/// requests at `path`, relative to the repository root, in the layout of
/// this build.
///
/// See [`delta_path_in`].
pub(crate) fn local_delta_path(path: String) -> Option<String> {
    delta_path_in(DeltaLayout::LOCAL, path)
}

/// Returns the path in `layout` of the delta file that a client requests at
/// `path`.
///
/// `path` names a delta file in modified base64:
/// `deltas/<fanout>/<rest>/<file>` or `delta-indexes/<fanout>/<rest>.index`.
/// In [`DeltaLayout::Base64`] the result is `path` as given, and the call
/// parses nothing. In [`DeltaLayout::Hex`] the call parses the checksums of
/// `path` and gives the same file with its checksums in hex. A path that
/// does not parse, a fanout that is not two characters long included, gives
/// `None`.
fn delta_path_in(layout: DeltaLayout, path: String) -> Option<String> {
    if layout == DeltaLayout::Base64 {
        return Some(path);
    }
    if let Some(rest) = path.strip_prefix("deltas/") {
        let mut parts = rest.splitn(3, '/');
        let (fanout, leaf, file) = (parts.next()?, parts.next()?, parts.next()?);
        if fanout.len() != 2 {
            return None;
        }
        let (from, to) = crate::delta::parse_delta_dir(DeltaLayout::Base64, fanout, leaf).ok()?;
        let dir = delta_subdir_in(layout, from.as_ref(), &to);
        return Some(format!("{DELTAS_DIR}/{dir}/{file}"));
    }
    let (fanout, name) = path.strip_prefix("delta-indexes/")?.split_once('/')?;
    let rest = name.strip_suffix(INDEX_SUFFIX)?;
    if fanout.len() != 2 {
        return None;
    }
    let to = DeltaLayout::Base64
        .decode(&format!("{fanout}{rest}"))
        .ok()?;
    Some(delta_index_path_in(layout, &to))
}

/// Returns the superblock timestamp: the explicit value, else the current time.
fn resolve_timestamp(explicit: Option<u64>) -> Result<u64> {
    match explicit {
        Some(timestamp) => Ok(timestamp),
        None => unix_seconds(),
    }
}

/// Writes a whole file into a delta directory atomically.
///
/// Each caller writes a superblock, the last file of the write. So with
/// `fsync`, the call ends with a flush of the drive cache, as
/// [`finish_file`] states. If `flush_parts` is set, the call also flushes the
/// drive cache before the rename, so the parts that the caller wrote before
/// it are durable before the superblock names them.
async fn write_delta_file(
    dir_fd: &OwnedFd,
    name: &str,
    bytes: &[u8],
    fsync: bool,
    flush_parts: bool,
) -> Result<()> {
    let temp = TempGuard::create(dir_fd, name);
    let fd = {
        let owned = dir_fd.try_clone()?;
        let temp = temp.name().to_owned();
        ostrya_rt::unblock(move || create_file_blocking(owned.as_fd(), &temp)).await?
    };
    let mut file = RtFile::from(fd);
    file.write_all(bytes).await.map_err(Error::Io)?;
    file.flush().await.map_err(Error::Io)?;
    drop(file);
    finish_file(dir_fd, temp.name(), name, fsync, flush_parts, fsync).await?;
    temp.keep();
    Ok(())
}

/// A guard on the temp name of a delta file.
///
/// A drop unlinks the file until the rename that puts the file in place
/// disarms the guard. Each code path from the creation of the temp file to its
/// rename holds a guard. A failed or cancelled write then leaves only the
/// finished files in the directory.
struct TempGuard<'a> {
    dir: &'a OwnedFd,
    name: String,
    armed: bool,
}

impl<'a> TempGuard<'a> {
    fn create(dir: &'a OwnedFd, name: &str) -> TempGuard<'a> {
        TempGuard {
            dir,
            name: temp_name(name),
            armed: true,
        }
    }

    fn name(&self) -> &str {
        &self.name
    }

    /// Disarms the guard, because the file is in place under its final name.
    fn keep(mut self) {
        self.armed = false;
    }
}

impl Drop for TempGuard<'_> {
    /// The unlink runs on the thread that drops the guard, which can be an
    /// executor thread. It is one `unlinkat` on an open directory descriptor, a
    /// syscall that the write path also does inline.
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

/// Renames a new temp file to its final name, with a sync if `fsync` is set.
///
/// If `flush_before` is set, the call flushes the drive cache with
/// [`durability::flush_drive`] on the directory after the sync of the temp
/// file and before the rename. If `flush_after` is set, the call flushes the
/// drive cache after the sync of the directory. On Linux a flush makes no
/// call.
async fn finish_file(
    dir_fd: &OwnedFd,
    temp: &str,
    name: &str,
    fsync: bool,
    flush_before: bool,
    flush_after: bool,
) -> Result<()> {
    let owned = dir_fd.try_clone()?;
    let temp_owned = temp.to_owned();
    let name = name.to_owned();
    ostrya_rt::unblock(move || {
        use rustix::fs::{Mode, OFlags, openat, renameat};

        if fsync {
            let fd = openat(
                owned.as_fd(),
                temp_owned.as_str(),
                OFlags::RDONLY,
                Mode::empty(),
            )
            .map_err(|e| Error::Io(e.into()))?;
            durability::sync_data(fd.as_fd()).map_err(|e| Error::Io(e.into()))?;
        }
        if flush_before {
            durability::flush_drive(owned.as_fd())?;
        }
        renameat(
            owned.as_fd(),
            temp_owned.as_str(),
            owned.as_fd(),
            name.as_str(),
        )
        .map_err(|e| Error::Io(e.into()))?;
        if fsync {
            rustix::fs::fsync(owned.as_fd()).map_err(|e| Error::Io(e.into()))?;
        }
        if flush_after {
            durability::flush_drive(owned.as_fd())?;
        }
        Ok(())
    })
    .await
}

/// Unlinks the superblock that a previous delta left at this location.
///
/// The unlink comes before the first part of the new delta overwrites the old
/// files. A reader trusts the part checksums of a superblock. If the old
/// superblock stayed while the parts change, an interrupted regeneration gives
/// a delta that fails its own checksum test. With the superblock gone first,
/// the directory reads as a delta that was never finished.
///
/// If the call removed a superblock and `fsync` is set, it then flushes the
/// drive cache with [`durability::flush_drive`] on the directory, so on macOS
/// the removal is durable before the first part. On Linux the flush makes no
/// call.
async fn remove_superblock(dir_fd: &OwnedFd, fsync: bool) -> Result<()> {
    let owned = dir_fd.try_clone()?;
    ostrya_rt::unblock(move || {
        match rustix::fs::unlinkat(owned.as_fd(), SUPERBLOCK_FILE, rustix::fs::AtFlags::empty()) {
            Ok(()) if fsync => durability::flush_drive(owned.as_fd()),
            Ok(()) | Err(rustix::io::Errno::NOENT) => Ok(()),
            Err(e) => Err(Error::Io(e.into())),
        }
    })
    .await
}

/// Removes the files that are not part of the finished delta.
///
/// The sweep removes these files:
///
/// - numbered part files at or past `count`, from a previous delta at the same
///   location with more parts
/// - temp files of a generation that was killed mid-write, at the age
///   [`TEMP_STALE_SECS`] or older
///
/// The delta directory then holds only its superblock and its numbered parts,
/// which is the layout of a delta directory. A temp file that is too young for
/// the sweep to call abandoned can also stay.
///
/// The pass matches by name, so it runs only over a delta directory of the
/// repository, where this code wrote each entry. An output directory of the
/// caller can hold any file. A file there named `0` or `.x.tmp-1-2` does not
/// belong to this delta.
///
/// A generation of the repository writes its temp files in `tmp/`. The temp
/// names in a delta directory are leftovers of the writes in place of older
/// versions. A file whose status cannot be read stays. With `fsync`, the pass
/// syncs the delta directory one time if it removed a file. The sweep is the
/// last step of a generation, so with `fsync` the pass then flushes the drive
/// cache with [`RepoDir::flush_drive`].
async fn clean_delta_dir(dir: &RepoDir, count: usize, fsync: bool) -> Result<()> {
    let dir = dir.clone();
    let now = unix_seconds()?;
    ostrya_rt::unblock(move || {
        let mut removed = false;
        for entry in dir.list()? {
            let Ok(name) = String::from_utf8(entry.name) else {
                continue;
            };
            let remove = match name.parse::<usize>() {
                Ok(index) => index >= count,
                Err(_) => {
                    is_temp_name(&name)
                        && dir
                            .lstat(&name)
                            .ok()
                            .and_then(|stat| u64::try_from(stat.mtime_sec).ok())
                            .is_some_and(|mtime| now.saturating_sub(mtime) >= TEMP_STALE_SECS)
                }
            };
            if remove {
                removed |= dir.remove_file(&name, false)?;
            }
        }
        if removed && fsync {
            dir.sync()?;
        }
        if fsync {
            dir.flush_drive()?;
        }
        Ok(())
    })
    .await
}

/// The age at which the sweep removes a temp file.
///
/// A generation renames each of its own temp files into place before its
/// sweep. Each temp name that the sweep finds belongs to another run. It is an
/// abandoned leftover, or a file that a running generation still writes.
///
/// The process id in a temp name does not separate the two, because two
/// concurrent generations in one process share it. If the sweep unlinks a file
/// in progress, the rename of that run fails with `ENOENT`.
///
/// The age separates the two cases. A temp file lives much less than one hour
/// before its rename: a 200 MB part compresses in about ninety seconds. The
/// sweep then touches no file in progress.
const TEMP_STALE_SECS: u64 = 60 * 60;

/// Returns the current time in seconds since the Unix epoch.
fn unix_seconds() -> Result<u64> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Error::InvalidFormat("the system clock is before the Unix epoch".into()))?;
    Ok(now.as_secs())
}

/// Refuses a superblock past the ceiling of the read path.
///
/// The delta then fails at write time, and not later when it is applied or
/// signed.
fn check_superblock_size(len: usize) -> Result<()> {
    if len as u64 > MAX_SUPERBLOCK {
        return Err(Error::InvalidFormat(format!(
            "static delta superblock is {len} bytes, over the {MAX_SUPERBLOCK}-byte ceiling"
        )));
    }
    Ok(())
}

/// Refuses a part whose mode and xattr tables together pass the ceiling of the
/// read path.
///
/// A part that the reader of ostrya refuses then fails at write time.
fn check_table_size(len: usize) -> Result<()> {
    if len > MAX_TABLE_BYTES {
        return Err(Error::InvalidFormat(format!(
            "static delta part mode and xattr tables are {len} bytes, over the \
             {MAX_TABLE_BYTES}-byte ceiling"
        )));
    }
    Ok(())
}

/// Rebuilds the `delta-indexes/` cache, by the rule of
/// [`Repo::reindex_static_deltas`].
///
/// The pass opens `delta-indexes/` one time, and makes it only if a delta
/// exists. For each target, it makes the fanout directory where it is absent
/// and writes the index file in one atomic step. It then removes the index
/// files that it did not write. Returns `true` if the pass wrote or removed
/// a file.
fn reindex_blocking(root: &RepoDir, fsync: bool) -> Result<bool> {
    let mut by_target: BTreeMap<Checksum, BTreeMap<String, Checksum>> = BTreeMap::new();
    for entry in delta_digests_blocking(root, None)? {
        by_target
            .entry(entry.to)
            .or_default()
            .insert(entry.name, entry.digest);
    }
    let indexes = if by_target.is_empty() {
        root.open_layout(RepoLayout::DeltaIndexes).optional()?
    } else {
        Some(root.ensure_layout(RepoLayout::DeltaIndexes, fsync)?)
    };
    let Some(indexes) = indexes else {
        return Ok(false);
    };
    let mut written: BTreeSet<String> = BTreeSet::new();
    for (to, deltas) in &by_target {
        let (fanout, name) = delta_index_parts(to);
        let index = index_value(deltas)?;
        indexes
            .ensure_dir(&fanout, fsync)?
            .write_atomic(&name, &index, Publish::Replace, fsync)?;
        written.insert(format!("{fanout}/{name}"));
    }
    let removed = prune_delta_indexes(&indexes, &written, fsync)?;
    Ok(removed || !written.is_empty())
}

/// Returns each delta under `deltas/`, sorted by delta name, with the SHA-256
/// of its superblock, by the rule of [`Repo::static_delta_digests`]. With
/// `to`, the call lists the deltas to `to` alone.
///
/// The limit applies before a superblock is opened, so a pass over one
/// target reads only the superblocks of that target. A delta directory whose
/// name does not decode names no target. With `to`, one no-follow `statx`
/// decides if such a directory holds a superblock, and only then does it
/// fail the pass. The walk holds the handle of `deltas/` and one fanout
/// handle at a time, and reads each superblock below the fanout handle with
/// no symlink followed. A superblock that is gone at the read is skipped. A
/// superblock over the metadata limit, or that is not a regular file, gives
/// [`Error::InvalidFormat`].
fn delta_digests_blocking(root: &RepoDir, to: Option<&Checksum>) -> Result<Vec<DeltaDigest>> {
    let mut out = Vec::new();
    crate::delta::walk_deltas(root, |fan, fanout, leaves| {
        for leaf in leaves {
            let superblock = format!("{leaf}/{SUPERBLOCK_FILE}");
            let parsed = crate::delta::parse_delta_dir(DeltaLayout::LOCAL, fanout, leaf);
            if let Some(to) = to {
                match &parsed {
                    Ok((_, target)) if target != to => continue,
                    Ok(_) => {}
                    // A name that does not decode fails the pass only where
                    // the directory holds a superblock, as in a full pass.
                    Err(_) => {
                        if crate::delta::has_superblock(fan, &superblock)? {
                            parsed?;
                        }
                        continue;
                    }
                }
            }
            let Some(digest) = superblock_digest(fan, &superblock)? else {
                continue;
            };
            let (from, target) = parsed?;
            out.push(DeltaDigest {
                name: delta_name(from.as_ref(), &target),
                to: target,
                digest,
            });
        }
        Ok(())
    })?;
    // The `ostree` command writes the index files and the summary map in
    // hash-table order, and ostrya does not reproduce that order. A sort by
    // name gives both one order, whatever order the file system returns for
    // the `deltas/` tree.
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

/// Returns the SHA-256 of the superblock at `path` below the fanout handle
/// `fan`, or `None` if no superblock is there.
///
/// The open is one `openat2` with no symlink followed. An absent entry, and a
/// file in place of the delta directory, give `None`. A symlink, and an entry
/// that is not a regular file, give [`Error::InvalidFormat`]. A file over
/// [`MAX_SUPERBLOCK`] gives [`Error::InvalidFormat`], also if it grows past
/// the limit during the read. The hash reads the file in [`IO_CHUNK`]
/// pieces, so the call holds one piece in memory.
fn superblock_digest(fan: &RepoDir, path: &str) -> Result<Option<Checksum>> {
    use std::io::Read;

    let Some(opened) = fan.open_regular(path).optional_dir()? else {
        return Ok(None);
    };
    let too_large = || -> Error {
        FsError::Invalid {
            path: fan.err_path(path),
            reason: Reason::TooLarge {
                cap: MAX_SUPERBLOCK,
            },
        }
        .into()
    };
    if opened.stat.size > MAX_SUPERBLOCK {
        return Err(too_large());
    }
    let mut reader = (&opened.file).take(MAX_SUPERBLOCK + 1);
    let mut hasher = Sha256::new();
    let mut chunk = vec![0u8; IO_CHUNK];
    let mut total = 0u64;
    loop {
        let n = match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(Error::Io(e)),
        };
        total += n as u64;
        hasher.update(&chunk[..n]);
    }
    if total > MAX_SUPERBLOCK {
        return Err(too_large());
    }
    Ok(Some(Checksum::from_bytes(hasher.finalize().into())))
}

/// Removes the index files under `delta-indexes/` that this pass did not
/// write.
///
/// `written` holds the `<fanout>/<rest>.index` names that the pass wrote. The
/// call reads the fanout name of the listing by [`DeltaLayout::fanout`]
/// before it compares the name. The call leaves each name that does not end
/// in [`INDEX_SUFFIX`]. A symlink or
/// a regular file at a fanout fails the pass, so the pass unlinks nothing
/// outside `delta-indexes/`. The pass skips an entry of each other type that
/// is not a directory. An entry with an index name that is not a directory
/// is unlinked, a symlink as the link, and a directory there fails the pass.
/// With `fsync`, the pass syncs each fanout directory that it removed a file
/// from, one time. Returns `true` if the pass removed a file.
fn prune_delta_indexes(indexes: &RepoDir, written: &BTreeSet<String>, fsync: bool) -> Result<bool> {
    let mut any = false;
    for entry in indexes.list()? {
        if !matches!(
            entry.file_type,
            FileType::Directory | FileType::Symlink | FileType::RegularFile
        ) {
            continue;
        }
        let Ok(fanout) = String::from_utf8(entry.name) else {
            continue;
        };
        let fan = indexes.open_dir(&fanout)?;
        let written_fanout = DeltaLayout::LOCAL.fanout(&fanout);
        let mut removed = false;
        for entry in fan.list()? {
            let Ok(name) = String::from_utf8(entry.name) else {
                continue;
            };
            if !name.ends_with(INDEX_SUFFIX)
                || written.contains(&format!("{written_fanout}/{name}"))
            {
                continue;
            }
            removed |= fan.remove_file(&name, false)?;
        }
        if removed && fsync {
            fan.sync()?;
        }
        any |= removed;
    }
    Ok(any)
}

/// Walks `delta-indexes/<fanout>/` and collects the target of each index file,
/// by the rule of [`Repo::list_static_delta_indexes`].
fn list_delta_indexes_blocking(root: &RepoDir) -> Result<Vec<Checksum>> {
    let layout = DeltaLayout::LOCAL;
    let Some(indexes) = root.open_layout(RepoLayout::DeltaIndexes).optional()? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for fanout in indexes.list()? {
        if fanout.file_type != FileType::Directory || fanout.name.len() != 2 {
            continue;
        }
        let Ok(fanout) = String::from_utf8(fanout.name) else {
            continue;
        };
        let fan = indexes.open_dir(&fanout)?;
        let name_fanout = layout.fanout(&fanout);
        for entry in fan.list()? {
            if entry.file_type != FileType::RegularFile {
                continue;
            }
            let Some(rest) = entry.name.strip_suffix(INDEX_SUFFIX.as_bytes()) else {
                continue;
            };
            if rest.len() != layout.name_len() - 2 {
                continue;
            }
            let Ok(rest) = std::str::from_utf8(rest) else {
                continue;
            };
            if let Ok(to) = layout.decode(&format!("{name_fanout}{rest}")) {
                out.push(to);
            }
        }
    }
    out.sort();
    Ok(out)
}

/// Walks the index files back from `commits`, by the rule of
/// [`Repo::walk_delta_indexes`].
fn walk_delta_indexes_blocking(
    root: &RepoDir,
    commits: Vec<Checksum>,
) -> Result<Vec<AdvertisedDelta>> {
    let Some(indexes) = root.open_layout(RepoLayout::DeltaIndexes).optional()? else {
        return Ok(Vec::new());
    };
    let mut seen: HashSet<Checksum> = HashSet::new();
    let mut queue: VecDeque<Checksum> = commits
        .into_iter()
        .filter(|commit| seen.insert(*commit))
        .collect();
    let mut found: BTreeMap<String, AdvertisedDelta> = BTreeMap::new();
    while let Some(to) = queue.pop_front() {
        let Some(bytes) = read_delta_index_blocking(&indexes, &to)? else {
            continue;
        };
        let path = delta_index_relative_path(&to);
        let at_path = |e: Error| match e {
            Error::InvalidFormat(message) => Error::InvalidFormat(format!("{path}: {message}")),
            Error::Core(e) => Error::InvalidFormat(format!("{path}: {e}")),
            e => e,
        };
        // Each stage drops its input, so one index file is held in one form
        // at a time.
        let map = index_delta_map(&bytes).map_err(at_path)?;
        drop(bytes);
        let map = map.ok_or_else(|| {
            Error::InvalidFormat(format!("{path} holds no {STATIC_DELTAS_KEY} map"))
        })?;
        let deltas = parse_delta_map(&map).map_err(at_path)?;
        drop(map);
        for delta in deltas {
            let name = delta_name(delta.from.as_ref(), &delta.to);
            if delta.to != to {
                return Err(Error::InvalidFormat(format!(
                    "{path} lists static delta {name}, whose target is not {to}"
                )));
            }
            if let Some(from) = delta.from
                && seen.insert(from)
            {
                queue.push_back(from);
            }
            found.entry(name).or_insert(delta);
        }
    }
    Ok(found.into_values().collect())
}

/// Reads the index file of the target commit `to` in the `delta-indexes/`
/// handle `indexes`, or returns `None` if the repository holds no index file
/// for it.
///
/// The rule is the rule of [`list_delta_indexes_blocking`]. The read follows
/// no symlink. A symlink at the fanout or at the index file, a fanout that is
/// not a directory, and an index path that is not a regular file count as no
/// index file. The open does not block, so a FIFO at the path gives `None`.
/// An index file over [`MAX_METADATA_SIZE`] gives [`Error::InvalidFormat`].
fn read_delta_index_blocking(indexes: &RepoDir, to: &Checksum) -> Result<Option<Vec<u8>>> {
    let (fanout, name) = delta_index_parts(to);
    match indexes.read_capped(&format!("{fanout}/{name}"), MAX_METADATA_SIZE) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(
            FsError::Absent { .. }
            | FsError::Invalid {
                reason: Reason::Symlink | Reason::NotDirectory | Reason::NotRegular(_),
                ..
            },
        ) => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Returns the temp name under which a delta file is written before its rename
/// into place.
fn temp_name(name: &str) -> String {
    format!(
        ".{name}.tmp-{}-{}",
        std::process::id(),
        crate::write::unique()
    )
}

/// Returns `true` if `name` is a temp name that [`temp_name`] makes.
fn is_temp_name(name: &str) -> bool {
    name.starts_with('.') && name.contains(".tmp-")
}

/// Creates a file for writing and replaces a leftover with the same name.
///
/// The call sets the mode to [`DELTA_FILE_MODE`] whatever the umask is, as the
/// `ostree` command does.
fn create_file_blocking(dir: BorrowedFd<'_>, name: &str) -> Result<OwnedFd> {
    use rustix::fs::{OFlags, fchmod, openat};

    let _ = rustix::fs::unlinkat(dir, name, rustix::fs::AtFlags::empty());
    let fd = openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        crate::raw_stat::mode_from_u32(DELTA_FILE_MODE),
    )
    .map_err(|e| Error::Io(e.into()))?;
    fchmod(&fd, crate::raw_stat::mode_from_u32(DELTA_FILE_MODE))
        .map_err(|e| Error::Io(e.into()))?;
    Ok(fd)
}

/// Creates a directory and its parents at an absolute or relative path, and
/// opens it.
///
/// The mode is [`DELTA_DIR_MODE`], the mode that the repository path gives to
/// `mkdirat`. An output directory then does not take its permissions from the
/// umask of the caller alone.
fn create_dir_path_blocking(path: &Path) -> Result<OwnedFd> {
    use std::os::unix::fs::DirBuilderExt;

    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(DELTA_DIR_MODE)
        .create(path)
        .map_err(Error::Io)?;
    open_dir_blocking(path)
}

/// Opens the directory that holds a superblock file, and returns the
/// descriptor and the file name in it.
///
/// The directory is the parent of the path, or the working directory for a
/// path with no `/`. The call does not create it. A path whose last component
/// is empty, `.`, or `..` is refused with `EISDIR`, for example the empty path,
/// `/`, and `x/.`. A path that names a directory is also refused with `EISDIR`.
///
/// A part file name is refused, because the superblock replaces a part of that
/// name. A symlink at the path is not followed: the rename that puts the
/// superblock in place replaces the link.
fn open_superblock_parent_blocking(path: &Path) -> Result<(OwnedFd, String)> {
    use std::os::unix::ffi::OsStrExt;

    let is_dir = || Error::Io(rustix::io::Errno::ISDIR.into());
    // The last component comes from the bytes. `Path::file_name` skips a
    // trailing `.`, so it gives `x` for `x/.`.
    let bytes = path.as_os_str().as_bytes();
    let (parent, name) = match bytes.iter().rposition(|b| *b == b'/') {
        Some(slash) => (&bytes[..slash], &bytes[slash + 1..]),
        None => (&b""[..], bytes),
    };
    if matches!(name, b"" | b"." | b"..") {
        return Err(is_dir());
    }
    let name = std::str::from_utf8(name).map_err(|_| {
        Error::InvalidFormat(format!(
            "static delta superblock file name {} is not UTF-8",
            path.display()
        ))
    })?;
    if name
        .parse::<usize>()
        .is_ok_and(|index| index.to_string() == name)
    {
        return Err(Error::InvalidFormat(format!(
            "static delta superblock file name {name} is a part file name"
        )));
    }
    let parent = match parent {
        b"" if bytes.first() == Some(&b'/') => Path::new("/"),
        b"" => Path::new("."),
        parent => Path::new(std::ffi::OsStr::from_bytes(parent)),
    };
    let fd = open_dir_blocking(parent)?;
    match rustix::fs::statat(&fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(stat)
            if rustix::fs::FileType::from_raw_mode(stat.st_mode)
                == rustix::fs::FileType::Directory =>
        {
            return Err(is_dir());
        }
        Ok(_) | Err(rustix::io::Errno::NOENT) => {}
        Err(e) => return Err(Error::Io(e.into())),
    }
    Ok((fd, name.to_owned()))
}

/// Opens an existing directory by path.
fn open_dir_blocking(path: &Path) -> Result<OwnedFd> {
    use rustix::fs::{Mode, OFlags, open};

    open(
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|e| Error::Io(e.into()))
}

/// Opens an existing directory by path, on the blocking pool.
async fn open_dir_path(path: &Path) -> Result<OwnedFd> {
    let path = path.to_owned();
    ostrya_rt::unblock(move || open_dir_blocking(&path)).await
}

/// Checks at compile time that `DeltaOptions` and `DeltaSuperblock` are `Send`
/// and `Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<DeltaOptions>();
    assert_send_sync::<crate::delta::DeltaSuperblock>();
};

#[cfg(test)]
mod tests {
    use super::*;

    fn checksum(byte: u8) -> Checksum {
        Checksum::from_bytes([byte; 32])
    }

    /// Checks the two path shapes against the paths that the `ostree` command
    /// was observed to write and to request. A pull requests the same names on
    /// the wire, on each platform.
    #[test]
    fn delta_paths_take_the_base64_fanout() {
        let to = checksum(0x11);
        let from = checksum(0x22);
        let to_b64 = to.to_base64_modified();
        let from_b64 = from.to_base64_modified();

        assert_eq!(
            delta_format_dir(None, &to),
            format!("deltas/{}/{}", &to_b64[..2], &to_b64[2..])
        );
        assert_eq!(
            delta_format_dir(Some(&from), &to),
            format!("deltas/{}/{}-{to_b64}", &from_b64[..2], &from_b64[2..])
        );
        assert_eq!(
            delta_index_format_path(&to),
            format!("delta-indexes/{}/{}.index", &to_b64[..2], &to_b64[2..])
        );
        assert_eq!(
            delta_subdir_in(DeltaLayout::Base64, Some(&from), &to),
            format!("{}/{}-{to_b64}", &from_b64[..2], &from_b64[2..])
        );
        assert_eq!(
            delta_index_path_in(DeltaLayout::Base64, &to),
            delta_index_format_path(&to)
        );
    }

    /// The hex layout writes each checksum as 64 lowercase hex characters,
    /// with the same fanout rule.
    #[test]
    fn delta_paths_take_the_hex_fanout() {
        let to = Checksum::from_hex(&"Ab".repeat(32)).unwrap();
        let from = checksum(0xcd);
        let (to_hex, from_hex) = (to.to_hex(), from.to_hex());
        assert_eq!(to_hex, "ab".repeat(32));

        assert_eq!(
            delta_subdir_in(DeltaLayout::Hex, None, &to),
            format!("{}/{}", &to_hex[..2], &to_hex[2..])
        );
        assert_eq!(
            delta_subdir_in(DeltaLayout::Hex, Some(&from), &to),
            format!("{}/{}-{to_hex}", &from_hex[..2], &from_hex[2..])
        );
        assert_eq!(
            delta_index_path_in(DeltaLayout::Hex, &to),
            format!("delta-indexes/{}/{}.index", &to_hex[..2], &to_hex[2..])
        );
    }

    /// The repository of this build takes the layout of the platform. The
    /// public path and the crate paths agree with it.
    #[test]
    fn the_local_layout_follows_the_platform() {
        let expected = if cfg!(target_os = "macos") {
            DeltaLayout::Hex
        } else {
            DeltaLayout::Base64
        };
        assert_eq!(DeltaLayout::LOCAL, expected);
        let (to, from) = (checksum(0x11), checksum(0x22));
        assert_eq!(
            static_delta_relative_dir(Some(&from), &to),
            format!("deltas/{}", delta_subdir_in(expected, Some(&from), &to))
        );
        assert_eq!(
            delta_index_relative_path(&to),
            delta_index_path_in(expected, &to)
        );
    }

    /// Each layout parses the directory names that it writes, and refuses the
    /// names of the other layout.
    #[test]
    fn a_delta_directory_parses_in_its_own_layout() {
        let to = Checksum::from_bytes([0xfb; 32]);
        let from = checksum(0x01);
        for layout in [DeltaLayout::Base64, DeltaLayout::Hex] {
            let other = match layout {
                DeltaLayout::Base64 => DeltaLayout::Hex,
                DeltaLayout::Hex => DeltaLayout::Base64,
            };
            for from in [None, Some(&from)] {
                let dir = delta_subdir_in(layout, from, &to);
                let (fanout, leaf) = dir.split_once('/').unwrap();
                assert_eq!(
                    crate::delta::parse_delta_dir(layout, fanout, leaf).unwrap(),
                    (from.copied(), to)
                );
                assert!(crate::delta::parse_delta_dir(other, fanout, leaf).is_err());
            }
        }
        let upper = "AB".repeat(32);
        assert!(crate::delta::parse_delta_dir(DeltaLayout::Hex, &upper[..2], &upper[2..]).is_err());
        // The hex layout reads a fanout name in upper case as its lowercase
        // form. The leaf stays lowercase hex.
        let lower = upper.to_ascii_lowercase();
        assert_eq!(
            crate::delta::parse_delta_dir(DeltaLayout::Hex, &upper[..2], &lower[2..]).unwrap(),
            (None, Checksum::from_hex(&lower).unwrap())
        );
        // The base64 layout reads the fanout name as given.
        let rest = "A".repeat(41);
        assert_ne!(
            crate::delta::parse_delta_dir(DeltaLayout::Base64, "Ab", &rest).unwrap(),
            crate::delta::parse_delta_dir(DeltaLayout::Base64, "aB", &rest).unwrap()
        );
    }

    /// A request path in modified base64 maps to the same delta file in the
    /// hex layout. Names that differ in case alone map to two paths. The
    /// base64 layout takes the path as given.
    #[test]
    fn a_request_path_maps_to_the_hex_layout() {
        let to = Checksum::from_bytes([0xfb; 32]);
        let from = checksum(0x01);
        let (to_b64, from_b64) = (to.to_base64_modified(), from.to_base64_modified());
        let (to_hex, from_hex) = (to.to_hex(), from.to_hex());
        let map = |path: &str| delta_path_in(DeltaLayout::Hex, path.to_owned());

        let scratch = format!("deltas/{}/{}/superblock", &to_b64[..2], &to_b64[2..]);
        assert_eq!(
            map(&scratch).unwrap(),
            format!("deltas/{}/{}/superblock", &to_hex[..2], &to_hex[2..])
        );
        let pair = format!("deltas/{}/{}-{to_b64}/3", &from_b64[..2], &from_b64[2..]);
        assert_eq!(
            map(&pair).unwrap(),
            format!("deltas/{}/{}-{to_hex}/3", &from_hex[..2], &from_hex[2..])
        );
        let index = format!("delta-indexes/{}/{}.index", &to_b64[..2], &to_b64[2..]);
        assert_eq!(
            map(&index).unwrap(),
            format!("delta-indexes/{}/{}.index", &to_hex[..2], &to_hex[2..])
        );

        // Two base64 names that differ in case alone are two checksums, and
        // map to two directories.
        let upper = checksum(0x11).to_base64_modified();
        let lower = format!("{}{}", upper[..1].to_ascii_lowercase(), &upper[1..]);
        assert_ne!(upper, lower);
        let path = |name: &str| format!("deltas/{}/{}/superblock", &name[..2], &name[2..]);
        let (a, b) = (map(&path(&upper)).unwrap(), map(&path(&lower)).unwrap());
        assert_ne!(a.to_ascii_lowercase(), b.to_ascii_lowercase());
        assert_eq!(
            b,
            format!(
                "deltas/{}/superblock",
                delta_subdir_in(
                    DeltaLayout::Hex,
                    None,
                    &Checksum::from_base64_modified(&lower).unwrap()
                )
            )
        );

        for bad in [
            "deltas".to_owned(),
            "deltas/".to_owned(),
            format!("deltas/{}/{}", &to_b64[..2], &to_b64[2..]),
            format!("deltas/{}/{}/superblock", &to_b64[..3], &to_b64[3..]),
            format!("deltas/{}/{}/superblock", &to_hex[..2], &to_hex[2..]),
            format!("deltas/{}/{}x/superblock", &to_b64[..2], &to_b64[2..]),
            "deltas/!!/bad/superblock".to_owned(),
            format!("delta-indexes/{}/{}.idx", &to_b64[..2], &to_b64[2..]),
            format!("delta-indexes/{}/{}.index", &to_b64[..3], &to_b64[3..]),
            format!("delta-indexes/{}/{}.index", &to_hex[..2], &to_hex[2..]),
            format!("delta-indexes/{}/x/{}.index", &to_b64[..2], &to_b64[2..]),
            "objects/ab/cd.commit".to_owned(),
        ] {
            assert_eq!(map(&bad), None, "{bad}");
        }
        for path in [scratch, pair, index, "deltas/ab/cd/superblock".to_owned()] {
            assert_eq!(delta_path_in(DeltaLayout::Base64, path.clone()), Some(path));
        }
    }

    /// A delta is keyed by hex in the advertisement, whichever shape it has.
    #[test]
    fn delta_names_are_hex() {
        let to = checksum(0x11);
        let from = checksum(0x22);
        assert_eq!(delta_name(None, &to), to.to_hex());
        assert_eq!(
            delta_name(Some(&from), &to),
            format!("{}-{}", from.to_hex(), to.to_hex())
        );
    }

    /// The parse of a delta name gives back the commits of each shape, and
    /// gives `None` for each name that [`delta_name`] does not write.
    #[test]
    fn delta_names_parse_back_to_their_commits() {
        let to = checksum(0xab);
        let from = checksum(0xcd);
        assert_eq!(parse_delta_name(&delta_name(None, &to)), Some((None, to)));
        assert_eq!(
            parse_delta_name(&delta_name(Some(&from), &to)),
            Some((Some(from), to))
        );

        let to_hex = to.to_hex();
        let from_hex = from.to_hex();
        for name in [
            String::new(),
            "zz".to_owned(),
            to_hex.to_uppercase(),
            format!("{}-{to_hex}", from_hex.to_uppercase()),
            to_hex[1..].to_owned(),
            format!("{}-{to_hex}", &from_hex[1..]),
            format!("{from_hex}-"),
            format!("-{to_hex}"),
            format!("{from_hex}-{to_hex}-{to_hex}"),
        ] {
            assert_eq!(parse_delta_name(&name), None, "{name}");
        }
    }

    /// The map of an index file reads back with no variant wrapper. A dict
    /// with no delta map gives `None`, and bytes that are not an `a{sv}` are
    /// refused.
    #[test]
    fn the_index_map_reads_back() {
        let deltas = BTreeMap::from([
            (delta_name(None, &checksum(1)), checksum(2)),
            (delta_name(Some(&checksum(3)), &checksum(1)), checksum(4)),
        ]);
        let map = index_delta_map(&index_value(&deltas).unwrap())
            .unwrap()
            .expect("the index holds the map");
        let expected =
            delta_map_value(deltas.iter().map(|(name, digest)| (name.as_str(), digest))).unwrap();
        assert_eq!(map, expected);

        let ty = Type::parse("a{sv}").unwrap();
        let mut dict = Value::Array(Vec::new());
        append_dict_entry(
            &mut dict,
            "other",
            Value::variant(Type::parse("b").unwrap(), Value::Bool(true)),
        )
        .unwrap();
        let bytes = to_bytes(&ty, &dict).unwrap();
        assert_eq!(index_delta_map(&bytes).unwrap(), None);
        assert!(matches!(
            index_delta_map(b"\x01\x02\x03"),
            Err(Error::Core(_))
        ));
    }

    #[test]
    fn the_superblock_ceiling_names_the_size_it_rejects() {
        let over = MAX_SUPERBLOCK as usize + 1;
        check_superblock_size(MAX_SUPERBLOCK as usize).unwrap();
        let err = check_superblock_size(over).unwrap_err();
        let Error::InvalidFormat(message) = err else {
            panic!("an oversized superblock must be an InvalidFormat error: {err}");
        };
        assert!(
            message.contains(&over.to_string()),
            "the error does not name the size: {message}"
        );
    }

    #[test]
    fn the_table_ceiling_names_the_size_it_rejects() {
        check_table_size(MAX_TABLE_BYTES).unwrap();
        let over = MAX_TABLE_BYTES + 1;
        let err = check_table_size(over).unwrap_err();
        let Error::InvalidFormat(message) = err else {
            panic!("oversized part tables must be an InvalidFormat error: {err}");
        };
        assert!(
            message.contains(&over.to_string()),
            "the error does not name the size: {message}"
        );
    }

    #[test]
    fn a_patch_of_unrelated_content_loses_to_splicing() {
        // A diff against unrelated content is nonzero except where the two
        // bytes agree. The bound must reject this shape. It counts just under
        // the output size, so a plain `< output_size` comparison keeps it.
        let output_size = 4_096u64;
        let stream: Vec<u8> = (0..output_size)
            .map(|i| if i % 256 == 0 { 0 } else { 0xa5 })
            .collect();
        assert!(novel_bytes(&stream) < output_size);
        assert!(
            !patch_beats_splicing(&stream, output_size),
            "a patch counting {} novel bytes of {output_size} was kept",
            novel_bytes(&stream)
        );
    }

    #[test]
    fn a_patch_of_a_small_edit_beats_splicing() {
        // A diff against a near-identical source is zero except at the edit,
        // which stays far inside the bound at any object size.
        let mut stream = vec![0u8; 4_096];
        stream[100] = 0x01;
        stream[101] = 0x02;
        assert!(patch_beats_splicing(&stream, 4_096));
    }

    #[test]
    fn an_empty_target_never_keeps_a_patch() {
        assert!(!patch_beats_splicing(&[], 0));
    }

    /// A scratch directory for a test that needs real descriptors.
    fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-deltagen-{tag}-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    /// A write to the data source of a part that the async file defers to its
    /// next flush must fail the handover to the blocking side.
    ///
    /// The framing offsets of the part come from the length that the spill
    /// counted. Without this check, a data source that lost bytes compresses
    /// into a part that verifies its own checksum and fails only when the
    /// delta is applied.
    #[test]
    fn a_deferred_spill_write_error_fails_the_handover() {
        let dir = scratch("spill-error");
        let path = dir.join("target");
        std::fs::write(&path, b"").unwrap();
        // A read-only descriptor, so the write to it fails with EBADF. The
        // async file writes on a background task, so `write_all` accepts the
        // bytes, and the error comes at the flush.
        let file = std::fs::File::open(&path).unwrap();
        let spill_dir = RepoDir::from_root_fd(open_dir_blocking(&dir).unwrap());

        let outcome = ostrya_rt::block_on(async {
            let mut spill = Spill::File {
                file: RtFile::from(file),
                len: 0,
            };
            spill.append(b"data source bytes", &spill_dir).await?;
            spill.into_blocking().await.map(|_| ())
        });
        let _ = std::fs::remove_dir_all(&dir);
        outcome.expect_err("a failed spill write must fail the handover");
    }

    /// A data source with fewer bytes than the length that the framing counts
    /// fails the part. No payload is made whose two byte arrays disagree with
    /// their offsets.
    #[test]
    fn a_short_data_source_fails_the_part() {
        let dir = scratch("short-source");
        let path = dir.join("source");
        std::fs::write(&path, b"seven!!").unwrap();
        let file = std::fs::File::open(&path).unwrap();

        let outcome = ostrya_rt::block_on(async {
            let spill = BlockingSpill::File { file, len: 9 };
            let mut sink: Vec<u8> = Vec::new();
            spill.write_into(&mut sink).await
        });
        let _ = std::fs::remove_dir_all(&dir);

        let err = outcome.expect_err("a short data source must fail the part");
        let Error::InvalidFormat(message) = err else {
            panic!("a short data source must be an InvalidFormat error: {err}");
        };
        assert!(
            message.contains('7') && message.contains('9'),
            "the error does not name both lengths: {message}"
        );
    }

    /// A part whose write fails after its temp file exists leaves the delta
    /// directory as it was. An interrupted generation then leaves no partial
    /// part beside the finished files.
    ///
    /// The failure is the count check of [`BlockingSpill::write_into`] in
    /// [`compress_part`]. The test gives the part a data source whose recorded
    /// length is more than the file length.
    #[test]
    fn a_failed_part_write_leaves_no_temp_file_behind() {
        let root = scratch("part-temp-leak");
        let path = root.join("source");
        std::fs::write(&path, b"seven!!").unwrap();
        let dir = root.join("delta");
        std::fs::create_dir(&dir).unwrap();
        let dir_fd = open_dir_blocking(&dir).unwrap();

        let outcome = ostrya_rt::block_on(async {
            let mut part = Part {
                blob: Spill::File {
                    file: RtFile::from(std::fs::File::open(&path).unwrap()),
                    len: 9,
                },
                ..Part::default()
            };
            part.finish_object(ObjectType::File, Checksum::sha256(b"x"), 9);
            write_part(&mut PartTarget::Dir(&dir_fd), 0, part, false).await
        });
        let leftovers = child_names(&dir);
        let _ = std::fs::remove_dir_all(&root);

        assert!(outcome.is_err(), "a short data source must fail the part");
        assert!(
            leftovers.is_empty(),
            "the failed part left files behind: {leftovers:?}"
        );
    }

    /// A part of the repository whose write fails leaves no file in the delta
    /// directory and no temp file in `tmp/`.
    #[test]
    fn a_failed_part_write_in_the_repository_leaves_no_temp_file_behind() {
        let root = scratch("repo-part-temp-leak");
        let path = root.join("source");
        std::fs::write(&path, b"seven!!").unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let dir = repo
                .root_dir()
                .ensure_layout(RepoLayout::Deltas, false)
                .unwrap()
                .ensure_dir("ab/cd", false)
                .unwrap();
            let mut part = Part {
                blob: Spill::File {
                    file: RtFile::from(std::fs::File::open(&path).unwrap()),
                    len: 9,
                },
                ..Part::default()
            };
            part.finish_object(ObjectType::File, Checksum::sha256(b"x"), 9);
            write_part(&mut PartTarget::Repo(&dir), 0, part, false).await
        });
        let leftovers = child_names(&root.join("repo/deltas/ab/cd"));
        let mut tmp = child_names(&root.join("repo/tmp"));
        tmp.retain(|name| name != "cache");
        let _ = std::fs::remove_dir_all(&root);

        assert!(outcome.is_err(), "a short data source must fail the part");
        assert!(leftovers.is_empty(), "{leftovers:?}");
        assert!(tmp.is_empty(), "{tmp:?}");
    }

    /// Returns the names in the directory at `dir`.
    fn child_names(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect()
    }

    /// Returns `(repo, commit)` for a repository at `root/repo` with one
    /// commit of `files` files, each of `size` bytes of noise.
    async fn noise_commit(root: &Path, files: usize, size: usize) -> (Repo, Checksum) {
        use crate::{
            CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, MutableTree,
        };

        let tree = root.join("tree");
        std::fs::create_dir_all(&tree).unwrap();
        let mut state = 0x2545_f491_4f6c_dd1du64;
        for i in 0..files {
            let bytes: Vec<u8> = (0..size)
                .map(|_| {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    state as u8
                })
                .collect();
            std::fs::write(tree.join(format!("f{i}")), bytes).unwrap();
        }
        let repo = Repo::create(
            &root.join("repo"),
            CreateOptions::new(ostrya_core::RepoMode::Archive),
        )
        .await
        .unwrap();
        let txn = repo.transaction().await.unwrap();
        let dfd = std::fs::File::open(&tree).unwrap();
        let mut modifier = Some(CommitModifier::new(
            CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS,
        ));
        let mut mtree = MutableTree::new();
        txn.write_dfd_to_mtree(dfd.as_fd(), Path::new("."), &mut mtree, modifier.as_mut())
            .await
            .unwrap();
        let root_tree = txn.write_mtree(&mut mtree).await.unwrap();
        let commit = txn
            .write_commit(
                CommitOptions {
                    timestamp: Some(1_700_000_000),
                    ..CommitOptions::default()
                },
                &root_tree,
            )
            .await
            .unwrap();
        txn.commit().await.unwrap();
        (repo, commit)
    }

    /// An inline generation whose parts pass the superblock ceiling is
    /// refused, and it changes nothing. The earlier delta at the repository
    /// location keeps its superblock and its part files and stays listed. A
    /// new output directory receives no file.
    #[test]
    fn an_inline_generation_over_the_ceiling_keeps_the_earlier_delta() {
        let root = scratch("inline-ceiling");
        let out = root.join("out");
        std::fs::create_dir_all(&out).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let (repo, commit) = noise_commit(&root, 3, 200_000).await;
            let files = DeltaOptions {
                timestamp: Some(1_700_000_000),
                min_fallback_size: 0,
                max_chunk_size: 150_000,
                ..DeltaOptions::default()
            };
            let relative = repo
                .generate_static_delta(None, &commit, &files)
                .await
                .unwrap();
            let delta = root.join("repo").join(&relative);
            let before = child_names(&delta);
            let superblock = std::fs::read(delta.join(SUPERBLOCK_FILE)).unwrap();
            let listed = repo.list_static_deltas().await.unwrap();
            assert_eq!(listed.len(), 1);

            let inline = DeltaOptions {
                inline: true,
                ..files
            };
            let err = repo
                .generate_static_delta_under(None, &commit, &inline, 100_000)
                .await
                .unwrap_err();
            let Error::InvalidFormat(message) = err else {
                panic!("the ceiling refusal is an invalid-format error: {err}");
            };
            assert!(message.contains("superblock ceiling"), "{message}");
            let mut after = child_names(&delta);
            let mut before = before;
            before.sort();
            after.sort();
            assert_eq!(after, before);
            assert_eq!(
                std::fs::read(delta.join(SUPERBLOCK_FILE)).unwrap(),
                superblock
            );
            assert_eq!(repo.list_static_deltas().await.unwrap(), listed);

            let err = repo
                .generate_static_delta_under(
                    None,
                    &commit,
                    &DeltaOptions {
                        output_dir: Some(out.clone()),
                        ..inline
                    },
                    100_000,
                )
                .await
                .unwrap_err();
            assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
            child_names(&out)
        });
        let _ = std::fs::remove_dir_all(&root);
        assert!(outcome.is_empty(), "{outcome:?}");
    }

    /// The inline part buffer takes bytes up to its limit and refuses the
    /// first byte past it. The part write reports the superblock ceiling where
    /// the buffer filled, so the test checks the ceiling without a 128 MiB
    /// part.
    #[test]
    fn the_capped_part_buffer_refuses_past_its_limit() {
        use std::io::Write;

        let mut capped = CappedBuf::new(4);
        assert_eq!(capped.write(b"abc").unwrap(), 3);
        assert_eq!(capped.write(b"de").unwrap(), 1);
        assert!(capped.write(b"f").is_err());
        assert_eq!(capped.write(b"").unwrap(), 0);
        assert_eq!(capped.len(), 4);
        assert_eq!(capped.into_parts(), (b'a', b"bcd".to_vec()));

        let root = scratch("capped-part");
        let tmp = RepoDir::from_root_fd(open_dir_blocking(&root).unwrap());
        let outcome = ostrya_rt::block_on(async {
            let mut part = Part::default();
            part.blob.append(&[7u8; 4096], &tmp).await?;
            part.finish_object(ObjectType::File, Checksum::sha256(b"x"), 4096);
            write_part(&mut PartTarget::Inline { budget: 16 }, 0, part, false).await
        });
        let Err(Error::InvalidFormat(message)) = outcome else {
            panic!("an inline part past the budget must be refused");
        };
        assert!(message.contains("superblock ceiling"), "{message}");

        let mut budget = PartTarget::Inline { budget: 1 << 20 };
        let entry = ostrya_rt::block_on(async {
            let mut part = Part::default();
            part.blob.append(&[7u8; 4096], &tmp).await?;
            part.finish_object(ObjectType::File, Checksum::sha256(b"x"), 4096);
            write_part(&mut budget, 0, part, false).await
        })
        .unwrap();
        let (compression, body) = entry.inline.expect("an inline part keeps its bytes");
        let mut bytes = vec![compression];
        bytes.extend_from_slice(&body);
        assert_eq!(bytes.len() as u64, entry.size);
        assert_eq!(compression, COMPRESSION_XZ);
        assert_eq!(Checksum::sha256(&bytes), entry.checksum);
        let PartTarget::Inline { budget } = budget else {
            unreachable!();
        };
        assert_eq!(budget, (1 << 20) - bytes.len());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// Returns an empty `archive` repository at `root/repo`.
    async fn empty_repo(root: &Path) -> Repo {
        Repo::create(
            &root.join("repo"),
            crate::CreateOptions::new(ostrya_core::RepoMode::Archive),
        )
        .await
        .unwrap()
    }

    /// Returns the delta from `from` to `to`, with a superblock digest that
    /// its name gives.
    fn advertised(from: Option<Checksum>, to: Checksum) -> AdvertisedDelta {
        AdvertisedDelta {
            from,
            to,
            superblock: Checksum::sha256(delta_name(from.as_ref(), &to).as_bytes()),
        }
    }

    /// Writes the index file of `to` into the repository at `repo_dir`. The
    /// file lists `deltas`, each with the digest of [`advertised`].
    fn write_index(repo_dir: &Path, to: &Checksum, deltas: &[AdvertisedDelta]) {
        let map = deltas
            .iter()
            .map(|delta| (delta_name(delta.from.as_ref(), &delta.to), delta.superblock))
            .collect();
        let path = repo_dir.join(delta_index_relative_path(to));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, index_value(&map).unwrap()).unwrap();
    }

    /// Writes the index file of `to` into the repository at `repo_dir`. The
    /// file holds `map` under the delta map key, in a variant of type `ty`.
    fn write_index_map(repo_dir: &Path, to: &Checksum, ty: &str, map: Value) {
        let mut dict = Value::Array(Vec::new());
        append_dict_entry(
            &mut dict,
            STATIC_DELTAS_KEY,
            Value::variant(Type::parse(ty).unwrap(), map),
        )
        .unwrap();
        let path = repo_dir.join(delta_index_relative_path(to));
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let bytes = to_bytes(&Type::parse("a{sv}").unwrap(), &dict).unwrap();
        std::fs::write(&path, bytes).unwrap();
    }

    /// Returns `deltas` sorted by delta name, the order of the walk.
    fn by_name(mut deltas: Vec<AdvertisedDelta>) -> Vec<AdvertisedDelta> {
        deltas.sort_by_key(|delta| delta_name(delta.from.as_ref(), &delta.to));
        deltas
    }

    /// The walk follows the source commit of each delta back to the start of
    /// the chain.
    #[test]
    fn the_walk_follows_a_chain() {
        let root = scratch("walk-chain");
        let [a, b, c, d] = [
            checksum(0xa1),
            checksum(0xb2),
            checksum(0xc3),
            checksum(0xd4),
        ];
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let repo_dir = root.join("repo");
            write_index(&repo_dir, &b, &[advertised(Some(a), b)]);
            write_index(&repo_dir, &c, &[advertised(Some(b), c)]);
            write_index(&repo_dir, &d, &[advertised(Some(c), d)]);
            repo.walk_delta_indexes([d]).await
        });
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            outcome.unwrap(),
            by_name(vec![
                advertised(Some(a), b),
                advertised(Some(b), c),
                advertised(Some(c), d),
            ])
        );
    }

    /// A cycle of deltas ends the walk, because the walk reads the index of
    /// each commit one time.
    #[test]
    fn the_walk_ends_on_a_cycle() {
        let root = scratch("walk-cycle");
        let [a, b] = [checksum(0xa1), checksum(0xb2)];
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let repo_dir = root.join("repo");
            write_index(
                &repo_dir,
                &a,
                &[advertised(Some(b), a), advertised(Some(a), a)],
            );
            write_index(&repo_dir, &b, &[advertised(Some(a), b)]);
            repo.walk_delta_indexes([a, a]).await
        });
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            outcome.unwrap(),
            by_name(vec![
                advertised(Some(b), a),
                advertised(Some(a), a),
                advertised(Some(a), b),
            ])
        );
    }

    /// If an index file lists a delta name two times, the first entry
    /// applies, as in a pull.
    #[test]
    fn the_walk_takes_the_first_entry_of_a_duplicate_name() {
        let root = scratch("walk-duplicate");
        let [a, t] = [checksum(0xa1), checksum(0xf0)];
        let name = delta_name(Some(&a), &t);
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let map = delta_map_value(
                [(name.as_str(), &checksum(1)), (name.as_str(), &checksum(2))].into_iter(),
            )
            .unwrap();
            write_index_map(&root.join("repo"), &t, "a{sv}", map);
            repo.walk_delta_indexes([t]).await
        });
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            outcome.unwrap(),
            [AdvertisedDelta {
                from: Some(a),
                to: t,
                superblock: checksum(1),
            }]
        );
    }

    /// The walk reads `delta-indexes/` alone. A delta under `deltas/` that no
    /// index lists adds nothing, and a `deltas` entry that is not a directory
    /// changes nothing. A `deltas` directory that grants no access changes
    /// nothing too, because an open under it would fail.
    #[test]
    fn the_walk_reads_no_deltas_dir() {
        let root = scratch("walk-no-deltas");
        let target = checksum(0x77);
        ostrya_rt::block_on(async {
            let (repo, commit) = noise_commit(&root, 1, 64).await;
            let repo_dir = root.join("repo");
            let opts = DeltaOptions {
                timestamp: Some(1_700_000_000),
                ..DeltaOptions::default()
            };
            repo.generate_static_delta(None, &commit, &opts)
                .await
                .unwrap();
            assert!(repo_dir.join(DELTAS_DIR).is_dir());
            assert_eq!(repo.walk_delta_indexes([commit]).await.unwrap(), []);

            let listed = advertised(Some(commit), target);
            write_index(&repo_dir, &target, &[listed]);
            assert_eq!(repo.walk_delta_indexes([target]).await.unwrap(), [listed]);

            std::fs::remove_dir_all(repo_dir.join(DELTAS_DIR)).unwrap();
            std::fs::write(repo_dir.join(DELTAS_DIR), b"not a directory").unwrap();
            assert_eq!(repo.walk_delta_indexes([target]).await.unwrap(), [listed]);

            // Root passes the mode check, so this step runs for other users
            // alone.
            std::fs::remove_file(repo_dir.join(DELTAS_DIR)).unwrap();
            if !rustix::process::geteuid().is_root() {
                use std::os::unix::fs::PermissionsExt;

                let deltas_dir = repo_dir.join(DELTAS_DIR);
                std::fs::create_dir(&deltas_dir).unwrap();
                std::fs::set_permissions(&deltas_dir, std::fs::Permissions::from_mode(0o000))
                    .unwrap();
                let outcome = repo.walk_delta_indexes([target]).await;
                std::fs::set_permissions(&deltas_dir, std::fs::Permissions::from_mode(0o755))
                    .unwrap();
                assert_eq!(outcome.unwrap(), [listed]);
            }
        });
        let _ = std::fs::remove_dir_all(&root);
    }

    /// An index entry whose target is not the indexed commit fails the walk,
    /// and the error names the index file and the delta.
    #[test]
    fn the_walk_refuses_an_entry_to_another_commit() {
        let root = scratch("walk-other-target");
        let [a, b, c] = [checksum(0xa1), checksum(0xb2), checksum(0xc3)];
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            write_index(&root.join("repo"), &c, &[advertised(Some(a), b)]);
            repo.walk_delta_indexes([c]).await
        });
        let _ = std::fs::remove_dir_all(&root);
        let Err(Error::InvalidFormat(message)) = outcome else {
            panic!("an entry to another commit must be refused: {outcome:?}");
        };
        assert!(
            message.contains(&delta_index_relative_path(&c))
                && message.contains(&delta_name(Some(&a), &b)),
            "{message}"
        );
    }

    /// An index file with no delta map, with a key that is not a delta name,
    /// with a map of type `a(sv)`, or with bytes that do not decode fails the
    /// walk. The error of the last two names the index file.
    #[test]
    fn the_walk_refuses_an_index_with_no_valid_map() {
        let root = scratch("walk-no-map");
        let [a, b, c, d] = [
            checksum(0xa1),
            checksum(0xb2),
            checksum(0xc3),
            checksum(0xd4),
        ];
        let outcomes = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let repo_dir = root.join("repo");
            let ty = Type::parse("a{sv}").unwrap();
            let mut dict = Value::Array(Vec::new());
            append_dict_entry(
                &mut dict,
                "other",
                Value::variant(Type::parse("b").unwrap(), Value::Bool(true)),
            )
            .unwrap();
            let path = repo_dir.join(delta_index_relative_path(&a));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, to_bytes(&ty, &dict).unwrap()).unwrap();
            let no_map = repo.walk_delta_indexes([a]).await;

            let map = BTreeMap::from([("zz".to_owned(), checksum(1))]);
            let path = repo_dir.join(delta_index_relative_path(&b));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, index_value(&map).unwrap()).unwrap();
            let bad_key = repo.walk_delta_indexes([b]).await;

            let map = delta_map_value([(delta_name(None, &c).as_str(), &checksum(1))].into_iter())
                .unwrap();
            write_index_map(&repo_dir, &c, "a(sv)", map);
            let bad_type = repo.walk_delta_indexes([c]).await;

            let path = repo_dir.join(delta_index_relative_path(&d));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, b"\x01\x02\x03").unwrap();
            let undecoded = repo.walk_delta_indexes([d]).await;
            [no_map, bad_key, bad_type, undecoded]
        });
        let _ = std::fs::remove_dir_all(&root);
        for (index, outcome) in outcomes.into_iter().enumerate() {
            let Err(Error::InvalidFormat(message)) = outcome else {
                panic!("case {index} must be refused: {outcome:?}");
            };
            if index >= 2 {
                let named = delta_index_relative_path(&[a, b, c, d][index]);
                assert!(message.contains(&named), "{message}");
            }
        }
    }

    /// An index file past the metadata ceiling fails the walk before a read.
    /// The file is sparse, so the test writes no data.
    #[test]
    fn the_walk_refuses_an_index_past_the_ceiling() {
        let root = scratch("walk-oversize");
        let a = checksum(0xa1);
        let outcome = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let path = root.join("repo").join(delta_index_relative_path(&a));
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::File::create(&path)
                .unwrap()
                .set_len(MAX_METADATA_SIZE + 1)
                .unwrap();
            repo.walk_delta_indexes([a]).await
        });
        let _ = std::fs::remove_dir_all(&root);
        assert!(
            matches!(outcome, Err(Error::InvalidFormat(_))),
            "{outcome:?}"
        );
    }

    /// A symlink, a FIFO, a socket, or a directory at the index path counts as
    /// no index file, and so does a symlinked fanout. The FIFO does not stop
    /// the walk.
    #[test]
    fn the_walk_skips_an_index_that_is_not_a_regular_file() {
        let root = scratch("walk-not-regular");
        let a = checksum(0xa1);
        let (fanout, name) = delta_index_parts(&a);
        let outcomes = ostrya_rt::block_on(async {
            let repo = empty_repo(&root).await;
            let repo_dir = root.join("repo");
            let path = repo_dir.join(delta_index_relative_path(&a));
            let fan_dir = path.parent().unwrap().to_owned();
            let elsewhere = root.join("elsewhere.index");
            let map = BTreeMap::from([(delta_name(Some(&a), &a), checksum(1))]);
            std::fs::write(&elsewhere, index_value(&map).unwrap()).unwrap();
            std::fs::create_dir_all(&fan_dir).unwrap();
            let mut outcomes = Vec::new();

            std::os::unix::fs::symlink(&elsewhere, &path).unwrap();
            outcomes.push(("symlink", repo.walk_delta_indexes([a]).await));
            std::fs::remove_file(&path).unwrap();

            crate::test_support::mkfifo(&path);
            outcomes.push(("fifo", repo.walk_delta_indexes([a]).await));
            std::fs::remove_file(&path).unwrap();

            // The path of a socket has a short length limit, so the bind uses
            // a short path and a rename moves the socket into place.
            let short = root.join("sock");
            let listener = std::os::unix::net::UnixListener::bind(&short).unwrap();
            std::fs::rename(&short, &path).unwrap();
            outcomes.push(("socket", repo.walk_delta_indexes([a]).await));
            drop(listener);
            std::fs::remove_file(&path).unwrap();

            std::fs::create_dir(&path).unwrap();
            outcomes.push(("directory", repo.walk_delta_indexes([a]).await));
            std::fs::remove_dir(&path).unwrap();

            let real = repo_dir.join(DELTA_INDEXES_DIR).join("real");
            std::fs::create_dir(&real).unwrap();
            std::fs::copy(&elsewhere, real.join(&name)).unwrap();
            std::fs::remove_dir(&fan_dir).unwrap();
            std::os::unix::fs::symlink("real", repo_dir.join(DELTA_INDEXES_DIR).join(&fanout))
                .unwrap();
            outcomes.push(("symlinked fanout", repo.walk_delta_indexes([a]).await));
            outcomes
        });
        let _ = std::fs::remove_dir_all(&root);
        for (case, outcome) in outcomes {
            assert_eq!(outcome.unwrap(), [], "{case}");
        }
    }

    #[test]
    fn temp_names_are_recognized_and_part_names_are_not() {
        assert!(is_temp_name(&temp_name("0")));
        assert!(is_temp_name(&temp_name(SUPERBLOCK_FILE)));
        assert!(!is_temp_name("0"));
        assert!(!is_temp_name(SUPERBLOCK_FILE));
    }

    /// The digest of a superblock is the SHA-256 of its bytes, read in
    /// pieces. The read follows no symlink and refuses a file over the cap.
    #[test]
    fn a_superblock_digest_hashes_the_file_and_refuses_what_the_read_refuses() {
        let root = scratch("superblock-digest");
        let leaf = root.join("deltas/ab/leaf");
        std::fs::create_dir_all(&leaf).unwrap();
        let repo = RepoDir::from_root_fd(open_dir_blocking(&root).unwrap());
        let fan = repo
            .open_layout(RepoLayout::Deltas)
            .unwrap()
            .open_dir("ab")
            .unwrap();
        let digest = || superblock_digest(&fan, "leaf/superblock");
        let file = leaf.join(SUPERBLOCK_FILE);

        assert!(digest().unwrap().is_none());
        let bytes: Vec<u8> = (0..2 * IO_CHUNK + 5).map(|i| i as u8).collect();
        std::fs::write(&file, &bytes).unwrap();
        assert_eq!(digest().unwrap(), Some(Checksum::sha256(&bytes)));
        std::fs::write(&file, b"").unwrap();
        assert_eq!(digest().unwrap(), Some(Checksum::sha256(b"")));

        let sparse = std::fs::File::create(&file).unwrap();
        sparse.set_len(MAX_SUPERBLOCK + 1).unwrap();
        drop(sparse);
        assert_eq!(
            digest().unwrap_err().to_string(),
            "invalid format: deltas/ab/leaf/superblock is larger than its cap of \
             134217728 bytes"
        );

        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("elsewhere", &file).unwrap();
        let err = digest().unwrap_err().to_string();
        assert!(
            err.starts_with("invalid format: deltas/ab/leaf/superblock passes through a symlink"),
            "{err}"
        );
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir(&file).unwrap();
        assert_eq!(
            digest().unwrap_err().to_string(),
            "invalid format: deltas/ab/leaf/superblock is not a regular file"
        );

        // A file in place of the delta directory holds no superblock.
        std::fs::remove_dir_all(&leaf).unwrap();
        std::fs::write(&leaf, b"x").unwrap();
        assert!(digest().unwrap().is_none());
        std::fs::remove_dir_all(&root).unwrap();
    }
}
