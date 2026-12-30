//! The error type of this crate.
//!
//! [`Error`](enum@Error) is the error of each fallible operation of `Repo`,
//! `Transaction`, and the other handles. [`Result`] is the result type with
//! that error.

use ostrya_core::{Checksum, ObjectType};
use thiserror::Error;

/// The result type of this crate, with [`Error`](enum@Error) as the error.
pub type Result<T> = std::result::Result<T, Error>;

/// The error of each fallible operation of `Repo`, `Transaction`, and the
/// other handles.
///
/// The enum is `#[non_exhaustive]`, so a release can add a variant without a
/// breaking change. The signing engines, the fetcher, and the typed config
/// API have their own error types, [`ostrya_sign::Error`],
/// [`fetch::Error`](crate::fetch::Error), and
/// [`ConfigError`](crate::config::ConfigError). Each of the three converts
/// into this type.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum Error {
    /// An I/O error.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// An error from the format primitives: checksums, key files, and objects.
    #[error(transparent)]
    Core(#[from] ostrya_core::Error),
    /// An object that is not in the object store.
    #[error("object not found: {ty:?} {checksum}")]
    ObjectNotFound {
        /// The checksum of the object that the lookup asked for.
        checksum: Checksum,
        /// The type of the object that the lookup asked for.
        ty: ObjectType,
    },
    /// A refspec that does not resolve to a commit.
    ///
    /// The payload is the ref as text: `<name>`, `<remote>:<name>`, or
    /// `@<collection-id>:<name>` for a collection ref.
    #[error("ref not found: {0}")]
    RefNotFound(String),
    /// A remote with no `[remote "<name>"]` group in the configuration.
    ///
    /// The payload is the name of the remote.
    #[error("remote not found: {0}")]
    RemoteNotFound(String),
    /// A remote that already has a `[remote "<name>"]` group in the
    /// configuration.
    ///
    /// The payload is the name of the remote.
    #[error("remote already exists: {0}")]
    RemoteExists(String),
    /// A path where [`Repo::create`](crate::Repo::create) must create a
    /// repository, and that holds an entry `config` of any type.
    ///
    /// The payload is the path as the caller gave it.
    #[error("repository exists: {}", .0.display())]
    RepoExists(std::path::PathBuf),
    /// A refspec that does not name a path in the `refs/` tree.
    ///
    /// The causes are:
    ///
    /// - an empty name
    /// - an empty, `.`, or `..` component
    /// - a remote element or a collection element that holds a `/`
    /// - an interior NUL
    ///
    /// The payload is the refspec as the caller gave it. A [`Ref`] value
    /// gives its text: `<name>`, `<remote>:<name>`, or
    /// `@<collection-id>:<name>` for a collection ref.
    ///
    /// [`Ref`]: crate::Ref
    #[error("invalid refspec: {0}")]
    InvalidRefspec(String),
    /// An abbreviated checksum that is the prefix of two or more commit
    /// objects.
    ///
    /// Such a checksum names no single commit. The payload is the revision as
    /// the caller gave it.
    #[error("refspec not unique: {0}")]
    AmbiguousRefspec(String),
    /// A ref write or a ref removal that the ref store cannot take.
    ///
    /// [`Transaction::commit`](crate::Transaction::commit) gives this error
    /// when it checks the queued refs under the update lock. The cause is a
    /// ref path that names an alias, names a directory, passes through a
    /// file or an alias, or names a special file, or two queued refs where
    /// the path of one names a directory of the other and one of the two is
    /// a write. The published objects stay, and the commit writes no
    /// detached metadata and no ref.
    ///
    /// [`Repo::set_ref_immediate`](crate::Repo::set_ref_immediate) and
    /// [`UpdateGuard::set_ref`](crate::UpdateGuard::set_ref) give this error
    /// for a ref path that names an alias or passes through an alias.
    /// [`Repo::set_ref_alias_immediate`](crate::Repo::set_ref_alias_immediate)
    /// and [`UpdateGuard::set_ref_alias`](crate::UpdateGuard::set_ref_alias)
    /// give it for a path that passes through an alias.
    /// [`Repo::remove_ref_alias_immediate`](crate::Repo::remove_ref_alias_immediate)
    /// and [`UpdateGuard::remove_ref_alias`](crate::UpdateGuard::remove_ref_alias)
    /// give it for a path that names a ref file, names a directory, passes
    /// through a file or an alias, or names a special file.
    /// [`Repo::prune`](crate::Repo::prune) gives it for a weak ref to delete
    /// whose path passes through an alias.
    ///
    /// A write or a removal of a ref or an alias also gives this error on a
    /// file system that does not tell apart names that differ only in letter
    /// case or in Unicode normalization, as on macOS by default. The cause is
    /// a directory on the path of the ref, or the ref entry itself, whose
    /// name differs in this way, for example `refs/heads/Foo` for the ref
    /// `foo`. The reason starts with `collides with the existing entry` and
    /// names that entry. The other checks of the path come first, so a ref
    /// file at a directory component gives `passes through a file`, and an
    /// alias at the ref gives `names an alias`. A removal makes this check
    /// only if the lookup of the ref finds an entry, and then removes no
    /// file. The removal of an absent ref gives no error.
    /// [`Transaction::commit`](crate::Transaction::commit) and
    /// [`Repo::remove_refs_immediate`](crate::Repo::remove_refs_immediate)
    /// check each ref against the ref store before they write or remove the
    /// first ref, so such an entry fails the call before it changes a ref.
    /// The check reads the ref store as it is before the call, and does not
    /// compare the refs of one call with each other. Thus the write or the
    /// removal of a ref can find an entry that an earlier ref of the call
    /// wrote, for example `foo` after `Foo`. That write or removal then gives
    /// the error, and the refs that the call wrote or removed before that ref
    /// stay.
    ///
    /// On a file system that stores a name in another Unicode
    /// normalization, as HFS+ does, a write of a ref or an alias that makes
    /// a directory or the ref entry whose stored name is not the name in the
    /// ref gives this error. The reason starts with `is stored as` and names
    /// the stored path. The write removes that new entry.
    #[error("ref not writable: {name}: {reason}")]
    RefNotWritable {
        /// The ref as text: `<name>`, `<remote>:<name>`, or
        /// `@<collection-id>:<name>` for a collection ref.
        name: String,
        /// The cause, for example `names a directory`.
        reason: String,
    },
    /// A ref path that names an entry that is not a regular file, such as a
    /// directory, a FIFO, or a socket.
    #[error("not a ref: {name}: {reason}")]
    NotARef {
        /// The ref as text: `<name>`, `<remote>:<name>`, or
        /// `@<collection-id>:<name>` for a collection ref.
        name: String,
        /// The cause, for example `is not a regular file`.
        reason: String,
    },
    /// A conditional ref write whose ref does not have the expected state.
    ///
    /// [`Transaction::commit`](crate::Transaction::commit) gives this error
    /// when it compares a write of
    /// [`Transaction::set_ref_expecting`](crate::Transaction::set_ref_expecting)
    /// with the ref store under the update lock. The message shows an absent
    /// ref as `absent`. The published objects stay, and the commit writes no
    /// detached metadata and no ref.
    #[error(
        "ref mismatch: {name}: expected {}, found {}",
        .expected.map_or_else(|| "absent".to_owned(), |c| c.to_string()),
        .current.map_or_else(|| "absent".to_owned(), |c| c.to_string())
    )]
    RefMismatch {
        /// The ref as text: `<name>`, `<remote>:<name>`, or
        /// `@<collection-id>:<name>` for a collection ref.
        name: String,
        /// The commit that the caller expected, or `None` for an absent ref.
        expected: Option<Checksum>,
        /// The commit of the ref file, or `None` for an absent ref.
        current: Option<Checksum>,
    },
    /// A `^` suffix of a revision that asks for the parent of a root commit.
    ///
    /// The payload is the checksum of the root commit.
    #[error("commit {0} has no parent")]
    NoParentCommit(Checksum),
    /// A revision chain with an entry that the parse refuses.
    ///
    /// The causes are an empty entry, an entry with `^` after it, and an
    /// entry that fails [`is_ref_name`](ostrya_core::is_ref_name). A base
    /// that the parse refuses gives [`Error::InvalidRefspec`]. The
    /// [`rev_chain`](crate::rev_chain) module gives the syntax.
    #[error("invalid revision chain: {chain}: {reason}")]
    InvalidRevChain {
        /// The revision chain as text.
        chain: String,
        /// The cause, for example `an entry is empty`.
        reason: String,
    },
    /// A commit of the path of a revision chain with no attachment of the
    /// name of the next entry.
    ///
    /// The resolution reads field 2 of the commit alone, so a supplement of
    /// the name does not count. The message names the first 32 names of
    /// `available`, then the number of the other names.
    #[error(
        "revision chain {chain}: commit {commit} has no attachment {entry}; {}",
        describe_attachments(.available)
    )]
    RevChainEntryNotFound {
        /// The revision chain as text.
        chain: String,
        /// The index of the entry in
        /// [`RevChain::entries`](crate::rev_chain::RevChain::entries).
        step: usize,
        /// The commit whose field 2 has no attachment of the name.
        commit: Checksum,
        /// The name of the entry.
        entry: String,
        /// The name of each attachment of the commit, in the stored order.
        /// The list keeps each name that occurs more than one time, and each
        /// name that fails [`is_ref_name`](ostrya_core::is_ref_name).
        available: Vec<String>,
    },
    /// A commit of the path of a revision chain with two or more attachments
    /// of the name of the next entry.
    ///
    /// Such a name selects no single commit.
    #[error("revision chain {chain}: commit {commit} has more than one attachment {entry}")]
    RevChainDuplicateEntry {
        /// The revision chain as text.
        chain: String,
        /// The index of the entry in
        /// [`RevChain::entries`](crate::rev_chain::RevChain::entries).
        step: usize,
        /// The commit whose field 2 has the name more than one time.
        commit: Checksum,
        /// The name of the entry.
        entry: String,
    },
    /// A commit with a `.commitpartial` marker, where the operation needs a
    /// complete commit.
    ///
    /// [`Repo::resolve_rev_chain_strict`](crate::Repo::resolve_rev_chain_strict)
    /// gives this error.
    #[error("commit {commit} is partial")]
    PartialCommit {
        /// The partial commit.
        commit: Checksum,
        /// The index of the entry of the revision chain that selected the
        /// commit, or `None` for the base commit of the revision chain.
        step: Option<usize>,
    },
    /// A step of the path of a revision chain that the
    /// [`on_step`](crate::PullOptions::on_step) callback of a pull refused.
    ///
    /// The pull publishes no object and moves no ref. The error of the
    /// callback is the source of this error.
    ///
    /// [`Repo::import_media`](crate::Repo::import_media) puts this error in
    /// [`MediaImportReport::refused`](crate::media::MediaImportReport::refused)
    /// for a step that the callback of
    /// [`MediaImportOptions::on_step`](crate::media::MediaImportOptions::on_step)
    /// refused.
    #[error("revision chain {chain}: step {entry} to commit {commit} was refused: {cause}")]
    RevChainStepRefused {
        /// The revision chain operand as the pull holds it.
        chain: String,
        /// The index of the entry in the entries of the operand.
        step: usize,
        /// The commit that the entry selects.
        commit: Checksum,
        /// The name of the entry.
        entry: String,
        /// The error of the callback.
        #[source]
        cause: Box<dyn std::error::Error + Send + Sync>,
    },
    /// Data that does not match its expected format.
    #[error("invalid format: {0}")]
    InvalidFormat(String),
    /// An operation or a repository feature that this crate does not support.
    ///
    /// A [`fetch::Error::Unsupported`](crate::fetch::Error::Unsupported)
    /// converts to this variant.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// An argument outside the values that the operation accepts.
    ///
    /// An example is a pull depth less than `-1`.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// A wait for the repository lock or the update lock that passed its
    /// limit.
    ///
    /// The limit of the wait is the value of `[core] lock-timeout-secs`. With
    /// the value `-1`, a wait has no limit and does not give this error. The
    /// message names the repository lock for both locks.
    /// [`LockKind`](crate::LockKind) states the rules of the repository lock,
    /// and [`UpdateGuard`](crate::UpdateGuard) states the rules of the update
    /// lock.
    #[error("timed out acquiring repository lock after {secs}s")]
    LockTimeout {
        /// The limit of the wait, in seconds.
        secs: i64,
    },
    /// Data whose computed checksum is not the expected checksum.
    ///
    /// The expected checksum is the checksum that the caller of a write gives
    /// for the object. In a pull, it is also the advertised checksum of a
    /// static-delta superblock.
    #[error("checksum mismatch: expected {expected}, computed {actual}")]
    ChecksumMismatch {
        /// The checksum that the caller or the advertisement gave.
        expected: Checksum,
        /// The checksum that this crate computed.
        actual: Checksum,
    },
    /// A staged object that makes the free space less than the reserve.
    ///
    /// The keys `min-free-space-percent` and `min-free-space-size` of
    /// `[core]` set the reserve.
    #[error("insufficient free space: short by {shortfall} bytes")]
    InsufficientFreeSpace {
        /// The number of bytes of free space that the write needed in
        /// addition.
        shortfall: u64,
    },
    /// A failure to build or serialize an in-memory tree.
    ///
    /// The causes are:
    ///
    /// - an invalid entry name
    /// - a file name and a directory name that are the same
    /// - a directory with no dirmeta checksum
    /// - the removal of an absent entry
    /// - a committed subdirectory that is not loaded, with no repository to
    ///   read it from
    #[error("mutable tree: {0}")]
    MutableTree(String),
    /// An overlayfs feature in an upper directory that the merge cannot carry.
    ///
    /// An entry with `overlay.metacopy` or `overlay.redirect` is not
    /// self-contained. The merge needs an overlay that has the feature off:
    /// `metacopy=off` and `redirect_dir=off`.
    #[error("unsupported overlay feature: {0}")]
    UnsupportedOverlayFeature(String),
    /// A path with a component that is not present.
    #[error("path not found: {path}")]
    PathNotFound {
        /// The path of the absent component.
        ///
        /// If a caller has one name and no path, the field holds the bare
        /// entry name. [`MutableTree::subtree`](crate::MutableTree::subtree)
        /// is such a caller.
        path: String,
    },
    /// A path component that must be a directory and is a file.
    ///
    /// A symlink that resolves to a file also gives this error.
    #[error("not a directory: {path}")]
    NotADirectory {
        /// The path of the component that is not a directory.
        ///
        /// If a caller has one name and no path, the field holds the bare
        /// entry name. [`MutableTree::subtree`](crate::MutableTree::subtree)
        /// is such a caller.
        path: String,
    },
    /// A symlink whose target does not resolve.
    #[error("dangling symlink: {path} -> {target}")]
    DanglingSymlink {
        /// The path of the symlink.
        path: String,
        /// The target that the symlink names.
        target: String,
    },
    /// A path resolution that followed more symlinks than the depth cap.
    ///
    /// The cap is 40 symlinks.
    #[error("symlink chain too deep (possible loop): {path}")]
    SymlinkLoop {
        /// The path of the symlink where the resolution stopped.
        path: String,
    },
    /// An entry at a path where an operation must create a new entry.
    #[error("entry already exists: {path}")]
    EntryExists {
        /// The path of the entry.
        path: String,
    },
    /// A failure of a staging-tree operation that no other variant names.
    ///
    /// The causes are:
    ///
    /// - an outstanding file writer that blocks the operation, for example
    ///   [`StagingTree::close`](crate::StagingTree::close)
    /// - a read of a file at a path that holds a directory
    /// - a hardlink whose source resolves to a directory
    /// - a directory that a concurrent operation removed while the operation
    ///   held its path
    /// - a path with no final component, or a path that ends in `..`
    /// - a path component or a symlink target that is not valid UTF-8
    /// - a rename whose destination is under the moved entry
    /// - a load of a committed directory with no repository handle to read it
    #[error("staging tree: {0}")]
    Staging(String),
    /// A conflict of a staging-tree merge that the merge options do not permit.
    ///
    /// The conflicts are differing files, a file and a directory at one path,
    /// and differing directory metadata. Each one is a conflict only if
    /// [`allow_overwrite`](crate::MergeOptions::allow_overwrite) of the
    /// [`MergeOptions`](crate::MergeOptions) is off.
    #[error("merge conflict: {0}")]
    MergeConflict(String),
    /// A checkout that cannot proceed.
    ///
    /// The causes are:
    ///
    /// - a collision under [`OverwriteMode::None`](crate::OverwriteMode::None)
    /// - on macOS, under a union mode, an existing entry whose name differs
    ///   from the name of the tree entry, or from the name that a whiteout
    ///   marker removes, only in letter case or in Unicode normalization
    /// - a mismatch under
    ///   [`UnionIdentical`](crate::OverwriteMode::UnionIdentical)
    /// - a combination of options that a checkout does not accept
    /// - a partial commit
    /// - a whiteout that names no entry
    /// - a destination name that is not valid UTF-8
    /// - a failure to set an extended attribute
    #[error("checkout: {0}")]
    Checkout(String),
    /// A checkout [`subpath`](crate::CheckoutOptions::subpath) that names no
    /// entry in the commit tree.
    ///
    /// The payload is the value as the caller wrote it.
    #[error("checkout: subpath not found: {}", .0.display())]
    SubpathNotFound(std::path::PathBuf),
    /// A checkout [`subpath`](crate::CheckoutOptions::subpath) that passes
    /// through an entry that is not a directory.
    ///
    /// The payload is the value as the caller wrote it.
    #[error("checkout: subpath is not a directory: {}", .0.display())]
    SubpathNotADirectory(std::path::PathBuf),
    /// An entry that a checkout under
    /// [`require_hardlinks`](crate::CheckoutOptions::require_hardlinks) must
    /// copy.
    ///
    /// The repository mode and the checkout mode give a copy of the entry.
    /// The payload is the name of the entry.
    #[error(
        "checkout: {0}: require-hardlinks is set and this repository mode and \
         checkout mode give a copy of this entry"
    )]
    RequireHardlinks(String),
    /// A hardlink checkout into a directory on another file system.
    ///
    /// A checkout under
    /// [`require_hardlinks`](crate::CheckoutOptions::require_hardlinks) cannot
    /// hardlink an entry into a directory on a file system other than the file
    /// system of the repository. The destination root gives this error, and
    /// so does each directory under it. A checkout of a
    /// single file or symlink does no such directory check. It gives this
    /// error if the link of that entry crosses a file system.
    ///
    /// The fields hold the device number of each side.
    #[error(
        "checkout: require-hardlinks: the destination is on another filesystem \
         than the repository (repository={src} destination={dst})"
    )]
    HardlinkAcrossDevices {
        /// The device number of the object store of the repository.
        src: u64,
        /// The device number of the destination.
        dst: u64,
    },
    /// A tar import or export that cannot proceed.
    ///
    /// The causes are:
    ///
    /// - an entry type that a repository cannot store: a device node or a
    ///   FIFO
    /// - an empty path, or a path with a `..` component
    /// - a hardlink with no target in the archive
    /// - an xattr name that is not valid UTF-8
    /// - an export subpath that is absent or is not a directory
    #[error("tar: {0}")]
    Tar(String),
    /// A failure to remove an entry of the source under
    /// [`CONSUME`](crate::CommitModifierFlags::CONSUME), or in
    /// [`remove_source_tree`](crate::remove_source_tree).
    ///
    /// The fields hold the name of the entry and the reason of the failure.
    #[error("unlinkat({name}): {reason}")]
    ConsumeUnlink {
        /// The name of the entry.
        name: String,
        /// The reason of the failure, as the text of the OS error.
        reason: String,
    },
    /// A file from a tree source at a path where an earlier source put a
    /// directory.
    ///
    /// The payload is the name of the entry.
    #[error("Can't replace directory with file: {0}")]
    ReplaceDirWithFile(String),
    /// A directory from a tree source at a path where an earlier source put a
    /// file.
    ///
    /// The payload is the name of the entry.
    #[error("Can't replace file with directory: {0}")]
    ReplaceFileWithDir(String),
    /// A tar member whose parent directory is not in the tree.
    ///
    /// A tar import gives this error if
    /// [`TarImportOptions::autocreate_parents`](crate::TarImportOptions::autocreate_parents)
    /// is off. The payload is the name of the first absent ancestor.
    #[error("No such file or directory: {0}")]
    TarMissingParent(String),
    /// A failure of a signing engine, a key source, or a signature
    /// verification.
    ///
    /// A signing engine gives this error for these inputs:
    ///
    /// - a key of the wrong length
    /// - a public key that is not a valid curve point
    /// - a malformed secret key
    /// - a signature blob that the engine refuses
    ///
    /// An [`ostrya_sign::Error::Signature`] converts to this variant with the
    /// same message. Each variant of `ostrya_sign::Error` that the conversion
    /// does not name also converts to this variant.
    ///
    /// This crate also builds this variant in these places:
    ///
    /// - the verification policy of a pull
    /// - the readers of keyrings and key files
    /// - the GPG key import and the `gpg` program that it runs
    /// - the signature verification of a static delta
    #[error("signature: {0}")]
    Signature(String),
    /// A pull that cannot proceed, or that refuses an object or a commit.
    ///
    /// The causes are:
    ///
    /// - a remote that is not in the configuration, or that has no `url` and
    ///   no `pull-url`
    /// - a pull of all refs with no configured branches, or in mirror mode
    ///   with no summary on the remote
    /// - a pull of the refs of the remote key `pull-branches` with no summary
    ///   on the remote, or with no ref of the summary that the key selects
    ///   and no ref in the remote key `branches`
    /// - a commit whose `ostree.ref-binding` does not name the ref of the pull
    /// - a commit that is older than the commit that its ref holds
    /// - a content object whose mode the destination repository cannot store
    /// - a required static delta that is absent, or a delta whose superblock
    ///   does not produce its target
    /// - a list of static deltas whose superblocks and detached metadata pass
    ///   the 1 GiB limit of one discovery from a remote
    /// - a subpath that is not an absolute path, or too many subpaths
    /// - a signature verification with no remote to take the keys from
    /// - a client certificate with no client key, or a client key with no
    ///   client certificate
    #[error("pull: {0}")]
    Pull(String),
    /// A failure to set up or to carry out a fetch.
    ///
    /// The causes include a mirror URL, a header, or a TLS configuration that
    /// the fetcher cannot use. They also include a transport failure that
    /// outlived the retries.
    ///
    /// A [`fetch::Error::Fetch`](crate::fetch::Error::Fetch) converts to this
    /// variant with the same message. Each variant of `fetch::Error` that the
    /// conversion does not name also converts to this variant. A pull also
    /// builds this variant.
    #[error("fetch: {0}")]
    Fetch(String),
    /// An unsuccessful HTTP status that ended a fetch.
    ///
    /// A 404 means that the remote does not hold the object. A pull accepts a
    /// 403, a 404, and a 410 as a normal answer for an optional file, and a
    /// 404 alone for `config`. The module [`pull`](mod@crate::pull) states
    /// the rule in "Absent files".
    ///
    /// A fetch with mirrors and rounds reports the first definitive failure
    /// that it received. If it received no definitive failure, it reports the
    /// first retryable failure. If the reported failure is a status, it is
    /// this variant.
    ///
    /// A [`fetch::Error::HttpStatus`](crate::fetch::Error::HttpStatus) converts
    /// to this variant. The conversion drops the headers and the body of the
    /// response that the fetch error can carry.
    #[error("http status {status} for {url}")]
    HttpStatus {
        /// The status of the response.
        status: u16,
        /// The URL of the hop that answered with the status.
        url: String,
    },
    /// A redirect chain that reached the limit of
    /// [`max_redirects`](crate::FetcherOptions::max_redirects).
    ///
    /// The response at the end of the chain named another URL to follow. Each
    /// attempt against one destination counts its own hops, so a repeated
    /// round counts again from the destination that the route named.
    ///
    /// A [`fetch::Error::RedirectLimit`](crate::fetch::Error::RedirectLimit)
    /// converts to this variant.
    #[error("redirect from {url} exceeds the {hops}-redirect limit")]
    RedirectLimit {
        /// The URL of the last hop, whose `Location` the limit did not follow.
        url: String,
        /// The number of redirects that the attempt followed, which is the
        /// limit.
        hops: u32,
    },
    /// A response that declared more bytes than the cap of the caller.
    ///
    /// If a body grows past the cap while it streams, the read fails with the
    /// same [`FileTooLarge`](std::io::ErrorKind::FileTooLarge) kind. The
    /// payload of that I/O error is a message, and it does not downcast to an
    /// error of this crate.
    ///
    /// A [`fetch::Error::FetchTooLarge`](crate::fetch::Error::FetchTooLarge)
    /// converts to this variant.
    #[error("fetched object exceeds the {limit}-byte cap")]
    FetchTooLarge {
        /// The cap that the caller set on the request.
        limit: u64,
    },
    /// A response that declared a coding in `Content-Encoding` or
    /// `Transfer-Encoding`.
    ///
    /// The body of such a response holds bytes other than the bytes that the
    /// remote stores.
    ///
    /// A [`fetch::Error::ContentEncoded`](crate::fetch::Error::ContentEncoded)
    /// converts to this variant.
    #[error("response for {url} carries the coding {encoding}")]
    ContentEncoded {
        /// The URL that answered.
        url: String,
        /// The coding that the response declared.
        encoding: String,
    },
    /// An upload that failed after the fetcher gave its request to the
    /// connection.
    ///
    /// The server can have received the whole request and acted on it, so the
    /// outcome is unknown. The fetcher does not send the request again.
    ///
    /// A
    /// [`fetch::Error::UploadInterrupted`](crate::fetch::Error::UploadInterrupted)
    /// converts to this variant.
    #[error("upload to {url} interrupted: {message}")]
    UploadInterrupted {
        /// The URL that the request was sent to.
        url: String,
        /// The text that names what ended the upload.
        message: String,
    },
    /// A defective list of related commits, or attachments that are not
    /// complete.
    ///
    /// These calls give this error:
    ///
    /// - [`Transaction::write_commit`](crate::Transaction::write_commit) and
    ///   [`Transaction::check_attachments`](crate::Transaction::check_attachments),
    ///   for an entry of
    ///   [`CommitOptions::attachments`](crate::CommitOptions::attachments) with an
    ///   empty name, for two entries with the same name, and for an attachment
    ///   that is absent or partial. The calls check before the commit has a
    ///   checksum, so `commit` is `None`.
    /// - [`Repo::commit_add_composefs_metadata`](crate::Repo::commit_add_composefs_metadata),
    ///   for a defective field 2 of the source commit: an entry with an empty
    ///   name or with a checksum that is not 32 bytes, entries that are not
    ///   sorted by name, two entries with the same name, and an attachment
    ///   that is absent or partial. `commit` is the source commit.
    /// - [`Repo::read_commit_relations`](crate::Repo::read_commit_relations), for
    ///   an entry with an empty name or with a checksum that is not 32 bytes,
    ///   and for an `ostrya.related` value that is not a variant of type
    ///   `a(say)`. `commit` is the commit that the call reads.
    /// - [`Repo::open_composefs_image`](crate::Repo::open_composefs_image) and
    ///   [`Repo::add_composefs_supplement`](crate::Repo::add_composefs_supplement),
    ///   for an entry of field 2 or of `ostrya.related` with an empty name or
    ///   with a checksum that is not 32 bytes, for an `ostrya.related` value
    ///   that is not a variant of type `a(say)`, and for two entries of one
    ///   field with the name [`COMPOSEFS_RELATION`](crate::COMPOSEFS_RELATION).
    ///   `commit` is the commit that the call reads.
    /// - `Repo::read_oci_config`, for an entry of field 2 with an empty name or
    ///   with a checksum that is not 32 bytes, and for two entries with the
    ///   name `oci/config`. `commit` is the commit that the call reads.
    /// - [`Repo::write_commit_detached_metadata`](crate::Repo::write_commit_detached_metadata),
    ///   and [`Transaction::commit`](crate::Transaction::commit) for a dict
    ///   that
    ///   [`Transaction::set_commit_detached_metadata`](crate::Transaction::set_commit_detached_metadata)
    ///   queued, for an `ostrya.related` entry of the dict with one of these
    ///   defects. `commit` is the commit of the dict.
    /// - [`Repo::add_supplement`](crate::Repo::add_supplement) and
    ///   [`Transaction::add_supplement`](crate::Transaction::add_supplement),
    ///   for an empty name. `commit` is the commit that gets the supplement.
    /// - [`Repo::add_supplement`](crate::Repo::add_supplement),
    ///   and [`Transaction::commit`](crate::Transaction::commit) for an add
    ///   that
    ///   [`Transaction::add_supplement`](crate::Transaction::add_supplement)
    ///   queued, for a stored `ostrya.related` value with one of these
    ///   defects. `commit` is the commit that gets the supplement.
    /// - [`Repo::pull`](crate::Repo::pull),
    ///   [`Repo::pull_with_session`](crate::Repo::pull_with_session), and
    ///   [`Repo::pull_collection`](crate::Repo::pull_collection) from a
    ///   remote, for an entry of field 2 with an empty name or with a
    ///   checksum that is not 32 bytes. Also for an attachment, at each level,
    ///   that neither the remote, a localcache repository, nor the repository
    ///   holds. `commit` is the commit that holds the entry. For an
    ///   attachment, it is a commit of the lowest level that names the
    ///   attachment, the commit with the lowest checksum of that level, as
    ///   [`Repo::pull`](crate::Repo::pull) states in `# Attachments`.
    /// - [`Repo::pull_local`](crate::Repo::pull_local), and
    ///   [`Repo::pull_collection`](crate::Repo::pull_collection) from a local
    ///   repository, for an entry of field 2 with an empty name or with a
    ///   checksum that is not 32 bytes. Also for an attachment, at each level,
    ///   that neither a source nor the repository holds, that the first
    ///   source that holds it marks partial, or that the repository held
    ///   complete and no longer holds complete when the transaction opens.
    ///   `commit` is the commit that holds the entry. For an attachment, it
    ///   is the commit that first names the attachment.
    /// - `Repo::push`, `Repo::push_over_stream`, `Repo::push_to_bucket`, and
    ///   `Repo::export_stream`, for an entry of field 2 with an empty name or
    ///   with a checksum that is not 32 bytes, in a commit that the push or
    ///   the export reads: a source commit, a commit of the parent chain that
    ///   the push walks, a new commit of the export, or an attachment at each
    ///   level. Also for an attachment, at each level, that the local
    ///   repository does not hold or marks partial. `commit` is the commit
    ///   that holds the entry. For an absent or a partial attachment, it is
    ///   the commit that first names the attachment.
    /// - `Repo::push_onto` and `Repo::push_onto_over_stream`, for an entry of
    ///   field 2 with an empty name or with a checksum that is not 32 bytes,
    ///   in the local commit or in an attachment at each level, and for two
    ///   entries of field 2 of the local commit with one name or out of order
    ///   by name. Also for an attachment, at each level, that the local
    ///   repository does not hold or marks partial. `commit` is the commit
    ///   that holds the entry. For an absent or a partial attachment, it is
    ///   the commit that first names the attachment.
    /// - `Repo::receive`, `Repo::receive_selected`, `Repo::receive_stream`,
    ///   `Repo::receive_stream_to_commit`, and `ReceiveService::commit`, for
    ///   an entry of field 2 with an empty name or with a checksum that is not
    ///   32 bytes, in an attachment or a new commit that the repository holds
    ///   complete. `commit` is that held commit.
    /// - [`Repo::apply_static_delta`](crate::Repo::apply_static_delta) and
    ///   [`Repo::apply_static_delta_offline`](crate::Repo::apply_static_delta_offline),
    ///   for an entry of field 2 of the target commit with an empty name or
    ///   with a checksum that is not 32 bytes, and for an attachment that is
    ///   absent or partial. `commit` is the target commit.
    ///
    /// [`Repo::prune`](crate::Repo::prune) gives a
    /// [`RelationWarning`](crate::RelationWarning) with the same text in place
    /// of this error, and continues.
    #[error(
        "related commits in {field}{}: {reason}",
        .commit.map(|c| format!(" of commit {c}")).unwrap_or_default()
    )]
    InvalidRelations {
        /// The commit that holds the entries, or `None` for a commit that is
        /// not written yet.
        commit: Option<Checksum>,
        /// The field that holds the entries.
        field: crate::RelationField,
        /// The text that names the defect.
        reason: String,
    },
    /// A failure of a session of the wire protocol of
    /// [`ostrya-remote`](crate::remote).
    ///
    /// The push, the receive side, and the pull over ssh use this protocol.
    ///
    /// The causes are:
    ///
    /// - an error that the server side sent to the peer with its wire code
    /// - an `Abort` from the client ([`Aborted`](crate::remote::Error::Aborted))
    /// - an error of the session stream
    /// - on the client side, a push request that the client refuses
    ///   ([`InvalidInput`](crate::remote::Error::InvalidInput))
    /// - with the `s3` feature, an error response of an S3 server to a read
    ///   of the bucket client in a pull
    ///
    /// The variant is in every build.
    #[error(transparent)]
    Remote(#[from] crate::remote::Error),
    /// A static delta from `from` to `to` that the repository does not hold.
    ///
    /// No file resolves at its `deltas/<fanout>/<rest>` path. The message
    /// names the delta as the `ostree` command names it.
    #[error("Can't find delta {}", crate::delta::delta_hex_name(.from.as_ref(), .to))]
    StaticDeltaNotFound {
        /// The source commit, or `None` for a delta from scratch.
        from: Option<Checksum>,
        /// The target commit.
        to: Checksum,
    },
    /// A composefs image whose fs-verity digest is not the value of the
    /// `ostree.composefs.digest.v0` key of its commit.
    ///
    /// [`Repo::add_composefs_supplement`](crate::Repo::add_composefs_supplement)
    /// gives this error and writes nothing. The build of an image for a mount
    /// under [`VerityPolicy::Computed`](crate::VerityPolicy::Computed) also
    /// gives it, after it writes the image.
    #[error(
        "composefs image of commit {commit}: the commit records the digest {}, the image has {}",
        crate::composefs::digest_hex(.expected),
        crate::composefs::digest_hex(.actual)
    )]
    ComposefsDigestMismatch {
        /// The commit of the image.
        commit: Checksum,
        /// The digest that the commit records.
        expected: [u8; 32],
        /// The fs-verity digest of the image.
        actual: [u8; 32],
    },
    /// A composefs image commit that a commit names, with a defect of the
    /// image commit or of the way that the commit names it.
    ///
    /// [`Repo::open_composefs_image`](crate::Repo::open_composefs_image)
    /// gives this error. It does not try the next source.
    /// [`Repo::add_composefs_supplement`](crate::Repo::add_composefs_supplement)
    /// gives it with
    /// [`ComposefsImageDefect::NotSealed`](crate::ComposefsImageDefect::NotSealed).
    #[error(
        "composefs image of commit {commit}: {relation} {} names commit {image}, {defect}",
        crate::COMPOSEFS_RELATION
    )]
    InvalidComposefsImage {
        /// The commit that names the image commit.
        commit: Checksum,
        /// The field of `commit` that names the image commit.
        relation: crate::ComposefsImageSource,
        /// The checksum of the image commit.
        image: Checksum,
        /// The defect of the image commit. The box keeps the size of
        /// `Error` small.
        defect: Box<crate::ComposefsImageDefect>,
    },
    /// No media repository on the mounted volumes, or in the directory that
    /// the caller gave in place of the mount table.
    ///
    /// [`Repo::import_media`](crate::Repo::import_media) gives this error.
    #[error("no media repository found")]
    MediaNotFound {
        /// Each candidate that exists and that the media finder skipped, with
        /// the reason, in probe order.
        skipped: Vec<(std::path::PathBuf, crate::media::MediaSkip)>,
    },
    /// More than one media repository on the mounted volumes.
    ///
    /// [`Repo::import_media`](crate::Repo::import_media) gives this error.
    #[error(
        "more than one media repository: {}",
        .paths.iter().map(|path| path.display().to_string()).collect::<Vec<_>>().join(", ")
    )]
    AmbiguousMedia {
        /// The path of each media repository, in the order of the mount
        /// table.
        paths: Vec<std::path::PathBuf>,
    },
    /// An OCI image configuration that is not valid. The text names the
    /// defect, and the path of the field if the defect is in a field.
    ///
    /// [`OciConfig::parse`](crate::OciConfig::parse) and
    /// [`Transaction::write_oci_config_commit`](crate::Transaction::write_oci_config_commit)
    /// give this error.
    #[cfg(feature = "oci")]
    #[cfg_attr(docsrs, doc(cfg(feature = "oci")))]
    #[error("invalid OCI config: {0}")]
    InvalidOciConfig(String),
    /// An OCI config commit that a commit names, with a defect of the OCI
    /// config commit.
    ///
    /// [`Repo::read_oci_config`](crate::Repo::read_oci_config) gives this
    /// error.
    #[cfg(feature = "oci")]
    #[cfg_attr(docsrs, doc(cfg(feature = "oci")))]
    #[error(
        "OCI config of commit {commit}: attachment {} names commit {config}, {defect}",
        crate::OCI_CONFIG_RELATION
    )]
    InvalidOciConfigCommit {
        /// The commit that names the OCI config commit.
        commit: Checksum,
        /// The checksum of the OCI config commit.
        config: Checksum,
        /// The defect of the OCI config commit. The box keeps the size of
        /// `Error` small.
        defect: Box<crate::OciConfigDefect>,
    },
    /// The writer lock of a bucket repository that another writer holds.
    ///
    /// The take of the lock found a lock. A take with no break of the lock
    /// wrote only the probe key. After a break of the lock, the lock that
    /// the break deleted stays deleted. [`bucket`](crate::bucket) states the
    /// writer lock.
    #[cfg(feature = "s3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "s3")))]
    #[error(
        "the bucket repository {address} is locked: {}",
        crate::bucket::describe_locked(.holder.as_deref())
    )]
    BucketLocked {
        /// The address of the repository, `s3://BUCKET[/PREFIX]`.
        address: String,
        /// The holder that the lock names, or `None` if the lock was gone
        /// at the read after the take. A new run can then take the lock.
        holder: Option<Box<crate::bucket::LockHolder>>,
    },
    /// A writer lock of a bucket repository that another writer broke.
    ///
    /// A check or a release of the lock found a lock with another id, a
    /// lock that names no id, or no lock. A writer that gets this error
    /// stops before its next change.
    ///
    /// A release whose delete removed the lock, but whose answer did not
    /// arrive, sends the delete again. If another writer took the lock
    /// between the two requests, the release gives this error with the
    /// holder of the new lock, although the release removed the lock of this
    /// writer before the other writer took its own.
    #[cfg(feature = "s3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "s3")))]
    #[error(
        "the writer lock of {address} was broken: {}",
        crate::bucket::describe_lost(.holder.as_deref())
    )]
    BucketLockLost {
        /// The address of the repository, `s3://BUCKET[/PREFIX]`.
        address: String,
        /// The holder of the lock that the key holds, or `None` if the key
        /// holds no lock.
        holder: Option<Box<crate::bucket::LockHolder>>,
    },
    /// An S3 server that writes over an object in spite of
    /// `If-None-Match: *`.
    ///
    /// The writer lock gives no exclusion on such a server, so no writer
    /// runs on it. The probe of the take finds this before a request to the
    /// lock key, so the call wrote no lock, and a lock that the key holds
    /// does not change.
    #[cfg(feature = "s3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "s3")))]
    #[error(
        "the S3 server of {address} does not honor If-None-Match, so the writer lock gives no \
         exclusion and no writer can run on it; the run wrote no lock"
    )]
    BucketNoExclusion {
        /// The address of the repository, `s3://BUCKET[/PREFIX]`.
        address: String,
    },
    /// A repair of a bucket repository that failed after its first change.
    ///
    /// [`BucketRepo::fsck`](crate::bucket::BucketRepo::fsck) with
    /// [`delete`](crate::bucket::BucketFsckOptions::delete) gives this error
    /// if a step of the repair fails after the check of the lock before its
    /// first write. The repair is incomplete: the bucket can hold a
    /// partial-commit marker of a commit whose bad objects are still in the
    /// bucket. A push of such a commit then uploads no object for them and
    /// deletes the marker. Run the fsck with `delete` again before a push.
    #[cfg(feature = "s3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "s3")))]
    #[error(
        "the repair of the bucket repository {address} is incomplete: {error}; run the fsck \
         with delete again before a push"
    )]
    BucketRepairIncomplete {
        /// The address of the repository, `s3://BUCKET[/PREFIX]`.
        address: String,
        /// The report of the run: the findings, and each marker write and
        /// each delete that completed before the failure.
        report: Box<crate::bucket::BucketFsckReport>,
        /// The failure of the repair.
        #[source]
        error: Box<Error>,
    },
    /// A signed summary update of a bucket repository whose `summary` and
    /// `summary.sig` can fail to match.
    ///
    /// [`BucketRepo::update_summary`](crate::bucket::BucketRepo::update_summary)
    /// with a summary signer gives this error if the write of `summary.sig`
    /// fails after the write of `summary`, or if the write of `summary` fails
    /// with an unknown outcome. The bucket can then hold a `summary.sig`
    /// that does not cover its `summary`, or no `summary.sig`, and a pull
    /// that verifies the summary then refuses it. A summary update again
    /// with the same signers writes a matching pair. Before it gives this
    /// error, the update tries to release its lock, and drops an error of
    /// that release.
    #[cfg(feature = "s3")]
    #[cfg_attr(docsrs, doc(cfg(feature = "s3")))]
    #[error(
        "the summary update of the bucket repository {address} {}",
        crate::bucket::describe_summary_incomplete(*.summary_written, .error)
    )]
    BucketSummaryIncomplete {
        /// The address of the repository, `s3://BUCKET[/PREFIX]`.
        address: String,
        /// `true` if the server accepted the write of `summary` and the
        /// write of `summary.sig` failed. `false` if the write of `summary`
        /// failed with an unknown outcome: the HTTP client failed, or the
        /// last answer was 408, 429, or 5xx.
        summary_written: bool,
        /// The report of the update, as a success gives it, with the holder
        /// of a broken lock.
        report: Box<crate::bucket::BucketSummaryReport>,
        /// The failure of the write.
        #[source]
        error: Box<Error>,
    },
}

/// The maximum number of attachment names in the message of
/// [`Error::RevChainEntryNotFound`].
const LISTED_ATTACHMENTS: usize = 32;

/// Gives the text that names the attachments `names` of a commit in the
/// message of [`Error::RevChainEntryNotFound`].
///
/// The text names the first [`LISTED_ATTACHMENTS`] names in the stored
/// order, then the number of the other names.
fn describe_attachments(names: &[String]) -> String {
    if names.is_empty() {
        return "the commit has no attachments".to_owned();
    }
    let listed = names[..names.len().min(LISTED_ATTACHMENTS)].join(", ");
    match names.len().saturating_sub(LISTED_ATTACHMENTS) {
        0 => format!("its attachments are {listed}"),
        more => format!("its attachments are {listed}, and {more} more"),
    }
}

impl From<rustix::io::Errno> for Error {
    fn from(errno: rustix::io::Errno) -> Error {
        Error::Io(errno.into())
    }
}

/// Returns an [`Error::Io`] with the kind of `err` and the message
/// `<path>: <reason>`.
///
/// The reason is the text of `err` without a trailing ` (os error N)`.
pub(crate) fn io_error(path: &std::path::Path, err: impl Into<std::io::Error>) -> Error {
    let err = err.into();
    let reason = err.to_string();
    let reason = match reason.find(" (os error ") {
        Some(cut) => &reason[..cut],
        None => reason.as_str(),
    };
    Error::Io(std::io::Error::new(
        err.kind(),
        format!("{}: {reason}", path.display()),
    ))
}

impl From<ostrya_core::ParseRefError> for Error {
    /// Maps a ref that fails the ref-name rule to [`Error::InvalidRefspec`]
    /// with the text of the ref.
    fn from(err: ostrya_core::ParseRefError) -> Error {
        Error::InvalidRefspec(err.as_str().to_owned())
    }
}

impl From<ostrya_sign::Error> for Error {
    /// Maps a signing-engine error to the variant of the same name.
    ///
    /// A variant that this conversion does not name maps to
    /// [`Error::Signature`] with the message of the error.
    fn from(err: ostrya_sign::Error) -> Error {
        match err {
            ostrya_sign::Error::Signature(message) => Error::Signature(message),
            ostrya_sign::Error::InvalidFormat(message) => Error::InvalidFormat(message),
            ostrya_sign::Error::Core(e) => Error::Core(e),
            other => Error::Signature(other.to_string()),
        }
    }
}

impl From<ostrya_core::config::ConfigError> for Error {
    /// Maps a typed config error to the variant of the same name.
    ///
    /// A variant that this conversion does not name maps to
    /// [`Error::InvalidFormat`] with the message of the error.
    fn from(err: ostrya_core::config::ConfigError) -> Error {
        use ostrya_core::config::ConfigError as C;

        match err {
            C::Core(e) => Error::Core(e),
            C::InvalidFormat(message) => Error::InvalidFormat(message),
            C::InvalidInput(message) => Error::InvalidInput(message),
            other => Error::InvalidFormat(other.to_string()),
        }
    }
}

impl From<crate::fetch::Error> for Error {
    /// Maps a fetcher error to the variant of the same name.
    ///
    /// The variant gets the same fields, so the message stays the same. A
    /// variant that this conversion does not name maps to [`Error::Fetch`]
    /// with the message of the error.
    fn from(err: crate::fetch::Error) -> Error {
        use crate::fetch::Error as F;

        match err {
            F::Fetch(message) => Error::Fetch(message),
            F::HttpStatus { status, url, .. } => Error::HttpStatus { status, url },
            F::RedirectLimit { url, hops } => Error::RedirectLimit { url, hops },
            F::FetchTooLarge { limit } => Error::FetchTooLarge { limit },
            F::ContentEncoded { url, encoding } => Error::ContentEncoded { url, encoding },
            F::Unsupported(message) => Error::Unsupported(message),
            F::UploadInterrupted { url, message } => Error::UploadInterrupted { url, message },
            other => Error::Fetch(other.to_string()),
        }
    }
}

impl From<Error> for std::io::Error {
    /// Maps an error of this crate to the closest [`std::io::ErrorKind`].
    ///
    /// The I/O error holds the error as its payload, so its `Display` and its
    /// source chain stay. An [`Error::Io`] comes back unchanged.
    ///
    /// A variant gets a specific kind only if the standard set names the
    /// condition. A symlink loop maps to [`Other`](std::io::ErrorKind::Other),
    /// because `ErrorKind::FilesystemLoop` is unstable.
    ///
    /// Three fetch failures get their own kind:
    ///
    /// - An [`Error::HttpStatus`] of 404 maps to
    ///   [`NotFound`](std::io::ErrorKind::NotFound). A remote uses a 404 to
    ///   state that an object is absent.
    /// - A 401 and a 403 map to
    ///   [`PermissionDenied`](std::io::ErrorKind::PermissionDenied). Each
    ///   other status maps to [`Other`](std::io::ErrorKind::Other).
    /// - An [`Error::FetchTooLarge`] maps to
    ///   [`FileTooLarge`](std::io::ErrorKind::FileTooLarge).
    ///
    /// If a body grows past the cap while it streams, its read fails with the
    /// same `FileTooLarge` kind. The payload of that error is a message, so
    /// only the converted error downcasts to an error of this crate.
    fn from(err: Error) -> std::io::Error {
        use std::io::ErrorKind;

        let err = match err {
            Error::Io(e) => return e,
            other => other,
        };
        let kind = match &err {
            Error::PathNotFound { .. }
            | Error::DanglingSymlink { .. }
            | Error::ObjectNotFound { .. }
            | Error::MediaNotFound { .. }
            | Error::RefNotFound(_)
            | Error::RevChainEntryNotFound { .. }
            | Error::RemoteNotFound(_)
            | Error::StaticDeltaNotFound { .. }
            | Error::HttpStatus { status: 404, .. } => ErrorKind::NotFound,
            Error::HttpStatus {
                status: 401 | 403, ..
            } => ErrorKind::PermissionDenied,
            Error::FetchTooLarge { .. } => ErrorKind::FileTooLarge,
            Error::NotADirectory { .. } | Error::ReplaceFileWithDir(_) => ErrorKind::NotADirectory,
            Error::EntryExists { .. }
            | Error::MergeConflict(_)
            | Error::ReplaceDirWithFile(_)
            | Error::RemoteExists(_)
            | Error::RepoExists(_) => ErrorKind::AlreadyExists,
            Error::MutableTree(_) | Error::InvalidInput(_) => ErrorKind::InvalidInput,
            _ => ErrorKind::Other,
        };
        std::io::Error::new(kind, err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn io_error_converts_displays_and_chains() {
        let io = std::io::Error::new(std::io::ErrorKind::NotFound, "missing");
        let err: Error = io.into();
        assert!(matches!(err, Error::Io(_)));
        assert!(err.to_string().contains("i/o error"));
        assert!(std::error::Error::source(&err).is_some());
    }

    #[test]
    fn errors_convert_to_the_documented_io_kinds() {
        use std::io::ErrorKind;

        let path = || "usr/lib/modules".to_owned();
        let url = || "https://example.invalid/objects/ab.commit".to_owned();
        let cases: Vec<(Error, ErrorKind)> = vec![
            (Error::PathNotFound { path: path() }, ErrorKind::NotFound),
            (
                Error::DanglingSymlink {
                    path: path(),
                    target: "nowhere".into(),
                },
                ErrorKind::NotFound,
            ),
            (
                Error::ObjectNotFound {
                    checksum: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                    ty: ObjectType::Commit,
                },
                ErrorKind::NotFound,
            ),
            (
                Error::MediaNotFound {
                    skipped: Vec::new(),
                },
                ErrorKind::NotFound,
            ),
            (Error::RefNotFound("x/y".into()), ErrorKind::NotFound),
            (
                Error::RevChainEntryNotFound {
                    chain: "main#role/mp".into(),
                    step: 0,
                    commit: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                    entry: "role/mp".into(),
                    available: vec!["boot/uki".into()],
                },
                ErrorKind::NotFound,
            ),
            (
                Error::InvalidRevChain {
                    chain: "main#".into(),
                    reason: "an entry is empty".into(),
                },
                ErrorKind::Other,
            ),
            (
                Error::RevChainDuplicateEntry {
                    chain: "main#role/mp".into(),
                    step: 0,
                    commit: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                    entry: "role/mp".into(),
                },
                ErrorKind::Other,
            ),
            (
                Error::PartialCommit {
                    commit: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                    step: None,
                },
                ErrorKind::Other,
            ),
            (
                Error::RevChainStepRefused {
                    chain: "main#role/mp".into(),
                    step: 0,
                    commit: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                    entry: "role/mp".into(),
                    cause: "unsigned".into(),
                },
                ErrorKind::Other,
            ),
            (Error::RemoteNotFound("origin".into()), ErrorKind::NotFound),
            (
                Error::StaticDeltaNotFound {
                    from: None,
                    to: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                },
                ErrorKind::NotFound,
            ),
            (
                Error::NotADirectory { path: path() },
                ErrorKind::NotADirectory,
            ),
            (
                Error::ReplaceFileWithDir("etc".into()),
                ErrorKind::NotADirectory,
            ),
            (
                Error::EntryExists { path: path() },
                ErrorKind::AlreadyExists,
            ),
            (
                Error::MergeConflict("file differs at a".into()),
                ErrorKind::AlreadyExists,
            ),
            (
                Error::ReplaceDirWithFile("etc".into()),
                ErrorKind::AlreadyExists,
            ),
            (
                Error::RemoteExists("origin".into()),
                ErrorKind::AlreadyExists,
            ),
            (Error::RepoExists("repo".into()), ErrorKind::AlreadyExists),
            (
                Error::MutableTree("bad name".into()),
                ErrorKind::InvalidInput,
            ),
            (
                Error::InvalidInput("depth -2 is below -1".into()),
                ErrorKind::InvalidInput,
            ),
            (Error::SymlinkLoop { path: path() }, ErrorKind::Other),
            (
                Error::NotARef {
                    name: "origin:main".into(),
                    reason: "is not a regular file".into(),
                },
                ErrorKind::Other,
            ),
            (Error::Staging("directory is gone".into()), ErrorKind::Other),
            (
                Error::HttpStatus {
                    status: 404,
                    url: url(),
                },
                ErrorKind::NotFound,
            ),
            (
                Error::HttpStatus {
                    status: 401,
                    url: url(),
                },
                ErrorKind::PermissionDenied,
            ),
            (
                Error::HttpStatus {
                    status: 403,
                    url: url(),
                },
                ErrorKind::PermissionDenied,
            ),
            (
                Error::HttpStatus {
                    status: 400,
                    url: url(),
                },
                ErrorKind::Other,
            ),
            (
                Error::HttpStatus {
                    status: 429,
                    url: url(),
                },
                ErrorKind::Other,
            ),
            (
                Error::HttpStatus {
                    status: 500,
                    url: url(),
                },
                ErrorKind::Other,
            ),
            (
                Error::HttpStatus {
                    status: 502,
                    url: url(),
                },
                ErrorKind::Other,
            ),
            (
                Error::FetchTooLarge { limit: 4096 },
                ErrorKind::FileTooLarge,
            ),
            (
                Error::ContentEncoded {
                    url: url(),
                    encoding: "gzip".into(),
                },
                ErrorKind::Other,
            ),
        ];

        for (err, expected) in cases {
            let rendered = err.to_string();
            let io: std::io::Error = err.into();
            assert_eq!(io.kind(), expected, "kind for {rendered}");
            assert_eq!(io.to_string(), rendered, "the message survives");
        }
    }

    #[test]
    fn an_io_error_converts_back_unchanged() {
        use std::io::ErrorKind;

        let err = Error::Io(std::io::Error::new(ErrorKind::PermissionDenied, "nope"));
        let io: std::io::Error = err.into();
        assert_eq!(io.kind(), ErrorKind::PermissionDenied);
        assert_eq!(io.to_string(), "nope");
    }

    #[test]
    fn a_signing_error_maps_to_its_namesake() {
        let err = Error::from(ostrya_sign::Error::Signature("refused".into()));
        assert!(
            matches!(&err, Error::Signature(m) if m == "refused"),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            ostrya_sign::Error::Signature("refused".into()).to_string()
        );

        let err = Error::from(ostrya_sign::Error::InvalidFormat("not a dict".into()));
        assert!(
            matches!(&err, Error::InvalidFormat(m) if m == "not a dict"),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            ostrya_sign::Error::InvalidFormat("not a dict".into()).to_string()
        );

        let core = ostrya_core::Error::InvalidBase64("truncated group");
        let err = Error::from(ostrya_sign::Error::Core(core.clone()));
        assert!(matches!(&err, Error::Core(e) if *e == core), "{err}");
        assert_eq!(err.to_string(), ostrya_sign::Error::Core(core).to_string());
    }

    #[test]
    fn a_config_error_maps_to_its_namesake() {
        use ostrya_core::config::ConfigError as C;

        let core = ostrya_core::Error::KeyFile("value 'x' for core.fsync is not a boolean".into());
        let err = Error::from(C::Core(core.clone()));
        assert!(matches!(&err, Error::Core(e) if *e == core), "{err}");
        assert_eq!(err.to_string(), C::Core(core).to_string());

        let err = Error::from(C::InvalidFormat("[core] fsync is empty".into()));
        assert!(
            matches!(&err, Error::InvalidFormat(m) if m == "[core] fsync is empty"),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            C::InvalidFormat("[core] fsync is empty".into()).to_string()
        );

        let err = Error::from(C::InvalidInput("no section".into()));
        assert!(
            matches!(&err, Error::InvalidInput(m) if m == "no section"),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            C::InvalidInput("no section".into()).to_string()
        );
    }

    #[test]
    fn a_fetch_error_maps_to_its_namesake() {
        use crate::fetch::Error as F;
        use std::io::ErrorKind;

        let url = || "https://example.invalid/objects/ab.commit".to_owned();
        let cases: Vec<(F, ErrorKind)> = vec![
            (F::Fetch("connection reset".into()), ErrorKind::Other),
            (
                F::HttpStatus {
                    status: 404,
                    url: url(),
                    response: None,
                },
                ErrorKind::NotFound,
            ),
            (
                F::HttpStatus {
                    status: 401,
                    url: url(),
                    response: None,
                },
                ErrorKind::PermissionDenied,
            ),
            (
                F::HttpStatus {
                    status: 403,
                    url: url(),
                    response: None,
                },
                ErrorKind::PermissionDenied,
            ),
            (
                F::HttpStatus {
                    status: 500,
                    url: url(),
                    response: None,
                },
                ErrorKind::Other,
            ),
            (
                F::RedirectLimit {
                    url: url(),
                    hops: 10,
                },
                ErrorKind::Other,
            ),
            (F::FetchTooLarge { limit: 4096 }, ErrorKind::FileTooLarge),
            (
                F::ContentEncoded {
                    url: url(),
                    encoding: "gzip".into(),
                },
                ErrorKind::Other,
            ),
            (F::Unsupported("proxy url".into()), ErrorKind::Other),
            (
                F::UploadInterrupted {
                    url: url(),
                    message: "connection reset".into(),
                },
                ErrorKind::Other,
            ),
        ];

        for (fetch, expected) in cases {
            let rendered = fetch.to_string();
            let namesake = match &fetch {
                F::Fetch(m) => Error::Fetch(m.clone()),
                F::HttpStatus { status, url, .. } => Error::HttpStatus {
                    status: *status,
                    url: url.clone(),
                },
                F::RedirectLimit { url, hops } => Error::RedirectLimit {
                    url: url.clone(),
                    hops: *hops,
                },
                F::FetchTooLarge { limit } => Error::FetchTooLarge { limit: *limit },
                F::ContentEncoded { url, encoding } => Error::ContentEncoded {
                    url: url.clone(),
                    encoding: encoding.clone(),
                },
                F::Unsupported(m) => Error::Unsupported(m.clone()),
                F::UploadInterrupted { url, message } => Error::UploadInterrupted {
                    url: url.clone(),
                    message: message.clone(),
                },
                other => panic!("no namesake for {other:?}"),
            };
            let err = Error::from(fetch);
            assert_eq!(format!("{err:?}"), format!("{namesake:?}"));
            assert_eq!(err.to_string(), rendered);
            let io = std::io::Error::from(err);
            assert_eq!(io.kind(), expected, "kind for {rendered}");
            assert_eq!(io.to_string(), rendered);
        }
    }

    #[test]
    fn not_a_ref_shows_the_name_and_the_reason() {
        let err = Error::NotARef {
            name: "@org.example.Os:main".into(),
            reason: "is not a regular file".into(),
        };
        assert_eq!(
            err.to_string(),
            "not a ref: @org.example.Os:main: is not a regular file"
        );
        assert!(std::error::Error::source(&err).is_none());
    }

    /// The message of a refused step names the revision chain, the entry, the
    /// commit, and the cause, and the cause is the source of the error.
    #[test]
    fn a_refused_step_names_the_step_and_keeps_the_cause() {
        let commit = Checksum::from_hex(&"ab".repeat(32)).unwrap();
        let err = Error::RevChainStepRefused {
            chain: "main#role/mp".into(),
            step: 0,
            commit,
            entry: "role/mp".into(),
            cause: "no signature".into(),
        };
        assert_eq!(
            err.to_string(),
            format!(
                "revision chain main#role/mp: step role/mp to commit {commit} was refused: no signature"
            )
        );
        let source = std::error::Error::source(&err).unwrap();
        assert_eq!(source.to_string(), "no signature");
    }

    /// The message of a missing entry names at most 32 attachments, then
    /// the number of the other names.
    #[test]
    fn a_missing_entry_lists_at_most_32_attachment_names() {
        let names = |count: usize| -> Vec<String> { (0..count).map(|n| format!("a{n}")).collect() };
        let message = |available: Vec<String>| {
            Error::RevChainEntryNotFound {
                chain: "main#x".into(),
                step: 0,
                commit: Checksum::from_hex(&"ab".repeat(32)).unwrap(),
                entry: "x".into(),
                available,
            }
            .to_string()
        };
        let prefix = format!(
            "revision chain main#x: commit {} has no attachment x; ",
            "ab".repeat(32)
        );

        assert_eq!(
            message(Vec::new()),
            format!("{prefix}the commit has no attachments")
        );
        assert_eq!(
            message(names(32)),
            format!("{prefix}its attachments are {}", names(32).join(", "))
        );
        assert_eq!(
            message(names(33)),
            format!(
                "{prefix}its attachments are {}, and 1 more",
                names(32).join(", ")
            )
        );
        assert_eq!(
            message(names(1000)),
            format!(
                "{prefix}its attachments are {}, and 968 more",
                names(32).join(", ")
            )
        );
    }

    #[test]
    fn format_and_unsupported_have_no_source() {
        let err = Error::InvalidFormat("bad header".into());
        assert!(err.to_string().contains("invalid format"));
        assert!(std::error::Error::source(&err).is_none());

        let err = Error::Unsupported("mode".into());
        assert!(err.to_string().contains("unsupported"));
        assert!(std::error::Error::source(&err).is_none());
    }
}
