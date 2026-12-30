//! Commit objects and the detached metadata of a commit.
//!
//! - [`Transaction::write_commit`] stages a commit object over a root tree,
//!   with the options in [`CommitOptions`].
//! - [`Transaction::check_attachments`] checks the attachments of a new commit
//!   before the tree is built, and gives a [`CheckedAttachments`].
//!   [`Transaction::write_commit_checked`] stages the commit with these
//!   attachments and does not check them again.
//! - [`Repo::read_commit_detached_metadata`] and
//!   [`Repo::write_commit_detached_metadata`] read and write the detached
//!   metadata of a commit.
//! - [`Repo::read_commit_relations`] reads the related commits of a commit:
//!   the attachments and the supplements.
//! - [`Repo::add_supplement`] adds a supplement to a commit.

use std::collections::HashMap;
use std::io::Write;

use ostrya_core::sizes::SizeEntry;
use ostrya_core::{
    Checksum, Commit, DirMeta, DirTree, ObjectType, RepoMode, Type, Value, Xattrs, loose_path,
    to_bytes,
};

use crate::config::repo;
use crate::error::{Error, Result};
use crate::file::{FileKind, FileObject, Payload};
use crate::read::CommitState;
use crate::related::{self, CommitRelations, RelationField};
use crate::repo::Repo;
use crate::repo_fs::{FsError, FsResultExt, Publish, RepoDir, TempFile};
use crate::transaction::Transaction;
use crate::tree::RepoTree;

pub use ostrya_core::commit_metadata;

/// The type string of a metadata dict: the detached metadata, and the commit
/// metadata inside the commit tuple.
const METADATA_SIGNATURE: &str = "a{sv}";
/// The type of the `ostree.sizes` value: an array of packed byte buffers.
const SIZES_SIGNATURE: &str = "aay";
/// The metadata key of the size records.
const SIZES_KEY: &str = "ostree.sizes";
/// The permission bits of a `.commitmeta` file: the `0644` of each metadata
/// object.
const COMMITMETA_MODE: u32 = 0o644;
/// The mode of the root directory of a commit that
/// [`Transaction::stage_single_file_commit`] stages.
pub(crate) const ROOT_DIR_MODE: u32 = 0o040755;

/// The defect of a commit whose tree must hold one regular file alone, from
/// [`Repo::open_single_file_blocking`].
pub(crate) enum SingleFileDefect {
    /// The repository does not hold the commit.
    Absent,
    /// The repository marks the commit partial.
    Partial,
    /// The root directory holds no entry of the name of the file.
    NoFile,
    /// The entry of the name of the file is a directory or a symlink.
    NotRegular,
    /// The root directory holds another entry. The value is its name.
    ExtraEntry(String),
}

/// The options of [`Transaction::write_commit`] and
/// [`Transaction::write_commit_checked`].
///
/// Each field is optional. If `metadata` is set, it must be an `a{sv}` dict
/// value. Its entries appear in the commit in insertion order. A caller that
/// reproduces a commit of the `ostree` command byte for byte supplies the
/// binding keys in the observed order of that command.
#[derive(Debug, Default, Clone)]
pub struct CommitOptions {
    /// The parent commit, or `None` for a root commit.
    pub parent: Option<Checksum>,
    /// The subject of the commit, or an empty string if `None`.
    pub subject: Option<String>,
    /// The body of the commit, or an empty string if `None`.
    pub body: Option<String>,
    /// The commit time in seconds since the Unix epoch, UTC.
    ///
    /// If the value is `None` and `SOURCE_DATE_EPOCH` is set, the commit uses
    /// that variable. If both are absent, the commit uses the current time.
    pub timestamp: Option<u64>,
    /// The `a{sv}` metadata dict, or `None` for an empty dict.
    pub metadata: Option<Value>,
    /// The attachments of the commit: the name and the checksum of each
    /// commit that field 2 of the commit object names.
    ///
    /// The name has the form `<class>/<name>` by convention, for example
    /// `container/fe`. The write sorts the entries by name in byte order, so
    /// one set of entries gives one commit checksum. It refuses an empty name
    /// and two entries with the same name. Each attachment must be complete
    /// in the repository or in the writing transaction. An attachment can have
    /// attachments of its own. [`Transaction::write_commit`] states the rule.
    ///
    /// [`Transaction::write_commit_checked`] refuses a list that is not
    /// empty. The [`CheckedAttachments`] that it takes gives the attachments.
    ///
    /// A local prune keeps the attachments of each commit that it reaches.
    /// [`Repo::prune`], "Related commits", states the rules.
    pub attachments: Vec<(String, Checksum)>,
}

/// The attachments of a new commit, after the checks of
/// [`Transaction::check_attachments`].
///
/// [`Transaction::check_attachments`] gives it, and
/// [`Transaction::write_commit_checked`] takes it. It holds the entries sorted
/// by name in byte order, and it borrows the transaction that checked them.
/// [`add`](CheckedAttachments::add) checks one more entry and adds it. A drop
/// writes and removes nothing.
///
/// While the value lives, the calls that take the transaction as `&mut self`
/// or by value do not compile: [`set_fsync`](Transaction::set_fsync),
/// [`set_per_object_fsync`](Transaction::set_per_object_fsync),
/// [`set_generate_sizes`](Transaction::set_generate_sizes),
/// [`commit`](Transaction::commit), and [`abort`](Transaction::abort). Call
/// the setters before [`check_attachments`](Transaction::check_attachments).
#[must_use = "write_commit_checked takes the checked attachments"]
pub struct CheckedAttachments<'txn> {
    txn: &'txn Transaction,
    /// The entries, sorted by name in byte order.
    entries: Vec<(String, Checksum)>,
}

impl std::fmt::Debug for CheckedAttachments<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CheckedAttachments")
            .field("entries", &self.entries)
            .finish_non_exhaustive()
    }
}

impl CheckedAttachments<'_> {
    /// Checks the attachment `name` that names the commit `checksum`, and adds
    /// it to the entries.
    ///
    /// The call checks the new entry alone, as
    /// [`Transaction::check_attachments`] checks each entry: it refuses an
    /// empty name and a name that the entries hold already, and the commit
    /// must be complete in the repository or in the transaction. The call
    /// does not check the other entries again. A commit that the transaction
    /// stages, for example with [`Transaction::write_composefs_commit`],
    /// passes. A commit that the repository marks partial is refused. On a
    /// refusal, the entries do not change.
    ///
    /// The entries stay sorted by name in byte order.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRelations`] with no commit, if `name` is empty, if
    ///   the entries hold `name` already, or if the commit `checksum` is
    ///   absent or partial.
    /// - The other errors of [`Transaction::check_attachments`].
    pub async fn add(&mut self, name: &str, checksum: &Checksum) -> Result<()> {
        let refused = |reason: String| Error::InvalidRelations {
            commit: None,
            field: RelationField::Attachments,
            reason,
        };
        if name.is_empty() {
            return Err(refused("the new entry has an empty name".to_owned()));
        }
        let Err(index) = self
            .entries
            .binary_search_by(|(entry, _)| entry.as_str().cmp(name))
        else {
            return Err(refused(format!("two entries have the name {name}")));
        };
        let entry = (name.to_owned(), *checksum);
        related::check_attachments(self.txn, None, [&entry]).await?;
        self.entries.insert(index, entry);
        Ok(())
    }
}

/// Methods that write a commit object.
impl Transaction {
    /// Stages a commit object over the tree `root` and returns its checksum.
    ///
    /// The call stages the commit in the same way as other metadata objects.
    /// The root dirtree and the root dirmeta come from `root`. The other
    /// fields come from `opts`.
    ///
    /// The metadata dict is `opts.metadata`, or an empty dict if it is `None`.
    /// The call adds no key of its own except `ostree.sizes`. The binding keys
    /// `ostree.ref-binding` and `ostree.collection-binding` are normal
    /// metadata entries that the caller supplies.
    ///
    /// # `ostree.sizes`
    ///
    /// The commit gets the `ostree.sizes` key if the transaction generates
    /// sizes and the repository is in archive mode. A file system ingest under
    /// [`GENERATE_SIZES`](crate::CommitModifierFlags::GENERATE_SIZES) turns
    /// size generation on. [`set_generate_sizes`](Transaction::set_generate_sizes)
    /// sets it for the whole transaction.
    ///
    /// The key is the last metadata entry, as in a commit of the `ostree`
    /// command. Its records cover the objects that the committed root reaches,
    /// and no other objects:
    ///
    /// - the root dirmeta
    /// - each dirtree
    /// - each subdirectory dirmeta
    /// - each file entry
    ///
    /// The commit object is not in the list, because the walk starts below it.
    /// If a transaction stages more than one commit, the key of each commit
    /// holds the objects that this commit reaches. If the caller uses
    /// [`begin_tree_source`](Transaction::begin_tree_source), the key holds the
    /// objects of the last tree source and the directory objects.
    ///
    /// The call walks the committed tree at commit time. An object that the
    /// transaction staged uses the size record that the transaction kept. An
    /// object that deduplicated against `objects/` gets its sizes from its
    /// loose object. As in a commit of the `ostree` command, an incremental
    /// commit also lists the objects that existed before.
    ///
    /// In each other mode the call writes no key. The bytes of the commit are
    /// the same with and without the request.
    ///
    /// # Attachments
    ///
    /// Field 2 of the commit object holds the entries of `opts.attachments`,
    /// sorted by name in byte order. The call refuses an entry with an empty
    /// name and two entries with the same name. It checks nothing else in a
    /// name.
    ///
    /// Each attachment must be complete: this transaction stages its commit
    /// object or the repository holds it, and the repository holds no
    /// `state/<checksum>.commitpartial` marker for it. An attachment that this
    /// transaction writes must be staged before the call that names it. The
    /// check is shallow: it reads no attachment of an attachment. An
    /// attachment can have attachments, a parent, and supplements of its own.
    ///
    /// The call checks the attachments as
    /// [`check_attachments`](Transaction::check_attachments) does, after the timestamp
    /// and before it serializes the commit. On a refusal, it writes nothing
    /// and the transaction stays open.
    ///
    /// A caller that checks the attachments before it builds the tree calls
    /// [`check_attachments`](Transaction::check_attachments) and then
    /// [`write_commit_checked`](Transaction::write_commit_checked). Then each
    /// attachment is checked one time.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRelations`] if an entry of `opts.attachments` has an empty
    ///   name, if two entries have the same name, or if an attachment is
    ///   absent or partial.
    /// - [`Error::Core`] if the commit tuple of an attachment does not frame,
    ///   or if its field 2 does not decode.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails.
    /// - [`Error::InvalidFormat`] if `opts.timestamp` is `None` and
    ///   `SOURCE_DATE_EPOCH` is not a count of seconds.
    /// - [`Error::InvalidFormat`] if the call reads the system clock and the
    ///   clock is before the Unix epoch.
    /// - [`Error::InvalidFormat`] if the call adds `ostree.sizes` and
    ///   `opts.metadata` is not an array value.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::Core`] if the commit does not serialize: `opts.metadata` is
    ///   not an `a{sv}` dict, a string holds an interior NUL byte, or the
    ///   metadata nests too deep.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` in the
    ///   repository config is malformed.
    /// - [`Error::Core`] if the call adds `ostree.sizes` and a dirtree that
    ///   the commit reaches does not parse.
    /// - [`Error::ObjectNotFound`] if the call adds `ostree.sizes` and an
    ///   object that the commit reaches is in neither the staging directory
    ///   nor `objects/`.
    /// - The errors of [`load_file`](Repo::load_file) if the call adds
    ///   `ostree.sizes` and a file object from `objects/` does not load.
    /// - [`Error::InsufficientFreeSpace`] if the commit object needs more
    ///   space than the free-space budget of the transaction holds.
    /// - [`Error::InvalidFormat`] if the call adds `ostree.sizes` and a
    ///   dirtree that the commit reaches is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_commit(&self, mut opts: CommitOptions, root: &RepoTree) -> Result<Checksum> {
        self.resolve_commit_options(&mut opts)?;
        let checked = self
            .check_owned_attachments(std::mem::take(&mut opts.attachments))
            .await?;
        opts.attachments = checked.entries;
        self.write_commit_unchecked(opts, root).await
    }

    /// Stages a commit object over the tree `root` with the attachments
    /// `attachments`, and returns its checksum.
    ///
    /// The call writes the commit as [`write_commit`](Transaction::write_commit)
    /// does. Field 2 of the commit object holds the entries of `attachments`,
    /// sorted by name in byte order. `opts.attachments` must be empty. For the
    /// same inputs, the call and `write_commit` give the same commit.
    ///
    /// The call does not check the attachments again.
    /// [`check_attachments`](Transaction::check_attachments) and
    /// [`CheckedAttachments::add`] checked them. A process
    /// outside the transaction can make an attachment partial or absent after
    /// that check: for example, an fsck, which takes no repository lock, or a
    /// prune in a repository with `[core] locking=false`. The call does not
    /// refuse such an attachment, and an fsck reports it.
    ///
    /// # Errors
    ///
    /// The call checks the origin of `attachments`, then `opts.attachments`, then the
    /// timestamp. On these refusals, it writes nothing and the transaction
    /// stays open.
    ///
    /// - [`Error::InvalidInput`] if `attachments` comes from another transaction.
    /// - [`Error::InvalidInput`] if `opts.attachments` is not empty.
    /// - [`Error::Unsupported`] if `[ex-integrity] fsverity` is `yes` and the
    ///   fs-verity seal fails.
    /// - [`Error::InvalidFormat`] if `opts.timestamp` is `None` and
    ///   `SOURCE_DATE_EPOCH` is not a count of seconds.
    /// - [`Error::InvalidFormat`] if the call reads the system clock and the
    ///   clock is before the Unix epoch.
    /// - [`Error::InvalidFormat`] if the call adds `ostree.sizes` and
    ///   `opts.metadata` is not an array value.
    /// - [`Error::InvalidFormat`] if `[ex-integrity] fsverity` or
    ///   `[ex-integrity] composefs` in the repository config is malformed.
    /// - [`Error::Core`] if the commit does not serialize: `opts.metadata` is
    ///   not an `a{sv}` dict, a string holds an interior NUL byte, or the
    ///   metadata nests too deep.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` in the
    ///   repository config is malformed.
    /// - [`Error::Core`] if the call adds `ostree.sizes` and a dirtree that
    ///   the commit reaches does not parse.
    /// - [`Error::ObjectNotFound`] if the call adds `ostree.sizes` and an
    ///   object that the commit reaches is in neither the staging directory
    ///   nor `objects/`.
    /// - The errors of [`load_file`](Repo::load_file) if the call adds
    ///   `ostree.sizes` and a file object from `objects/` does not load.
    /// - [`Error::InsufficientFreeSpace`] if the commit object needs more
    ///   space than the free-space budget of the transaction holds.
    /// - [`Error::InvalidFormat`] if the call adds `ostree.sizes` and a
    ///   dirtree that the commit reaches is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_commit_checked(
        &self,
        mut opts: CommitOptions,
        attachments: CheckedAttachments<'_>,
        root: &RepoTree,
    ) -> Result<Checksum> {
        if !std::ptr::eq(attachments.txn, self) {
            return Err(Error::InvalidInput(
                "the checked attachments come from another transaction".into(),
            ));
        }
        if !opts.attachments.is_empty() {
            return Err(Error::InvalidInput(
                "the commit options name attachments; the checked attachments give them".into(),
            ));
        }
        self.resolve_commit_options(&mut opts)?;
        opts.attachments = attachments.entries;
        self.write_commit_unchecked(opts, root).await
    }

    /// Sets `opts.timestamp` to the commit time.
    ///
    /// [`write_commit`](Transaction::write_commit) and
    /// [`write_commit_checked`](Transaction::write_commit_checked) make this
    /// step before they write.
    fn resolve_commit_options(&self, opts: &mut CommitOptions) -> Result<()> {
        let timestamp = ostrya_core::commit_timestamp(opts.timestamp)
            .map_err(|e| Error::InvalidFormat(e.to_string()))?;
        opts.timestamp = Some(timestamp);
        Ok(())
    }

    /// Checks the attachments `attachments` of a new commit, as
    /// [`write_commit`](Transaction::write_commit) checks
    /// [`CommitOptions::attachments`].
    ///
    /// The call refuses an entry with an empty name and two entries with the
    /// same name. Then it checks each attachment in the byte order of the
    /// names: the attachment must be complete in the repository or in this
    /// transaction. The call reads no attachment of an attachment.
    /// [`write_commit`](Transaction::write_commit) states the rules and runs
    /// the same checks. The call does not change `attachments` and writes
    /// nothing.
    ///
    /// The call reads no tree. A caller can call it before it builds a large
    /// tree, so that a refused attachment stops the work before the build.
    ///
    /// Returns the checked entries, sorted by name in byte order.
    /// [`write_commit_checked`](Transaction::write_commit_checked) takes them
    /// and writes the commit with no second check.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRelations`] with no commit, if an entry of `attachments`
    ///   has an empty name, if two entries have the same name, or if an
    ///   attachment is absent or partial.
    /// - [`Error::Core`] if the commit tuple of an attachment does not frame,
    ///   or if its field 2 does not decode.
    /// - [`Error::InvalidFormat`] if the commit object of an attachment with no
    ///   partial marker is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn check_attachments(
        &self,
        attachments: &[(String, Checksum)],
    ) -> Result<CheckedAttachments<'_>> {
        self.check_owned_attachments(attachments.to_vec()).await
    }

    /// Checks the attachments `attachments` as
    /// [`check_attachments`](Transaction::check_attachments) does, and keeps the
    /// entries in the result with no copy.
    async fn check_owned_attachments(
        &self,
        attachments: Vec<(String, Checksum)>,
    ) -> Result<CheckedAttachments<'_>> {
        let entries = related::sorted_new(attachments)?;
        related::check_attachments(self, None, &entries).await?;
        Ok(CheckedAttachments { txn: self, entries })
    }

    /// Writes a commit as [`write_commit`](Transaction::write_commit) does,
    /// with no check of the attachments.
    ///
    /// Field 2 holds the entries of `opts.attachments` in the given order.
    /// [`write_commit`](Transaction::write_commit) and
    /// [`write_commit_checked`](Transaction::write_commit_checked) call it
    /// with the sorted entries after the check. The anchor commit of a
    /// summary uses this path, because it has no attachment.
    pub(crate) async fn write_commit_unchecked(
        &self,
        opts: CommitOptions,
        root: &RepoTree,
    ) -> Result<Checksum> {
        let timestamp = ostrya_core::commit_timestamp(opts.timestamp)
            .map_err(|e| Error::InvalidFormat(e.to_string()))?;
        let mut metadata = opts.metadata.unwrap_or_else(|| Value::Array(Vec::new()));

        if self.generate_sizes() && self.repo().mode().is_archive() {
            let entries = self.reachable_size_entries(root).await?;
            let packed = ostrya_core::sizes::pack_sizes(entries);
            let elements = packed.into_iter().map(Value::Bytes).collect();
            let sizes_type = Type::parse(SIZES_SIGNATURE).map_err(ostrya_core::Error::from)?;
            let sizes = Value::variant(sizes_type, Value::Array(elements));
            append_dict_entry(&mut metadata, SIZES_KEY, sizes)?;
        }

        let commit = Commit {
            metadata,
            parent: opts.parent,
            related: opts
                .attachments
                .into_iter()
                .map(|(name, checksum)| (name, checksum.as_bytes().to_vec()))
                .collect(),
            subject: opts.subject.unwrap_or_default(),
            body: opts.body.unwrap_or_default(),
            timestamp,
            root_dirtree: *root.dirtree_checksum(),
            root_dirmeta: *root.dirmeta_checksum(),
        };
        let bytes = commit.serialize()?;
        self.write_metadata(ObjectType::Commit, None, &bytes).await
    }

    /// Stages a commit of a fixed shape whose tree holds the file `name`
    /// alone, and returns the checksum of the commit.
    ///
    /// - The root directory is `0:0` with the mode [`ROOT_DIR_MODE`] and no
    ///   xattrs. `file` is the checksum of the file object of `name`.
    /// - The commit has the subject `subject`, an empty body, the timestamp 0,
    ///   no parent, no metadata key, and no related entry. It gets no
    ///   `ostree.sizes` key, also if the transaction generates the sizes.
    ///
    /// The call keeps a partial marker of the commit.
    ///
    /// The caller stages `file` one time before the call. The call takes the
    /// records of the file and of the three metadata objects out of the
    /// `ostree.sizes` scope after the last write. The docs of
    /// [`begin_tree_source`](Transaction::begin_tree_source) state when the
    /// commit then adds nothing to the key of another commit.
    pub(crate) async fn stage_single_file_commit(
        &self,
        name: &str,
        file: Checksum,
        subject: &str,
    ) -> Result<Checksum> {
        let root_dirmeta = self
            .write_dirmeta(&DirMeta {
                uid: 0,
                gid: 0,
                mode: ROOT_DIR_MODE,
                xattrs: Xattrs::empty(),
            })
            .await?;
        let tree = DirTree {
            files: vec![(name.to_owned(), file)],
            dirs: Vec::new(),
        };
        let root_dirtree = self
            .write_metadata_owned(ObjectType::DirTree, None, tree.serialize()?)
            .await?;
        let commit = Commit {
            metadata: Value::Array(Vec::new()),
            parent: None,
            related: Vec::new(),
            subject: subject.to_owned(),
            body: String::new(),
            timestamp: 0,
            root_dirtree,
            root_dirmeta,
        };
        let commit = self
            .write_metadata_owned(ObjectType::Commit, None, commit.serialize()?)
            .await?;
        self.leave_size_scope(&[file, root_dirmeta, root_dirtree, commit]);
        Ok(commit)
    }

    /// Builds the `ostree.sizes` entries for `root`.
    ///
    /// The list has one record for each object that the committed root
    /// reaches. It holds the objects that this transaction staged and the
    /// objects that deduplicated against `objects/`. A staged object uses the
    /// size record that the transaction kept. A deduplicated object gets its
    /// sizes from its loose object. The commit object is not in the list,
    /// because the walk starts below it.
    async fn reachable_size_entries(&self, root: &RepoTree) -> Result<Vec<SizeEntry>> {
        let reachable = self.reachable_objects(root).await?;
        let staged: HashMap<Checksum, SizeEntry> = self
            .size_entries()
            .into_iter()
            .map(|entry| (entry.checksum, entry))
            .collect();
        let mut entries = Vec::with_capacity(reachable.len());
        for (checksum, ty) in reachable {
            // If a commit comes from several tree sources, the key holds the
            // objects of the last source and the directory objects that the
            // serialization wrote. See `Transaction::begin_tree_source`.
            if !self.in_size_scope(&checksum) {
                continue;
            }
            match staged.get(&checksum) {
                Some(entry) => entries.push(entry.clone()),
                None => entries.push(self.recover_size_entry(checksum, ty).await?),
            }
        }
        Ok(entries)
    }

    /// Returns the `ostree.sizes` entry of an object that deduplicated against
    /// `objects/`.
    ///
    /// The object has no size record from this transaction. The call serves
    /// archive mode only. The compressed size is the size of the loose object
    /// on disk. The unpacked size is:
    ///
    /// - the serialized length of a metadata object
    /// - the uncompressed payload length of a regular file
    /// - the target length of a symlink
    ///
    /// The load of a file object gives both sizes.
    async fn recover_size_entry(&self, checksum: Checksum, ty: ObjectType) -> Result<SizeEntry> {
        let (compressed, unpacked) = if ty == ObjectType::File {
            let file = self.repo().load_file(&checksum).await?;
            let unpacked = match &file.kind {
                FileKind::Regular { size } => *size,
                FileKind::Symlink { target } => target.len() as u64,
            };
            (file.stored_size(), unpacked)
        } else {
            // A metadata object is stored uncompressed, so its unpacked size
            // is its size on disk.
            let size = self.repo().loose_object_size(ty, &checksum).await?;
            (size, size)
        };
        Ok(SizeEntry {
            checksum,
            compressed,
            unpacked,
            objtype: Some(ty),
        })
    }

    /// Returns the objects that `root` reaches, each with its type.
    ///
    /// The map holds the root dirmeta, each dirtree of the committed tree, each
    /// subdirectory dirmeta, and each file entry. It limits `ostree.sizes` to
    /// the objects of one commit, also if the transaction stages more than one
    /// commit.
    ///
    /// The walk goes into each subtree, staged or not.
    /// [`load_reachable_dirtree`](Self::load_reachable_dirtree) reads a dirtree
    /// from the staging directory of the transaction if it is there. If the
    /// dirtree deduplicated, it reads the loose object in `objects/`. This
    /// read order lets the walk visit the objects of an unchanged subtree.
    async fn reachable_objects(&self, root: &RepoTree) -> Result<HashMap<Checksum, ObjectType>> {
        let mut reachable: HashMap<Checksum, ObjectType> = HashMap::new();
        reachable.insert(*root.dirmeta_checksum(), ObjectType::DirMeta);
        let mut stack = vec![*root.dirtree_checksum()];
        while let Some(dirtree_checksum) = stack.pop() {
            if reachable
                .insert(dirtree_checksum, ObjectType::DirTree)
                .is_some()
            {
                continue;
            }
            let dirtree = self.load_reachable_dirtree(&dirtree_checksum).await?;
            for (_, file_checksum) in dirtree.files {
                reachable.insert(file_checksum, ObjectType::File);
            }
            for (_, subtree, submeta) in dirtree.dirs {
                reachable.insert(submeta, ObjectType::DirMeta);
                stack.push(subtree);
            }
        }
        Ok(reachable)
    }

    /// Loads a dirtree that the committed root reaches.
    ///
    /// The call reads the staging directory of the transaction first. If the
    /// dirtree deduplicated, the call reads the loose object in `objects/`.
    async fn load_reachable_dirtree(&self, checksum: &Checksum) -> Result<DirTree> {
        if let Some(dirtree) = self.load_staged_dirtree(checksum).await? {
            return Ok(dirtree);
        }
        self.repo().load_dirtree(checksum).await
    }

    /// Loads a dirtree from the staging directory of this transaction.
    ///
    /// Returns `None` if the dirtree is not there, because it deduplicated
    /// against `objects/`.
    async fn load_staged_dirtree(&self, checksum: &Checksum) -> Result<Option<DirTree>> {
        let name = crate::write::flat_name(checksum, ObjectType::DirTree, self.repo().mode());
        let staging = self.staging_dir().clone();
        let bytes = ostrya_rt::unblock(move || {
            staging
                .read_capped(&name, crate::object::MAX_METADATA_SIZE)
                .optional()
        })
        .await?;
        bytes.map(|bytes| Ok(DirTree::parse(&bytes)?)).transpose()
    }
}

/// Methods that read a commit whose tree holds one file.
impl Repo {
    /// Checks that the tree of the commit `commit` holds the regular file
    /// `name` alone, and returns the file object of `name` with its object
    /// file, open at the start of its payload.
    ///
    /// The checks run in this order:
    ///
    /// 1. The repository holds the commit object.
    /// 2. The repository does not mark the commit partial. The call reads the
    ///    marker after the object, so a pull that starts between the two reads
    ///    does not make the commit look complete.
    /// 3. The root directory holds the entry `name`.
    /// 4. The entry `name` is not a directory.
    /// 5. The root directory holds no other entry. A file comes before a
    ///    directory.
    /// 6. The file object of `name` is not a symlink.
    ///
    /// The call reads no root dirmeta. If `measure` is set, the load of the
    /// file object also reads the fs-verity digest that the kernel holds for
    /// it. The reads block the thread, so an async caller runs this call on
    /// the blocking pool.
    ///
    /// # Errors
    ///
    /// - The error that `invalid` gives for the [`SingleFileDefect`], if a
    ///   check fails.
    /// - [`Error::ObjectNotFound`] if the repository does not hold the root
    ///   dirtree or the file object of a complete commit.
    /// - The errors of the reads and of the parse of an object.
    pub(crate) fn open_single_file_blocking(
        &self,
        commit: &Checksum,
        name: &str,
        measure: bool,
        invalid: impl Fn(SingleFileDefect) -> Error,
    ) -> Result<(FileObject, Option<Payload>)> {
        let Some(bytes) = self.held_object_bytes_blocking(ObjectType::Commit, commit)? else {
            return Err(invalid(SingleFileDefect::Absent));
        };
        if self.commit_state_blocking(commit)? == CommitState::Partial {
            return Err(invalid(SingleFileDefect::Partial));
        }
        let root = Commit::parse(&bytes)?.root_dirtree;
        let tree = DirTree::parse(&self.load_object_bytes_blocking(ObjectType::DirTree, &root)?)?;
        let file = single_file(&tree, name).map_err(&invalid)?;
        let (object, payload) = self.open_file_blocking(&file, measure)?;
        if !matches!(object.kind, FileKind::Regular { .. }) {
            return Err(invalid(SingleFileDefect::NotRegular));
        }
        Ok((object, payload))
    }
}

/// Returns the checksum of the file object of the entry `name` in `tree`, or
/// the defect of a tree that does not hold the file `name` alone.
///
/// A tree with no entry `name` gives [`SingleFileDefect::NoFile`], a directory
/// `name` gives [`SingleFileDefect::NotRegular`], and each other entry gives
/// [`SingleFileDefect::ExtraEntry`], in this order.
fn single_file(tree: &DirTree, name: &str) -> std::result::Result<Checksum, SingleFileDefect> {
    if tree.dirs.iter().any(|(entry, _, _)| entry == name) {
        return Err(SingleFileDefect::NotRegular);
    }
    let Some((_, file)) = tree.files.iter().find(|(entry, _)| entry == name) else {
        return Err(SingleFileDefect::NoFile);
    };
    let files = tree.files.iter().map(|(entry, _)| entry);
    let dirs = tree.dirs.iter().map(|(entry, _, _)| entry);
    match files.chain(dirs).find(|entry| *entry != name) {
        Some(entry) => Err(SingleFileDefect::ExtraEntry(entry.clone())),
        None => Ok(*file),
    }
}

/// Methods that read and write the detached metadata of a commit.
impl Repo {
    /// Returns the detached metadata of a commit, or `None` if it has none.
    ///
    /// The detached metadata is an `a{sv}` dict at the `.commitmeta` loose
    /// path of the commit. It is outside the commit checksum. The call returns
    /// `None` if the file is absent, or if it is the zero-length file that
    /// marks no metadata. The call reads and parses the file on the blocking
    /// pool.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if the file does not parse as an `a{sv}` dict.
    /// - [`Error::InvalidFormat`] if the file is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn read_commit_detached_metadata(
        &self,
        checksum: &Checksum,
    ) -> Result<Option<Value>> {
        let repo = self.clone();
        let key = *checksum;
        ostrya_rt::unblock(move || repo.read_commit_detached_metadata_blocking(&key)).await
    }

    /// Returns the related commits of the commit `commit`.
    ///
    /// The attachments come from field 2 of the commit object. The
    /// supplements come from the key `ostrya.related` of the detached metadata.
    /// If the detached metadata is absent or has no such key, the list of
    /// supplements is empty. If the key occurs more than one time, the
    /// first entry gives the value. Each list keeps the stored order.
    ///
    /// The call checks the format alone: each entry has a name that is not
    /// empty and a checksum of 32 bytes, and the value of `ostrya.related`
    /// is a variant of type `a(say)`. It accepts entries that are not sorted
    /// and two entries with the same name. It does not check that the
    /// repository holds a related commit. The checks of the attachments of
    /// [`Transaction::write_commit`] apply when a commit is written.
    ///
    /// # Errors
    ///
    /// - [`Error::ObjectNotFound`] if the repository does not hold the commit
    ///   object.
    /// - [`Error::Core`] if the commit tuple does not frame, if field 2 does
    ///   not decode, or if the detached metadata does not parse.
    /// - [`Error::InvalidRelations`] with the field and the reason, if an entry
    ///   of either field has an empty name or a checksum that is not 32
    ///   bytes, or if the value of `ostrya.related` is not a variant of type
    ///   `a(say)`.
    /// - [`Error::InvalidFormat`] if the commit object or the detached
    ///   metadata is larger than [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE)
    ///   or is not a regular file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn read_commit_relations(&self, commit: &Checksum) -> Result<CommitRelations> {
        let repo = self.clone();
        let commit = *commit;
        // A commit object can be as large as `MAX_METADATA_SIZE`, so the two
        // reads and the parse run in one call on the blocking pool. The read
        // of the commit comes first, then the read of the `.commitmeta`, then
        // the parse.
        ostrya_rt::unblock(move || {
            let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &commit)?;
            let detached = repo.read_commit_detached_metadata_blocking(&commit)?;
            let attachments = related::checked_entries(
                RelationField::Attachments,
                Some(commit),
                related::parse_attachments(&bytes)?,
            )?;
            let supplements = related::supplements(detached.as_ref())
                .map_err(|reason| Error::InvalidRelations {
                    commit: Some(commit),
                    field: RelationField::Supplements,
                    reason,
                })?
                .map(|entries| {
                    related::checked_entries(RelationField::Supplements, Some(commit), entries)
                })
                .transpose()?
                .unwrap_or_default();
            Ok(CommitRelations {
                attachments,
                supplements,
            })
        })
        .await
    }

    /// Runs
    /// [`read_commit_detached_metadata`](Repo::read_commit_detached_metadata)
    /// on the calling thread.
    ///
    /// The read and the parse block the thread, so an async caller runs this
    /// call on the blocking pool.
    pub(crate) fn read_commit_detached_metadata_blocking(
        &self,
        checksum: &Checksum,
    ) -> Result<Option<Value>> {
        let Some(bytes) = self.held_object_bytes_blocking(ObjectType::CommitMeta, checksum)? else {
            return Ok(None);
        };
        parse_detached_metadata(&bytes)
    }

    /// Returns the detached metadata dict of the commit `checksum` if its
    /// `.commitmeta` can hold supplements, or `None`.
    ///
    /// The call reads the file as
    /// [`read_commit_detached_metadata_blocking`](Repo::read_commit_detached_metadata_blocking)
    /// does, and parses it with [`parse_supplement_dict`]. So a
    /// `.commitmeta` that does not hold the key `ostrya.related` gives
    /// `None`, also if it does not parse. The read and the parse block the
    /// thread, so an async caller runs this call on the blocking pool.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if the file holds the bytes of the key
    ///   `ostrya.related` and does not parse as an `a{sv}` dict.
    /// - [`Error::InvalidFormat`] if the file is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if a file system operation fails.
    pub(crate) fn read_supplement_dict_blocking(
        &self,
        checksum: &Checksum,
    ) -> Result<Option<Value>> {
        let Some(bytes) = self.held_object_bytes_blocking(ObjectType::CommitMeta, checksum)? else {
            return Ok(None);
        };
        parse_supplement_dict(&bytes)
    }

    /// Loads the bytes of the commit object `checksum` and its detached
    /// metadata dict, as
    /// [`read_supplement_dict_blocking`](Repo::read_supplement_dict_blocking)
    /// reads it.
    ///
    /// The two reads and the parse run in one call on the blocking pool. The
    /// read of the commit comes first, so a commit that this repository does
    /// not hold gives [`Error::ObjectNotFound`] before an error of the
    /// `.commitmeta`.
    pub(crate) async fn load_commit_and_supplement_dict(
        &self,
        checksum: &Checksum,
    ) -> Result<(Vec<u8>, Option<Value>)> {
        let repo = self.clone();
        let key = *checksum;
        ostrya_rt::unblock(move || {
            let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &key)?;
            let detached = repo.read_supplement_dict_blocking(&key)?;
            Ok((bytes, detached))
        })
        .await
    }

    /// Loads the bytes of the commit object `checksum` and its detached
    /// metadata, as
    /// [`read_commit_detached_metadata`](Repo::read_commit_detached_metadata)
    /// reads it.
    ///
    /// The two reads and the parse run in one call on the blocking pool. The
    /// read of the commit comes first, so a commit that this repository does
    /// not hold gives [`Error::ObjectNotFound`] before an error of the
    /// `.commitmeta`.
    pub(crate) async fn load_commit_and_detached(
        &self,
        checksum: &Checksum,
    ) -> Result<(Vec<u8>, Option<Value>)> {
        let repo = self.clone();
        let key = *checksum;
        ostrya_rt::unblock(move || {
            let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &key)?;
            let detached = repo.read_commit_detached_metadata_blocking(&key)?;
            Ok((bytes, detached))
        })
        .await
    }

    /// Writes or clears the detached metadata of a commit.
    ///
    /// If `meta` is `Some`, the call writes the `a{sv}` dict at the
    /// `.commitmeta` loose path of the commit. If `meta` is `None`, the call
    /// writes a zero-length file, which marks no metadata. The new file
    /// replaces the old file atomically and gets mode `0644`. The detached
    /// metadata is outside the commit checksum.
    ///
    /// The call writes a temp file in `tmp/` and renames it over the loose
    /// path. If `[core] fsync` is on, the call syncs the file before the
    /// rename and syncs its directory after the rename.
    ///
    /// # Locks
    ///
    /// The call takes a shared hold of the repository lock
    /// ([`LockKind`](crate::LockKind)), then the update lock, as
    /// [`begin_update`](Repo::begin_update) does. It writes under both locks.
    /// If the caller holds an [`UpdateGuard`](crate::UpdateGuard) of this
    /// repository, the call waits for that guard.
    ///
    /// # Supplements
    ///
    /// The key `ostrya.related` holds the supplements of the commit. The
    /// call checks each entry with this key, also when the key occurs more
    /// than one time. The value must be a variant of type `a(say)`, and each
    /// element must have a name that is not empty and a checksum of 32 bytes.
    /// The call accepts elements that are not sorted, two elements with the
    /// same name, and a checksum of a commit that the repository does not
    /// hold. It checks before it takes a lock. On a refusal the `.commitmeta`
    /// file stays as it was.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRelations`] with `checksum` and
    ///   [`RelationField::Supplements`] if an `ostrya.related` entry of `meta`
    ///   is not a variant of type `a(say)`, or if one of its elements has an
    ///   empty name or a checksum that is not 32 bytes.
    /// - [`Error::LockTimeout`] if the wait for a lock passes `[core]
    ///   lock-timeout-secs`. Each of the two waits gets the full timeout.
    /// - [`Error::Core`] if `meta` is not an `a{sv}` dict value.
    /// - [`Error::Core`] if `[core] fsync` or `[core] locking` is not a
    ///   boolean, or if `[core] lock-timeout-secs` is not an integer.
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` is less than
    ///   `-1`.
    /// - [`Error::InvalidFormat`] if `tmp` or `objects/<xx>` of the
    ///   `.commitmeta` file is a symlink or is not a directory.
    /// - [`Error::Io`] with `EXDEV` if `tmp/` and `objects/` are on different
    ///   file systems.
    /// - [`Error::Io`] if another file system operation fails.
    pub async fn write_commit_detached_metadata(
        &self,
        checksum: &Checksum,
        meta: Option<&Value>,
    ) -> Result<()> {
        if let Some(meta) = meta {
            related::check_detached(checksum, meta)?;
        }
        let bytes = match meta {
            Some(value) => {
                let ty = Type::parse(METADATA_SIGNATURE).map_err(ostrya_core::Error::from)?;
                to_bytes(&ty, value).map_err(ostrya_core::Error::from)?
            }
            None => Vec::new(),
        };
        let fsync = self.config().get::<repo::Fsync>()?;
        let repo_mode = self.mode();
        let dest = loose_path(checksum, ObjectType::CommitMeta, repo_mode);
        self.write_locked(move |repo| {
            write_detached_blocking(None, repo.objects(), &dest, &bytes, fsync, fsync)
        })
        .await
    }

    /// Adds the supplement `name` with the checksum `source` to the commit
    /// `commit`.
    ///
    /// The supplements of a commit are the entries of the key
    /// `ostrya.related` in its detached metadata, a variant of type `a(say)`.
    /// Each entry is a name and the checksum of a commit. The name has the
    /// form `<class>/<name>` by convention, for example `layer/base`. The
    /// call checks nothing else in the name. It does not check that the
    /// repository holds `source`. A supplement can name supplements of
    /// its own, and the add can make a cycle.
    ///
    /// The call edits the first `ostrya.related` entry of the detached
    /// metadata. It removes each element with the name `name`, also when two
    /// or more elements have that name. Then it adds the new element and
    /// sorts the elements by name in byte order. If the detached metadata has
    /// no such entry, the call appends one after the other entries. If the
    /// commit has no detached metadata, the call writes a new dict with the
    /// one entry. Each other entry stays as it is. The new file replaces the
    /// old file atomically.
    ///
    /// A local prune keeps the supplements of each commit that it reaches.
    /// [`Repo::prune`], "Related commits", states the rules.
    ///
    /// # Locks
    ///
    /// The call takes the repository lock as
    /// [`Shared`](crate::LockKind::Shared) and the update lock, as
    /// [`sign_commit`](Repo::sign_commit) does. Under both locks, it checks
    /// that the repository holds the commit object, reads the dict, adds the
    /// entry, and writes the file. A prune takes the repository lock as
    /// [`Exclusive`](crate::LockKind::Exclusive), so it cannot delete the
    /// commit between the check and the write. If the caller holds an
    /// [`UpdateGuard`](crate::UpdateGuard) of this repository, the call waits
    /// for that guard.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRelations`] with `commit` and
    ///   [`RelationField::Supplements`] if `name` is empty. The call refuses
    ///   it before it reads anything.
    /// - [`Error::ObjectNotFound`] if the repository does not hold the commit
    ///   object. The call writes no file.
    /// - [`Error::InvalidRelations`] with `commit` and
    ///   [`RelationField::Supplements`] if the stored value of the first
    ///   `ostrya.related` entry is not a variant of type `a(say)`, or if one
    ///   of its elements has an empty name or a checksum that is not 32
    ///   bytes. The `.commitmeta` file stays as it was.
    /// - [`Error::LockTimeout`] if the wait for a lock passes `[core]
    ///   lock-timeout-secs`. Each of the two waits gets the full timeout.
    /// - [`Error::Core`] if `[core] fsync` or `[core] locking` is not a
    ///   boolean, or if `[core] lock-timeout-secs` is not an integer.
    /// - [`Error::Core`] if the `.commitmeta` file does not parse as an
    ///   `a{sv}` dict.
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` is less than
    ///   `-1`.
    /// - [`Error::InvalidFormat`] if the `.commitmeta` file is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE), is not a regular
    ///   file, or is a symlink.
    /// - [`Error::InvalidFormat`] if `tmp` or `objects/<xx>` of the
    ///   `.commitmeta` file is a symlink or is not a directory.
    /// - [`Error::Io`] with `EXDEV` if `tmp/` and `objects/` are on different
    ///   file systems.
    /// - [`Error::Io`] if another file system operation fails.
    pub async fn add_supplement(
        &self,
        commit: &Checksum,
        name: &str,
        source: &Checksum,
    ) -> Result<()> {
        if name.is_empty() {
            return Err(empty_supplement_name(commit));
        }
        let fsync = self.config().get::<repo::Fsync>()?;
        let repo_mode = self.mode();
        let checksum = *commit;
        let supplements = vec![(name.to_owned(), *source)];
        self.write_locked(move |repo| {
            // A prune takes the exclusive lock, so the commit stays until the
            // write ends.
            if !repo.has_object_blocking(ObjectType::Commit, &checksum)? {
                return Err(Error::ObjectNotFound {
                    checksum,
                    ty: ObjectType::Commit,
                });
            }
            merge_detached_blocking(
                None,
                repo.objects(),
                &checksum,
                None,
                None,
                supplements,
                Vec::new(),
                fsync,
                repo_mode,
            )
        })
        .await
    }
}

/// Returns the refusal of a supplement with an empty name, for the commit
/// `commit`.
pub(crate) fn empty_supplement_name(commit: &Checksum) -> Error {
    Error::InvalidRelations {
        commit: Some(*commit),
        field: RelationField::Supplements,
        reason: "the new entry has an empty name".into(),
    }
}

/// Parses `bytes`, the contents of a `.commitmeta` file, as detached
/// metadata.
///
/// Returns `None` for a zero-length file. Such a file marks deleted
/// metadata. It is not an empty dict. The parse blocks the thread, so an
/// async caller runs it on the blocking pool.
///
/// # Errors
///
/// [`Error::Core`] if `bytes` does not parse as an `a{sv}` dict.
pub(crate) fn parse_detached_metadata(bytes: &[u8]) -> Result<Option<Value>> {
    crate::summary::parse_signature_dict(bytes)
}

/// Parses `bytes`, the contents of a `.commitmeta` file, as detached
/// metadata only if they can hold supplements.
///
/// Returns `None` with no parse if
/// [`may_hold_supplements`](related::may_hold_supplements) does not
/// accept `bytes`. Else the result is the result of
/// [`parse_detached_metadata`]. The parse blocks the thread, so an async
/// caller runs it on the blocking pool.
///
/// # Errors
///
/// [`Error::Core`] if `bytes` hold the bytes of the key `ostrya.related` and
/// do not parse as an `a{sv}` dict.
pub(crate) fn parse_supplement_dict(bytes: &[u8]) -> Result<Option<Value>> {
    if !related::may_hold_supplements(bytes) {
        return Ok(None);
    }
    parse_detached_metadata(bytes)
}

/// Appends one entry to an `a{sv}` dict value, after its existing entries.
pub(crate) fn append_dict_entry(metadata: &mut Value, key: &str, value: Value) -> Result<()> {
    match metadata {
        Value::Array(entries) => {
            entries.push(Value::Tuple(vec![Value::Str(key.to_owned()), value]));
            Ok(())
        }
        _ => Err(Error::InvalidFormat(
            "commit metadata must be an a{sv} dict".into(),
        )),
    }
}

/// One signature that an edit of the detached metadata appends, with the
/// X.509 chains and CRLs that the signature carries.
pub(crate) struct SignatureAppend {
    /// The detached-metadata key of the engine.
    pub(crate) key: String,
    /// The signature blob.
    pub(crate) signature: Vec<u8>,
    /// The chains and the CRLs that the edit appends after the signature.
    pub(crate) x509: Option<crate::sign::X509Attachments>,
}

impl SignatureAppend {
    /// Returns the append of `signature`, which `signer` made, with the
    /// chains and the CRLs of `signer`.
    pub(crate) fn of(signer: &dyn crate::sign::Signer, signature: Vec<u8>) -> SignatureAppend {
        SignatureAppend {
            key: signer.metadata_key().to_owned(),
            signature,
            x509: signer.x509_attachments().cloned(),
        }
    }
}

/// Applies one edit of the detached metadata at the `.commitmeta` loose path
/// of a commit.
///
/// The call runs on the blocking pool. The edit starts from a base dict:
///
/// - `replace`, if it is `Some`, in place of the dict of the file
/// - else the dict that the file holds
/// - else an empty dict, if the file is absent or is the zero-length marker
///
/// If `merge` is given, it holds a serialized `a{sv}` dict and a list of
/// keys. The call merges that dict into the base dict with a union of each
/// signature list. The listed keys keep the value that the base dict holds.
/// Next, the call adds the entries of `supplements` to the first
/// `ostrya.related` entry in one step. The result is the same as one add of
/// each entry, in order, as [`Repo::add_supplement`] states.
/// Then each entry of `appends` appends one signature to the `aay` array of
/// its engine, and then its X.509 chains and CRLs, in order. The result
/// replaces the file atomically. If a step fails, the file stays as it was.
///
/// The read, the merge, and the write run as one step under
/// [`DETACHED_MERGE`], for this edit only. Because the guard covers one edit,
/// a caller can apply several edits in one call on the blocking pool. The
/// caller holds the update lock. `tmp` is the home of the temp file, as
/// [`write_detached_blocking`] states.
#[allow(clippy::too_many_arguments)]
pub(crate) fn merge_detached_blocking(
    tmp: Option<&RepoDir>,
    objects: &RepoDir,
    checksum: &Checksum,
    replace: Option<Value>,
    merge: Option<(Vec<u8>, Vec<String>)>,
    supplements: Vec<(String, Checksum)>,
    appends: Vec<SignatureAppend>,
    fsync: bool,
    repo_mode: RepoMode,
) -> Result<()> {
    let dest = loose_path(checksum, ObjectType::CommitMeta, repo_mode);
    edit_detached_blocking(tmp, objects, &dest, fsync, |read| {
        let base = match replace {
            Some(dict) => Some(dict),
            None => read()?,
        };
        // Only a receiving session queues a merge.
        let mut dict = match merge {
            #[cfg(feature = "receive")]
            Some((incoming, keep)) => match crate::summary::parse_signature_dict(&incoming)? {
                Some(incoming) => crate::receive::merge_detached(base, incoming, &keep)?,
                None => base.unwrap_or_else(|| Value::Array(Vec::new())),
            },
            _ => base.unwrap_or_else(|| Value::Array(Vec::new())),
        };
        related::add_supplements(&mut dict, checksum, supplements)?;
        for append in appends {
            crate::sign::append_signed(
                &mut dict,
                &append.key,
                append.signature,
                append.x509.as_ref(),
            )?;
        }
        Ok((DetachedWrite::Dict(dict), ()))
    })
}

/// Removes signatures at the `.commitmeta` loose path of a commit.
///
/// The call runs on the blocking pool. `remove(payload, blob)` decides for
/// each blob under `metadata_key`. `payload` is the canonical bytes of the
/// commit. The read, the removal, and the write run as one step under
/// [`DETACHED_MERGE`], as in [`merge_detached_blocking`]. The caller holds the
/// update lock.
///
/// Returns the number of blobs removed. If the count is zero, the file stays
/// as it is. If `metadata_key` is `ostree.sign.spki` and the build has the
/// features `sign-spki` and `sign-x509`, the call then removes each chain
/// whose leaf key verifies no blob left, by the rule of
/// [`remove_orphan_chains`](crate::sign::remove_orphan_chains). If the
/// removal empties the dict, the call writes the zero-length "no metadata"
/// marker.
pub(crate) fn prune_detached_signatures_blocking(
    objects: &RepoDir,
    checksum: &Checksum,
    metadata_key: &str,
    payload: &[u8],
    remove: &mut dyn FnMut(&[u8], &[u8]) -> bool,
    fsync: bool,
    repo_mode: RepoMode,
) -> Result<usize> {
    let dest = loose_path(checksum, ObjectType::CommitMeta, repo_mode);
    edit_detached_blocking(None, objects, &dest, fsync, |read| {
        let Some(mut dict) = read()? else {
            return Ok((DetachedWrite::Keep, 0));
        };
        let removed = crate::sign::remove_signatures(&mut dict, metadata_key, payload, remove)?;
        if removed == 0 {
            return Ok((DetachedWrite::Keep, 0));
        }
        #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
        if metadata_key == "ostree.sign.spki" {
            crate::sign::remove_orphan_chains(&mut dict, payload);
        }
        let empty = matches!(&dict, Value::Array(entries) if entries.is_empty());
        let write = if empty {
            DetachedWrite::Marker
        } else {
            DetachedWrite::Dict(dict)
        };
        Ok((write, removed))
    })
}

/// Writes detached metadata to the file `name` in the staging directory
/// `staging`.
///
/// [`install_detached_blocking`] moves the file into `objects/` at the
/// transaction commit. The file gets the `0644` of each metadata object. The
/// call writes a named temp file `.ostrya-tmp-<pid>-XXXXXX` in `staging` with
/// [`TempFile::create_named`], and moves it to `name` with one `renameat`, so
/// it replaces a file that exists at `name`. On Linux the call syncs nothing,
/// because the transaction commit makes the file durable before the install.
/// On macOS, with `fsync` set, the call runs `fsync` on the temp file before
/// the move, and the full fsync of the drive at the transaction commit makes
/// it durable.
pub(crate) fn stage_detached_blocking(
    staging: &RepoDir,
    name: &str,
    bytes: &[u8],
    fsync: bool,
) -> Result<()> {
    let sync = fsync && crate::durability::SYNC_EACH_STAGED;
    let temp = detached_temp(Some(staging), staging, bytes, sync)?;
    temp.publish(staging, name, Publish::Replace, false)?;
    Ok(())
}

/// Moves each staged file in `staged` over the `.commitmeta` loose path of
/// its commit.
///
/// The call runs under [`DETACHED_MERGE`]. Each move is
/// [`rename_into_fanout`](crate::write::rename_into_fanout) with
/// [`Publish::Replace`], which makes a missing fan-out directory with no sync.
/// A symlink at `objects/<xx>` and an entry there that is not a directory
/// fail the call. If fsync is on, the call runs `fsync` once on each fan-out
/// directory that got a file, after the last move. It then runs `fsync` once
/// on `objects/` if it made a fan-out directory. `root` is the handle of the
/// repository root.
///
/// The caller holds the update lock. If fsync is on, the staged files are
/// durable before the call.
pub(crate) fn install_detached_blocking(
    root: &RepoDir,
    staging: &RepoDir,
    staged: &[(&Checksum, &str)],
    objects: &RepoDir,
    fsync: bool,
    repo_mode: RepoMode,
) -> Result<()> {
    let _guard = DETACHED_MERGE.lock().unwrap_or_else(|err| err.into_inner());
    // Each fan-out directory that got a file.
    let mut fanouts = std::collections::BTreeSet::<String>::new();
    // `true` if the call made a fan-out directory.
    let mut made_fanout = false;
    for (checksum, name) in staged {
        let dest = loose_path(checksum, ObjectType::CommitMeta, repo_mode);
        let (_, made) =
            crate::write::rename_into_fanout(staging, name, objects, &dest, Publish::Replace)?;
        made_fanout |= made;
        fanouts.insert(dest[..2].to_owned());
    }
    if fsync {
        for fanout in &fanouts {
            objects.sync_dir(fanout)?;
        }
        if made_fanout {
            root.sync_dir("objects")?;
        }
    }
    Ok(())
}

/// The process-wide mutex of each edit of a `.commitmeta` file.
///
/// It serializes the read-modify-write cycle of [`edit_detached_blocking`]
/// and the install of a staged file. The section holds one small read, one
/// serialization, and one atomic rename. It holds no await, so it cannot
/// block a task.
///
/// Each edit of a `.commitmeta` also runs under the update lock. That lock
/// excludes other processes and the other writers of this process. If two
/// processes sign one commit at the same time, both signatures stay. The
/// mutex guards only a caller of this process that edits without the update
/// lock.
static DETACHED_MERGE: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The result of one guarded edit at a `.commitmeta` loose path.
enum DetachedWrite {
    /// The bytes of this `a{sv}` dict replace the file.
    Dict(Value),
    /// The zero-length "no metadata" marker replaces the file.
    Marker,
    /// The file stays as it is.
    Keep,
}

/// Runs one read-modify-write of a `.commitmeta` loose path under
/// [`DETACHED_MERGE`].
///
/// `edit` receives a reader of the stored dict. The reader returns the
/// `a{sv}` dict of the file, or `None` if the file is absent or is the
/// zero-length marker. `edit` returns what to leave at the path and the value
/// for the caller. The reader, `edit`, and the write all run inside the guard,
/// so no other edit of this process occurs between them.
fn edit_detached_blocking<T>(
    tmp: Option<&RepoDir>,
    objects: &RepoDir,
    dest: &str,
    fsync: bool,
    edit: impl FnOnce(&dyn Fn() -> Result<Option<Value>>) -> Result<(DetachedWrite, T)>,
) -> Result<T> {
    let ty = Type::parse(METADATA_SIGNATURE).map_err(ostrya_core::Error::from)?;
    let _guard = DETACHED_MERGE.lock().unwrap_or_else(|err| err.into_inner());
    let (write, value) = edit(&|| read_detached_blocking(objects, dest))?;
    // A write at the commit of a transaction leaves the flush to the commit.
    let flush = fsync && tmp.is_none();
    match write {
        DetachedWrite::Dict(dict) => {
            let bytes = to_bytes(&ty, &dict).map_err(ostrya_core::Error::from)?;
            write_detached_blocking(tmp, objects, dest, &bytes, fsync, flush)?;
        }
        DetachedWrite::Marker => write_detached_blocking(tmp, objects, dest, &[], fsync, flush)?,
        DetachedWrite::Keep => {}
    }
    Ok(value)
}

/// Reads the `a{sv}` dict at a `.commitmeta` loose path.
///
/// Returns `None` if the file is absent or is the zero-length "no metadata"
/// marker. The read is [`RepoDir::read_capped`] with the cap
/// [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE). A file over the cap, a
/// symlink, and an entry that is not a regular file give
/// [`Error::InvalidFormat`].
fn read_detached_blocking(objects: &RepoDir, dest: &str) -> Result<Option<Value>> {
    let Some(bytes) = objects
        .read_capped(dest, crate::object::MAX_METADATA_SIZE)
        .optional()?
    else {
        return Ok(None);
    };
    parse_detached_metadata(&bytes)
}

/// Writes metadata bytes to a loose path atomically.
///
/// The detached metadata writers use it for a `.commitmeta` file. The prune
/// sweep and `fsck` use it for a `.tombstone-commit` file. Both objects get
/// the `0644` of each metadata object. `tmp` is the `tmp/` handle of the
/// staging directory of a transaction, for a write at the commit of the
/// transaction. `None` is a write outside a transaction: the temp file goes
/// in the temp home of `objects`, which is the `tmp/` handle that the
/// repository handle opens at its first use and keeps. `objects` is the
/// `objects/` handle of the repository, and `dest` is the loose path below
/// it. The steps are:
///
/// 1. The call writes the bytes to a named temp file
///    `.ostrya-tmp-<pid>-XXXXXX` with [`TempFile::create_named`], and runs
///    `fchmod` 0644. If fsync is on, it runs `fsync` on the file. A failure
///    of this step makes no fan-out directory.
/// 2. The call moves the temp file over the target with one `renameat`. If
///    `tmp/` is on another file system, the move fails with `EXDEV`, and the
///    temp file is removed. If fsync is on, the call runs `fsync` on the
///    fan-out directory, so the new name survives a crash.
/// 3. If the move gives [`FsError::Absent`] for `objects/<xx>`, the fan-out
///    directory of `dest`, the drop of the temp file removes it. The call
///    makes the fan-out directory with [`RepoDir::ensure_dir`]: `0777`
///    reduced by the umask, or the forced shared mode in a `bare-user-shared`
///    repository. With fsync on, it syncs `objects/` after it makes the
///    directory. The call then does steps 1 and 2 one more time with a new
///    temp file.
///
/// 4. If `flush` is set, the call flushes the drive cache with
///    [`RepoDir::flush_drive`], so on macOS the write is durable when the
///    call returns. A write at the commit of a transaction leaves the flush
///    to the commit. On Linux the step makes no call.
///
/// A symlink at `objects/<xx>`, and an entry there that is not a directory,
/// fail the call with [`Error::InvalidFormat`]. A symlink at the target is
/// replaced, and its target stays.
///
/// The object publication path gives the same durability.
pub(crate) fn write_detached_blocking(
    tmp: Option<&RepoDir>,
    objects: &RepoDir,
    dest: &str,
    bytes: &[u8],
    fsync: bool,
    flush: bool,
) -> Result<()> {
    let fanout = &dest[..2];
    let temp = detached_temp(tmp, objects, bytes, fsync)?;
    match temp.publish(objects, dest, Publish::Replace, fsync) {
        Err(FsError::Absent { path }) if path.strip_prefix("objects/") == Some(fanout) => {
            objects.ensure_dir(fanout, fsync)?;
            let temp = detached_temp(tmp, objects, bytes, fsync)?;
            temp.publish(objects, dest, Publish::Replace, fsync)?;
        }
        other => {
            other?;
        }
    }
    if flush {
        objects.flush_drive()?;
    }
    Ok(())
}

/// Writes metadata bytes atomically to the entry `leaf` of `fanout`, the
/// handle of an `objects/<xx>` directory that exists.
///
/// The call does steps 1 and 2 of [`write_detached_blocking`] with no `tmp`,
/// through `fanout`. The temp file goes in the `tmp/` handle that the
/// repository handle keeps. With `fsync`, the call runs `fsync` on the temp
/// file before the move. The call runs no `fsync` on `fanout`, makes no
/// fan-out directory, and does not flush the drive cache. A writer of a batch
/// of tombstones syncs each fan-out directory of the batch one time after the
/// last tombstone in that directory, and flushes the drive cache after the
/// last tombstone of the batch.
pub(crate) fn write_metadata_in_fanout(
    fanout: &RepoDir,
    leaf: &str,
    bytes: &[u8],
    fsync: bool,
) -> Result<()> {
    let temp = detached_temp(None, fanout, bytes, fsync)?;
    temp.publish(fanout, leaf, Publish::Replace, false)?;
    Ok(())
}

/// Makes a named temp file that holds the bytes `bytes` of a metadata object,
/// a `.commitmeta` or a `.tombstone-commit`, with the mode `0644`, in `tmp` or
/// in the temp home of `objects`. If fsync is on, it runs `fsync` on the file.
fn detached_temp(
    tmp: Option<&RepoDir>,
    objects: &RepoDir,
    bytes: &[u8],
    fsync: bool,
) -> Result<TempFile> {
    let mut temp = TempFile::create_named(tmp.unwrap_or(objects))?;
    temp.file_mut().write_all(bytes)?;
    temp.set_mode(COMMITMETA_MODE)?;
    if fsync {
        temp.sync()?;
    }
    Ok(temp)
}
