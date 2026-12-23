//! Transactions: the write path of a repository.
//!
//! [`Repo::transaction`] begins a [`Transaction`]. The transaction stages
//! objects in its own staging directory. [`commit`](Transaction::commit)
//! publishes them into `objects/` and writes the queued refs.
//! [`TransactionStats`] counts the work of a transaction.
//!
//! [`ContentWriter`] streams the payload of one regular file into a
//! transaction. [`FileMeta`] holds the uid, the gid, the mode, and the
//! extended attributes of a file object.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
#[cfg(test)]
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};

use ostrya_core::{Checksum, Commit, ObjectType, RepoMode, Value};

use crate::config::{RepoConfig, Tristate, archive, repo};
use crate::durability;
use crate::error::{Error, Result};
use crate::jobs::{Jobs, Tracked};
use crate::lock::{LockGuard, UpdateLockHeld};
use crate::pull::RefChange;
use crate::repo::Repo;
use crate::repo_fs::{RepoDir, TempFile};
use crate::staging::StagingDir;
use crate::write::{
    Blocks, StageCtx, StageOutcome, check_kernel_xattr, dedup, probe_fresh_owner, publish_blocking,
    stage_clone_content_blocking, stage_content_blocking, stage_import_blocking,
    stage_metadata_blocking, stage_symlink_blocking,
};

pub use crate::write::{ContentWriter, FileMeta};

/// The counts and sizes of the work of a transaction.
///
/// [`commit`](Transaction::commit) returns them. No field counts detached
/// commit metadata.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransactionStats {
    /// The number of metadata objects offered for staging, dedup hits included.
    ///
    /// A metadata object is a dirtree, a dirmeta, a commit, or another object
    /// that is not a content object. Each directory counts its dirmeta once, so
    /// a tree whose directories share one dirmeta counts it once for each
    /// directory.
    pub metadata_total: u32,
    /// The number of metadata objects freshly staged.
    ///
    /// A dedup hit does not count.
    pub metadata_written: u32,
    /// The number of content objects offered for staging, dedup hits included.
    ///
    /// A content object that a [`DevInoCache`](crate::DevInoCache) hit
    /// resolves is never offered, so it does not count.
    pub content_total: u32,
    /// The number of content objects freshly staged.
    ///
    /// A dedup hit does not count.
    pub content_written: u32,
    /// The total on-disk size of the freshly staged content objects.
    ///
    /// An object imported from another repository counts its full size. This
    /// is true if its bytes were written, shared by reflink, or shared by
    /// hardlink. So the value is the storage that the objects occupy. A shared
    /// object uses no new space on the file system.
    pub content_bytes_written: u64,
    /// The total payload size of the freshly staged regular-file content objects.
    ///
    /// The size is the size before the compression of the repository mode. An
    /// object whose payload is cloned adds the length of its payload. These
    /// objects add nothing:
    ///
    /// - A symlink.
    /// - An object hardlinked from another repository, because its payload is
    ///   never read.
    /// - An object that a static delta produced. The `ostree` command also
    ///   counts nothing for such an object in a pull.
    pub content_bytes_unpacked: u64,
    /// The number of content objects that a [`DevInoCache`](crate::DevInoCache)
    /// hit skipped in a file system ingest.
    ///
    /// A hit is a file whose device and inode pair the cache knows already.
    pub devino_cache_hits: u32,
    /// The number of entries that a commit-modifier filter excluded in a file
    /// system ingest.
    pub filtered: u32,
}

/// One object staged in a transaction that waits for publication.
struct StagedObject {
    /// The flat name of the object in the staging directory.
    staging_name: String,
    /// The loose path under `objects/` that the object publishes to.
    dest: String,
}

/// The archive size record of one staged object.
///
/// [`write_commit`](crate::Transaction::write_commit) reads the records to
/// write `ostree.sizes`. The `ostree.sizes` key of the `ostree` command covers
/// each object of the commit, content and metadata. So the transaction keeps a
/// record for each object type.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SizeRecord {
    /// The on-disk size: the `.filez` storage size for archive content, or the
    /// serialized byte length for a metadata object.
    pub(crate) compressed: u64,
    /// The logical (unpacked) size: the payload length of a file, the target
    /// length of a symlink, or the byte length of a metadata object.
    pub(crate) unpacked: u64,
    /// The object type, written as the last byte of the `ostree.sizes` entry.
    pub(crate) objtype: ObjectType,
}

/// The mutable state that concurrent writers of one transaction share.
struct Staged {
    /// The objects staged so far, by identity and type, for the dedup in the
    /// transaction and for publication at commit.
    objects: HashMap<(Checksum, ObjectType), StagedObject>,
    /// The size record of each object in archive mode, by checksum. The
    /// records cover content and metadata objects, the input of `ostree.sizes`.
    sizes: HashMap<Checksum, SizeRecord>,
    /// The objects that `ostree.sizes` covers, if a caller limits the key by
    /// tree source with [`begin_tree_source`](Transaction::begin_tree_source).
    /// `None` makes the key cover each object that the commit reaches.
    ///
    /// Each object has the number of its records. So a generated commit can
    /// take its records back, and an object that the tree source also records
    /// stays in the scope.
    size_scope: Option<HashMap<Checksum, (ObjectType, u64)>>,
    /// The bytes that the transaction can write before the free space is less
    /// than the configured reserve.
    free_budget: u64,
    /// The statistics so far.
    stats: TransactionStats,
    /// The number of staged objects that are durable before publication.
    ///
    /// The count is the objects that the last `sync_staged` made durable, plus
    /// each metadata object synced on its own after it. The publication step
    /// skips its `syncfs` while this count equals the number of staged objects.
    /// So an object staged after the sync gets the `syncfs` that it needs. On
    /// macOS an object synced after `sync_staged` does not add to the count,
    /// because its `fsync` is not durable before a flush of the drive.
    presynced: Option<usize>,
}

/// The queued detached-metadata edit of one commit.
///
/// The edit is a plan, so the read of the stored dict happens once, at the
/// write, under the guard that serializes the write. The parts are:
///
/// - `staged`: the file that a pull staged to replace the stored one.
/// - `replace`: the dict that
///   [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
///   queued to replace the stored one.
/// - `merge`: the dict that a receiving session merges in, with the keys whose
///   stored value stays.
/// - `supplements`: the supplements that
///   [`add_supplement`](Transaction::add_supplement) adds after
///   it, in call order.
/// - `appends`: the signatures that [`sign_commit`](Transaction::sign_commit)
///   made after it, in call order.
#[derive(Default)]
struct DetachedEdit {
    /// The file in the staging directory whose bytes replace the stored
    /// detached metadata, if a pull staged one. The write installs it first,
    /// and the other parts of the edit apply to it next.
    staged: Option<String>,
    /// The dict that replaces the stored detached metadata, if a caller queued
    /// one. `None` starts the edit from the stored dict.
    replace: Option<Value>,
    /// The serialized `a{sv}` dict that the edit merges in before the appends,
    /// and the keys whose stored value stays.
    ///
    /// Each signature list gets the union of the two lists. A listed key that
    /// the starting dict holds keeps its value. Each other key takes the value
    /// of this dict.
    merge: Option<(Vec<u8>, Vec<String>)>,
    /// The supplements to add after the merge, each a name and the checksum
    /// of a commit.
    supplements: Vec<(String, Checksum)>,
    /// The signatures to append, each with its engine metadata key and the
    /// X.509 chains and CRLs that it carries.
    appends: Vec<crate::commit::SignatureAppend>,
}

/// The queued detached-metadata edits of a transaction.
///
/// The queue holds one edit for each commit, in the order of the first edit of
/// each commit. An index maps each commit to the position of its edit.
#[derive(Default)]
struct DetachedQueue {
    edits: Vec<(Checksum, DetachedEdit)>,
    index: HashMap<Checksum, usize>,
}

/// A set of staged objects and queued writes to one repository.
///
/// [`Repo::transaction`] and [`Repo::transaction_with_lock`] begin a
/// transaction. The transaction holds the repository lock and its own staging
/// directory until it ends. [`commit`](Transaction::commit) publishes the
/// staged objects and writes the queued refs and detached metadata.
/// [`abort`](Transaction::abort) discards them.
///
/// If a transaction drops without `commit` or `abort`, it removes its staging
/// directory with each staged object and releases the lock. So an abandoned
/// transaction leaves nothing behind.
///
/// # Concurrency
///
/// One process can hold many transactions at once, each with its own staging
/// directory. The repository lock coordinates them. It also excludes other
/// processes and the `ostree` command, as [`LockKind`](crate::LockKind)
/// states.
///
/// `&Transaction` is `Send + Sync`, so concurrent writers can stage objects
/// through one shared reference. A mutex guards the state that the writers
/// share: the set of staged objects for the dedup, the free-space budget, and
/// the archive size records.
///
/// # Staging directory
///
/// A transaction stages its objects in a directory in `tmp/`. On Linux the
/// name of the directory is `staging-<boot-id>-XXXXXX`, where `<boot-id>` is
/// the content of `/proc/sys/kernel/random/boot_id`. On macOS the name is
/// `staging-XXXXXX`. `XXXXXX` is six random letters and digits. The
/// transaction creates the directory when it begins and removes it when it
/// ends. While the transaction lives, it holds an exclusive record lock on the
/// sibling file `<name>-lock`, where `<name>` is the name of the staging
/// directory. The lock file opens by the rules of
/// `.lock` ([`LockKind`](crate::LockKind)). A new lock file gets the mode
/// `0600` in place of `0660`. In a `bare-user-shared` repository, ostrya sets
/// the mode of a new lock file to `0660`, as for `.lock`.
///
/// The transaction makes `tmp/` and `tmp/cache` if they are absent. It
/// follows no symlink at `tmp` or at `tmp/cache`: a symlink there, or an
/// entry that is not a directory, fails the begin.
///
/// The reap does not read the boot id. Across processes, the lock tells a live
/// staging directory from a stale one. The owner holds the lock while the
/// transaction lives, and the system releases the lock when the owner process
/// ends.
///
/// A repository handle reaps `tmp/` at its first transaction start, and again
/// at a later start when `min(tmp-expiry-secs, 300)` seconds have passed since
/// its last reap. All clones of a handle share one schedule. With
/// `tmp-expiry-secs` of 0 or less, each transaction start reaps. The time
/// between two reaps does not count the time that the system is suspended.
///
/// The reap removes these stale entries at the top level of `tmp/`:
///
/// - A staging directory whose lock it can take, because no live holder has
///   the lock.
/// - A staging directory with no lock file, if the directory is older than
///   `tmp-expiry-secs`. The age test is necessary because another process can
///   be in the middle of the creation of the directory.
/// - Each other entry whose mtime is older than `tmp-expiry-secs`, as the
///   `ostree` command does. A directory goes as a whole tree, by its own
///   mtime. A symlink goes as the link itself.
///
/// It never touches `tmp/cache`, and it never removes a staging directory that
/// this process owns. A staging lock file has no age test, because a
/// transaction can live longer than `tmp-expiry-secs` and still hold the lock.
///
/// The reap follows no symlink. It opens a staging lock file with no follow,
/// and never creates it. A symlink, a FIFO, a socket, a device, or a
/// directory at the lock name keeps the staging directory and the lock entry.
/// It skips each entry whose name is not UTF-8. The removal of a directory
/// does not go into a mount: a mount point in the tree stops the removal of
/// that tree, and the mount point and its content stay.
///
/// A ref write, an alias write, a detached-metadata write, and a tombstone
/// write create a temp entry at the top level of `tmp/` and rename it over
/// the target. The entry is named `.ostrya-tmp-<pid>-XXXXXX`. The age test
/// applies to such an entry.
///
/// If `tmp-expiry-secs` is very small or negative, a transaction that begins
/// and reaps can remove the entry before its rename. The write then fails
/// with `ENOENT`, and the ref or the object stays unchanged.
///
/// # Examples
///
/// Commit the directory `/srv/rootfs` and point a ref at the new commit:
///
/// ```no_run
/// # async fn run() -> ostrya::Result<()> {
/// use std::os::fd::AsFd;
/// use std::path::Path;
///
/// use ostrya::{CommitOptions, MutableTree, Ref, Repo};
///
/// let repo = Repo::open(Path::new("/srv/repo")).await?;
/// let txn = repo.transaction().await?;
///
/// let parent = std::fs::File::open("/srv")?;
/// let mut mtree = MutableTree::new();
/// txn.write_dfd_to_mtree(parent.as_fd(), Path::new("rootfs"), &mut mtree, None)
///     .await?;
/// let root = txn.write_mtree(&mut mtree).await?;
///
/// let opts = CommitOptions {
///     subject: Some("Build 1".into()),
///     ..CommitOptions::default()
/// };
/// let commit = txn.write_commit(opts, &root).await?;
/// txn.set_ref(&Ref::local("exampleos/stable"), Some(&commit));
/// let stats = txn.commit().await?;
/// println!("{} content objects written", stats.content_written);
/// # Ok(()) }
/// ```
pub struct Transaction {
    repo: Repo,
    /// The config values that the transaction read when it started.
    settings: Settings,
    /// The `[core] fsync` value of this transaction alone, from
    /// [`set_fsync`](Transaction::set_fsync). `None` leaves the config value in
    /// force.
    fsync_override: Option<bool>,
    /// The `[core] per-object-fsync` value of this transaction alone, from
    /// [`set_per_object_fsync`](Transaction::set_per_object_fsync). `None`
    /// leaves the config value in force.
    per_object_fsync_override: Option<bool>,
    /// The `ostree.sizes` request of a file system ingest under
    /// [`GENERATE_SIZES`](crate::CommitModifierFlags::GENERATE_SIZES). The
    /// commit assembly reads it to decide if it writes `ostree.sizes`.
    generate_sizes: AtomicBool,
    /// The answer of a caller for the whole transaction, from
    /// [`set_generate_sizes`](Transaction::set_generate_sizes).
    ///
    /// It overrides `generate_sizes` in both directions. `None` leaves the
    /// ingest flag in force.
    generate_sizes_override: Option<bool>,
    // Fields drop in declaration order: the staged state and the staging
    // directory go first, then the lock.
    staged: Mutex<Staged>,
    /// The refspec-to-checksum writes that [`set_ref`](Transaction::set_ref)
    /// and [`set_ref_expecting`](Transaction::set_ref_expecting) queue.
    /// [`commit`](Transaction::commit) applies them after object
    /// publication, for durability.
    pub(crate) refs: Mutex<Vec<crate::refs::RefWrite>>,
    /// The detached-metadata edits that
    /// [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    /// and [`sign_commit`](Transaction::sign_commit) queue.
    ///
    /// [`commit`](Transaction::commit) applies them after object publication
    /// and before the queued ref writes. So a commit that a ref names carries
    /// its signatures.
    detached: Mutex<DetachedQueue>,
    /// The uid and gid of an object freshly staged in this transaction.
    /// [`fresh_owner`](Transaction::fresh_owner) measures them once, on first
    /// use.
    fresh_owner: OnceLock<(u32, u32)>,
    /// The blocking jobs of this transaction that a dropped future left
    /// before they ended.
    jobs: Jobs,
    staging: Option<StagingDir>,
    /// The repository lock hold, kept for the life of the transaction.
    ///
    /// The drop of this field releases the lock. A commit that writes a ref
    /// or detached metadata moves the hold into the blocking closure of that
    /// write.
    lock: LockGuard,
}

/// The config values that a transaction reads one time, when it starts.
///
/// Each staged object uses these values, so the transaction does not read
/// their keys again for each object.
pub(crate) struct Settings {
    /// `[core] fsync`.
    fsync: bool,
    /// `[core] per-object-fsync`.
    per_object_fsync: bool,
    /// The value of [`RepoConfig::fsverity`].
    fsverity: Tristate,
    /// The deflate level of an archive content object, from `[archive]
    /// zlib-level`. It is `Some` in an archive repository alone, and the
    /// other modes do not read the key.
    zlib_level: Option<u8>,
}

impl Settings {
    /// Reads the values from `config`, the config of a repository in `mode`.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` is
    ///   not a boolean, or, in archive mode, if `[archive] zlib-level` is not
    ///   an integer.
    /// - The errors of [`RepoConfig::fsverity`].
    pub(crate) fn read(config: &RepoConfig, mode: RepoMode) -> Result<Settings> {
        let zlib_level = if mode.is_archive() {
            Some(crate::write::archive_level(
                config.get::<archive::ZlibLevel>()?,
            ))
        } else {
            None
        };
        Ok(Settings {
            fsync: config.get::<repo::Fsync>()?,
            per_object_fsync: config.get::<repo::PerObjectFsync>()?,
            fsverity: config.fsverity()?,
            zlib_level,
        })
    }
}

/// Methods that set the options of a transaction, read its staged trees, queue
/// detached metadata, and end it.
impl Transaction {
    /// Assembles a transaction from a repository handle, an acquired lock, a
    /// staging directory, the initial free-space budget, and the config
    /// values that the transaction keeps.
    pub(crate) fn new(
        repo: Repo,
        lock: LockGuard,
        staging: StagingDir,
        free_budget: u64,
        settings: Settings,
    ) -> Transaction {
        Transaction {
            repo,
            settings,
            fsync_override: None,
            per_object_fsync_override: None,
            generate_sizes: AtomicBool::new(false),
            generate_sizes_override: None,
            staged: Mutex::new(Staged {
                objects: HashMap::new(),
                sizes: HashMap::new(),
                size_scope: None,
                free_budget,
                stats: TransactionStats::default(),
                presynced: None,
            }),
            refs: Mutex::new(Vec::new()),
            detached: Mutex::new(DetachedQueue::default()),
            fresh_owner: OnceLock::new(),
            jobs: Jobs::default(),
            staging: Some(staging),
            lock,
        }
    }

    /// Overrides the `[core] fsync` value for this transaction alone.
    ///
    /// The value applies to the whole transaction: the per-object writes, the
    /// publication step, the detached-metadata writes, and the ref writes. It
    /// changes the durability of the writes and no byte that the repository
    /// stores.
    /// [`commit`](Transaction::commit) states the sync sequence.
    ///
    /// On macOS each staged file takes the value at the time of its write, so
    /// set the value before the first write. A file staged with fsync off is
    /// not synced later.
    pub fn set_fsync(&mut self, enabled: bool) {
        self.fsync_override = Some(enabled);
    }

    /// Overrides the `[core] per-object-fsync` value for this transaction alone.
    ///
    /// If the value is `true`, the transaction syncs the file of each content
    /// object when it stages the object, before publication. On Linux it
    /// never syncs a metadata object on its own. It does not sync an object
    /// imported by hardlink.
    ///
    /// On macOS the value has no effect. With fsync on, the transaction syncs
    /// each staged file when its write ends, a metadata object too.
    ///
    /// The value has no effect while fsync is off, from the config or from
    /// [`set_fsync`](Transaction::set_fsync). It changes the durability of the
    /// writes and no byte that the repository stores.
    /// [`commit`](Transaction::commit) states the sync sequence.
    pub fn set_per_object_fsync(&mut self, enabled: bool) {
        self.per_object_fsync_override = Some(enabled);
    }

    /// Sets if each commit of this transaction carries the `ostree.sizes` key.
    ///
    /// A file system ingest under
    /// [`GENERATE_SIZES`](crate::CommitModifierFlags::GENERATE_SIZES) turns the
    /// key on. This call serves an ingest that runs no commit modifier, for
    /// example the tar import. The value holds for the whole transaction and
    /// overrides the flag of each ingest, so `false` turns the key off again.
    ///
    /// Outside archive mode the call has no effect, because no other mode
    /// writes the key.
    pub fn set_generate_sizes(&mut self, enabled: bool) {
        self.generate_sizes_override = Some(enabled);
    }

    /// Returns the repository that this transaction writes to.
    pub(crate) fn repo(&self) -> &Repo {
        &self.repo
    }

    /// Returns the handle of the staging directory, where the objects go.
    pub(crate) fn staging_dir(&self) -> &RepoDir {
        self.staging
            .as_ref()
            .expect("staging directory present during the transaction")
            .dir()
    }

    /// Runs `f` on the blocking pool as a job of this transaction, and
    /// returns a future of its result.
    ///
    /// The jobs that stage an object or detached metadata, that open the temp
    /// file of an object to stage, or that probe the owner of a fresh object
    /// run through this call. The marker write
    /// of a step of a pull from a remote runs through
    /// [`track`](Transaction::track). If the future drops before the job
    /// ends, the job continues, and [`settle`](Transaction::settle) waits for
    /// it. So a failed pull from a remote can wait for these jobs before its
    /// cleanup. Other jobs run through `ostrya_rt::unblock`, and `settle`
    /// does not wait for them. Some of them create a name, for example the
    /// publish of [`commit`](Transaction::commit).
    pub(crate) fn unblock<T, F>(&self, f: F) -> Tracked<'_, T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        self.jobs.track(ostrya_rt::unblock_task(f))
    }

    /// Makes `handle` a job of this transaction, as
    /// [`unblock`](Transaction::unblock) does for the job that it starts.
    pub(crate) fn track<T: Send + 'static>(
        &self,
        handle: ostrya_rt::JoinHandle<T>,
    ) -> Tracked<'_, T> {
        self.jobs.track(handle)
    }

    /// Waits for each job of this transaction that a dropped future left
    /// before the job ended.
    pub(crate) async fn settle(&self) {
        #[cfg(test)]
        crate::jobs::job_gate::release(self.repo.repo_fd());
        self.jobs.settle().await;
    }

    /// Returns the uid and gid of an object freshly staged in this transaction.
    ///
    /// The call measures the pair on first use and keeps it for the life of the
    /// transaction. The import path reads it. It accepts a hardlink only if the
    /// source inode has this ownership already. If two callers race for the
    /// first read, both measure the same directory, and one result stays.
    pub(crate) async fn fresh_owner(&self) -> Result<(u32, u32)> {
        if let Some(owner) = self.fresh_owner.get() {
            return Ok(*owner);
        }
        let staging = self.staging_dir().clone();
        let owner = self.unblock(move || probe_fresh_owner(&staging)).await?;
        Ok(*self.fresh_owner.get_or_init(|| owner))
    }

    /// Records that this transaction writes `ostree.sizes` at commit.
    ///
    /// A file system ingest under
    /// [`GENERATE_SIZES`](crate::CommitModifierFlags::GENERATE_SIZES) calls it.
    pub(crate) fn mark_generate_sizes(&self) {
        self.generate_sizes.store(true, Ordering::Relaxed);
    }

    /// Returns `true` if the transaction writes `ostree.sizes`.
    ///
    /// The answer of the caller from
    /// [`set_generate_sizes`](Transaction::set_generate_sizes) applies if it
    /// exists, else the ingest flag. [`write_commit`](Transaction::write_commit)
    /// reads it.
    pub(crate) fn generate_sizes(&self) -> bool {
        self.generate_sizes_override
            .unwrap_or_else(|| self.generate_sizes.load(Ordering::Relaxed))
    }

    /// Starts a new tree source for the `ostree.sizes` key.
    ///
    /// The `ostree` command limits the key to the objects that the last tree
    /// source added, plus the directory objects that the tree serialization
    /// writes. So a content object from an earlier source leaves the key, and a
    /// directory object stays.
    ///
    /// A caller that builds a commit from several sources calls this method
    /// before each source. Then the key that ostrya writes is the key that the
    /// `ostree` command writes. If a caller never calls this method, the key
    /// covers each object that the commit reaches.
    ///
    /// The `--base` layer of a commit goes in before the first call, so it adds
    /// nothing to the key. The `ostree` command records the same key.
    ///
    /// An OCI config commit and a composefs image commit that the transaction
    /// writes add nothing to the key of another commit, if these conditions
    /// hold:
    ///
    /// - The write of the generated commit completes. If the write fails, or if
    ///   the caller drops its future, the records of the staged objects stay. A
    ///   later commit can list these objects if its tree holds them.
    /// - During the write, the caller writes no other commit and does not call
    ///   this method.
    pub fn begin_tree_source(&self) {
        let mut staged = self.staged.lock().unwrap();
        let scope = staged.size_scope.get_or_insert_with(HashMap::new);
        scope.retain(|_, (ty, _)| *ty != ObjectType::File);
    }

    /// Records one object in the `ostree.sizes` scope, if a scope is in force.
    pub(crate) fn note_size_scope(&self, checksum: Checksum, ty: ObjectType) {
        let mut staged = self.staged.lock().unwrap();
        if let Some(scope) = &mut staged.size_scope {
            add_to_scope(scope, checksum, ty);
        }
    }

    /// Takes one record of each object in `objects` out of the `ostree.sizes`
    /// scope, if a scope is in force. An object with no record left leaves the
    /// scope.
    ///
    /// The writer of a generated commit calls it with each object that it
    /// staged. The size records of the objects stay, because a tree source can
    /// add the same objects.
    pub(crate) fn leave_size_scope(&self, objects: &[Checksum]) {
        let mut staged = self.staged.lock().unwrap();
        let Some(scope) = &mut staged.size_scope else {
            return;
        };
        for checksum in objects {
            if let Entry::Occupied(mut entry) = scope.entry(*checksum) {
                entry.get_mut().1 -= 1;
                if entry.get().1 == 0 {
                    entry.remove();
                }
            }
        }
    }

    /// Returns `true` if a size scope is in force.
    pub(crate) fn size_scoped(&self) -> bool {
        self.staged.lock().unwrap().size_scope.is_some()
    }

    /// Returns `true` if `checksum` is inside the `ostree.sizes` scope.
    ///
    /// If no scope is in force, each object is inside it.
    pub(crate) fn in_size_scope(&self, checksum: &Checksum) -> bool {
        match &self.staged.lock().unwrap().size_scope {
            Some(scope) => scope.contains_key(checksum),
            None => true,
        }
    }

    /// Returns a copy of the archive size records of the objects freshly staged
    /// so far, as `ostree.sizes` entries.
    ///
    /// [`write_commit`](Transaction::write_commit) reads the copy before it
    /// stages the commit object, so the size of the commit itself is never in
    /// it. `write_commit` looks up each reachable object in the copy. It reads
    /// the sizes of an object that it does not find from disk: an object that
    /// was a dedup hit against `objects/`. So in a transaction with many
    /// commits, each commit gets its own key, limited to its reachable objects.
    pub(crate) fn size_entries(&self) -> Vec<ostrya_core::sizes::SizeEntry> {
        let staged = self.staged.lock().unwrap();
        staged
            .sizes
            .iter()
            .map(|(checksum, rec)| ostrya_core::sizes::SizeEntry {
                checksum: *checksum,
                compressed: rec.compressed,
                unpacked: rec.unpacked,
                objtype: Some(rec.objtype),
            })
            .collect()
    }

    /// Counts one content object that a devino-cache hit skipped.
    pub(crate) fn note_devino_hit(&self) {
        self.staged.lock().unwrap().stats.devino_cache_hits += 1;
    }

    /// Counts one entry that a commit-modifier filter excluded.
    pub(crate) fn note_filtered(&self) {
        self.staged.lock().unwrap().stats.filtered += 1;
    }

    /// Returns `true` if an object of this identity and type is staged in this
    /// transaction.
    ///
    /// A staged object is in the staging directory and is not yet published
    /// into `objects/`.
    pub(crate) fn is_staged(&self, checksum: &Checksum, ty: ObjectType) -> bool {
        self.staged
            .lock()
            .unwrap()
            .objects
            .contains_key(&(*checksum, ty))
    }

    /// Returns, for each checksum of `checksums`, `true` if an object of that
    /// identity and of type `ty` is staged in this transaction.
    ///
    /// The call takes the lock of the staged set one time.
    pub(crate) fn staged_flags(&self, ty: ObjectType, checksums: &[Checksum]) -> Vec<bool> {
        let staged = self.staged.lock().unwrap();
        checksums
            .iter()
            .map(|checksum| staged.objects.contains_key(&(*checksum, ty)))
            .collect()
    }

    /// Returns the checksums of the objects of type `ty` staged in this
    /// transaction.
    #[cfg(feature = "receive")]
    pub(crate) fn staged_of_type(&self, ty: ObjectType) -> Vec<Checksum> {
        self.staged
            .lock()
            .unwrap()
            .objects
            .keys()
            .filter(|(_, t)| *t == ty)
            .map(|(checksum, _)| *checksum)
            .collect()
    }

    /// Loads a file object from the staged set of this transaction, or else
    /// from `objects/`.
    ///
    /// The read and merge paths of a staging tree use it, so they see the
    /// content staged in this transaction before it publishes.
    pub(crate) async fn load_file_staged_first(
        &self,
        checksum: &Checksum,
    ) -> Result<crate::file::FileObject> {
        self.load_file_staged_first_with(checksum, false).await
    }

    /// Loads a file object as [`load_file_staged_first`] does, with the
    /// `measure` flag of [`Repo::load_file_with`].
    ///
    /// [`load_file_staged_first`]: Transaction::load_file_staged_first
    pub(crate) async fn load_file_staged_first_with(
        &self,
        checksum: &Checksum,
        measure: bool,
    ) -> Result<crate::file::FileObject> {
        if self.is_staged(checksum, ObjectType::File) {
            crate::file::load_staged_file(&self.repo, self.staging_dir(), checksum, measure).await
        } else {
            self.repo.load_file_with(checksum, measure).await
        }
    }

    /// Loads a dirtree object from the staged set of this transaction, or else
    /// from `objects/`.
    ///
    /// It does for the right side of the merge path what
    /// [`load_file_staged_first`] does for files. So the merge sees a dirtree
    /// staged in this transaction before it publishes.
    ///
    /// [`load_file_staged_first`]: Transaction::load_file_staged_first
    pub(crate) async fn load_dirtree_staged_first(
        &self,
        checksum: &Checksum,
    ) -> Result<ostrya_core::DirTree> {
        if self.is_staged(checksum, ObjectType::DirTree) {
            let name = crate::write::flat_name(checksum, ObjectType::DirTree, self.repo.mode());
            let staging = self.staging_dir().clone();
            let bytes = ostrya_rt::unblock(move || {
                staging.read_capped(&name, crate::object::MAX_METADATA_SIZE)
            })
            .await?;
            Ok(ostrya_core::DirTree::parse(&bytes)?)
        } else {
            self.repo.load_dirtree(checksum).await
        }
    }

    /// Loads a dirmeta object from the staged set of this transaction, or else
    /// from `objects/`.
    ///
    /// It does for the directory metadata of a staged tree what
    /// [`load_dirtree_staged_first`](Self::load_dirtree_staged_first) does for
    /// dirtrees.
    pub(crate) async fn load_dirmeta_staged_first(
        &self,
        checksum: &Checksum,
    ) -> Result<ostrya_core::DirMeta> {
        if self.is_staged(checksum, ObjectType::DirMeta) {
            let name = crate::write::flat_name(checksum, ObjectType::DirMeta, self.repo.mode());
            let staging = self.staging_dir().clone();
            let bytes = ostrya_rt::unblock(move || {
                staging.read_capped(&name, crate::object::MAX_METADATA_SIZE)
            })
            .await?;
            Ok(ostrya_core::DirMeta::parse(&bytes)?)
        } else {
            self.repo.load_dirmeta(checksum).await
        }
    }

    /// Lists one directory of a tree that this transaction staged.
    ///
    /// The call reads the objects that this transaction staged first, and then
    /// `objects/`. A caller can use it to derive commit metadata from a tree
    /// before the transaction commit.
    ///
    /// [`RepoTree::read_dir`](crate::RepoTree::read_dir) reads `objects/`
    /// alone, so it sees a tree only after the transaction commit. The order of
    /// the entries is the same in both calls: files first, then subdirectories,
    /// each group sorted by name.
    ///
    /// Before the transaction commit, `RepoTree::read_dir` on a
    /// [`TreeEntry::Dir`](crate::TreeEntry::Dir) of a staged tree fails with
    /// [`Error::ObjectNotFound`]. This method reads such an entry.
    ///
    /// # Errors
    ///
    /// - [`Error::ObjectNotFound`] if the dirtree of `tree` is not staged and
    ///   not in `objects/`.
    /// - [`Error::InvalidFormat`] if the dirtree is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if the read of the dirtree fails.
    /// - [`Error::Core`] if the dirtree does not parse.
    pub async fn read_dir(&self, tree: &crate::RepoTree) -> Result<Vec<crate::TreeEntry>> {
        let dirtree = self
            .load_dirtree_staged_first(tree.dirtree_checksum())
            .await?;
        let mut entries = Vec::with_capacity(dirtree.files.len() + dirtree.dirs.len());
        for (name, checksum) in dirtree.files {
            entries.push(crate::TreeEntry::File { name, checksum });
        }
        for (name, subtree, submeta) in dirtree.dirs {
            entries.push(crate::TreeEntry::Dir {
                name,
                tree: crate::RepoTree::from_parts(self.repo.clone(), subtree, submeta),
            });
        }
        Ok(entries)
    }

    /// Queues the detached metadata of a commit that this transaction writes.
    ///
    /// `meta` is an `a{sv}` dict. It replaces the detached metadata that the
    /// repository stores for `checksum`. The write happens at
    /// [`commit`](Transaction::commit), after the staged objects publish and
    /// before the queued ref writes. So the commit and its detached metadata are
    /// durable before a ref names them.
    ///
    /// If the call runs twice for one checksum, the last dict stays. The call
    /// also drops the signatures that [`sign_commit`](Transaction::sign_commit)
    /// queued before it, and the supplements that
    /// [`add_supplement`](Transaction::add_supplement) queued
    /// before it.
    ///
    /// The call does not check `meta`, and it cannot fail. [`commit`] checks
    /// each `ostrya.related` entry of the queued dict, as
    /// [`Repo::write_commit_detached_metadata`] does. If an entry is
    /// defective, `commit` fails with [`Error::InvalidRelations`] and publishes
    /// nothing.
    ///
    /// [`commit`]: Transaction::commit
    pub fn set_commit_detached_metadata(&self, checksum: &Checksum, meta: Value) {
        let mut queue = self.detached.lock().unwrap();
        let edit = Self::edit_for(&mut queue, checksum);
        edit.staged = None;
        edit.replace = Some(meta);
        edit.merge = None;
        edit.supplements.clear();
        edit.appends.clear();
    }

    /// Queues the supplement `name` with the checksum `source` for the
    /// detached metadata of the commit `commit`.
    ///
    /// The write at [`commit`](Transaction::commit) adds the entry to the
    /// first `ostrya.related` entry of the detached metadata, as
    /// [`Repo::add_supplement`] does: it removes each element with the
    /// name `name`, adds the new element, and keeps the elements sorted by
    /// name in byte order. The write adds the entries of all calls for one
    /// commit in one step. The result is the same as one add for each call,
    /// in call order, after the dict that
    /// [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    /// queued, or else after the stored dict. The signatures that
    /// [`sign_commit`](Transaction::sign_commit) queues come after the adds.
    ///
    /// The call does not check that the transaction or the repository holds
    /// `commit` or `source`, and it writes nothing to the file system.
    ///
    /// If the stored value of the first `ostrya.related` entry is defective,
    /// the write at [`commit`](Transaction::commit) fails with
    /// [`Error::InvalidRelations`]. The commit fails after it publishes the
    /// staged objects. It then writes no ref, and the `.commitmeta` file of
    /// `commit` stays as it was. The detached-metadata edits of other commits
    /// that the queue holds before this one stay written.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRelations`] with `commit` and
    /// [`RelationField::Supplements`](crate::RelationField::Supplements) if
    /// `name` is empty. The call then queues nothing.
    pub fn add_supplement(&self, commit: &Checksum, name: &str, source: &Checksum) -> Result<()> {
        if name.is_empty() {
            return Err(crate::commit::empty_supplement_name(commit));
        }
        let mut queue = self.detached.lock().unwrap();
        Self::edit_for(&mut queue, commit)
            .supplements
            .push((name.to_owned(), *source));
        Ok(())
    }

    /// Stages `bytes`, the serialized detached metadata of `checksum`, to
    /// replace the stored detached metadata.
    ///
    /// A pull copies the `.commitmeta` of a source byte for byte through this
    /// call. The bytes go to a file in the staging directory at once, so the
    /// queue holds no copy of them.
    ///
    /// At [`commit`](Transaction::commit) the write renames the file over the
    /// `.commitmeta` of `checksum`. The rename comes after the staged objects
    /// publish and before the queued ref writes. With fsync on, the file is
    /// durable before the rename. The `syncfs` of the publication step covers
    /// it, and if that step runs no `syncfs`, the write runs one of its own.
    /// On macOS the stage syncs the file, and a full fsync of the drive takes
    /// the place of each `syncfs`.
    ///
    /// A transaction that does not commit leaves the stored file unchanged. A
    /// second stage for one checksum replaces the file. As
    /// [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    /// does, the call drops the edits queued for `checksum` before it.
    pub(crate) async fn stage_commit_detached_bytes(
        &self,
        checksum: &Checksum,
        bytes: Vec<u8>,
    ) -> Result<()> {
        let name = crate::write::flat_name(checksum, ObjectType::CommitMeta, self.repo.mode());
        let staging = self.staging_dir().clone();
        let staged = name.clone();
        let (fsync, _) = self.fsync_flags();
        self.unblock(move || {
            crate::commit::stage_detached_blocking(&staging, &staged, &bytes, fsync)
        })
        .await?;
        let mut queue = self.detached.lock().unwrap();
        let edit = Self::edit_for(&mut queue, checksum);
        edit.staged = Some(name);
        edit.replace = None;
        edit.merge = None;
        edit.supplements.clear();
        edit.appends.clear();
        Ok(())
    }

    /// Returns the bytes of the detached metadata of `checksum` that
    /// [`stage_commit_detached_bytes`](Transaction::stage_commit_detached_bytes)
    /// staged in this transaction, or `None` if no such file is staged.
    ///
    /// The read has the size cap of a metadata object.
    pub(crate) async fn staged_commit_detached_bytes(
        &self,
        checksum: &Checksum,
    ) -> Result<Option<Vec<u8>>> {
        let staged = {
            let queue = self.detached.lock().unwrap();
            queue
                .index
                .get(checksum)
                .and_then(|index| queue.edits[*index].1.staged.clone())
        };
        let Some(name) = staged else {
            return Ok(None);
        };
        let staging = self.staging_dir().clone();
        Ok(Some(
            ostrya_rt::unblock(move || {
                staging.read_capped(&name, crate::object::MAX_METADATA_SIZE)
            })
            .await?,
        ))
    }

    /// Queues a merge of `incoming`, the bytes of an `a{sv}` dict, into the
    /// detached metadata of `checksum`.
    ///
    /// At [`commit`](Transaction::commit) the write reads the stored dict and
    /// parses `incoming`. It merges `incoming` into the stored dict under the
    /// process-wide guard of detached-metadata edits:
    ///
    /// - Each signature list gets the union of the stored and the incoming list.
    /// - A key of `keep` that the stored dict holds keeps the stored value.
    /// - Each other key takes the incoming value.
    ///
    /// The signatures that
    /// [`append_signature_of`](Transaction::append_signature_of) queues come
    /// after the merge. If the call runs twice for one checksum, the
    /// last dict and its `keep` stay.
    #[cfg(feature = "receive")]
    pub(crate) fn merge_commit_detached(
        &self,
        checksum: &Checksum,
        incoming: Vec<u8>,
        keep: Vec<String>,
    ) {
        let mut queue = self.detached.lock().unwrap();
        Self::edit_for(&mut queue, checksum).merge = Some((incoming, keep));
    }

    /// Queues `signature`, which `signer` made before this call, for the
    /// detached metadata of `checksum`.
    ///
    /// The write at [`commit`](Transaction::commit) appends it as it appends a
    /// signature from [`sign_commit`](Transaction::sign_commit), with the
    /// X.509 chains and CRLs of `signer`.
    #[cfg(feature = "receive")]
    pub(crate) fn append_signature_of(
        &self,
        checksum: &Checksum,
        signer: &dyn crate::Signer,
        signature: Vec<u8>,
    ) {
        let mut queue = self.detached.lock().unwrap();
        Self::edit_for(&mut queue, checksum)
            .appends
            .push(crate::commit::SignatureAppend::of(signer, signature));
    }

    /// Signs a commit that this transaction wrote and queues the signature.
    ///
    /// The signature goes into the detached metadata of the commit. The
    /// payload is the canonical bytes of the commit object. The call reads them
    /// from the staging directory if the object is staged, and from `objects/`
    /// if the repository holds the object already.
    ///
    /// The signature appends to the `aay` array of the engine, in the first of
    /// these dicts that exists:
    ///
    /// 1. The dict that
    ///    [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    ///    queued.
    /// 2. The dict that the repository stores at the time of the write.
    /// 3. An empty dict.
    ///
    /// If [`Signer::x509_attachments`](crate::Signer::x509_attachments) of
    /// `signer` gives chains or CRLs, the write appends them after the
    /// signature, with [`append_x509`](crate::sign::append_x509), each one
    /// that the dict does not hold. If the dict refuses them, for example for
    /// a value of another type or for an array over its limit, the commit
    /// fails after it publishes the staged objects, writes no ref, and leaves
    /// the `.commitmeta` file as it was.
    ///
    /// The call writes nothing to the file system. The signing step comes
    /// before the object publication and the ref writes. So a signer failure
    /// fails the transaction before it publishes an object or moves a ref.
    ///
    /// # Concurrent signers
    ///
    /// The queue step takes one lock and holds no await. The call makes the
    /// signature here, before it takes a lock of the commit.
    ///
    /// The write at [`commit`](Transaction::commit) reads, merges, and replaces
    /// the file under the update lock. So each signature that tasks or
    /// processes make for one commit reaches the file: from one transaction,
    /// from concurrent transactions, and from [`Repo::sign_commit`]. The
    /// `ostree` command can lose a signature in that case.
    ///
    /// # Errors
    ///
    /// - [`Error::ObjectNotFound`] if the commit is not staged and not in
    ///   `objects/`.
    /// - [`Error::InvalidFormat`] if the commit object is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
    ///   file, or if a symlink is on its path.
    /// - [`Error::Io`] if the read of the commit object fails.
    /// - [`Error::Signature`] if `signer` cannot make a signature. An error of
    ///   a signer can also convert to [`Error::InvalidFormat`] or
    ///   [`Error::Core`].
    pub async fn sign_commit(&self, checksum: &Checksum, signer: &dyn crate::Signer) -> Result<()> {
        let payload = self.load_commit_bytes_staged_first(checksum).await?;
        let signature = signer.sign(&payload).await?;
        let mut queue = self.detached.lock().unwrap();
        Self::edit_for(&mut queue, checksum)
            .appends
            .push(crate::commit::SignatureAppend::of(signer, signature));
        Ok(())
    }

    /// Returns the queued edit of `checksum`, and adds an empty edit if the
    /// queue holds none.
    fn edit_for<'a>(queue: &'a mut DetachedQueue, checksum: &Checksum) -> &'a mut DetachedEdit {
        let edits = &mut queue.edits;
        let index = *queue.index.entry(*checksum).or_insert_with(|| {
            edits.push((*checksum, DetachedEdit::default()));
            edits.len() - 1
        });
        &mut edits[index].1
    }

    /// Loads the canonical bytes of a commit object from the staged set of
    /// this transaction, or else from `objects/`, as the other staged-first
    /// readers do.
    pub(crate) async fn load_commit_bytes_staged_first(
        &self,
        checksum: &Checksum,
    ) -> Result<Vec<u8>> {
        if !self.is_staged(checksum, ObjectType::Commit) {
            return self
                .repo
                .load_object_bytes(ObjectType::Commit, checksum)
                .await;
        }
        let name = crate::write::flat_name(checksum, ObjectType::Commit, self.repo.mode());
        let staging = self.staging_dir().clone();
        Ok(
            ostrya_rt::unblock(move || {
                staging.read_capped(&name, crate::object::MAX_METADATA_SIZE)
            })
            .await?,
        )
    }

    /// Loads a commit object as
    /// [`load_commit_bytes_staged_first`](Transaction::load_commit_bytes_staged_first)
    /// does, and parses it.
    ///
    /// A commit object can be as large as
    /// [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE), so the read and the
    /// parse run in one call on the blocking pool. The errors are those of the
    /// read, then [`Error::Core`] if the bytes do not parse as a commit.
    pub(crate) async fn load_commit_staged_first(&self, checksum: &Checksum) -> Result<Commit> {
        self.load_commit_staged_first_then(checksum, Ok).await
    }

    /// Loads and parses a commit object as
    /// [`load_commit_staged_first`](Transaction::load_commit_staged_first)
    /// does, and gives the parsed commit to `then`, in the same call on the
    /// blocking pool. The errors are those of the load, then the errors of
    /// `then`.
    pub(crate) async fn load_commit_staged_first_then<T, F>(
        &self,
        checksum: &Checksum,
        then: F,
    ) -> Result<T>
    where
        T: Send + 'static,
        F: FnOnce(Commit) -> Result<T> + Send + 'static,
    {
        if !self.is_staged(checksum, ObjectType::Commit) {
            let repo = self.repo.clone();
            let checksum = *checksum;
            return ostrya_rt::unblock(move || {
                let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &checksum)?;
                then(Commit::parse(&bytes)?)
            })
            .await;
        }
        let name = crate::write::flat_name(checksum, ObjectType::Commit, self.repo.mode());
        let staging = self.staging_dir().clone();
        ostrya_rt::unblock(move || {
            let bytes = staging.read_capped(&name, crate::object::MAX_METADATA_SIZE)?;
            then(Commit::parse(&bytes)?)
        })
        .await
    }

    /// Takes the queued detached-metadata edits for [`DetachedJob::run`].
    ///
    /// The job applies them between publication and the ref writes, under the
    /// fsync policy of the transaction. `synced` is `true` if the publication
    /// step ran its `syncfs`, which also makes the staged files durable.
    fn detached_job(&self, synced: bool) -> Result<DetachedJob> {
        let queued = std::mem::take(&mut self.detached.lock().unwrap().edits);
        let (fsync, _) = self.fsync_flags();
        Ok(DetachedJob {
            queued,
            fsync,
            staged_durable: synced,
            repo_mode: self.repo.mode(),
            root: self.repo.root_dir().clone(),
            objects: self.repo.objects().clone(),
            staging: self.staging_dir().clone(),
            tmp: self
                .staging
                .as_ref()
                .expect("staging directory present during the transaction")
                .tmp()
                .clone(),
        })
    }

    /// Stages a regular-file content object whose payload is in the temp file
    /// `temp` already.
    ///
    /// [`ContentWriter::finish`](crate::ContentWriter::finish) calls it. If
    /// `counted` is `true`, the payload adds to
    /// [`content_bytes_unpacked`](TransactionStats::content_bytes_unpacked).
    pub(crate) async fn stage_regular(
        &self,
        checksum: Checksum,
        header: ostrya_core::FileHeader,
        temp: TempFile,
        unpacked: u64,
        counted: bool,
    ) -> Result<Checksum> {
        let mode = self.repo.mode();
        let (fsync, per_object_fsync) = self.fsync_flags();
        let verity = self.verity().await?;
        let objects = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let key = checksum;
        let outcome = self
            .unblock(move || {
                let ctx = StageCtx {
                    objects: &objects,
                    staging: &staging,
                    mode,
                    fsync,
                    per_object_fsync,
                    sync_metadata: false,
                    verity,
                };
                stage_content_blocking(&ctx, &key, &header, temp, unpacked)
            })
            .await?;
        self.record(checksum, ObjectType::File, mode, outcome, counted)
    }

    /// Records the regular-file content object `checksum`, which `objects/`
    /// holds, and stages nothing.
    ///
    /// [`ContentWriter::finish`](crate::ContentWriter::finish) calls it for a
    /// writer that wrote no temp file, and
    /// [`write_archive_payload`](Transaction::write_archive_payload) calls it
    /// for a payload that it wrote to no file. The record is the record of
    /// [`stage_regular`](Transaction::stage_regular) for an object that
    /// `objects/` holds, and `counted` is as for that call.
    pub(crate) fn record_held_content(
        &self,
        checksum: Checksum,
        counted: bool,
    ) -> Result<Checksum> {
        let mode = self.repo.mode();
        let outcome = dedup(ostrya_core::loose_path(&checksum, ObjectType::File, mode));
        self.record(checksum, ObjectType::File, mode, outcome, counted)
    }

    /// Stages a symlink content object.
    ///
    /// [`write_symlink`](Transaction::write_symlink) calls it.
    pub(crate) async fn stage_symlink(
        &self,
        checksum: Checksum,
        header: ostrya_core::FileHeader,
    ) -> Result<Checksum> {
        let mode = self.repo.mode();
        let (fsync, per_object_fsync) = self.fsync_flags();
        let verity = self.verity().await?;
        let objects = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let key = checksum;
        let outcome = self
            .unblock(move || {
                let ctx = StageCtx {
                    objects: &objects,
                    staging: &staging,
                    mode,
                    fsync,
                    per_object_fsync,
                    sync_metadata: false,
                    verity,
                };
                stage_symlink_blocking(&ctx, &key, &header)
            })
            .await?;
        self.record(checksum, ObjectType::File, mode, outcome, false)
    }

    /// Stages a metadata object from its serialized bytes.
    ///
    /// [`write_metadata`](Transaction::write_metadata) calls it.
    pub(crate) async fn stage_metadata(
        &self,
        checksum: Checksum,
        ty: ObjectType,
        bytes: Vec<u8>,
    ) -> Result<Checksum> {
        self.stage_metadata_outcome(checksum, ty, bytes)
            .await
            .map(|_| checksum)
    }

    /// Stages a metadata object as
    /// [`stage_metadata`](Transaction::stage_metadata) does.
    ///
    /// Returns `true` if the call wrote the object, and `false` if the
    /// repository holds it already.
    pub(crate) async fn stage_metadata_outcome(
        &self,
        checksum: Checksum,
        ty: ObjectType,
        bytes: Vec<u8>,
    ) -> Result<bool> {
        let mode = self.repo.mode();
        let (fsync, per_object_fsync) = self.fsync_flags();
        let verity = self.verity().await?;
        // After `sync_staged` each metadata object is synced on its own, so the
        // `syncfs` that already ran still covers every staged object.
        let sync_metadata = fsync && self.staged.lock().unwrap().presynced.is_some();
        let objects = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let key = checksum;
        #[cfg(test)]
        let gate =
            crate::jobs::job_gate::key(self.repo.repo_fd(), format!("stage {}", checksum.to_hex()));
        let outcome = self
            .unblock(move || {
                #[cfg(test)]
                let _gate = crate::jobs::job_gate::pass(&gate, staging.as_fd())?;
                let ctx = StageCtx {
                    objects: &objects,
                    staging: &staging,
                    mode,
                    fsync,
                    per_object_fsync,
                    sync_metadata,
                    verity,
                };
                stage_metadata_blocking(&ctx, &key, ty, &bytes)
            })
            .await?;
        let written = !outcome.deduped;
        self.record_object(checksum, ty, mode, outcome, true, false, sync_metadata)?;
        Ok(written)
    }

    /// Imports one object from the `objects/` directory of the local
    /// repository `src` with a hardlink, which shares the source inode.
    ///
    /// The two repositories must store the object in the same form. The source
    /// inode must have the ownership that a write here gives already.
    /// [`stage_import_blocking`] states the rules, in each open mode of `src`.
    /// The local pull path calls this method.
    ///
    /// Returns `true` if the object is staged. `false` is a content object
    /// whose link the call refused. The caller then imports it through the
    /// logical header of the object. A metadata object is always staged, by
    /// link or by copy.
    pub(crate) async fn stage_import(
        &self,
        src: &Repo,
        checksum: Checksum,
        ty: ObjectType,
        force_copy: bool,
    ) -> Result<bool> {
        let mode = self.repo.mode();
        let (fsync, per_object_fsync) = self.fsync_flags();
        let verity = self.verity().await?;
        let objects = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let source = src.objects().clone();
        let src_mode = src.mode();
        // The ownership that a link must match. The call measures it only if it
        // tries a link. The measure creates and removes a staging temporary,
        // and a forced copy or a sealing repository never reads the result.
        let link_owner = if force_copy || verity != Tristate::No {
            None
        } else {
            Some(self.fresh_owner().await?)
        };
        let outcome = self
            .unblock(move || {
                let ctx = StageCtx {
                    objects: &objects,
                    staging: &staging,
                    mode,
                    fsync,
                    per_object_fsync,
                    sync_metadata: false,
                    verity,
                };
                stage_import_blocking(&ctx, &source, &checksum, ty, src_mode, link_owner)
            })
            .await?;
        let Some(outcome) = outcome else {
            return Ok(false);
        };
        // An imported object has no size record. A pull writes no commit, so
        // this transaction never writes `ostree.sizes`. The call also never
        // reads the payload, so the unpacked length is not known.
        self.record_object(checksum, ty, mode, outcome, false, false, false)?;
        Ok(true)
    }

    /// Imports one regular-file content object from the local repository
    /// `src` with a clone of its payload: an `fclonefileat` clone on macOS, a
    /// `FICLONE` reflink on Linux, or a byte copy where the file system
    /// refuses both. On macOS an immutable or append-only object gets a byte
    /// copy. An empty object gets an empty file with no clone and no copy.
    ///
    /// The call applies the inode policy of this repository from the logical
    /// header of the object. The two modes must store the payload in the same
    /// form. [`stage_clone_content_blocking`] states the rules, in each open
    /// mode of `src`. The local pull path calls this method.
    ///
    /// On macOS, if this repository is `bare` and the header records the
    /// xattr `com.apple.provenance`, the call gives [`Error::Unsupported`]
    /// and writes no object ([`check_kernel_xattr`]).
    pub(crate) async fn stage_clone_content(
        &self,
        src: &Repo,
        checksum: Checksum,
        header: ostrya_core::FileHeader,
        unpacked: u64,
    ) -> Result<()> {
        let mode = self.repo.mode();
        check_kernel_xattr(
            mode,
            &header.xattrs,
            format_args!("content object {checksum}"),
        )?;
        let (fsync, per_object_fsync) = self.fsync_flags();
        let verity = self.verity().await?;
        let objects = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let source = src.objects().clone();
        let src_mode = src.mode();
        let outcome = self
            .unblock(move || {
                let ctx = StageCtx {
                    objects: &objects,
                    staging: &staging,
                    mode,
                    fsync,
                    per_object_fsync,
                    sync_metadata: false,
                    verity,
                };
                stage_clone_content_blocking(&ctx, &source, &checksum, src_mode, &header, unpacked)
            })
            .await?;
        // An imported object has no size record. A pull writes no commit, so
        // this transaction never writes `ostree.sizes`.
        self.record_object(
            checksum,
            ObjectType::File,
            mode,
            outcome,
            false,
            true,
            false,
        )?;
        Ok(())
    }

    /// Records the outcome of a staged object.
    ///
    /// The call takes the blocks that the object allocated from the free-space
    /// budget, adds the object to the staged set, and updates the statistics.
    /// The call is idempotent by identity, so a second stage of an object that
    /// is staged in this transaction does nothing.
    fn record(
        &self,
        checksum: Checksum,
        ty: ObjectType,
        mode: RepoMode,
        outcome: StageOutcome,
        payload: bool,
    ) -> Result<Checksum> {
        self.record_object(checksum, ty, mode, outcome, true, payload, false)
    }

    /// Records the outcome of a staged object, as [`record`](Transaction::record)
    /// does, with all flags.
    ///
    /// - `with_size`: the object adds an archive size record. An import adds
    ///   none, because the pull that imports it writes no commit to carry one.
    /// - `payload`: the object is a regular-file content object. Its unpacked
    ///   length adds to
    ///   [`content_bytes_unpacked`](TransactionStats::content_bytes_unpacked).
    ///   A symlink and a metadata object add none.
    /// - `synced`: the file of the object was synced on its own after
    ///   `sync_staged`. The count of durable objects then includes it.
    #[allow(clippy::too_many_arguments)]
    fn record_object(
        &self,
        checksum: Checksum,
        ty: ObjectType,
        mode: RepoMode,
        outcome: StageOutcome,
        with_size: bool,
        payload: bool,
        synced: bool,
    ) -> Result<Checksum> {
        let mut staged = self.staged.lock().unwrap();
        // The totals count each object offered, dedup hits included. They are
        // the work that the caller asked for.
        match ty {
            ObjectType::File => staged.stats.content_total += 1,
            _ => staged.stats.metadata_total += 1,
        }
        // An object that the object store holds already is inside the
        // `ostree.sizes` scope, as a freshly staged one is. `write_commit` reads
        // its sizes from disk.
        if with_size
            && mode.is_archive()
            && let Some(scope) = &mut staged.size_scope
        {
            add_to_scope(scope, checksum, ty);
        }
        if outcome.deduped {
            return Ok(checksum);
        }
        if staged.objects.contains_key(&(checksum, ty)) {
            // Already staged in this transaction: idempotent no-op.
            return Ok(checksum);
        }
        // Only freshly written blocks come off the budget. An imported object
        // that shares the source inode by hardlink allocates nothing. An object
        // whose payload came from a `FICLONE` reflink or an `fclonefileat`
        // clone shares the source extents. So neither reduces the bytes free on
        // the file system.
        let allocated = match outcome.blocks {
            Blocks::Written => outcome.on_disk_size,
            Blocks::Linked | Blocks::Reflinked => 0,
        };
        if allocated > staged.free_budget {
            return Err(Error::InsufficientFreeSpace {
                shortfall: allocated - staged.free_budget,
            });
        }
        staged.free_budget -= allocated;
        staged.objects.insert(
            (checksum, ty),
            StagedObject {
                staging_name: outcome.staging_name,
                dest: outcome.dest,
            },
        );
        // On macOS the `fsync` of an object is not durable before a flush of
        // the drive, so the publication step still needs its flush.
        if synced
            && !durability::SYNC_EACH_STAGED
            && let Some(durable) = &mut staged.presynced
        {
            *durable += 1;
        }
        // In archive mode every staged object -- content and metadata alike --
        // contributes an `ostree.sizes` record. A metadata object is stored
        // raw, so its unpacked size equals its on-disk size.
        if with_size && mode.is_archive() {
            let unpacked = if ty == ObjectType::File {
                outcome.unpacked
            } else {
                outcome.on_disk_size
            };
            staged.sizes.insert(
                checksum,
                SizeRecord {
                    compressed: outcome.on_disk_size,
                    unpacked,
                    objtype: ty,
                },
            );
        }
        match ty {
            ObjectType::File => {
                staged.stats.content_written += 1;
                staged.stats.content_bytes_written += outcome.on_disk_size;
                if payload {
                    staged.stats.content_bytes_unpacked += outcome.unpacked;
                }
            }
            _ => staged.stats.metadata_written += 1,
        }
        Ok(checksum)
    }

    /// Returns the `fsync` and `per-object-fsync` values of the transaction.
    ///
    /// Each value comes from its override, from
    /// [`set_fsync`](Transaction::set_fsync) or
    /// [`set_per_object_fsync`](Transaction::set_per_object_fsync), if the
    /// transaction has one. Else it comes from the repository config. Each write
    /// path of the transaction reads this pair: the per-object writes, the
    /// publication step, the detached-metadata writes, and the ref writes.
    ///
    /// The transaction reads `[core] fsync` and `[core] per-object-fsync` when
    /// it starts, also when a caller sets an override later. So a value that
    /// the reader refuses fails the start, and an override never hides it.
    pub(crate) fn fsync_flags(&self) -> (bool, bool) {
        let fsync = self.fsync_override.unwrap_or(self.settings.fsync);
        let per_object = self
            .per_object_fsync_override
            .unwrap_or(self.settings.per_object_fsync);
        (fsync, per_object)
    }

    /// Returns the fs-verity setting that the stage of each regular-file
    /// object applies.
    ///
    /// It is the value of [`RepoConfig::fsverity`] that the transaction read
    /// when it started, with one change: `maybe` gives [`Tristate::No`] if the
    /// probe of [`Repo::seals_objects`] gives `false`. The repository handle
    /// runs that probe one time, so a file system with no fs-verity costs no
    /// failed seal for each object.
    pub(crate) async fn verity(&self) -> Result<Tristate> {
        match self.settings.fsverity {
            Tristate::Maybe if !self.repo.probe_seal().await? => Ok(Tristate::No),
            verity => Ok(verity),
        }
    }

    /// Returns `true` if the stage of each new regular-file object fails
    /// before its write: on macOS, which has no fs-verity, with
    /// `[ex-integrity] fsverity=yes`.
    ///
    /// [`verity`](Transaction::verity) changes `maybe` alone, so only `yes`
    /// refuses. The call reads no config and makes no syscall. On Linux it
    /// reads only a constant and gives `false`.
    pub(crate) fn refuses_new_seal(&self) -> bool {
        crate::write::refuses_seal(self.settings.fsverity)
    }

    /// Returns the deflate level of an archive content object, or `None`
    /// outside archive mode.
    pub(crate) fn zlib_level(&self) -> Option<u8> {
        self.settings.zlib_level
    }

    /// Publishes the staged objects into `objects/` and writes the queued refs.
    ///
    /// # Sequence
    ///
    /// 1. The call checks each queued refspec. If a refspec is malformed, the
    ///    call fails before it publishes an object, and it writes nothing.
    ///    The call then checks each `ostrya.related` entry of each dict that
    ///    [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    ///    queued, as [`Repo::write_commit_detached_metadata`] does. On a
    ///    refusal the call publishes no object and writes nothing.
    /// 2. The call renames each staged object into `objects/<xx>/`. The rename
    ///    of an object keeps an object that `objects/` holds, for example from
    ///    another writer after the stage.
    /// 3. The call checks the queued refs against the ref store, as
    ///    [`set_ref`](Transaction::set_ref) states. It also compares each
    ///    entry of [`set_ref_expecting`](Transaction::set_ref_expecting) with
    ///    the ref store. On macOS it also checks the stored name of each
    ///    existing entry of the path of each ref. On a refusal the call
    ///    writes no detached metadata and no ref.
    /// 4. The call writes the queued detached-metadata edits.
    /// 5. The call writes the queued refs. Each ref write is atomic: a temp
    ///    file, then a rename. The set of ref writes is not atomic as a whole.
    ///    If a ref write fails after the check, for example on a full disk or
    ///    below an alias as [`set_ref`](Transaction::set_ref) states, the refs
    ///    written before it stay. The call does not roll them back.
    /// 6. The call removes the staging directory and releases the repository
    ///    lock.
    ///
    /// Steps 3, 4, and 5 run in one trip to the blocking pool.
    ///
    /// # Durability
    ///
    /// One fsync policy applies to all steps: the value from
    /// [`set_fsync`](Transaction::set_fsync), or else `[core] fsync` of the
    /// repository config. With fsync on, the call syncs as follows:
    ///
    /// - Before the renames of step 2, it runs `syncfs` on the repository.
    /// - After the renames of the objects, it runs `fsync` on each fanout
    ///   directory that got an object, and then on `objects/` if one or more
    ///   fanout directories got an object.
    /// - When a ref write makes a directory under `refs/`, it runs `fsync` at
    ///   once on the directory that holds the new directory.
    /// - Before the rename of each ref, it runs `fsync` on the temp file.
    /// - After the last ref rename, it runs `fsync` once on each directory that
    ///   gained or lost a ref name, deepest first.
    ///
    /// With this sequence, a commit and its `.commitmeta` are durable before a
    /// ref names them. Each ref is durable when the call returns. With fsync
    /// off, no step syncs.
    ///
    /// On macOS a plain `fsync` leaves the data in the drive cache. A full
    /// fsync (`F_FULLFSYNC`) drains the drive cache to the device and orders
    /// the writes before it. So with fsync on, the sequence on macOS has these
    /// changes:
    ///
    /// - No step runs `syncfs`. Each staged file gets `fsync` when its write
    ///   ends, whatever `[core] per-object-fsync` says. A symlink object in
    ///   `bare` and `bare-user-only` and an object imported by hardlink get
    ///   no `fsync` of their own.
    /// - Where Linux runs `syncfs`, the call runs one full fsync of the drive.
    /// - After the syncs of the fanout directories and the detached-metadata
    ///   writes, and before the first ref rename, the call runs one full
    ///   fsync of the drive. The call runs this full fsync only if step 2
    ///   put one or more objects in `objects/` or step 4 wrote a file. An
    ///   object that is already in `objects/` thus gets no full fsync before
    ///   a ref names it. Such an object can be from an earlier write with
    ///   fsync off. It can also be from another writer with fsync on that
    ///   has not run its full fsync yet: another transaction in this process
    ///   or in another process. A crash before the last full fsync of this
    ///   call can then leave the new ref and lose that object.
    /// - After the last sync of a ref directory, the call runs one full fsync
    ///   of the drive.
    /// - A commit with no ref and no detached metadata runs one full fsync of
    ///   the drive after the syncs of the publication.
    ///
    /// A commit of refs alone thus runs one full fsync of the drive. A commit
    /// of new objects and refs runs three.
    ///
    /// On a Mac16,8 (Apple M4 Pro) with macOS 27.0.1, a release build
    /// committed 10 000 regular files of 4 KiB and one ref. The repository was
    /// a `bare-user` repository on the internal APFS volume. The total is from
    /// the begin of the transaction to the end of this call. Each figure is
    /// the median of 10 runs:
    ///
    /// - Fsync on: total 2.67 s, staging 1.81 s, this call 0.86 s. The total
    ///   of each run was in the range 2.52 s to 2.72 s.
    /// - Fsync off: total 2.49 s, staging 1.65 s, this call 0.81 s. The total
    ///   of each run was in the range 2.34 s to 2.55 s.
    ///
    /// The two ranges overlap. The `fsync` of each object during the staging
    /// holds most of the difference. The time of this call is almost the same
    /// with the two settings.
    ///
    /// # Locks
    ///
    /// The transaction holds the repository lock from its begin to the end of
    /// this call, in the [`LockKind`](crate::LockKind) of its begin. Step 2
    /// runs with no update lock.
    ///
    /// If the transaction writes a ref, a ref removal included, or detached
    /// metadata, the call takes the update lock for steps 3 to 5. The update
    /// lock excludes the other writers of refs and detached metadata, as
    /// [`UpdateGuard`](crate::UpdateGuard) states. The wait is for the update
    /// lock alone, because the transaction holds the repository lock already. A
    /// transaction that writes neither does not take the update lock.
    ///
    /// # Cancellation
    ///
    /// The update lock, the repository lock, and the staging directory move
    /// into the blocking closure of steps 3 to 5. The closure releases them
    /// when its writes end. If a caller drops the returned future, the writes
    /// complete, and the locks and the staged files stay until the writes end.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] if a queued refspec is malformed, or if
    ///   the collection id of a queued collection ref does not pass
    ///   [`is_collection_id`](crate::is_collection_id) or is longer than 255
    ///   bytes. The call publishes no object and writes no ref.
    /// - [`Error::InvalidRelations`] if an `ostrya.related` entry of a queued
    ///   detached-metadata dict is not a variant of type `a(say)`, or if one
    ///   of its elements has an empty name or a checksum that is not 32
    ///   bytes. The call publishes no object and writes nothing.
    /// - [`Error::InvalidRelations`] if a supplement that
    ///   [`add_supplement`](Transaction::add_supplement) queued
    ///   meets a defective stored `ostrya.related` value. The published
    ///   objects stay, and the call writes no ref.
    /// - [`Error::InvalidFormat`] if `objects/<xx>` of a staged object is a
    ///   symlink or is not a directory. The objects that the call renamed
    ///   before stay, and the call writes no detached metadata and no ref.
    /// - [`Error::LockTimeout`] if the wait for the update lock passes
    ///   `[core] lock-timeout-secs`. The published objects stay, and the call
    ///   writes no detached metadata and no ref.
    /// - [`Error::RefNotWritable`] if the check of step 3 refuses a queued
    ///   ref. The published objects stay, and the call writes no detached
    ///   metadata and no ref.
    /// - [`Error::RefNotWritable`] if a directory or a file of the path of a
    ///   queued ref exists with a name that differs only in letter case or
    ///   in Unicode normalization, on a file system that does not tell apart
    ///   such names, as on macOS by default. The reason starts with
    ///   `collides with the existing entry` and names that entry. The check
    ///   of step 3 finds such an entry, and the call then writes no detached
    ///   metadata and no ref. The check of a removal reads the path only if
    ///   the lookup of the ref finds a file, and the removal of an absent ref
    ///   gives no error. A write whose existing leaf is a ref that an earlier
    ///   entry of the queue removes passes: the commit can remove `Foo` and
    ///   then write `foo`. The write and the removal of each ref check the
    ///   path again. The check of step 3 reads the ref store as it is before
    ///   the first write, and does not compare the queued refs with each
    ///   other. Thus the write or the removal of a queued ref can find an
    ///   entry that an earlier ref of the queue wrote, for example `foo`
    ///   after `Foo`, or `a/y` after `A/x`. That write or removal then gives
    ///   the error. The refs that the call wrote or removed before that ref
    ///   stay, and the call writes or removes no later ref. If a writer
    ///   outside the update lock changes the entry
    ///   during a check, the call can give [`Error::Io`] with the raw errno
    ///   `EAGAIN`.
    /// - [`Error::RefNotWritable`] if the file system stores a name in
    ///   another Unicode normalization, as HFS+ does, and the write of a
    ///   queued ref makes a directory or the ref file whose stored name is
    ///   not the name in the ref. The reason starts with `is stored as` and
    ///   names the stored path. The call removes that new entry. The refs
    ///   that the call wrote before that ref stay, and the call writes no
    ///   later ref.
    /// - [`Error::RefMismatch`] if the ref of an entry of
    ///   [`set_ref_expecting`](Transaction::set_ref_expecting) does not have
    ///   the expected state. The published objects stay, and the call writes
    ///   no detached metadata and no ref.
    /// - [`Error::InvalidFormat`] or [`Error::Core`] if the ref file of an
    ///   entry of [`set_ref_expecting`](Transaction::set_ref_expecting) does
    ///   not parse. The published objects stay, and the call writes no
    ///   detached metadata and no ref.
    /// - [`Error::Core`] if `[core] fsync`, `[core] per-object-fsync`, or
    ///   `[core] lock-timeout-secs` has a value that does not parse.
    /// - [`Error::Core`] if the stored detached metadata of a commit does not
    ///   parse.
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` is less than
    ///   `-1`, or if a signature entry of the stored detached metadata is not
    ///   an array.
    /// - [`Error::InvalidFormat`] if a stored `.commitmeta` file that a queued
    ///   edit reads is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE), is not a regular
    ///   file, or is a symlink, or if `tmp` or `objects/<xx>` of a
    ///   `.commitmeta` file is a symlink or is not a directory. The published
    ///   objects stay, and the call writes no ref.
    /// - [`Error::Io`] if the check of step 3 cannot read a queued ref path,
    ///   or cannot open or read the ref file of an entry of
    ///   [`set_ref_expecting`](Transaction::set_ref_expecting), for example
    ///   with `EACCES` or `ELOOP`. The call then writes no detached metadata
    ///   and no ref.
    /// - [`Error::Io`] if a rename, a sync, or a write of a ref or of the
    ///   detached metadata fails.
    pub async fn commit(self) -> Result<TransactionStats> {
        self.commit_reporting(false).await.map(|(stats, _)| stats)
    }

    /// Commits the transaction as [`commit`](Transaction::commit) does.
    ///
    /// If `record` is `true`, the call also returns each ref that the commit
    /// changed. Under the update lock, after the check of the refs and
    /// before the first write, it reads the old commit of each queued ref.
    /// The list and its rules are those of
    /// [`PullReport::changed_refs`](crate::PullReport::changed_refs). If
    /// `record` is `false`, the call reads no old commit and returns an empty
    /// list.
    pub(crate) async fn commit_reporting(
        mut self,
        record: bool,
    ) -> Result<(TransactionStats, Vec<RefChange>)> {
        let refs = self.resolve_ref_queue()?;
        self.check_queued_related()?;
        let no_tail = refs.is_empty() && self.detached.lock().unwrap().edits.is_empty();
        // With no ref and no detached edit, no later step flushes the drive,
        // so the publication step flushes it after its syncs.
        let (fsync, _) = self.fsync_flags();
        let published = self.publish(fsync && no_tail).await?;
        if no_tail {
            let stats = self.staged.lock().unwrap().stats;
            self.reap_staging().await;
            return Ok((stats, Vec::new()));
        }
        let held = self.repo.lock_update().await?;
        self.write_tail(refs, published, Some(held), record).await
    }

    /// Commits the transaction as [`commit`](Transaction::commit) does, under
    /// the update lock that the caller holds.
    ///
    /// The reference to the hold makes a call without the lock a type error.
    /// The call does not take the lock again.
    pub(crate) async fn commit_under(self, held: &UpdateLockHeld) -> Result<TransactionStats> {
        debug_assert!(
            self.repo.holds_update_lock(held),
            "the hold is not the update lock of this repository"
        );
        let refs = self.resolve_ref_queue()?;
        self.check_queued_related()?;
        let published = self.publish(false).await?;
        self.write_tail(refs, published, None, false)
            .await
            .map(|(stats, _)| stats)
    }

    /// Checks each `ostrya.related` entry in each dict that
    /// [`set_commit_detached_metadata`](Transaction::set_commit_detached_metadata)
    /// queued, as
    /// [`Repo::write_commit_detached_metadata`] checks the dict that it
    /// writes.
    ///
    /// The check reads no file, so it holds the lock of the queue and no
    /// await. The first defect in queue order gives the error.
    fn check_queued_related(&self) -> Result<()> {
        let queue = self.detached.lock().unwrap();
        for (checksum, edit) in &queue.edits {
            if let Some(dict) = &edit.replace {
                crate::related::check_detached(checksum, dict)?;
            }
        }
        Ok(())
    }

    /// Checks `refs`, writes the queued detached metadata and then `refs`,
    /// removes the staging directory, and releases the locks, in one trip to
    /// the blocking pool.
    ///
    /// `published` is what the publication step did. If its `synced` is
    /// `true`, the detached-metadata job takes the staged files as durable.
    /// With fsync on, the call flushes the drive before the first ref rename
    /// only if the publication step put an object in `objects/` or the job
    /// wrote a file. If `record` is `true`, the call reads the old commit of
    /// each ref after the check and before the first write, and returns each
    /// ref that changes. Else it returns an empty list. The staging
    /// directory, the repository lock, and `held`, if given, move into the
    /// blocking closure. The closure releases the update lock after the last
    /// ref write, then removes the staging directory, then releases the
    /// repository lock.
    ///
    /// The move makes sure that a caller that drops the returned future cannot
    /// release a lock or remove a staged file while the writes run.
    async fn write_tail(
        mut self,
        refs: Vec<crate::refs::ResolvedRef>,
        published: Publication,
        held: Option<UpdateLockHeld>,
        record: bool,
    ) -> Result<(TransactionStats, Vec<RefChange>)> {
        let detached = self.detached_job(published.synced)?;
        let (fsync, _) = self.fsync_flags();
        let root = self.repo.root_dir().clone();
        let stats = self.staged.lock().unwrap().stats;
        let staging = self
            .staging
            .take()
            .expect("staging directory present during the transaction");
        let lock = self.lock;
        let changed = ostrya_rt::unblock(move || {
            #[cfg(test)]
            test_tail::pass(root.as_fd());
            let written = crate::refs::check_resolved_refs_blocking(&root, &refs)
                .map(|_| {
                    if record {
                        crate::refs::ref_changes_blocking(&root, &refs)
                    } else {
                        Vec::new()
                    }
                })
                .and_then(|changed| detached.run().map(|wrote| (changed, wrote)))
                .and_then(|(changed, wrote)| {
                    // The commits and the detached metadata are durable
                    // before the first ref rename. If the publication put no
                    // object in `objects/` and the job wrote no file, no
                    // write of the commit waits for the flush.
                    if fsync && (published.placed || wrote) {
                        root.flush_drive()?;
                    }
                    Ok(changed)
                })
                .and_then(|changed| {
                    crate::refs::write_resolved_refs_blocking(&root, &refs, fsync).map(|()| changed)
                });
            drop(held);
            drop(staging);
            drop(lock);
            written
        })
        .await?;
        Ok((stats, changed))
    }

    /// Makes the objects staged so far durable before
    /// [`commit`](Transaction::commit).
    ///
    /// With fsync on, the call runs one `syncfs` of the repository. The
    /// publication step of `commit` then runs no `syncfs` of its own, unless an
    /// object was staged after this call. With fsync off, the call does
    /// nothing.
    ///
    /// On macOS the call runs one full fsync of the drive in place of the
    /// `syncfs`. Each staged file got its `fsync` when its write ended. If no
    /// object is staged, the call runs no full fsync. The `syncfs` on Linux
    /// runs also when no object is staged.
    #[cfg(feature = "receive")]
    pub(crate) async fn sync_staged(&self) -> Result<()> {
        let (fsync, _) = self.fsync_flags();
        if !fsync {
            return Ok(());
        }
        // Each object in the count is in the staging directory before the
        // `syncfs` starts, because an object is recorded after its write.
        let count = self.staged.lock().unwrap().objects.len();
        // With no staged object, a flush of the drive makes no staged file
        // durable.
        if count > 0 || !durability::FLUSHES_DRIVE {
            let root = self.repo.root_dir().clone();
            ostrya_rt::unblock(move || durability::sync_staged_files(&root)).await?;
        }
        self.staged.lock().unwrap().presynced = Some(count);
        Ok(())
    }

    /// Returns `true` if the publication step runs its `syncfs`.
    ///
    /// The step runs it with fsync on, unless `sync_staged` made each staged
    /// object durable already.
    fn syncfs_at_publish(&self, fsync: bool) -> bool {
        let staged = self.staged.lock().unwrap();
        fsync && staged.presynced != Some(staged.objects.len())
    }

    /// Discards the transaction and its staged objects, and releases the lock.
    ///
    /// The call first waits for each blocking job of the transaction that a
    /// dropped future left before the job ended.
    ///
    /// # Errors
    ///
    /// The call does not fail. It always returns `Ok(())`.
    pub async fn abort(mut self) -> Result<()> {
        self.settle().await;
        self.reap_staging().await;
        Ok(())
    }

    /// Renames each staged object into `objects/` on the blocking pool.
    ///
    /// If `flush` is `true`, the step flushes the drive after its directory
    /// syncs, as [`publish_blocking`] states. Returns what the step did.
    async fn publish(&self, flush: bool) -> Result<Publication> {
        let objects = rename_pairs(self.staged.lock().unwrap().objects.values());
        if objects.is_empty() {
            return Ok(Publication::default());
        }
        let (fsync, _) = self.fsync_flags();
        let syncfs = self.syncfs_at_publish(fsync);
        let root = self.repo.root_dir().clone();
        let objects_dir = self.repo.objects().clone();
        let staging = self.staging_dir().clone();
        let placed = ostrya_rt::unblock(move || {
            publish_blocking(
                &root,
                &objects_dir,
                &staging,
                &objects,
                syncfs,
                fsync,
                flush,
            )
        })
        .await?;
        Ok(Publication {
            synced: syncfs,
            placed,
        })
    }

    /// Removes the staging directory on the blocking pool, if it is still
    /// present.
    async fn reap_staging(&mut self) {
        if let Some(staging) = self.staging.take() {
            ostrya_rt::unblock(move || drop(staging)).await;
        }
    }
}

/// What the publication step of a commit did.
#[derive(Clone, Copy, Default)]
struct Publication {
    /// `true` if the step ran its `syncfs`.
    synced: bool,
    /// `true` if the step put one or more objects in `objects/`.
    placed: bool,
}

/// Adds one record of an object to an `ostree.sizes` scope.
fn add_to_scope(
    scope: &mut HashMap<Checksum, (ObjectType, u64)>,
    checksum: Checksum,
    ty: ObjectType,
) {
    scope.entry(checksum).or_insert((ty, 0)).1 += 1;
}

/// Returns the staging name and the destination of each staged entry.
fn rename_pairs<'a>(staged: impl Iterator<Item = &'a StagedObject>) -> Vec<(String, String)> {
    staged
        .map(|o| (o.staging_name.clone(), o.dest.clone()))
        .collect()
}

/// The queued detached-metadata edits of a commit, taken from the
/// transaction for one trip to the blocking pool.
struct DetachedJob {
    queued: Vec<(Checksum, DetachedEdit)>,
    fsync: bool,
    /// `true` if the staged files are durable already, from the `syncfs` of
    /// the publication step.
    staged_durable: bool,
    repo_mode: RepoMode,
    root: RepoDir,
    objects: RepoDir,
    staging: RepoDir,
    /// The `tmp/` handle that the staging directory of the transaction
    /// opened. Each edit writes its temp file there.
    tmp: RepoDir,
}

impl DetachedJob {
    /// Applies the edits.
    ///
    /// The call installs the staged files first, in one step. The rest of the
    /// edit of each commit then applies to its installed file. With fsync on,
    /// if the publication step ran no `syncfs`, a `syncfs` makes the staged
    /// files durable before the install. On macOS a full fsync of the drive
    /// takes the place of the `syncfs`.
    ///
    /// The call writes each other edit before the next one starts, and with
    /// fsync on it makes the edit durable first. Each edit takes the
    /// process-wide guard of detached-metadata edits for itself alone.
    ///
    /// Each edit creates its temp file in the `tmp/` that the staging
    /// directory of the transaction opened. The caller holds the update lock.
    ///
    /// Returns `true` if the call wrote one or more files.
    fn run(self) -> Result<bool> {
        let staged: Vec<(&Checksum, &str)> = self
            .queued
            .iter()
            .filter_map(|(checksum, edit)| Some((checksum, edit.staged.as_deref()?)))
            .collect();
        let mut wrote = !staged.is_empty();
        if wrote {
            if self.fsync && !self.staged_durable {
                durability::sync_staged_files(&self.staging)?;
            }
            crate::commit::install_detached_blocking(
                &self.root,
                &self.staging,
                &staged,
                &self.objects,
                self.fsync,
                self.repo_mode,
            )?;
        }
        for (checksum, edit) in self.queued {
            if edit.staged.is_some()
                && edit.replace.is_none()
                && edit.merge.is_none()
                && edit.supplements.is_empty()
                && edit.appends.is_empty()
            {
                continue;
            }
            crate::commit::merge_detached_blocking(
                Some(&self.tmp),
                &self.objects,
                &checksum,
                edit.replace,
                edit.merge,
                edit.supplements,
                edit.appends,
                self.fsync,
                self.repo_mode,
            )?;
            // Each merge writes the file, also from an absent file and with
            // nothing to add.
            wrote = true;
        }
        Ok(wrote)
    }
}

/// A transaction moves freely across tasks and threads.
const _: fn() = || {
    fn is_send_sync<T: Send + Sync>() {}
    is_send_sync::<Transaction>();
};

/// A gate for the unit tests, at the commit step that writes detached metadata
/// and refs.
///
/// A test arms the gate for one repository root. The next such step of a
/// commit of that repository then reports that it started, and waits until the
/// test opens the gate.
#[cfg(test)]
mod test_tail {
    use std::os::fd::BorrowedFd;
    use std::sync::Mutex;
    use std::sync::mpsc::{Receiver, Sender, channel};

    type Gate = ((u64, u64), Sender<()>, Receiver<()>);

    static GATES: Mutex<Vec<Gate>> = Mutex::new(Vec::new());

    /// Arms the gate for the repository root `root`, and returns the receiver
    /// of the start report and the sender that opens the gate.
    pub(super) fn arm(root: &std::path::Path) -> (Receiver<()>, Sender<()>) {
        let stat = rustix::fs::stat(root).unwrap();
        let (started_tx, started_rx) = channel();
        let (go_tx, go_rx) = channel();
        GATES.lock().unwrap().push((
            (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino),
            started_tx,
            go_rx,
        ));
        (started_rx, go_tx)
    }

    /// Reports the start and waits for the gate, if a gate is armed for the
    /// repository root `repo_fd`.
    pub(super) fn pass(repo_fd: BorrowedFd<'_>) {
        let Ok(stat) = rustix::fs::fstat(repo_fd) else {
            return;
        };
        let key = (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino);
        let gate = {
            let mut gates = GATES.lock().unwrap();
            let index = gates.iter().position(|gate| gate.0 == key);
            index.map(|index| gates.remove(index))
        };
        if let Some((_, started, go)) = gate {
            let _ = started.send(());
            let _ = go.recv();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::CreateOptions;
    use crate::Ref;
    use crate::write::FileMeta;
    use ostrya_rt::block_on;

    /// A throwaway directory removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("ostrya-txn-{}-{tag}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A forced `fsync=false` of the handle reaches the settings of a
    /// transaction, also over a value of the file that does not parse.
    #[test]
    fn a_forced_fsync_reaches_the_settings() {
        let config = RepoConfig::parse("[core]\nrepo_version=1\nmode=bare\nfsync=maybe\n").unwrap();
        assert!(Settings::read(&config, RepoMode::Bare).is_err());
        let mut overrides = crate::config::Overrides::default();
        overrides.force::<repo::Fsync>(false);
        let config = config.with_overrides(std::sync::Arc::new(overrides));
        let settings = Settings::read(&config, RepoMode::Bare).unwrap();
        assert!(!settings.fsync);
    }

    /// The archive size record separates the compressed `.filez` size from the
    /// uncompressed payload size. A highly compressible payload makes the two
    /// diverge, so recording the payload size in the `unpacked` field is the
    /// only value that satisfies the assertions.
    #[test]
    fn archive_size_record_separates_compressed_and_unpacked() {
        let scratch = Scratch::new("sizes");
        let root = scratch.0.join("repo");
        block_on(async {
            let repo = crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            let payload = vec![b'a'; 8192];
            let checksum = txn
                .write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), &payload)
                .await
                .unwrap();

            // Read the record out from under the lock so the guard is released
            // before the abort await.
            let (record, content_bytes) = {
                let staged = txn.staged.lock().unwrap();
                let record = staged.sizes.get(&checksum).copied().expect("size record");
                (record, staged.stats.content_bytes_written)
            };
            assert_eq!(
                record.unpacked,
                payload.len() as u64,
                "unpacked is the pre-compression payload size"
            );
            assert_eq!(
                record.compressed, content_bytes,
                "compressed is the on-disk .filez size"
            );
            assert!(
                record.compressed < record.unpacked,
                "a compressible payload stores smaller than it unpacks: \
                 compressed={} unpacked={}",
                record.compressed,
                record.unpacked,
            );
            txn.abort().await.unwrap();
        });
    }

    /// `sync_staged` makes the objects staged so far durable, so the
    /// publication step runs no `syncfs` of its own. An object staged after the
    /// call brings the `syncfs` back, an object staged a second time does not,
    /// and the commit publishes every object.
    #[cfg(feature = "receive")]
    #[test]
    fn sync_staged_skips_the_publication_syncfs_until_a_later_stage() {
        let scratch = Scratch::new("presynced");
        block_on(async {
            let repo = crate::Repo::create(
                &scratch.0.join("repo"),
                CreateOptions::new(RepoMode::Archive),
            )
            .await
            .unwrap();
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(true);
            let meta = FileMeta::regular(0, 0, 0o644);
            let first = txn.write_regfile_inline(None, &meta, b"one").await.unwrap();
            assert!(txn.syncfs_at_publish(true));
            txn.sync_staged().await.unwrap();
            assert!(!txn.syncfs_at_publish(true));
            txn.write_regfile_inline(None, &meta, b"one").await.unwrap();
            assert!(
                !txn.syncfs_at_publish(true),
                "a second stage adds no object"
            );
            let second = txn.write_regfile_inline(None, &meta, b"two").await.unwrap();
            assert!(
                txn.syncfs_at_publish(true),
                "a later object needs the syncfs"
            );
            txn.sync_staged().await.unwrap();
            assert!(!txn.syncfs_at_publish(true));
            txn.commit().await.unwrap();
            for checksum in [first, second] {
                assert!(repo.has_object(ObjectType::File, &checksum).await.unwrap());
            }
        });
    }

    /// Metadata objects staged after `sync_staged` are synced one by one and
    /// counted as durable. So the anchor commit that a receiving session stages
    /// under its lock brings no `syncfs` back at publication. On macOS the
    /// `fsync` of an object is not durable before a flush of the drive, so
    /// these objects do not count, and the publication step flushes the
    /// drive.
    #[cfg(feature = "receive")]
    #[test]
    fn metadata_staged_after_sync_staged_needs_no_second_syncfs() {
        let scratch = Scratch::new("presynced-anchor");
        block_on(async {
            let repo = crate::Repo::create(
                &scratch.0.join("repo"),
                CreateOptions::new(RepoMode::Archive),
            )
            .await
            .unwrap();
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(true);
            let meta = FileMeta::regular(0, 0, 0o644);
            txn.write_regfile_inline(None, &meta, b"one").await.unwrap();
            txn.sync_staged().await.unwrap();
            let anchor = repo
                .stage_anchor_commit(&txn, "org.example.C", None, Some(1_700_000_000))
                .await
                .unwrap();
            {
                let staged = txn.staged.lock().unwrap();
                assert_eq!(
                    staged.objects.len(),
                    4,
                    "the file, dirmeta, dirtree, commit"
                );
                let durable = if durability::SYNC_EACH_STAGED {
                    1
                } else {
                    staged.objects.len()
                };
                assert_eq!(staged.presynced, Some(durable));
            }
            assert_eq!(txn.syncfs_at_publish(true), durability::SYNC_EACH_STAGED);
            txn.commit().await.unwrap();
            assert_eq!(
                repo.resolve_ref_tip(&Ref::local(crate::summary::OSTREE_METADATA_REF))
                    .await
                    .unwrap(),
                Some(anchor)
            );
        });
    }

    /// A queued merge runs on the stored dict before the queued signatures.
    /// The signature lists get the union, another key takes the incoming
    /// value, and a stored key that the incoming dict does not hold stays.
    #[cfg(feature = "receive")]
    #[test]
    fn a_queued_merge_applies_before_the_appended_signatures() {
        use crate::sign::{DummySigner, append_signature};

        const KEY: &str = "ostree.sign.dummy";
        let scratch = Scratch::new("merge-edit");
        block_on(async {
            let repo = crate::Repo::create(
                &scratch.0.join("repo"),
                CreateOptions::new(RepoMode::Archive),
            )
            .await
            .unwrap();
            let commit = Checksum::from_bytes([0x22; 32]);
            let str_variant = |text: &str| {
                Value::variant(
                    ostrya_core::Type::parse("s").unwrap(),
                    Value::Str(text.into()),
                )
            };
            let mut stored = Value::Array(Vec::new());
            append_signature(&mut stored, KEY, b"A".to_vec()).unwrap();
            crate::commit::append_dict_entry(&mut stored, "kept", str_variant("stored")).unwrap();
            crate::commit::append_dict_entry(&mut stored, "other", str_variant("stored")).unwrap();
            repo.write_commit_detached_metadata(&commit, Some(&stored))
                .await
                .unwrap();

            let mut incoming = Value::Array(Vec::new());
            append_signature(&mut incoming, KEY, b"A".to_vec()).unwrap();
            append_signature(&mut incoming, KEY, b"B".to_vec()).unwrap();
            crate::commit::append_dict_entry(&mut incoming, "other", str_variant("incoming"))
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.append_signature_of(&commit, &DummySigner::new(b"C".to_vec()), b"C".to_vec());
            txn.merge_commit_detached(
                &commit,
                crate::summary::serialize_signature_dict(&incoming).unwrap(),
                Vec::new(),
            );
            txn.commit().await.unwrap();

            let dict = repo
                .read_commit_detached_metadata(&commit)
                .await
                .unwrap()
                .unwrap();
            assert_eq!(
                crate::sign::signatures_for(&dict, KEY).unwrap(),
                vec![b"A".to_vec(), b"B".to_vec(), b"C".to_vec()]
            );
            let text = |key: &str| {
                dict.dict_get(key)
                    .and_then(Value::as_variant)
                    .and_then(|(_, value)| value.as_str().map(str::to_owned))
            };
            assert_eq!(text("kept").as_deref(), Some("stored"));
            assert_eq!(text("other").as_deref(), Some("incoming"));
        });
    }

    /// With fsync off `sync_staged` does nothing, and the publication step runs
    /// no `syncfs` either way.
    #[cfg(feature = "receive")]
    #[test]
    fn sync_staged_with_fsync_off_does_nothing() {
        let scratch = Scratch::new("presynced-off");
        block_on(async {
            let repo = crate::Repo::create(
                &scratch.0.join("repo"),
                CreateOptions::new(RepoMode::Archive),
            )
            .await
            .unwrap();
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(false);
            txn.write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), b"one")
                .await
                .unwrap();
            txn.sync_staged().await.unwrap();
            assert_eq!(txn.staged.lock().unwrap().presynced, None);
            assert!(!txn.syncfs_at_publish(false));
            txn.abort().await.unwrap();
        });
    }

    /// With no staged object, `sync_staged` runs no flush of the drive, and a
    /// later commit of a ref alone flushes the drive one time. Linux runs its
    /// `syncfs`, which the count does not hold. An object staged after the
    /// call brings the `syncfs` of the publication back.
    #[cfg(feature = "receive")]
    #[test]
    fn sync_staged_with_nothing_staged_flushes_no_drive() {
        let scratch = Scratch::new("presynced-empty");
        let root = scratch.0.join("repo");
        block_on(async {
            let repo = crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            let before = crate::repo_fs::test_flushes::count(&root);
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(true);
            txn.sync_staged().await.unwrap();
            assert_eq!(crate::repo_fs::test_flushes::count(&root) - before, 0);
            assert_eq!(txn.staged.lock().unwrap().presynced, Some(0));
            assert!(!txn.syncfs_at_publish(true));
            txn.set_ref(&Ref::local("main"), Some(&Checksum::from_bytes([0x43; 32])));
            txn.commit().await.unwrap();
            assert_eq!(crate::repo_fs::test_flushes::count(&root) - before, 1);

            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(true);
            txn.sync_staged().await.unwrap();
            txn.write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), b"one")
                .await
                .unwrap();
            assert!(
                txn.syncfs_at_publish(true),
                "a later object needs the syncfs"
            );
            txn.abort().await.unwrap();
        });
    }

    /// If the clone path cannot open a source object because it is gone, the
    /// error reports the object as missing. The link path gives the same
    /// answer for the same condition.
    #[test]
    fn a_clone_of_an_absent_source_object_reports_it_missing() {
        let scratch = Scratch::new("clone-missing");
        block_on(async {
            let src = crate::Repo::create(
                &scratch.0.join("src"),
                CreateOptions::new(RepoMode::BareUserShared),
            )
            .await
            .unwrap();
            let dst = crate::Repo::create(
                &scratch.0.join("dst"),
                CreateOptions::new(RepoMode::BareUser),
            )
            .await
            .unwrap();
            let txn = dst.transaction().await.unwrap();
            let checksum = Checksum::from_bytes([0x11; 32]);
            let err = txn
                .stage_clone_content(
                    &src,
                    checksum,
                    FileMeta::regular(0, 0, 0o644).regular_header(),
                    0,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    Error::ObjectNotFound { checksum: c, ty }
                        if c == checksum && ty == ObjectType::File
                ),
                "unexpected error: {err}"
            );
            txn.abort().await.unwrap();
        });
    }

    /// On macOS with `fsverity=yes`, the clone path gives the outcome of an
    /// object that `objects/` holds for such an object, and opens no source
    /// object: the source repository does not hold the object. A new object
    /// is refused, and the statistics count the held object alone.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_clone_of_a_held_object_with_yes_opens_no_source() {
        let scratch = Scratch::new("clone-held-yes");
        block_on(async {
            let src = crate::Repo::create(
                &scratch.0.join("src"),
                CreateOptions::new(RepoMode::BareUserShared),
            )
            .await
            .unwrap();
            let root = scratch.0.join("dst");
            let dst = crate::Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
                .await
                .unwrap();
            let meta = FileMeta::regular(0, 0, 0o644);
            let txn = dst.transaction().await.unwrap();
            let held = txn
                .write_regfile_inline(None, &meta, b"held\n")
                .await
                .unwrap();
            txn.commit().await.unwrap();
            drop(dst);
            let cfg = root.join("config");
            let mut text = std::fs::read_to_string(&cfg).unwrap();
            text.push_str("[ex-integrity]\nfsverity=yes\n");
            std::fs::write(&cfg, text).unwrap();
            let dst = crate::Repo::open(&root).await.unwrap();

            let txn = dst.transaction().await.unwrap();
            txn.stage_clone_content(&src, held, meta.regular_header(), 5)
                .await
                .unwrap();
            let err = txn
                .stage_clone_content(
                    &src,
                    Checksum::from_bytes([0x11; 32]),
                    meta.regular_header(),
                    5,
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::Unsupported(m)
                    if m == "fsverity required but could not be enabled: macOS has no fs-verity"),
                "unexpected error: {err:?}"
            );
            let stats = txn.commit().await.unwrap();
            assert_eq!(
                stats,
                TransactionStats {
                    content_total: 1,
                    ..TransactionStats::default()
                }
            );
        });
    }

    /// Create an archive repository under `scratch`, with `lock-timeout-secs=0`
    /// in its `[core]` group, and open it again so the handle reads the value.
    async fn no_wait_repo(scratch: &Scratch) -> crate::Repo {
        let root = scratch.0.join("repo");
        drop(
            crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap(),
        );
        let config = root.join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("lock-timeout-secs=0\n");
        std::fs::write(&config, text).unwrap();
        crate::Repo::open(&root).await.unwrap()
    }

    /// The `.commitmeta` path of `commit` under the archive repository at
    /// `root`.
    fn commitmeta(root: &std::path::Path, commit: &Checksum) -> std::path::PathBuf {
        root.join("objects").join(ostrya_core::loose_path(
            commit,
            ObjectType::CommitMeta,
            RepoMode::Archive,
        ))
    }

    /// An `a{sv}` dict of one string entry.
    fn string_dict(key: &str, text: &str) -> Value {
        Value::Array(vec![Value::Tuple(vec![
            Value::Str(key.into()),
            Value::variant(
                ostrya_core::Type::parse("s").unwrap(),
                Value::Str(text.into()),
            ),
        ])])
    }

    /// Staged bytes reach `objects/` verbatim at the commit, at mode 0644, and
    /// the signatures queued after the stage append to them.
    #[test]
    fn a_staged_file_is_installed_at_the_commit_and_takes_later_appends() {
        use std::os::unix::fs::PermissionsExt;

        const KEY: &str = "ostree.sign.ed25519";
        let scratch = Scratch::new("staged-detached");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x31; 32]);
            let staged = crate::summary::serialize_signature_dict(&string_dict("a", "x")).unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, b"first".to_vec())
                .await
                .unwrap();
            txn.stage_commit_detached_bytes(&commit, staged.clone())
                .await
                .unwrap();
            assert!(
                !commitmeta(&root, &commit).exists(),
                "nothing before commit"
            );
            txn.commit().await.unwrap();
            assert_eq!(std::fs::read(commitmeta(&root, &commit)).unwrap(), staged);
            let mode = std::fs::metadata(commitmeta(&root, &commit))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o7777, 0o644);

            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, staged.clone())
                .await
                .unwrap();
            Transaction::edit_for(&mut txn.detached.lock().unwrap(), &commit)
                .appends
                .push(crate::commit::SignatureAppend {
                    key: KEY.to_owned(),
                    signature: vec![9; 64],
                    x509: None,
                });
            txn.commit().await.unwrap();
            let stored = repo
                .read_commit_detached_metadata(&commit)
                .await
                .unwrap()
                .unwrap();
            assert!(stored.dict_get("a").is_some(), "the staged key stays");
            assert_eq!(
                crate::sign::signatures_for(&stored, KEY).unwrap(),
                vec![vec![9; 64]]
            );
        });
    }

    /// A dict queued after a stage replaces it, and a stage after a queued
    /// dict replaces the dict.
    #[test]
    fn the_last_of_a_stage_and_a_queued_dict_wins() {
        let scratch = Scratch::new("staged-replace");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let commit = Checksum::from_bytes([0x32; 32]);
            let staged = crate::summary::serialize_signature_dict(&string_dict("a", "x")).unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, staged.clone())
                .await
                .unwrap();
            txn.set_commit_detached_metadata(&commit, string_dict("b", "y"));
            txn.commit().await.unwrap();
            assert_eq!(
                repo.read_commit_detached_metadata(&commit).await.unwrap(),
                Some(string_dict("b", "y"))
            );

            let txn = repo.transaction().await.unwrap();
            txn.set_commit_detached_metadata(&commit, string_dict("b", "z"));
            txn.stage_commit_detached_bytes(&commit, staged)
                .await
                .unwrap();
            txn.commit().await.unwrap();
            assert_eq!(
                repo.read_commit_detached_metadata(&commit).await.unwrap(),
                Some(string_dict("a", "x"))
            );
        });
    }

    /// A transaction that does not commit leaves the stored file as it
    /// stands.
    #[test]
    fn an_aborted_transaction_installs_no_staged_file() {
        let scratch = Scratch::new("staged-abort");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x33; 32]);

            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, b"staged".to_vec())
                .await
                .unwrap();
            txn.abort().await.unwrap();
            assert!(!commitmeta(&root, &commit).exists());

            repo.write_commit_detached_metadata(&commit, Some(&string_dict("a", "x")))
                .await
                .unwrap();
            let before = std::fs::read(commitmeta(&root, &commit)).unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, b"staged".to_vec())
                .await
                .unwrap();
            drop(txn);
            assert_eq!(std::fs::read(commitmeta(&root, &commit)).unwrap(), before);
        });
    }

    /// The update lock is taken only by a commit that writes a ref, a ref
    /// removal included, or detached metadata. A commit that waits in vain
    /// leaves its published objects, no ref, and no detached metadata.
    #[test]
    fn only_a_commit_that_writes_a_ref_or_detached_metadata_takes_the_update_lock() {
        let scratch = Scratch::new("lock-condition");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let meta = FileMeta::regular(0, 0, 0o644);
            let held = repo.lock_update().await.unwrap();

            let txn = repo.transaction().await.unwrap();
            let object = txn.write_regfile_inline(None, &meta, b"one").await.unwrap();
            txn.commit().await.unwrap();
            assert!(repo.has_object(ObjectType::File, &object).await.unwrap());

            let commit = Checksum::from_bytes([0x34; 32]);
            let refused: [&dyn Fn(&Transaction); 3] = [
                &|txn| txn.set_ref(&Ref::local("main"), Some(&commit)),
                &|txn| txn.set_ref(&Ref::local("main"), None),
                &|txn| txn.set_commit_detached_metadata(&commit, string_dict("a", "x")),
            ];
            for queue in refused {
                let txn = repo.transaction().await.unwrap();
                let object = txn.write_regfile_inline(None, &meta, b"two").await.unwrap();
                queue(&txn);
                let err = txn.commit().await.unwrap_err();
                assert!(matches!(err, Error::LockTimeout { secs: 0 }), "{err:?}");
                assert!(repo.has_object(ObjectType::File, &object).await.unwrap());
                assert_eq!(
                    repo.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
                    None
                );
                assert!(!commitmeta(&root, &commit).exists());
            }
            drop(held);
        });
    }

    /// Assert that `err` refuses the ref `name` with a reason that holds
    /// `reason`.
    fn assert_not_writable(err: Error, name: &str, reason: &str) {
        match err {
            Error::RefNotWritable { name: n, reason: r } => {
                assert_eq!(n, name);
                assert!(r.contains(reason), "{r}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The commit of the local ref `name`, or `None`.
    async fn tip(repo: &crate::Repo, name: &str) -> Option<Checksum> {
        repo.resolve_ref_tip(&Ref::local(name)).await.unwrap()
    }

    /// A ref that names a directory refuses the commit before the detached
    /// metadata and before the first ref write. The update lock is free
    /// after the refusal.
    #[test]
    fn a_ref_that_names_a_directory_refuses_the_whole_commit() {
        let scratch = Scratch::new("ref-check-dir");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            repo.set_ref_immediate(&Ref::local("host/main"), Some(&a))
                .await
                .unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_commit_detached_metadata(&c, string_dict("a", "x"));
            txn.set_ref(&Ref::local("main"), Some(&c));
            txn.set_ref(&Ref::local("host"), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "host", "names a directory");
            assert_eq!(tip(&repo, "main").await, Some(a));
            assert_eq!(tip(&repo, "host/main").await, Some(a));
            assert!(!commitmeta(&root, &c).exists());
            drop(repo.lock_update().await.unwrap());
        });
    }

    /// A ref path through a ref file refuses the commit, and a ref queued
    /// before it keeps its commit.
    #[test]
    fn a_ref_that_passes_through_a_file_refuses_the_commit() {
        let scratch = Scratch::new("ref-check-file");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            for name in ["rel/main", "app"] {
                repo.set_ref_immediate(&Ref::local(name), Some(&a))
                    .await
                    .unwrap();
            }
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("rel/main"), Some(&c));
            txn.set_ref(&Ref::local("app/x"), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "app/x", "passes through a file");
            assert_eq!(tip(&repo, "rel/main").await, Some(a));
            assert_eq!(tip(&repo, "app").await, Some(a));
        });
    }

    /// A removal of a path that names a directory refuses the commit.
    #[test]
    fn a_removal_of_a_directory_refuses_the_commit() {
        let scratch = Scratch::new("ref-check-remove-dir");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            repo.set_ref_immediate(&Ref::local("d/e"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("d"), None);
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "d", "names a directory");
            assert_eq!(tip(&repo, "d/e").await, Some(a));
        });
    }

    /// Two queued refs where the path of one names a directory of the other
    /// refuse the commit: two writes in each order, and a write with a
    /// removal. The commit writes nothing.
    #[test]
    fn nested_queued_refs_refuse_the_commit() {
        let scratch = Scratch::new("ref-check-nested");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let c = Checksum::from_bytes([0x43; 32]);
            let queues: [[(&str, Option<&Checksum>); 2]; 3] = [
                [("a", Some(&c)), ("a/b", Some(&c))],
                [("a/b", Some(&c)), ("a", Some(&c))],
                [("a/b", Some(&c)), ("a", None)],
            ];
            for queue in queues {
                let txn = repo.transaction().await.unwrap();
                for (name, checksum) in queue {
                    txn.set_ref(&Ref::local(name), checksum);
                }
                let err = txn.commit().await.unwrap_err();
                assert_not_writable(
                    err,
                    "a",
                    "names a directory of ref a/b of the same transaction",
                );
                assert!(!root.join("refs/heads/a").exists());
            }
        });
    }

    /// A removal of the ref file `a` and a write of `a/b` refuse the commit,
    /// and `a` keeps its commit.
    #[test]
    fn a_removal_of_a_ref_file_and_a_write_below_it_refuse_the_commit() {
        let scratch = Scratch::new("ref-check-before");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("a"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("a"), None);
            txn.set_ref(&Ref::local("a/b"), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "a/b", "passes through a file");
            assert_eq!(tip(&repo, "a").await, Some(a));
        });
    }

    /// Two removals on nested paths pass the check, and so do two writes where
    /// the name of one starts with the name of the other but is not below it.
    #[test]
    fn nested_removals_and_prefix_names_pass_the_check() {
        let scratch = Scratch::new("ref-check-pass");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let c = Checksum::from_bytes([0x43; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("a"), None);
            txn.set_ref(&Ref::local("a/b"), None);
            txn.commit().await.unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("a"), Some(&c));
            txn.set_ref(&Ref::local("ab"), Some(&c));
            txn.commit().await.unwrap();
            assert_eq!(tip(&repo, "a").await, Some(c));
            assert_eq!(tip(&repo, "ab").await, Some(c));
        });
    }

    /// A removal of the ref file `a`, then removals of `a/b` and `a/b/c`,
    /// pass the check, and the commit removes `a`. A conditional removal of
    /// `a`, then a removal of `a/b`, also pass.
    #[test]
    fn removals_below_a_removed_ref_file_pass_the_check() {
        let scratch = Scratch::new("ref-check-remove-below");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let a = Checksum::from_bytes([0x41; 32]);
            repo.set_ref_immediate(&Ref::local("a"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("a"), None);
            txn.set_ref(&Ref::local("a/b"), None);
            txn.set_ref(&Ref::local("a/b/c"), None);
            txn.commit().await.unwrap();
            assert!(!root.join("refs/heads/a").exists());

            repo.set_ref_immediate(&Ref::local("a"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("a"), Some(&a), None);
            txn.set_ref(&Ref::local("a/b"), None);
            txn.commit().await.unwrap();
            assert!(!root.join("refs/heads/a").exists());
        });
    }

    /// A removal below the ref file `a` before the removal of `a` refuses
    /// the commit, and so does a conditional removal below `a` after the
    /// removal of `a`. Each ref keeps its commit.
    #[test]
    fn a_removal_below_a_ref_file_without_an_earlier_removal_of_it_fails() {
        let scratch = Scratch::new("ref-check-remove-below-order");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            for name in ["main", "a"] {
                repo.set_ref_immediate(&Ref::local(name), Some(&a))
                    .await
                    .unwrap();
            }
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), Some(&c));
            txn.set_ref(&Ref::local("a/b"), None);
            txn.set_ref(&Ref::local("a"), None);
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "a/b", "passes through a file");
            assert_eq!(tip(&repo, "main").await, Some(a));
            assert_eq!(tip(&repo, "a").await, Some(a));

            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("a"), None);
            txn.set_ref_expecting(&Ref::local("a/b"), None, None);
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "a/b", "passes through a file");
            assert_eq!(tip(&repo, "a").await, Some(a));
        });
    }

    /// A removal of the ref file `x`, then a removal of `al/b`, where `al`
    /// is an alias of `x`, refuses the commit before the first write. Each
    /// ref keeps its commit.
    #[test]
    fn a_removal_below_an_alias_of_a_removed_ref_file_fails() {
        let scratch = Scratch::new("ref-check-remove-below-alias");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            for name in ["main", "x"] {
                repo.set_ref_immediate(&Ref::local(name), Some(&a))
                    .await
                    .unwrap();
            }
            repo.set_ref_alias_immediate(&Ref::local("al"), &Ref::local("x"))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), Some(&c));
            txn.set_ref(&Ref::local("x"), None);
            txn.set_ref(&Ref::local("al/b"), None);
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "al/b", "passes through an alias");
            assert_eq!(tip(&repo, "main").await, Some(a));
            assert_eq!(tip(&repo, "x").await, Some(a));
        });
    }

    /// A queued write, conditional write, or removal below an alias refuses
    /// the commit before the first ref write: below a dangling alias and
    /// below an alias to a directory of refs. A ref queued before it keeps
    /// its commit, and the commit writes nothing through the alias.
    #[test]
    fn a_ref_below_an_alias_refuses_the_commit() {
        let scratch = Scratch::new("ref-check-below-alias");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let heads = scratch.0.join("repo/refs/heads");
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            for name in ["main", "d0/y"] {
                repo.set_ref_immediate(&Ref::local(name), Some(&a))
                    .await
                    .unwrap();
            }
            std::os::unix::fs::symlink("nosuch", heads.join("up")).unwrap();
            std::os::unix::fs::symlink("d0", heads.join("up2")).unwrap();
            for name in ["up/x", "up2/x", "up2/y"] {
                for entry in 0..3 {
                    let txn = repo.transaction().await.unwrap();
                    txn.set_ref(&Ref::local("main"), Some(&c));
                    let r = Ref::local(name);
                    match entry {
                        0 => txn.set_ref_expecting(&r, None, Some(&c)),
                        1 => txn.set_ref(&r, Some(&c)),
                        _ => txn.set_ref(&r, None),
                    }
                    let err = txn.commit().await.unwrap_err();
                    assert_not_writable(err, name, "passes through an alias");
                    assert_eq!(tip(&repo, "main").await, Some(a), "{name}");
                    assert!(!heads.join("d0/x").exists(), "{name}");
                    assert_eq!(tip(&repo, "d0/y").await, Some(a), "{name}");
                    assert!(!heads.join("nosuch").exists(), "{name}");
                }
            }
        });
    }

    /// A queued write or removal over an alias refuses the commit before the
    /// first ref write. The link and its target stay.
    #[test]
    fn a_write_or_a_removal_over_an_alias_refuses_the_commit() {
        let scratch = Scratch::new("ref-check-alias");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("target"), Some(&a))
                .await
                .unwrap();
            repo.set_ref_alias_immediate(&Ref::local("alias"), &Ref::local("target"))
                .await
                .unwrap();
            for checksum in [Some(&c), None] {
                let txn = repo.transaction().await.unwrap();
                txn.set_ref(&Ref::local("main"), Some(&c));
                txn.set_ref(&Ref::local("alias"), checksum);
                let err = txn.commit().await.unwrap_err();
                assert_not_writable(err, "alias", "names an alias");
                let link = std::fs::symlink_metadata(root.join("refs/heads/alias")).unwrap();
                assert!(link.file_type().is_symlink());
                assert_eq!(tip(&repo, "alias").await, Some(a));
                assert_eq!(tip(&repo, "target").await, Some(a));
                assert_eq!(tip(&repo, "main").await, None);
            }
        });
    }

    /// A FIFO at a ref path refuses the commit.
    #[test]
    fn a_ref_that_names_a_special_file_refuses_the_commit() {
        let scratch = Scratch::new("ref-check-fifo");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let fifo = root.join("refs/heads/fifo");
            crate::test_support::mkfifo(&fifo);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("fifo"), Some(&Checksum::from_bytes([0x43; 32])));
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "fifo", "names a special file");
            let kind = std::fs::symlink_metadata(&fifo).unwrap().file_type();
            assert!(std::os::unix::fs::FileTypeExt::is_fifo(&kind));
        });
    }

    /// A commit under a lock that the caller holds checks the refs too.
    #[test]
    fn a_commit_under_a_held_lock_checks_the_refs() {
        let scratch = Scratch::new("ref-check-under");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("host/main"), Some(&a))
                .await
                .unwrap();
            let held = repo.lock_update().await.unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("host"), Some(&c));
            let err = txn.commit_under(&held).await.unwrap_err();
            assert_not_writable(err, "host", "names a directory");
            assert_eq!(tip(&repo, "host/main").await, Some(a));
            drop(held);
        });
    }

    /// Assert that `err` is a mismatch of the ref `name` with the states
    /// `expected` and `current`.
    fn assert_mismatch(
        err: Error,
        name: &str,
        expected: Option<Checksum>,
        current: Option<Checksum>,
    ) {
        match err {
            Error::RefMismatch {
                name: n,
                expected: e,
                current: c,
            } => assert_eq!((n.as_str(), e, c), (name, expected, current)),
            other => panic!("{other:?}"),
        }
    }

    /// A conditional write that expects an absent ref writes the ref.
    #[test]
    fn a_conditional_write_on_an_absent_ref_passes() {
        let scratch = Scratch::new("ref-cas-absent");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let c = Checksum::from_bytes([0x43; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), None, Some(&c));
            txn.commit().await.unwrap();
            assert_eq!(tip(&repo, "main").await, Some(c));
        });
    }

    /// The test counts the drive flushes on the repository root for a commit
    /// of objects and one ref. With fsync on, the count is fixed. With fsync
    /// off, the count is zero.
    #[test]
    fn a_commit_of_objects_and_a_ref_counts_its_drive_flushes() {
        // macOS flushes the drive at the publication, before the first ref
        // rename, and after the last sync of a ref directory. Linux runs
        // `syncfs` at the publication, and the other two calls make no
        // syscall.
        let on = if cfg!(target_os = "macos") { 3 } else { 2 };
        for (fsync, expected) in [(true, on), (false, 0)] {
            let scratch = Scratch::new("drive-flushes");
            let root = scratch.0.join("repo");
            block_on(async {
                let repo = crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                    .await
                    .unwrap();
                let before = crate::repo_fs::test_flushes::count(&root);
                let mut txn = repo.transaction().await.unwrap();
                txn.set_fsync(fsync);
                let meta = FileMeta::regular(0, 0, 0o644);
                txn.write_regfile_inline(None, &meta, b"one").await.unwrap();
                txn.write_regfile_inline(None, &meta, b"two").await.unwrap();
                txn.set_ref(&Ref::local("main"), Some(&Checksum::from_bytes([0x43; 32])));
                txn.commit().await.unwrap();
                let flushes = crate::repo_fs::test_flushes::count(&root) - before;
                assert_eq!(flushes, expected, "fsync {fsync}");
            });
        }
    }

    /// A commit of one ref and no object flushes the drive one time, after
    /// the last sync of a ref directory. With fsync off, the count is zero.
    #[test]
    fn a_commit_of_a_ref_alone_counts_one_drive_flush() {
        for (fsync, expected) in [(true, 1), (false, 0)] {
            let scratch = Scratch::new("ref-alone-flushes");
            let root = scratch.0.join("repo");
            block_on(async {
                let repo = crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                    .await
                    .unwrap();
                let before = crate::repo_fs::test_flushes::count(&root);
                let mut txn = repo.transaction().await.unwrap();
                txn.set_fsync(fsync);
                txn.set_ref(&Ref::local("main"), Some(&Checksum::from_bytes([0x43; 32])));
                txn.commit().await.unwrap();
                let flushes = crate::repo_fs::test_flushes::count(&root) - before;
                assert_eq!(flushes, expected, "fsync {fsync}");
            });
        }
    }

    /// A commit whose staged objects are all in `objects/` when it publishes
    /// puts no object in place, so it runs no flush of the drive before the
    /// refs. Another transaction stages the same object and commits it first.
    #[test]
    fn a_commit_of_objects_that_exist_flushes_no_drive_before_the_refs() {
        // macOS flushes the drive at the publication and after the last sync
        // of a ref directory. Linux runs `syncfs` at the publication.
        let expected = if cfg!(target_os = "macos") { 2 } else { 1 };
        let scratch = Scratch::new("existing-flushes");
        let root = scratch.0.join("repo");
        block_on(async {
            let repo = crate::Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            let meta = FileMeta::regular(0, 0, 0o644);
            let mut first = repo.transaction().await.unwrap();
            first.set_fsync(true);
            let mut second = repo.transaction().await.unwrap();
            second.set_fsync(true);
            let one = first
                .write_regfile_inline(None, &meta, b"one")
                .await
                .unwrap();
            second
                .write_regfile_inline(None, &meta, b"one")
                .await
                .unwrap();
            first.commit().await.unwrap();
            let before = crate::repo_fs::test_flushes::count(&root);
            second.set_ref(&Ref::local("main"), Some(&Checksum::from_bytes([0x43; 32])));
            second.commit().await.unwrap();
            let flushes = crate::repo_fs::test_flushes::count(&root) - before;
            assert_eq!(flushes, expected);
            assert!(repo.has_object(ObjectType::File, &one).await.unwrap());
        });
    }

    /// A conditional write that expects an absent ref refuses a present ref,
    /// and the ref keeps its commit.
    #[test]
    fn a_conditional_write_on_a_present_ref_against_absent_fails() {
        let scratch = Scratch::new("ref-cas-present");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), None, Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_eq!(
                err.to_string(),
                format!("ref mismatch: main: expected absent, found {a}")
            );
            assert_mismatch(err, "main", None, Some(a));
            assert_eq!(tip(&repo, "main").await, Some(a));
        });
    }

    /// A conditional write whose expected commit matches moves the ref.
    #[test]
    fn a_conditional_write_that_matches_moves_the_ref() {
        let scratch = Scratch::new("ref-cas-match");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&a), Some(&c));
            txn.commit().await.unwrap();
            assert_eq!(tip(&repo, "main").await, Some(c));
        });
    }

    /// A conditional write whose expected commit does not match fails, on a
    /// present ref and on an absent ref.
    #[test]
    fn a_conditional_write_that_does_not_match_fails() {
        let scratch = Scratch::new("ref-cas-mismatch");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&b), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_mismatch(err, "main", Some(b), Some(a));
            assert_eq!(tip(&repo, "main").await, Some(a));

            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("other"), Some(&b), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_mismatch(err, "other", Some(b), None);
            assert_eq!(tip(&repo, "other").await, None);
        });
    }

    /// A conditional write on an alias fails. The link and its target stay.
    #[test]
    fn a_conditional_write_on_an_alias_fails() {
        let scratch = Scratch::new("ref-cas-alias");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("target"), Some(&a))
                .await
                .unwrap();
            repo.set_ref_alias_immediate(&Ref::local("alias"), &Ref::local("target"))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("alias"), Some(&a), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_not_writable(err, "alias", "names an alias");
            let link = std::fs::symlink_metadata(root.join("refs/heads/alias")).unwrap();
            assert!(link.file_type().is_symlink());
            assert_eq!(tip(&repo, "target").await, Some(a));
        });
    }

    /// A conditional removal removes the ref on a match and keeps it on a
    /// mismatch.
    #[test]
    fn a_conditional_removal_obeys_the_expectation() {
        let scratch = Scratch::new("ref-cas-remove");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&b), None);
            let err = txn.commit().await.unwrap_err();
            assert_mismatch(err, "main", Some(b), Some(a));
            assert_eq!(tip(&repo, "main").await, Some(a));

            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&a), None);
            txn.commit().await.unwrap();
            assert_eq!(tip(&repo, "main").await, None);
        });
    }

    /// A mismatch on the second entry refuses the whole commit: the first
    /// ref keeps its commit, and the detached metadata is not written.
    #[test]
    fn a_mismatch_on_the_second_entry_refuses_the_whole_commit() {
        let scratch = Scratch::new("ref-cas-second");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();
            repo.set_ref_immediate(&Ref::local("tag"), Some(&b))
                .await
                .unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_commit_detached_metadata(&c, string_dict("a", "x"));
            txn.set_ref_expecting(&Ref::local("main"), Some(&a), Some(&c));
            txn.set_ref_expecting(&Ref::local("tag"), None, Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_mismatch(err, "tag", None, Some(b));
            assert_eq!(tip(&repo, "main").await, Some(a));
            assert_eq!(tip(&repo, "tag").await, Some(b));
            assert!(!commitmeta(&root, &c).exists());
        });
    }

    /// A conditional entry compares with the store before the first write,
    /// also when an earlier entry writes the same ref.
    #[test]
    fn a_conditional_entry_reads_the_store_before_the_first_write() {
        let scratch = Scratch::new("ref-cas-twice");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let c = Checksum::from_bytes([0x43; 32]);
            let d = Checksum::from_bytes([0x44; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("x"), Some(&c));
            txn.set_ref_expecting(&Ref::local("x"), None, Some(&d));
            txn.commit().await.unwrap();
            assert_eq!(tip(&repo, "x").await, Some(d));
        });
    }

    /// A mismatch on a collection ref of the own collection id names the
    /// local ref.
    #[test]
    fn a_conditional_mismatch_on_the_own_collection_id_names_the_local_ref() {
        let scratch = Scratch::new("ref-cas-own");
        block_on(async {
            let repo = crate::Repo::create(
                &scratch.0.join("repo"),
                CreateOptions::new(RepoMode::Archive).collection_id("org.example.Os"),
            )
            .await
            .unwrap();
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("x"), Some(&a))
                .await
                .unwrap();
            let own = Ref::Collection {
                id: "org.example.Os".into(),
                name: "x".into(),
            };
            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&own, Some(&b), Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert_mismatch(err, "x", Some(b), Some(a));
            assert_eq!(tip(&repo, "x").await, Some(a));
        });
    }

    /// A conditional entry whose ref file does not parse fails with the
    /// error of the parse. The commit writes no detached metadata and no
    /// ref.
    #[test]
    fn a_conditional_entry_on_a_ref_file_that_does_not_parse_fails() {
        let scratch = Scratch::new("ref-cas-junk");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let c = Checksum::from_bytes([0x43; 32]);
            let path = root.join("refs/heads/x");
            std::fs::write(&path, "not a checksum\n").unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.set_commit_detached_metadata(&c, string_dict("a", "x"));
            txn.set_ref_expecting(&Ref::local("x"), None, Some(&c));
            let err = txn.commit().await.unwrap_err();
            assert!(matches!(err, Error::Core(_)), "{err:?}");
            assert_eq!(std::fs::read(&path).unwrap(), b"not a checksum\n");
            assert!(!commitmeta(&root, &c).exists());
        });
    }

    /// A path that passes through a file reads as an absent ref, and a path
    /// that names a directory is not a ref. A conditional entry that expects
    /// an absent ref at such a path fails, and the refs in the store keep
    /// their commits.
    #[test]
    fn a_conditional_entry_on_the_absent_tip_of_a_path_that_is_not_a_ref_fails() {
        let scratch = Scratch::new("ref-cas-absent-tip");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            for name in ["app", "host/main"] {
                repo.set_ref_immediate(&Ref::local(name), Some(&a))
                    .await
                    .unwrap();
            }
            for (name, reason) in [
                ("app/x", "passes through a file"),
                ("host", "names a directory"),
            ] {
                match repo.resolve_ref_tip(&Ref::local(name)).await {
                    Ok(None) => assert_eq!(name, "app/x"),
                    Err(Error::NotARef { .. }) => assert_eq!(name, "host"),
                    other => panic!("{name}: {other:?}"),
                }
                let txn = repo.transaction().await.unwrap();
                txn.set_ref_expecting(&Ref::local(name), None, Some(&c));
                let err = txn.commit().await.unwrap_err();
                assert_not_writable(err, name, reason);
            }
            assert_eq!(tip(&repo, "app").await, Some(a));
            assert_eq!(tip(&repo, "host/main").await, Some(a));
        });
    }

    /// Poll the commit of `txn` until its ref step reports the start through
    /// `started`, and then drop the commit future.
    async fn drop_commit_at_the_tail(txn: Transaction, started: &std::sync::mpsc::Receiver<()>) {
        use futures_lite::future::poll_once;
        use std::time::{Duration, Instant};

        let mut committing = Box::pin(txn.commit());
        let deadline = Instant::now() + Duration::from_secs(10);
        while started.try_recv().is_err() {
            assert!(Instant::now() < deadline, "the ref step never started");
            assert!(poll_once(&mut committing).await.is_none());
            ostrya_rt::Timer::after(Duration::from_millis(10)).await;
        }
        drop(committing);
    }

    /// Retry `attempt` every 10 ms until it no longer fails with
    /// [`Error::LockTimeout`], for at most 10 s.
    async fn retry_lock<T, F: std::future::Future<Output = Result<T>>>(
        mut attempt: impl FnMut() -> F,
    ) -> T {
        use std::time::{Duration, Instant};

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            match attempt().await {
                Ok(held) => return held,
                Err(Error::LockTimeout { .. }) => {
                    assert!(Instant::now() < deadline, "the lock was never released");
                    ostrya_rt::Timer::after(Duration::from_millis(10)).await;
                }
                Err(err) => panic!("{err:?}"),
            }
        }
    }

    /// A commit future dropped while its ref step runs on the blocking pool
    /// keeps the update lock until that step ends, and the step completes.
    #[test]
    fn a_dropped_commit_holds_the_update_lock_until_its_ref_step_ends() {
        let scratch = Scratch::new("dropped-commit");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x35; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), Some(&commit));
            let (started, go) = test_tail::arm(&root);
            drop_commit_at_the_tail(txn, &started).await;

            assert!(crate::lock::update_lock_held_in_process(repo.repo_fd()));
            let err = repo.lock_update().await.unwrap_err();
            assert!(matches!(err, Error::LockTimeout { secs: 0 }), "{err:?}");

            go.send(()).unwrap();
            drop(retry_lock(|| repo.lock_update()).await);
            assert_eq!(
                repo.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
                Some(commit)
            );
        });
    }

    /// A commit future dropped while its ref step runs on the blocking pool
    /// keeps the repository lock until that step ends. So an exclusive holder,
    /// for example a prune, cannot start before the ref is written.
    #[test]
    fn a_dropped_commit_holds_the_repository_lock_until_its_ref_step_ends() {
        use crate::LockKind;

        let scratch = Scratch::new("dropped-commit-repo-lock");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x36; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), Some(&commit));
            let (started, go) = test_tail::arm(&root);
            drop_commit_at_the_tail(txn, &started).await;

            let err = repo.lock_repo(LockKind::Exclusive).await.unwrap_err();
            assert!(matches!(err, Error::LockTimeout { secs: 0 }), "{err:?}");

            go.send(()).unwrap();
            drop(retry_lock(|| repo.lock_repo(LockKind::Exclusive)).await);
            assert_eq!(
                repo.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
                Some(commit)
            );
        });
    }

    /// A commit future dropped while its ref step runs on the blocking pool
    /// still installs the staged detached metadata and writes the ref.
    #[test]
    fn a_dropped_commit_installs_its_staged_file_and_writes_its_ref() {
        let scratch = Scratch::new("dropped-commit-staged");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x37; 32]);
            let staged = crate::summary::serialize_signature_dict(&string_dict("a", "x")).unwrap();
            let txn = repo.transaction().await.unwrap();
            txn.stage_commit_detached_bytes(&commit, staged.clone())
                .await
                .unwrap();
            txn.set_ref(&Ref::local("main"), Some(&commit));
            let (started, go) = test_tail::arm(&root);
            drop_commit_at_the_tail(txn, &started).await;

            go.send(()).unwrap();
            drop(retry_lock(|| repo.lock_update()).await);
            assert_eq!(
                repo.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
                Some(commit)
            );
            assert_eq!(std::fs::read(commitmeta(&root, &commit)).unwrap(), staged);
        });
    }

    /// The install of a staged `.commitmeta` whose fan-out directory is
    /// missing makes the directory and moves the file into it.
    #[test]
    fn the_install_of_a_staged_file_makes_a_missing_fanout() {
        let scratch = Scratch::new("staged-missing-fanout");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let commit = Checksum::from_bytes([0x38; 32]);
            let fanout = root.join("objects").join("38");
            let staged = crate::summary::serialize_signature_dict(&string_dict("a", "x")).unwrap();
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(true);
            txn.stage_commit_detached_bytes(&commit, staged.clone())
                .await
                .unwrap();
            assert!(!fanout.exists(), "the stage makes no fan-out directory");
            txn.commit().await.unwrap();
            assert!(std::fs::symlink_metadata(&fanout).unwrap().is_dir());
            assert_eq!(std::fs::read(commitmeta(&root, &commit)).unwrap(), staged);
        });
    }

    /// A change of the ref `name` from `old` to `new`.
    fn change(name: &str, old: Option<Checksum>, new: Checksum) -> crate::RefChange {
        crate::RefChange {
            name: Ref::local(name),
            old,
            new,
        }
    }

    /// The report of a commit lists a new ref with no old commit, and a ref
    /// that moves with its old commit, in queue order. A ref written again
    /// with its commit is not in the list.
    #[test]
    fn the_report_lists_a_new_ref_and_a_moved_ref() {
        let scratch = Scratch::new("report-new-moved");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("moved"), Some(&a))
                .await
                .unwrap();
            repo.set_ref_immediate(&Ref::local("same"), Some(&b))
                .await
                .unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("new"), Some(&c));
            txn.set_ref(&Ref::local("same"), Some(&b));
            txn.set_ref(&Ref::local("moved"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(
                changed,
                [change("new", None, c), change("moved", Some(a), c)]
            );
            assert_eq!(tip(&repo, "new").await, Some(c));
            assert_eq!(tip(&repo, "moved").await, Some(c));
        });
    }

    /// A commit that writes no ref, and a removal, give no entry.
    #[test]
    fn the_report_lists_no_removal() {
        let scratch = Scratch::new("report-removal");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("gone"), Some(&a))
                .await
                .unwrap();

            let txn = repo.transaction().await.unwrap();
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert!(changed.is_empty(), "{changed:?}");

            // A write, then a removal of the same ref: the last entry wins.
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("gone"), None);
            txn.set_ref(&Ref::local("brief"), Some(&c));
            txn.set_ref(&Ref::local("brief"), None);
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert!(changed.is_empty(), "{changed:?}");
            assert_eq!(tip(&repo, "gone").await, None);
            assert_eq!(tip(&repo, "brief").await, None);
        });
    }

    /// A ref queued two times gives one entry, at the place of its first
    /// entry, with the last commit of the queue.
    #[test]
    fn the_report_lists_a_ref_queued_two_times_once() {
        let scratch = Scratch::new("report-twice");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let b = Checksum::from_bytes([0x42; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), Some(&b));
            txn.set_ref(&Ref::local("other"), Some(&b));
            txn.set_ref(&Ref::local("main"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(
                changed,
                [change("main", Some(a), c), change("other", None, b)]
            );

            // A removal and then a write of the commit that the ref names
            // gives no entry.
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("main"), None);
            txn.set_ref(&Ref::local("main"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert!(changed.is_empty(), "{changed:?}");
            assert_eq!(tip(&repo, "main").await, Some(c));
        });
    }

    /// An old ref file that does not parse, or that is larger than the read
    /// cap, gives an entry with no old commit. The commit writes the ref.
    #[test]
    fn a_bad_old_ref_file_gives_no_old_commit() {
        let scratch = Scratch::new("report-bad-old");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let root = scratch.0.join("repo");
            let c = Checksum::from_bytes([0x43; 32]);
            std::fs::write(root.join("refs/heads/junk"), "not a checksum\n").unwrap();
            std::fs::write(root.join("refs/heads/large"), vec![b'a'; 5000]).unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("junk"), Some(&c));
            txn.set_ref(&Ref::local("large"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(changed, [change("junk", None, c), change("large", None, c)]);
            assert_eq!(tip(&repo, "junk").await, Some(c));
            assert_eq!(tip(&repo, "large").await, Some(c));
        });
    }

    /// An old ref file that the permissions do not let the process read
    /// gives an entry with no old commit. The commit replaces the file and
    /// writes the ref. The root user reads a file whatever its mode, so the
    /// test does not run as root.
    #[test]
    fn an_unreadable_old_ref_file_gives_no_old_commit() {
        use std::os::unix::fs::PermissionsExt;
        if rustix::process::geteuid().is_root() {
            eprintln!("skipped: the root user reads a ref file with mode 000");
            return;
        }
        let scratch = Scratch::new("report-unreadable-old");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("locked"), Some(&a))
                .await
                .unwrap();
            let path = scratch.0.join("repo/refs/heads/locked");
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::local("locked"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(changed, [change("locked", None, c)]);
            assert_eq!(tip(&repo, "locked").await, Some(c));
        });
    }

    /// A conditional entry gives its expected commit as the old commit. A
    /// conditional entry that keeps the commit gives no entry.
    #[test]
    fn a_conditional_entry_gives_its_expected_commit() {
        let scratch = Scratch::new("report-expected");
        block_on(async {
            let repo = no_wait_repo(&scratch).await;
            let a = Checksum::from_bytes([0x41; 32]);
            let c = Checksum::from_bytes([0x43; 32]);
            repo.set_ref_immediate(&Ref::local("main"), Some(&a))
                .await
                .unwrap();

            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&a), Some(&c));
            txn.set_ref_expecting(&Ref::local("new"), None, Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(
                changed,
                [change("main", Some(a), c), change("new", None, c)]
            );

            let txn = repo.transaction().await.unwrap();
            txn.set_ref_expecting(&Ref::local("main"), Some(&c), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert!(changed.is_empty(), "{changed:?}");
        });
    }

    /// A ref of the own collection id is in the report as a local ref.
    #[test]
    fn the_report_names_a_ref_of_the_own_collection_id_as_local() {
        let scratch = Scratch::new("report-own-id");
        block_on(async {
            let root = scratch.0.join("repo");
            drop(
                crate::Repo::create(
                    &root,
                    CreateOptions::new(RepoMode::Archive).collection_id("org.example.Own"),
                )
                .await
                .unwrap(),
            );
            let repo = crate::Repo::open(&root).await.unwrap();
            let c = Checksum::from_bytes([0x43; 32]);
            let txn = repo.transaction().await.unwrap();
            txn.set_ref(&Ref::collection("org.example.Own", "main"), Some(&c));
            txn.set_ref(&Ref::collection("org.example.Other", "main"), Some(&c));
            let (_, changed) = txn.commit_reporting(true).await.unwrap();
            assert_eq!(
                changed,
                [
                    change("main", None, c),
                    crate::RefChange {
                        name: Ref::collection("org.example.Other", "main"),
                        old: None,
                        new: c,
                    },
                ]
            );
        });
    }
}
