//! The update guard: an exclusive hold on the writes of refs and `config`.
//!
//! [`Repo::begin_update`] takes the update lock on `<repo>/.update.lock` and
//! returns an [`UpdateGuard`]. The guard writes refs, ref aliases, and
//! `config`, and edits the remotes of `config` and of the remotes directory.
//! [`UpdateGuard::finish`] syncs the changed directories and releases the
//! guard.

use std::collections::BTreeSet;
use std::os::fd::AsFd;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};

use ostrya_core::{Checksum, KeyFile, Ref};
use rustix::io::Errno;

use crate::config::{
    ConfigEdit, RemoteSource, RepoConfig, remote, remote_group, remote_group_name,
    remote_keyring_name, repo, valid_remote_name,
};
use crate::error::{Error, Result};
use crate::lock::UpdateLocks;
use crate::refs::{
    put_alias_blocking, put_ref_blocking, ref_relpath, remove_alias_blocking, sync_dirs_all,
};
use crate::remotes_dir::{self, DirWriter};
use crate::repo::{RemotesDir, Repo, check_config_size, read_config};
use crate::repo_fs::{FsError, Publish, RepoDir, RootFile};

/// The directory that holds `config`: the repository root.
const ROOT_DIR: &str = ".";

/// A group name that a key file accepts. `check_key` sets a key in this group
/// to check the key name alone.
const KEY_CHECK_GROUP: &str = "remote";

/// An exclusive hold on the writes of refs and `config` of one repository.
///
/// [`Repo::begin_update`] returns the guard. The guard holds the repository
/// lock shared and the update lock. The update lock is exclusive across
/// processes and inside the process.
///
/// The guard is a value: a caller holds it, passes it, and stores it. It is
/// `Send + Sync`.
///
/// The guard reads and writes refs, collection refs, and ref aliases. It
/// reads and writes `config` and the `.conf` files of the remotes directory.
/// It stages no object. Each write of the guard is atomic and visible when
/// the call returns.
///
/// # Remotes
///
/// The guard edits the remotes of `config` and of the `.conf` files of the
/// remotes directory, [`Repo::remotes_dir`], as a read-modify-write of the
/// files on disk:
///
/// - [`add_remote`](UpdateGuard::add_remote)
/// - [`set_remote_key`](UpdateGuard::set_remote_key)
/// - [`unset_remote_key`](UpdateGuard::unset_remote_key)
/// - [`replace_remote`](UpdateGuard::replace_remote)
/// - [`delete_remote`](UpdateGuard::delete_remote), which also removes the
///   repository keyring of the remote
///
/// An add writes a new remote into the remotes directory if the handle has
/// one and `[core] add-remotes-config-dir` is `true` in effect: a forced
/// value of the handle, or else the value of `config`, or else a fallback
/// value of the handle. The default of the key is `false`, so with no key and
/// no override an add writes into `config`. Each other call edits the file
/// that holds the remote, so a remote stays in its file.
///
/// Each of these calls reads `config` and the remotes directory again, and
/// [`write_config`](UpdateGuard::write_config) reads the remotes directory
/// again. A `.conf` file that an open refuses, and that comes into the
/// directory after the open, makes each of these calls fail.
///
/// A write of a `.conf` file is atomic: the guard writes a temp file
/// `.ostrya-tmp-<pid>-XXXXXX` in the directory, whose name does not end in
/// `.conf`, and renames it over the file. With `[core] fsync` on, the write
/// syncs the file and the directory with `fsync` before the call returns. A
/// rewrite of a regular file keeps its permission bits, and does not keep
/// its owner. A rewrite of a `.conf` file that is a symlink replaces the link
/// with a regular file at the mode of a new file, and does not write through
/// the link: the target keeps its content.
///
/// The update lock is the lock of one repository. Two repositories that
/// share one remotes directory do not exclude each other. Each write changes
/// one entry of the directory, so a race of the two loses at most the edit
/// of one file.
///
/// These calls, [`write_config`](UpdateGuard::write_config), and
/// [`edit_config`](UpdateGuard::edit_config) run one at a time on one
/// guard.
///
/// # Writers that wait for the guard
///
/// A holder of the guard must write refs and `config` through the guard.
/// These writers wait for the guard:
///
/// - [`Transaction::commit`](crate::Transaction::commit) of a transaction
///   that writes a ref or detached metadata, at the step that writes them. A
///   pull and the transaction commit of a receive session wait at this step.
/// - [`Repo::set_ref_immediate`], [`Repo::set_ref_alias_immediate`], and
///   [`Repo::remove_ref_alias_immediate`].
/// - [`Repo::write_config`], [`Repo::remove_remote_keyring`], and, under the
///   `verify-gpg` feature, `Repo::gpg_import_keys`.
/// - [`Repo::regenerate_summary`], [`Repo::regenerate_summaries`],
///   [`Repo::sign_summary`], [`Repo::sign_summary_all`], and the `summary`
///   and `summary.sig` writes of a mirror pull.
/// - [`Repo::write_commit_detached_metadata`],
///   [`Repo::add_supplement`], [`Repo::sign_commit`], and
///   [`Repo::delete_signatures`].
///
/// If `[core] locking` is on, [`Repo::prune`] also waits for the guard,
/// because the guard holds the repository lock shared.
///
/// # A holder that waits for its own guard
///
/// No call detects a holder that waits for its own guard. This wait occurs
/// if a task that holds the guard calls one of the writers that wait for the
/// guard. It also occurs if that task waits for another task that calls one
/// of these writers.
///
/// In both cases the wait lasts until `[core] lock-timeout-secs` passes. The
/// writer then fails with [`Error::LockTimeout`]. If `lock-timeout-secs` is
/// `-1`, the task waits forever.
///
/// # Release
///
/// [`finish`](UpdateGuard::finish) releases the guard. A guard that drops
/// without `finish` runs the directory syncs of `finish` synchronously, on
/// the thread that drops the last reference to its state. It hides every
/// error and then releases both locks.
///
/// That thread is the thread that drops the guard, or the blocking-pool
/// thread of a write that still runs. The syncs block that thread, so an
/// async caller releases the guard with `finish`.
#[derive(Debug)]
pub struct UpdateGuard {
    held: Arc<Held>,
}

/// The state of a guard that a write in flight shares: both locks, the
/// writes in flight, and the directories to sync. The last reference to drop
/// runs the syncs that are still recorded and then releases the locks.
#[derive(Debug)]
struct Held {
    /// The repository handle that the blocking closures use.
    repo: Repo,
    /// `[core] fsync`, read once when the guard is taken.
    fsync: bool,
    /// The writes in flight and the directories to sync.
    state: Mutex<Writes>,
    /// Held for the whole of each edit and each write of `config`, so the
    /// read-modify-writes of one guard do not interleave.
    config: Mutex<()>,
    /// Signaled when the last write in flight ends.
    idle: Condvar,
    /// Both locks, until [`finish`](UpdateGuard::finish) releases them.
    /// Declared last, so a guard that drops without `finish` releases the
    /// locks after the syncs of the drop ran.
    locks: Mutex<Option<UpdateLocks>>,
}

/// The writes of a guard.
#[derive(Debug, Default)]
struct Writes {
    /// The number of write closures that exist and have not ended.
    in_flight: usize,
    /// Each directory, relative to the repository root, that a write changed
    /// and that no sync has run on yet.
    dirs: BTreeSet<String>,
}

impl Held {
    fn writes(&self) -> MutexGuard<'_, Writes> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits until no write is in flight, syncs each recorded directory, and
    /// releases both locks. Blocks the calling thread.
    fn finish_blocking(&self) -> Result<()> {
        let mut writes = self.writes();
        while writes.in_flight > 0 {
            writes = self
                .idle
                .wait(writes)
                .unwrap_or_else(PoisonError::into_inner);
        }
        let dirs = std::mem::take(&mut writes.dirs);
        drop(writes);
        let synced = sync_dirs_all(self.repo.root_dir(), dirs.into_iter().collect());
        self.release();
        synced
    }

    /// Releases both locks.
    fn release(&self) {
        let locks = self
            .locks
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        drop(locks);
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        let writes = self.state.get_mut().unwrap_or_else(PoisonError::into_inner);
        let dirs = std::mem::take(&mut writes.dirs);
        let _ = sync_dirs_all(self.repo.root_dir(), dirs.into_iter().collect());
    }
}

/// One write closure of a guard, counted in flight from its creation to its
/// drop. The closure owns it, so the count falls when the closure ends, when
/// it panics, and when the pool drops it unrun.
struct InFlight {
    held: Arc<Held>,
}

impl InFlight {
    fn start(held: &Arc<Held>) -> InFlight {
        held.writes().in_flight += 1;
        InFlight { held: held.clone() }
    }
}

impl Drop for InFlight {
    fn drop(&mut self) {
        let mut writes = self.held.writes();
        writes.in_flight -= 1;
        if writes.in_flight == 0 {
            self.held.idle.notify_all();
        }
    }
}

/// Methods that hold the update lock.
impl Repo {
    /// Takes the repository lock shared and the update lock, and returns the
    /// guard.
    ///
    /// The returned [`UpdateGuard`] holds both locks until
    /// [`finish`](UpdateGuard::finish) or its drop releases them.
    ///
    /// # Lock order
    ///
    /// The call takes the repository lock first. A transaction also holds it
    /// shared, so a pull does not make this step wait. If `[core] locking` is
    /// on, the call waits for a [`Repo::prune`] and for each other holder of
    /// the repository lock in
    /// [`LockKind::Exclusive`](crate::LockKind::Exclusive).
    ///
    /// If `[core] locking` is `false`, the call does not take the repository
    /// lock. It always takes the update lock.
    ///
    /// # Update lock
    ///
    /// The update lock is exclusive across processes and inside the process.
    /// The waiters of one process take it in the order of the first poll of
    /// their wait for the update lock. A release always drops the record lock,
    /// so another process can take the lock between two holders of this
    /// process.
    ///
    /// The `ostree` command never opens `.update.lock`, so the update lock
    /// excludes ostrya processes alone.
    ///
    /// The lock file opens by the rules of `.lock`
    /// ([`LockKind`](crate::LockKind), "Lock file"). The open follows no
    /// symlink, and refuses an entry that is not a regular file.
    ///
    /// # Waits
    ///
    /// Each of the two waits gets the whole of `[core] lock-timeout-secs`. If
    /// `lock-timeout-secs` is `-1`, a wait has no limit. If it is `0`, a wait
    /// makes one attempt. This crate has no variant of this call that fails at
    /// once.
    ///
    /// The call reads `[core] fsync`, `[core] locking`, and `[core]
    /// lock-timeout-secs` before it waits. It reads them from the config that
    /// the handle read at open, with the overrides of the handle, so a forced
    /// `fsync` of [`OpenOptions::force`](crate::OpenOptions::force) applies.
    /// The guard keeps these values, and a
    /// [`write_config`](UpdateGuard::write_config) through the guard does not
    /// change them.
    ///
    /// # While a caller holds the guard
    ///
    /// A caller can hold the guard for minutes. While it holds the guard:
    ///
    /// - Each other writer that [`UpdateGuard`] lists waits for the guard. If
    ///   the wait passes `lock-timeout-secs`, the writer fails with
    ///   [`Error::LockTimeout`]. A pull then fails at the step of its commit
    ///   that writes detached metadata and refs. A push then fails at `Commit`
    ///   with `internal`.
    /// - If `[core] locking` is on, a prune waits for the whole hold.
    /// - A transaction opens, stages, and publishes its objects in parallel
    ///   with the hold. It waits only at the step that writes detached
    ///   metadata and refs. A transaction that writes neither commits in
    ///   parallel with the hold.
    ///
    /// A holder must write through the guard. [`UpdateGuard`] states the
    /// result if a holder waits for its own guard.
    ///
    /// # Errors
    ///
    /// - [`Error::Core`] if `[core] fsync` or `[core] locking` of `config` is
    ///   not a boolean, or if `[core] lock-timeout-secs` of `config` is not an
    ///   integer. The call does not read the value of `config` for a key with
    ///   a forced value of [`OpenOptions::force`](crate::OpenOptions::force).
    /// - [`Error::InvalidFormat`] if `[core] lock-timeout-secs` is less than
    ///   `-1`.
    /// - [`Error::LockTimeout`] if the wait for a lock passes `[core]
    ///   lock-timeout-secs`.
    /// - [`Error::InvalidFormat`] if a symlink or an entry that is not a
    ///   regular file is at `.lock` or at `.update.lock`. The lock open
    ///   follows no symlink. If the process cannot open a FIFO, a socket, or
    ///   a device there for write, the error is [`Error::Io`].
    /// - [`Error::Io`] if the open of a lock file or a lock request fails.
    pub async fn begin_update(&self) -> Result<UpdateGuard> {
        let fsync = self.config().get::<repo::Fsync>()?;
        let locks = self.lock_for_update().await?;
        Ok(UpdateGuard {
            held: Arc::new(Held {
                repo: self.clone(),
                fsync,
                state: Mutex::new(Writes::default()),
                config: Mutex::new(()),
                idle: Condvar::new(),
                locks: Mutex::new(Some(locks)),
            }),
        })
    }
}

impl UpdateGuard {
    fn repo(&self) -> &Repo {
        &self.held.repo
    }

    /// Returns the commit that a ref names in the ref store.
    ///
    /// The call reads the ref as [`Repo::resolve_ref_tip`] reads it. For a
    /// collection ref of the `[core] collection-id` of the repository, the
    /// call reads `refs/heads/NAME`, and it does not read
    /// `refs/mirrors/ID/`. If the store holds the ref as an alias, the call
    /// reads the ref that the alias names, by the alias rule of
    /// [`Repo::resolve_ref_tip`]. A ref path that passes through a file holds
    /// no ref. The result is `None` if the store holds no such ref.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] if the ref fails [`Ref::validate`]. The
    ///   call reads no file.
    /// - [`Error::NotARef`] if the ref path names a directory, a FIFO, a
    ///   socket, or a device file, or an alias that breaks the alias rule.
    /// - [`Error::InvalidFormat`] if the ref file is not UTF-8 or is larger
    ///   than 4096 bytes, or if a component of the ref path is a symlink.
    /// - [`Error::Core`] if the ref file holds no checksum.
    /// - [`Error::Io`] if the read fails, for example on a ref file that the
    ///   process cannot read.
    pub async fn read_ref(&self, r: &Ref) -> Result<Option<Checksum>> {
        self.repo().resolve_ref_tip(r).await
    }

    /// Writes one ref atomically, as [`Repo::set_ref_immediate`] writes it.
    ///
    /// The ref gives the path that [`Repo::set_ref_immediate`] writes:
    /// `refs/heads/NAME` for a collection ref of the `[core] collection-id`
    /// of the repository. If `checksum` is `None`, the call removes the ref
    /// file. The ref is visible when the call returns. The sync of each
    /// directory that changed waits for [`finish`](UpdateGuard::finish).
    ///
    /// The id is the `[core] collection-id` that the open of the handle read.
    /// After [`write_config`](UpdateGuard::write_config) sets a new id `NEW`,
    /// the call writes `@NEW:NAME` to `refs/mirrors/NEW/NAME` until a new
    /// open. The ref resolve, the collection ref listings, and the summary of
    /// a new open ignore that file.
    ///
    /// The call does not write or remove an alias. To remove an alias, use
    /// [`remove_ref_alias`](UpdateGuard::remove_ref_alias).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] if the ref fails [`Ref::validate`]. The
    ///   call writes nothing.
    /// - [`Error::RefNotWritable`] if the path of the ref names an alias. The
    ///   call writes nothing, and the alias stays. The call gives the same
    ///   error, with the reason `passes through an alias`, if `refs` or a
    ///   component above the ref is a symlink, also a dangling one. It then
    ///   writes nothing through the symlink.
    /// - [`Error::RefNotWritable`] if the file system does not tell apart
    ///   names that differ only in letter case or in Unicode normalization,
    ///   as on macOS by default, and a directory or a file of the path of the
    ///   ref exists with a name that differs in this way, for example
    ///   `refs/heads/Foo` for the ref `foo`. The reason starts with
    ///   `collides with the existing entry` and names that entry. The call
    ///   then writes no ref file, and makes no directory below the entry. A
    ///   delete, with `None`, gets the same check if the lookup of the ref
    ///   finds an entry, and then removes no file. If the lookup finds no
    ///   entry, the delete removes nothing and gives no error. A writer
    ///   outside the update lock that makes such an entry during the call is
    ///   not detected. If such a writer changes the entry during the check,
    ///   the call can give [`Error::Io`] with the raw errno `EAGAIN`.
    /// - [`Error::RefNotWritable`] if the file system stores a name in
    ///   another Unicode normalization, as HFS+ does, and the call makes a
    ///   directory or the ref file whose stored name is not the name in the
    ///   ref, for example `refs/heads/\u{1100}\u{1161}` for the ref
    ///   `\u{AC00}`. The reason starts with `is stored as` and names the
    ///   stored path. The call removes that new entry, so it writes no ref
    ///   file.
    /// - [`Error::InvalidFormat`] if a file is at a directory component of
    ///   the path, if a symlink is at `tmp`, or if a writer puts a symlink at
    ///   a component of the path after the check of the path. The call then
    ///   writes nothing through the symlink.
    /// - [`Error::Io`] if a file system operation fails.
    ///
    /// If a directory of `refs/mirrors/` has a name that fails the rule, a
    /// ref under it cannot be written or removed through this call. Remove
    /// such a ref by hand.
    pub async fn set_ref(&self, r: &Ref, checksum: Option<&Checksum>) -> Result<()> {
        let own = self.repo().config().collection_id();
        let relpath = ref_relpath(own, r)?;
        let name = r.clone().canonical(own).to_string();
        self.set_relpath(name, relpath, checksum).await
    }

    /// Writes `alias` as an alias of `target`, as
    /// [`Repo::set_ref_alias_immediate`] writes it.
    ///
    /// The alias is a relative symlink. It replaces the entry that `alias`
    /// named before. The call checks both refs, and the two refs do not have
    /// to exist. An alias whose target is an alias is refused, as
    /// [`Repo::set_ref_alias_immediate`] states.
    ///
    /// Each ref gives its path as [`set_ref`](UpdateGuard::set_ref) states:
    /// `refs/heads/NAME` for a collection ref of the `[core] collection-id`,
    /// and `refs/mirrors/ID/NAME` for a collection ref of each other id. The
    /// id is the one that the open of the handle read, also after
    /// [`write_config`](UpdateGuard::write_config) sets a new id. An error
    /// names a ref by the text of its canonical form, as [`Ref::canonical`]
    /// gives it.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] if `alias` or `target` fails
    ///   [`Ref::validate`]. The call checks `alias` first.
    /// - [`Error::RefNotWritable`] if `refs` or a component above the path
    ///   of `alias` is a symlink, also a dangling one. The reason is
    ///   `passes through an alias`, and the call writes nothing.
    /// - [`Error::RefNotWritable`] for `alias` if `target` names an alias
    ///   or the path of `alias` itself (reason `targets an alias`), or if
    ///   `refs` or a component above the path of `target` is a symlink
    ///   (reason `passes through an alias`). The call writes nothing.
    /// - [`Error::RefNotWritable`] if the file system does not tell apart
    ///   names that differ only in letter case or in Unicode normalization,
    ///   as on macOS by default, and a directory or a file of the path of
    ///   `alias` exists with a name that differs in this way, for example
    ///   `refs/heads/Foo` for the alias `foo`. The reason starts with
    ///   `collides with the existing entry` and names that entry. The call
    ///   writes nothing, and makes no directory below the entry. A writer
    ///   outside the update lock that makes such an entry during the call is
    ///   not detected. If such a writer changes the entry during the check,
    ///   the call can give [`Error::Io`] with the raw errno `EAGAIN`.
    /// - [`Error::RefNotWritable`] if the file system stores a name in
    ///   another Unicode normalization, as HFS+ does, and the call makes a
    ///   directory or the link whose stored name is not the name in `alias`.
    ///   The reason starts with `is stored as` and names the stored path. The
    ///   call removes that new entry, so it writes no link.
    /// - [`Error::InvalidFormat`] if a file is at a directory component of
    ///   the path, if a symlink is at `tmp`, or if a writer puts a symlink at
    ///   a component of the path after the check of the path. The call then
    ///   writes nothing through the symlink.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn set_ref_alias(&self, alias: &Ref, target: &Ref) -> Result<()> {
        let own = self.repo().config().collection_id();
        let relpath = ref_relpath(own, alias)?;
        let target = ref_relpath(own, target)?;
        let name = alias.clone().canonical(own).to_string();
        self.write(move |root, fsync, dirs| {
            put_alias_blocking(root, &name, &relpath, &target, fsync, dirs)
        })
        .await
    }

    /// Removes the alias `alias`, as [`Repo::remove_ref_alias_immediate`]
    /// removes it.
    ///
    /// The ref gives the path as [`set_ref_alias`](UpdateGuard::set_ref_alias)
    /// states. The ref that the alias names stays. The removal of an absent
    /// path is not an error. The sync of the directory that held the link
    /// waits for [`finish`](UpdateGuard::finish).
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] if `alias` fails [`Ref::validate`].
    /// - [`Error::RefNotWritable`] if the path of `alias` names a ref file,
    ///   names a directory, passes through a file or an alias, or names a
    ///   special file. The call removes nothing.
    /// - [`Error::RefNotWritable`] if the file system does not tell apart
    ///   names that differ only in letter case or in Unicode normalization,
    ///   as on macOS by default, the lookup of `alias` finds an entry, and
    ///   that entry or a directory of its path has a name that differs in
    ///   this way, for example `refs/heads/Foo` for the alias `foo`. The
    ///   reason starts with `collides with the existing entry` and names that
    ///   entry. The call then removes no file. An alias whose lookup finds no
    ///   entry is absent, and gives no error. If a writer outside the update
    ///   lock changes the entry during the check, the call can give
    ///   [`Error::Io`] with the raw errno `EAGAIN`.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn remove_ref_alias(&self, alias: &Ref) -> Result<()> {
        let own = self.repo().config().collection_id();
        let relpath = ref_relpath(own, alias)?;
        let name = alias.clone().canonical(own).to_string();
        self.write(move |root, fsync, dirs| {
            remove_alias_blocking(root, &name, &relpath, fsync, dirs)
        })
        .await
    }

    /// Reads the `config` file and the `.conf` files of the remotes directory
    /// of the handle from disk and parses them.
    ///
    /// The repository handle keeps the config that it read at open. A
    /// read-modify-write of `config` under the guard reads the file with this
    /// call. The call reads the directory of
    /// [`Repo::remotes_dir`](crate::Repo::remotes_dir), and does not read the
    /// key `[ex-ostrya] remotes-config-dir` again.
    ///
    /// The reads of the result apply the overrides of the handle, as the
    /// reads of [`Repo::config`](crate::Repo::config) do. Its
    /// [`keyfile`](RepoConfig::keyfile) holds the file alone, so a write of
    /// that document writes no override.
    ///
    /// # Errors
    ///
    /// - [`Error::Io`] of kind `NotFound` if `config` does not exist.
    /// - [`Error::InvalidFormat`] if `config` is a symlink, is not a regular
    ///   file, is larger than 1 MiB (1048576 bytes), or is not UTF-8.
    /// - An error of [`RepoConfig::parse`] if `config` does not parse.
    /// - [`Error::Io`] if the read fails.
    /// - The errors of [`OpenOptions::open`](crate::OpenOptions::open) for the
    ///   remotes directory and its `.conf` files.
    pub async fn read_config(&self) -> Result<RepoConfig> {
        self.repo().read_config_and_remotes().await
    }

    /// Reads the `config` file from disk and parses it, as
    /// [`read_config`](UpdateGuard::read_config) does. The call does not read
    /// the remotes directory, so the config has no remotes of the directory.
    /// The reads of the result apply the overrides of the handle.
    ///
    /// The function is not a stable API.
    ///
    /// # Errors
    ///
    /// - [`Error::Io`] of kind `NotFound` if `config` does not exist.
    /// - [`Error::InvalidFormat`] if `config` is a symlink, is not a regular
    ///   file, is larger than 1 MiB (1048576 bytes), or is not UTF-8.
    /// - An error of [`RepoConfig::parse`] if `config` does not parse.
    /// - [`Error::Io`] if the read fails.
    #[doc(hidden)]
    pub async fn read_config_file(&self) -> Result<RepoConfig> {
        self.repo().read_config_file().await
    }

    /// Replaces `config` with the document that `keyfile` holds.
    ///
    /// The call writes the file as [`Repo::write_config`] writes it. The new
    /// file is visible when the call returns. The sync of the repository
    /// directory waits for [`finish`](UpdateGuard::finish).
    ///
    /// The call writes the document as given. The repository handle and the
    /// guard keep the values that they read before. A new open of the
    /// repository reads the new values. This also applies to `[core]
    /// collection-id`, as [`set_ref`](UpdateGuard::set_ref) states. The write
    /// does not interleave with a remote call of the same guard.
    ///
    /// The call refuses a document with a `[remote "NAME"]` group when a
    /// `.conf` file of the remotes directory defines `NAME`, as
    /// [`Repo::write_config`] does. It reads the directory again for this
    /// check.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if the document is larger than 1 MiB, the
    ///   size that an open accepts. The call then writes nothing.
    /// - [`Error::RemoteExists`] if the document has a group of a remote of
    ///   the remotes directory. The call then writes nothing.
    /// - The errors of [`OpenOptions::open`](crate::OpenOptions::open) for the
    ///   remotes directory and its `.conf` files.
    /// - [`Error::InvalidFormat`] if `tmp` or `tmp/cache` is a symlink or is
    ///   not a directory. The write of `config` makes its temp file in
    ///   `tmp/`.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn write_config(&self, keyfile: &KeyFile) -> Result<()> {
        let bytes = config_bytes(keyfile)?;
        let names = remotes_dir::config_remote_names(keyfile);
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            remotes_dir::check_config_remotes(root.as_fd(), dir.as_ref(), &names)?;
            put_config_blocking(root, &bytes, fsync, dirs)
        })
        .await
    }

    /// Edits `config` through the key types, and returns the result of `f`.
    ///
    /// The call reads `config` from disk, gives its document to `f` as a
    /// [`ConfigEdit`], and writes the edited document as
    /// [`write_config`](UpdateGuard::write_config) writes it. It writes the
    /// file also when `f` changes nothing. The read, the edit, and the write
    /// are one step on the blocking pool, under the `config` lock of the
    /// guard, so `f` runs on a thread of the blocking pool.
    ///
    /// The edit changes `config` alone. It does not read or write a `.conf`
    /// file of the remotes directory. The rewrite keeps the groups and keys
    /// of the file in their order. It drops the comment lines and the blank
    /// lines of the file. The repository handle and the guard keep the
    /// config that they read before, as `write_config` states.
    ///
    /// The call does not check the values of the other keys of the
    /// document, except the `[core]` keys that [`RepoConfig::parse`] checks:
    /// `repo_version`, `mode`, and the escapes of `collection-id`. It does
    /// not call [`RepoConfig::check`], so a bad value of another key does not
    /// stop the edit. If `f` returns an error, the call writes nothing and
    /// returns that error.
    ///
    /// # Errors
    ///
    /// - The error of `f`. The call then writes nothing.
    /// - [`Error::Io`] of kind `NotFound` if `config` does not exist.
    /// - [`Error::InvalidFormat`] if `config` is a symlink, is not a regular
    ///   file, is larger than 1 MiB (1048576 bytes), or is not UTF-8.
    /// - An error of [`RepoConfig::parse`] if `config` does not parse.
    /// - The errors of [`write_config`](UpdateGuard::write_config), for
    ///   example [`Error::RemoteExists`] if the edited document has a group
    ///   of a remote of the remotes directory. The call then writes nothing.
    pub async fn edit_config<T, F>(&self, f: F) -> Result<T>
    where
        F: FnOnce(&mut ConfigEdit<'_>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            let mut keyfile = read_config(root)?.into_keyfile();
            let value = f(&mut ConfigEdit::new(&mut keyfile))?;
            let bytes = config_bytes(&keyfile)?;
            let names = remotes_dir::config_remote_names(&keyfile);
            remotes_dir::check_config_remotes(root.as_fd(), dir.as_ref(), &names)?;
            put_config_blocking(root, &bytes, fsync, dirs)?;
            Ok(value)
        })
        .await
    }

    /// Adds the remote `name`, with the keys of `keys` in order.
    ///
    /// If the handle has a remotes directory and `[core]
    /// add-remotes-config-dir` is `true` in effect, the call writes the file
    /// `<name>.conf` into the directory. The value in effect is the value of
    /// `config`, or else a fallback value of
    /// [`OpenOptions::fallback`](crate::OpenOptions::fallback), or else the
    /// default `false`. A forced value of
    /// [`OpenOptions::force`](crate::OpenOptions::force) wins over both. The
    /// file holds the one group `[remote "<name>"]`. Its mode is `0666` with
    /// the umask applied. If the directory is absent, the call creates it and
    /// each absent parent, at mode `0777` with the umask applied. In a
    /// `bare-user-shared` repository, each directory that the call creates
    /// for an [`InRepo`](crate::RemotesDir::InRepo) value gets the mode
    /// `02770`. The call refuses the name if the directory holds an entry
    /// `<name>.conf` of any type, also a symlink. The check and the write are
    /// one step: the move of the temp file to `<name>.conf` does not replace
    /// an entry.
    ///
    /// Else the `[remote "<name>"]` group goes at the end of `config`. The
    /// call does not touch a trusted keyring of the name. A refusal writes
    /// nothing.
    ///
    /// The call reads `config` and the remotes directory from disk, edits
    /// the target, and writes it in one step on the blocking pool. It writes
    /// `config` as [`write_config`](UpdateGuard::write_config) does:
    /// atomically, with the sync of the repository directory left to
    /// [`finish`](UpdateGuard::finish). It writes a `.conf` file as
    /// [`UpdateGuard`] states in "Remotes". [`Repo::config`] keeps the copy
    /// that the handle read at open.
    ///
    /// The rewrite of `config` keeps the groups and keys of the file in their
    /// order. It drops the comment lines and the blank lines of the file.
    ///
    /// The remote calls and [`write_config`](UpdateGuard::write_config) of one
    /// guard run one at a time, so concurrent calls on one guard lose no edit.
    /// If the future of a call drops after its first poll, the call makes the
    /// whole edit or none of it. An edit that runs completes, and `finish`
    /// waits for it.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `name`, if
    ///   `keys` is empty, or if a key file cannot hold a key name of `keys`.
    /// - [`Error::RemoteExists`] if `config` or a `.conf` file has a remote
    ///   of that name.
    /// - [`Error::Io`] of the kind
    ///   [`AlreadyExists`](std::io::ErrorKind::AlreadyExists) if the call
    ///   writes into the remotes directory and the directory holds an entry
    ///   `<name>.conf`. The message starts with the path of the entry.
    /// - [`Error::Io`] of the kind
    ///   [`AlreadyExists`](std::io::ErrorKind::AlreadyExists) if the call
    ///   writes into the remotes directory, the file system of the directory
    ///   does not tell apart names that differ only in letter case or in
    ///   Unicode normalization, as on macOS by default, and the directory
    ///   holds an entry whose name differs from `<name>.conf` in this way,
    ///   for example `origin.conf` for the name `Origin`. The message names
    ///   the two entries, and the call writes nothing. If a writer changes
    ///   the entry during the check, the call can give [`Error::Io`] with the
    ///   raw errno `EAGAIN`.
    /// - [`Error::Io`] of the kind
    ///   [`InvalidFilename`](std::io::ErrorKind::InvalidFilename) if the call
    ///   writes into the remotes directory, the file system of the directory
    ///   stores a name in another Unicode normalization, as HFS+ does, and
    ///   the stored name of the new file is not `<name>.conf`. The message
    ///   names the file and its stored name, and the call removes the new
    ///   file.
    /// - [`Error::Core`] if `[core] add-remotes-config-dir` of `config` is not
    ///   a boolean and no forced value applies. The call reads the key only
    ///   for a handle with a remotes directory.
    /// - The errors of [`read_config`](UpdateGuard::read_config).
    /// - [`Error::InvalidFormat`] if the new file is larger than 1 MiB.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn add_remote(&self, name: &str, keys: &[(&str, &str)]) -> Result<()> {
        if !valid_remote_name(name) {
            return Err(Error::InvalidInput(format!("invalid remote name: {name}")));
        }
        if keys.is_empty() {
            return Err(Error::InvalidInput(format!(
                "remote {name} is added with no keys"
            )));
        }
        let name = name.to_owned();
        let keys: Vec<(String, String)> = keys
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        let dir = self.repo().remotes_dir().cloned();
        let overrides = self.repo().config().overrides().clone();
        self.with_config_lock(move |root, fsync, dirs| {
            let (config, writer) = read_sources(root, dir.as_ref(), fsync)?;
            let config = config.with_overrides(overrides);
            if config.section::<remote::Group>(&name).is_some() {
                return Err(Error::RemoteExists(name));
            }
            let writer = match writer {
                Some(writer) if config.get::<repo::AddRemotesConfigDir>()? => Some(writer),
                _ => None,
            };
            let group = remote_group(&name);
            let mut keyfile = match writer {
                Some(_) => KeyFile::default(),
                None => config.into_keyfile(),
            };
            for (key, value) in &keys {
                check_key(key)?;
                keyfile.set_string(&group, key, value)?;
            }
            match writer {
                Some(writer) => {
                    let file = remote_file_name(&name);
                    writer.put(&file, keyfile.to_string().as_bytes(), Publish::KeepExisting)
                }
                None => put_config_blocking(root, &config_bytes(&keyfile)?, fsync, dirs),
            }
        })
        .await
    }

    /// Sets the key `key` of the remote `name` to `value`, in the file that
    /// holds the remote: `config` or a `.conf` file of the remotes directory.
    ///
    /// A key that exists keeps its position. A new key goes at the end of the
    /// group. If the key holds `value` already, the call writes nothing.
    ///
    /// The call reads the files and writes `config` as
    /// [`add_remote`](UpdateGuard::add_remote) does. A rewrite of a `.conf`
    /// file keeps the other groups of the file and the groups and keys in
    /// their order, and drops the comment lines and the blank lines. A
    /// refusal writes nothing.
    ///
    /// # Errors
    ///
    /// - [`Error::RemoteNotFound`] if no source holds the remote.
    /// - [`Error::InvalidInput`] if a key file cannot hold the key name.
    /// - The errors of [`read_config`](UpdateGuard::read_config).
    /// - [`Error::InvalidFormat`] if the new file is larger than 1 MiB.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn set_remote_key(&self, name: &str, key: &str, value: &str) -> Result<()> {
        let name = name.to_owned();
        let key = key.to_owned();
        let value = value.to_owned();
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            let group = remote_group(&name);
            let mut source = Source::read(root, dir.as_ref(), fsync, &name)?;
            check_key(&key)?;
            let keyfile = source.keyfile_mut();
            if matches!(keyfile.get_string(&group, &key), Ok(Some(held)) if held == value) {
                return Ok(());
            }
            keyfile.set_string(&group, &key, &value)?;
            source.put(root, fsync, dirs)
        })
        .await
    }

    /// Removes the key `key` of the remote `name` from the file that holds
    /// the remote.
    ///
    /// The call returns `true` if it removed the key. If the key is absent,
    /// the call returns `false` and writes nothing. The group stays, also when
    /// it has no key left.
    ///
    /// The call reads and writes the files as
    /// [`set_remote_key`](UpdateGuard::set_remote_key) does.
    ///
    /// # Errors
    ///
    /// - [`Error::RemoteNotFound`] if no source holds the remote. The call
    ///   then writes nothing.
    /// - The errors of [`read_config`](UpdateGuard::read_config).
    /// - [`Error::InvalidFormat`] if the new file is larger than 1 MiB.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn unset_remote_key(&self, name: &str, key: &str) -> Result<bool> {
        let name = name.to_owned();
        let key = key.to_owned();
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            let group = remote_group(&name);
            let mut source = Source::read(root, dir.as_ref(), fsync, &name)?;
            if !source.keyfile_mut().remove_key(&group, &key) {
                return Ok(false);
            }
            source.put(root, fsync, dirs)?;
            Ok(true)
        })
        .await
    }

    /// Replaces the remote `name` with a remote of the keys of `keys`, in
    /// order, in the file that holds it.
    ///
    /// The call removes the `[remote "<name>"]` group from its source,
    /// `config` or a `.conf` file of the remotes directory, and writes a new
    /// group with `keys` at the end of the same source. The other groups of
    /// the source stay. The call does not touch a trusted keyring of the
    /// name. A refusal writes nothing.
    ///
    /// The call reads and writes the source as
    /// [`set_remote_key`](UpdateGuard::set_remote_key) does.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `name`, if
    ///   `keys` is empty, or if a key file cannot hold a key name of `keys`.
    /// - [`Error::RemoteNotFound`] if no source holds the remote.
    /// - The errors of [`read_config`](UpdateGuard::read_config).
    /// - [`Error::InvalidFormat`] if the new file is larger than 1 MiB.
    /// - [`Error::Io`] if a file system operation fails.
    pub async fn replace_remote(&self, name: &str, keys: &[(&str, &str)]) -> Result<()> {
        if !valid_remote_name(name) {
            return Err(Error::InvalidInput(format!("invalid remote name: {name}")));
        }
        if keys.is_empty() {
            return Err(Error::InvalidInput(format!(
                "remote {name} is replaced with no keys"
            )));
        }
        let name = name.to_owned();
        let keys: Vec<(String, String)> = keys
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            let group = remote_group(&name);
            let mut source = Source::read(root, dir.as_ref(), fsync, &name)?;
            let keyfile = source.keyfile_mut();
            keyfile.remove_group(&group);
            for (key, value) in &keys {
                check_key(key)?;
                keyfile.set_string(&group, key, value)?;
            }
            source.put(root, fsync, dirs)
        })
        .await
    }

    /// Deletes the remote `name` from the file that holds it, together with
    /// its repository keyring.
    ///
    /// The call removes the trusted keyring `<name>.trustedkeys.gpg` at the
    /// repository root, and then the group of the remote from its file. For a
    /// symlink at the keyring, it removes the link, and the target stays. An
    /// absent keyring is not an error. A keyring name that is too long for the
    /// file system is not an error, because no file can have that name. The
    /// call does not remove a keyring of the remotes directory.
    ///
    /// On a file system that does not tell apart names that differ only in
    /// letter case or in Unicode normalization, as on macOS, the call checks
    /// the stored name of the keyring before the removal. An entry whose
    /// stored name differs from `<name>.trustedkeys.gpg` is the keyring of
    /// another remote, such as `origin.trustedkeys.gpg` for the remote
    /// `Origin`. The call removes no keyring then, as for an absent keyring,
    /// and still removes the group of the remote. On Linux the call makes no
    /// such check.
    ///
    /// In a `.conf` file of the remotes directory, the call removes the group.
    /// If the file then holds no `[remote "NAME"]` group, the call removes the
    /// file, together with each other group of it. For a symlink, it removes
    /// the link, and the target stays. Else it writes the file back, as
    /// [`set_remote_key`](UpdateGuard::set_remote_key) does.
    ///
    /// The repository keyring goes with the remote. A keyring of the remotes
    /// directory stays, as the `ostree` command keeps it. A later remote of the
    /// same name trusts the keys of that keyring while the repository holds no
    /// keyring of that name. The repository keyring goes first, so a failure
    /// between the two steps can leave a remote with no repository keyring. It
    /// cannot leave a repository keyring with no remote.
    ///
    /// The removal is visible when the call returns. The sync of the
    /// repository directory waits for [`finish`](UpdateGuard::finish). The
    /// call reads the files and writes `config` as
    /// [`add_remote`](UpdateGuard::add_remote) does. A refusal removes no
    /// file and writes nothing.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `name`.
    /// - [`Error::RemoteNotFound`] if no source holds the remote.
    /// - The errors of [`read_config`](UpdateGuard::read_config).
    /// - [`Error::InvalidFormat`] if the new file is larger than 1 MiB.
    /// - [`Error::Io`] if the removal of the keyring or the write of the file
    ///   fails.
    pub async fn delete_remote(&self, name: &str) -> Result<()> {
        if !valid_remote_name(name) {
            return Err(Error::InvalidInput(format!("invalid remote name: {name}")));
        }
        let name = name.to_owned();
        let dir = self.repo().remotes_dir().cloned();
        self.with_config_lock(move |root, fsync, dirs| {
            let group = remote_group(&name);
            let keyring = RootFile::Keyring(remote_keyring_name(&name));
            match Source::read(root, dir.as_ref(), fsync, &name)? {
                Source::Config(mut keyfile) => {
                    keyfile.remove_group(&group);
                    let bytes = config_bytes(&keyfile)?;
                    let removed = remove_keyring_blocking(root, &keyring)?;
                    let put = put_config_blocking(root, &bytes, fsync, dirs);
                    if fsync && removed && put.is_err() {
                        dirs.push(ROOT_DIR.to_owned());
                    }
                    put
                }
                Source::File {
                    writer,
                    file,
                    mut keyfile,
                } => {
                    keyfile.remove_group(&group);
                    // Each check comes before the removal of the keyring.
                    let rewrite = if keyfile.groups().any(|g| remote_group_name(g).is_some()) {
                        let bytes = keyfile.to_string().into_bytes();
                        writer.check_size(&file, &bytes)?;
                        Some(bytes)
                    } else {
                        None
                    };
                    if remove_keyring_blocking(root, &keyring)? && fsync {
                        dirs.push(ROOT_DIR.to_owned());
                    }
                    match rewrite {
                        Some(bytes) => writer.put(&file, &bytes, Publish::Replace),
                        None => writer.remove(&file),
                    }
                }
            }
        })
        .await
    }

    /// Syncs the directories that the writes changed, and releases both locks.
    ///
    /// The call first waits until each write of the guard ends. It then runs
    /// `fsync` once on each directory that a write changed, deepest first. It
    /// then releases the update lock and the repository lock. If `[core]
    /// fsync` is off, the guard records no directory, and the call runs no
    /// sync.
    ///
    /// On macOS, after the last directory sync, the call runs one full fsync
    /// (`F_FULLFSYNC`) of the drive, also after a sync that fails. A plain
    /// `fsync` leaves the data in the drive cache, and the full fsync drains
    /// it to the device.
    ///
    /// The wait covers a write whose future was dropped while its work on the
    /// blocking pool still ran. That work ends before the syncs start, so the
    /// call syncs the directories of each write of the guard. Both locks are
    /// free when the call returns.
    ///
    /// The call runs each sync, also after a sync that fails. The release of
    /// the locks comes after the syncs, also if the returned future drops
    /// before it completes.
    ///
    /// # Errors
    ///
    /// - [`Error::Io`] if a sync or the full fsync of the drive fails. The
    ///   call returns the error of the first sync that fails.
    pub async fn finish(self) -> Result<()> {
        let held = self.held;
        {
            let writes = held.writes();
            if writes.in_flight == 0 && writes.dirs.is_empty() {
                drop(writes);
                held.release();
                return Ok(());
            }
        }
        ostrya_rt::unblock(move || held.finish_blocking()).await
    }

    async fn set_relpath(
        &self,
        name: String,
        relpath: String,
        checksum: Option<&Checksum>,
    ) -> Result<()> {
        let checksum = checksum.copied();
        self.write(move |root, fsync, dirs| {
            put_ref_blocking(root, &name, &relpath, checksum, fsync, dirs)
        })
        .await
    }

    /// Runs `edit` as a write of the guard, as [`write`](UpdateGuard::write)
    /// runs it, and holds the `config` lock of the guard for the whole edit.
    async fn with_config_lock<T, F>(&self, edit: F) -> Result<T>
    where
        F: FnOnce(&RepoDir, bool, &mut Vec<String>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let held = self.held.clone();
        self.write(move |root, fsync, dirs| {
            let _config = held.config.lock().unwrap_or_else(PoisonError::into_inner);
            edit(root, fsync, dirs)
        })
        .await
    }

    /// Runs the write `put` on the blocking pool and records the directories
    /// that it changed.
    ///
    /// The closure owns a reference to the held state and counts in flight
    /// until it ends. A write whose future drops still holds both locks until
    /// it ends, and still records its directories. It also holds
    /// [`finish`](UpdateGuard::finish) back until it ends.
    async fn write<T, F>(&self, put: F) -> Result<T>
    where
        F: FnOnce(&RepoDir, bool, &mut Vec<String>) -> Result<T> + Send + 'static,
        T: Send + 'static,
    {
        let flight = InFlight::start(&self.held);
        ostrya_rt::unblock(move || {
            let held = &flight.held;
            let mut dirs = Vec::new();
            let written = put(held.repo.root_dir(), held.fsync, &mut dirs);
            if held.fsync {
                held.writes().dirs.extend(dirs);
            }
            drop(flight);
            written
        })
        .await
    }
}

/// Refuses a key name that no key file can hold, as an argument error of the
/// caller. The check sets the key alone in an empty key file. As a result, an
/// error of the group of `config` does not count as an error of the key.
fn check_key(key: &str) -> Result<()> {
    KeyFile::default()
        .set_string(KEY_CHECK_GROUP, key, "")
        .map_err(|e| Error::InvalidInput(e.to_string()))
}

/// Returns the name of the `.conf` file that an add writes for the remote
/// `name`.
fn remote_file_name(name: &str) -> String {
    format!("{name}.conf")
}

/// Reads `config` and the `.conf` files of the remotes directory `dir` from
/// disk, as [`UpdateGuard::read_config`] reads them. Returns the directory
/// open for a write if the handle has one.
fn read_sources<'a>(
    root: &'a RepoDir,
    dir: Option<&'a RemotesDir>,
    fsync: bool,
) -> Result<(RepoConfig, Option<DirWriter<'a>>)> {
    let config = read_config(root)?;
    match dir {
        Some(dir) => remotes_dir::open_for_write(config, root.as_fd(), dir, fsync)
            .map(|(config, writer)| (config, Some(writer))),
        None => Ok((config, None)),
    }
}

/// The file on disk that holds a remote, with its parsed text.
enum Source<'a> {
    /// The `config` file of the repository.
    Config(KeyFile),
    /// The `.conf` file `file` of the remotes directory.
    File {
        writer: DirWriter<'a>,
        file: String,
        keyfile: KeyFile,
    },
}

impl<'a> Source<'a> {
    /// Reads the sources from disk, as [`read_sources`] does, and returns the
    /// source that holds the remote `name`.
    ///
    /// # Errors
    ///
    /// [`Error::RemoteNotFound`] if no source holds the remote, and the
    /// errors of the read.
    fn read(
        root: &'a RepoDir,
        dir: Option<&'a RemotesDir>,
        fsync: bool,
        name: &str,
    ) -> Result<Source<'a>> {
        let (config, writer) = read_sources(root, dir, fsync)?;
        let not_found = || Error::RemoteNotFound(name.to_owned());
        let section = config.section::<remote::Group>(name);
        let file = match section.ok_or_else(not_found)?.source() {
            RemoteSource::Config => None,
            RemoteSource::File(file) => Some(file.to_owned()),
        };
        let Some(file) = file else {
            return Ok(Source::Config(config.into_keyfile()));
        };
        let keyfile = config.into_remote_file(&file).ok_or_else(not_found)?;
        Ok(Source::File {
            writer: writer.ok_or_else(not_found)?,
            file,
            keyfile,
        })
    }

    fn keyfile_mut(&mut self) -> &mut KeyFile {
        match self {
            Source::Config(keyfile) | Source::File { keyfile, .. } => keyfile,
        }
    }

    /// Writes the edited text back to its file.
    ///
    /// A write of `config` records the repository root for the sync of
    /// [`UpdateGuard::finish`]. A write of a `.conf` file keeps the permission
    /// bits of a regular file, replaces a symlink with a regular file, and
    /// syncs before it returns.
    fn put(&self, root: &RepoDir, fsync: bool, dirs: &mut Vec<String>) -> Result<()> {
        match self {
            Source::Config(keyfile) => {
                put_config_blocking(root, &config_bytes(keyfile)?, fsync, dirs)
            }
            Source::File {
                writer,
                file,
                keyfile,
            } => writer.put(file, keyfile.to_string().as_bytes(), Publish::Replace),
        }
    }
}

/// Returns the bytes of `keyfile` as `config` holds them. Refuses a document
/// larger than the size that an open accepts.
fn config_bytes(keyfile: &KeyFile) -> Result<Vec<u8>> {
    let bytes = keyfile.to_string().into_bytes();
    check_config_size(&bytes)?;
    Ok(bytes)
}

/// Writes `bytes` to `config` atomically and records the repository root.
fn put_config_blocking(
    root: &RepoDir,
    bytes: &[u8],
    fsync: bool,
    dirs: &mut Vec<String>,
) -> Result<()> {
    root.stage_root_file(&RootFile::Config, bytes, fsync)?
        .publish(root, RootFile::Config.name(), Publish::Replace, false)?;
    if fsync {
        dirs.push(ROOT_DIR.to_owned());
    }
    Ok(())
}

/// Removes the trusted keyring `keyring` at the repository root, and returns
/// `true` if a file was removed. For a symlink, the call removes the link,
/// and the target stays. An absent file is not an error. A name that is too
/// long for the file system is not an error, because no file can have that
/// name. An entry whose stored name differs from the name of `keyring` in
/// letter case or in Unicode normalization is the keyring of another remote,
/// so the call removes nothing and gives `false`, as for an absent file. On
/// Linux the call makes no such check. The call syncs nothing: the caller
/// records the root for the sync of [`UpdateGuard::finish`].
fn remove_keyring_blocking(root: &RepoDir, keyring: &RootFile) -> Result<bool> {
    match root.remove_root_file(keyring, false) {
        Ok(removed) => Ok(removed),
        Err(FsError::Collision { .. }) => Ok(false),
        Err(FsError::Io(e)) if e.raw_os_error() == Some(Errno::NAMETOOLONG.raw_os_error()) => {
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

/// Compile-time checks that the guard is `Send + Sync` and that the futures of
/// its calls are `Send`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    fn assert_send<T: Send>(_: &T) {}
    assert_send_sync::<UpdateGuard>();
    let _ = |repo: &Repo| assert_send(&repo.begin_update());
    let _ = |guard: &UpdateGuard, r: &Ref, c: &Checksum| assert_send(&guard.set_ref(r, Some(c)));
    let _ = |guard: &UpdateGuard, k: &KeyFile| assert_send(&guard.write_config(k));
    let _ = |guard: &UpdateGuard| assert_send(&guard.add_remote("r", &[("url", "u")]));
    let _ = |guard: &UpdateGuard| assert_send(&guard.set_remote_key("r", "url", "u"));
    let _ = |guard: &UpdateGuard| assert_send(&guard.unset_remote_key("r", "url"));
    let _ = |guard: &UpdateGuard| assert_send(&guard.replace_remote("r", &[("url", "u")]));
    let _ = |guard: &UpdateGuard| assert_send(&guard.delete_remote("r"));
    let _ = |guard: UpdateGuard| assert_send(&guard.finish());
};

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lock::LockKind;
    use crate::refs::test_syncs;
    use crate::{CreateOptions, RepoMode};
    use futures_lite::future::poll_once;
    use std::path::PathBuf;

    /// A scratch directory that holds a repository at `repo`. The drop of the
    /// value removes the directory.
    struct Scratch {
        dir: PathBuf,
    }

    impl Scratch {
        fn new(label: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!(
                "ostrya-update-guard-{label}-{}-{}",
                std::process::id(),
                crate::write::unique()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch { dir }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("repo")
        }

        fn create(&self) -> Repo {
            let repo = ostrya_rt::block_on(Repo::create(
                &self.path(),
                CreateOptions::new(RepoMode::BareUser),
            ))
            .unwrap();
            test_syncs::forget(&self.path());
            repo
        }

        /// Creates the repository with `line` added to the `[core]` group.
        fn create_with(&self, line: &str) -> Repo {
            drop(self.create());
            let config = self.path().join("config");
            let mut text = std::fs::read_to_string(&config).unwrap();
            text.push_str(line);
            text.push('\n');
            std::fs::write(&config, text).unwrap();
            ostrya_rt::block_on(Repo::open(&self.path())).unwrap()
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    fn checksum() -> Checksum {
        Checksum::from_bytes([7; 32])
    }

    /// Takes both locks again, as another writer does, and returns the number
    /// of directory syncs under the repository at that point.
    async fn syncs_when_free(repo: &Repo, root: &std::path::Path) -> usize {
        let held = repo.lock_update().await.unwrap();
        let exclusive = repo.lock_repo(LockKind::Exclusive).await.unwrap();
        let count = test_syncs::count(root);
        drop((exclusive, held));
        count
    }

    /// Writes two refs in two directories and a config through `guard`, so
    /// the guard records three directories.
    async fn write_three_dirs(guard: &UpdateGuard) {
        guard
            .set_ref(&Ref::local("a/one"), Some(&checksum()))
            .await
            .unwrap();
        guard
            .set_ref(&Ref::local("b"), Some(&checksum()))
            .await
            .unwrap();
        let keyfile = guard.read_config().await.unwrap().keyfile().clone();
        guard.write_config(&keyfile).await.unwrap();
    }

    /// A guard keeps the forced `fsync=false` of the handle, also over a
    /// value of the file that does not parse.
    #[test]
    fn begin_update_takes_a_forced_fsync() {
        let scratch = Scratch::new("forced-fsync");
        drop(scratch.create_with("fsync=maybe"));
        ostrya_rt::block_on(async {
            let repo = crate::OpenOptions::new()
                .force::<repo::Fsync>(false)
                .open(&scratch.path())
                .await
                .unwrap();
            let guard = repo.begin_update().await.unwrap();
            assert!(!guard.held.fsync);
            guard.finish().await.unwrap();
        });
    }

    /// The sync records of a deleted directory are not counted for a new
    /// repository whose root gets the same device and inode.
    #[test]
    fn a_new_repository_counts_no_sync_of_a_deleted_directory() {
        let scratch = Scratch::new("stale-syncs");
        let root = scratch.path();
        std::fs::create_dir(&root).unwrap();
        // The record has the key of `root`, as the record of a deleted
        // directory has when the file system gives its inode to `root`.
        let dir = std::fs::File::open(&root).unwrap();
        test_syncs::record(std::os::fd::AsFd::as_fd(&dir));
        drop(dir);
        drop(scratch.create());
        assert_eq!(test_syncs::unlocked(&root), 0);
    }

    #[test]
    fn a_dropped_guard_syncs_before_the_locks_go() {
        let scratch = Scratch::new("drop");
        let repo = scratch.create();
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            write_three_dirs(&guard).await;
            let before = test_syncs::count(&scratch.path());
            drop(guard);
            // refs/heads/a, refs/heads, and the repository root.
            assert_eq!(syncs_when_free(&repo, &scratch.path()).await, before + 3);
            assert_eq!(test_syncs::unlocked(&scratch.path()), 0);
        });
    }

    #[test]
    fn a_finish_polled_once_and_dropped_syncs_before_the_locks_go() {
        let scratch = Scratch::new("finish-dropped");
        let repo = scratch.create();
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            write_three_dirs(&guard).await;
            let before = test_syncs::count(&scratch.path());
            let mut finish = Box::pin(guard.finish());
            let _ = poll_once(&mut finish).await;
            drop(finish);
            assert_eq!(syncs_when_free(&repo, &scratch.path()).await, before + 3);
            assert_eq!(test_syncs::unlocked(&scratch.path()), 0);
        });
    }

    #[test]
    fn a_finish_never_polled_syncs_before_the_locks_go() {
        let scratch = Scratch::new("finish-unpolled");
        let repo = scratch.create();
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            write_three_dirs(&guard).await;
            let before = test_syncs::count(&scratch.path());
            drop(guard.finish());
            assert_eq!(syncs_when_free(&repo, &scratch.path()).await, before + 3);
            assert_eq!(test_syncs::unlocked(&scratch.path()), 0);
        });
    }

    #[test]
    fn finish_syncs_each_directory_once() {
        let scratch = Scratch::new("finish");
        let repo = scratch.create();
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            write_three_dirs(&guard).await;
            guard
                .set_ref(&Ref::local("a/two"), Some(&checksum()))
                .await
                .unwrap();
            let before = test_syncs::count(&scratch.path());
            guard.finish().await.unwrap();
            assert_eq!(test_syncs::count(&scratch.path()), before + 3);
            assert_eq!(test_syncs::unlocked(&scratch.path()), 0);
        });
    }

    #[test]
    fn finish_waits_for_a_write_whose_future_was_dropped() {
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::sync::mpsc;
        use std::time::Duration;

        let scratch = Scratch::new("in-flight");
        // A second take of the repository lock makes one attempt.
        let repo = scratch.create_with("lock-timeout-secs=0");
        let root = scratch.path();
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            let (started_tx, started_rx) = mpsc::channel();
            let (go_tx, go_rx) = mpsc::channel::<()>();
            let ended = Arc::new(AtomicBool::new(false));
            let ended_in = ended.clone();
            let mut write = Box::pin(guard.write(move |root, fsync, dirs| {
                started_tx.send(()).unwrap();
                go_rx.recv().unwrap();
                let written = put_ref_blocking(
                    root,
                    "late/one",
                    "refs/heads/late/one",
                    Some(checksum()),
                    fsync,
                    dirs,
                );
                ended_in.store(true, Ordering::SeqCst);
                written
            }));
            assert!(poll_once(&mut write).await.is_none());
            started_rx
                .recv_timeout(Duration::from_secs(10))
                .expect("the write started on the blocking pool");
            drop(write);

            let before = test_syncs::count(&root);
            let mut finish = Box::pin(guard.finish());
            assert!(poll_once(&mut finish).await.is_none(), "finish waits");
            ostrya_rt::Timer::after(Duration::from_millis(100)).await;
            assert!(poll_once(&mut finish).await.is_none(), "finish waits");
            assert!(crate::lock::update_lock_held_in_process(repo.repo_fd()));

            go_tx.send(()).unwrap();
            finish.await.unwrap();
            assert!(ended.load(Ordering::SeqCst), "the write ended first");
            // refs/heads/late. The write synced refs/heads when it made
            // refs/heads/late.
            assert_eq!(test_syncs::count(&root), before + 1);
            assert_eq!(test_syncs::unlocked(&root), 0);
            assert!(!crate::lock::update_lock_held_in_process(repo.repo_fd()));
            let exclusive = repo.lock_repo(LockKind::Exclusive).await.unwrap();
            drop(exclusive);
        });
    }

    #[test]
    fn fsync_off_records_no_directory() {
        let scratch = Scratch::new("no-fsync");
        let repo = scratch.create_with("fsync=false");
        ostrya_rt::block_on(async {
            let guard = repo.begin_update().await.unwrap();
            write_three_dirs(&guard).await;
            let before = test_syncs::count(&scratch.path());
            guard.finish().await.unwrap();
            assert_eq!(test_syncs::count(&scratch.path()), before);
        });
    }
}
