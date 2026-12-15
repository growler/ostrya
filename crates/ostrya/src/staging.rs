//! Per-transaction staging directories under `<repo>/tmp`.
//!
//! The `Transaction` type doc, under `# Staging directory`, states the names,
//! the locks, and the rules of the reaper that a caller sees.
//!
//! The open of a staging lock file, its record lock, the status reads, the
//! listing of `tmp/`, and each removal go through the primitives of
//! `repo_fs`.
//!
//! A process-global map holds the staging directories that this process owns.
//! The reaper does not touch a directory in this map. The record locks are
//! process-associated. A lock through a second descriptor to a live sibling
//! lock does not conflict, and the close of that descriptor releases the hold.
//!
//! A directory enters the map before its creation and leaves the map after its
//! removal. As a result, each directory that a reaper of the same process can
//! list is in the map.
//!
//! Each entry of the map holds a handle of the `tmp/` directory that holds the
//! staging directory. With these handles, [`reap_owned`] removes each
//! owned directory without a live [`StagingDir`]. A process that ends without
//! its destructors calls it through
//! [`reap_process_staging`](crate::reap_process_staging).

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io;
use std::ops::ControlFlow;
use std::os::fd::{AsFd, OwnedFd};
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use rustix::fs::FileType;
use rustix::io::Errno;

use crate::error::{Error, Result};
use crate::lock::LockKind;
use crate::repo_fs::{self, FsError, RepoDir, RepoLayout};

/// Returns the map of the staging directories that this process owns.
///
/// The map keys each name to a handle of the `tmp/` directory that holds the
/// staging directory.
fn active() -> &'static Mutex<HashMap<String, RepoDir>> {
    static ACTIVE: OnceLock<Mutex<HashMap<String, RepoDir>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// The claim of a staging name in the map of [`active`]. The drop removes the
/// name from the map.
#[derive(Debug)]
struct Claim {
    /// The claimed name.
    name: String,
}

impl Drop for Claim {
    fn drop(&mut self) {
        active().lock().unwrap().remove(&self.name);
    }
}

/// Returns `true` if a name in the map `active` is equal to `name` with no
/// regard to ASCII case.
///
/// A file system can fold case. On such a file system, two names that differ
/// only in ASCII case are one entry.
fn claimed<V>(active: &HashMap<String, V>, name: &str) -> bool {
    active.keys().any(|key| key.eq_ignore_ascii_case(name))
}

/// Removes the staging directories that this process owns and their sibling
/// lock files.
///
/// A [`StagingDir`] removes its own directory when it drops. This function is
/// for a process that ends without its destructors. After the call, `tmp/` is
/// in the state that a return with an unwind leaves. It removes each owned
/// directory, so a transaction that continues after the call finds its staged
/// objects gone.
pub(crate) fn reap_owned() {
    let owned = std::mem::take(&mut *active().lock().unwrap());
    for (name, tmp) in owned {
        remove_staging(&tmp, &name);
    }
}

/// Removes the staging directory `name` in the `tmp/` handle `tmp`, and then
/// its sibling lock file.
///
/// The tree removal of [`RepoDir::remove_tree`] follows no symlink and does
/// not go into a mount. The function syncs no directory. An absent entry is
/// already in the wanted state. If a removal fails, the entry stays for the
/// next reaper.
fn remove_staging(tmp: &RepoDir, name: &str) {
    let _ = tmp.remove_tree(OsStr::new(name), false);
    let _ = tmp.remove_file(&format!("{name}-lock"), false);
}

/// The longest time in seconds between two reaps of `tmp/` by one repository
/// handle.
const MAX_REAP_INTERVAL_SECS: i64 = 300;

/// Returns the time between two reaps of `tmp/` by one repository handle.
///
/// The time is `expiry_secs`, at least zero and at most
/// [`MAX_REAP_INTERVAL_SECS`]. With `expiry_secs` of zero or less, the time is
/// zero, so each transaction start reaps.
fn reap_interval(expiry_secs: i64) -> Duration {
    Duration::from_secs(expiry_secs.clamp(0, MAX_REAP_INTERVAL_SECS) as u64)
}

/// The reap schedule of `tmp/` for one repository handle.
///
/// All clones of a handle share one schedule. The first transaction start
/// reaps. A later start reaps only when the time of [`reap_interval`] has
/// passed since the last reap. The time comes from [`Instant`], which does not
/// count the time that the system is suspended.
#[derive(Debug, Default)]
pub(crate) struct ReapSchedule {
    /// The time of the last reap. `None` until the first reap.
    last: Mutex<Option<Instant>>,
    /// The number of reaps that started, for the unit tests.
    #[cfg(test)]
    listings: AtomicUsize,
}

impl ReapSchedule {
    /// Returns `true` if a reap is due at `now`, and then records `now` as the
    /// time of the last reap.
    ///
    /// A reap is due if no reap was done, or if `interval` has passed since
    /// the last reap. The record comes before the reap, so a reap that fails
    /// waits for the next interval. With a nonzero `interval`, of two
    /// concurrent calls at most one gets `true`.
    fn claim(&self, now: Instant, interval: Duration) -> bool {
        let mut last = self.last.lock().unwrap();
        if last.is_some_and(|t| now.saturating_duration_since(t) < interval) {
            return false;
        }
        *last = Some(now);
        true
    }
}

/// The staging area of a transaction: the directory, its held sibling lock,
/// and the handle of the `tmp/` directory that holds them.
#[derive(Debug)]
pub(crate) struct StagingDir {
    /// The claim of the name in `active`. It drops first after the body of
    /// the drop of the value, so the claim ends after the directory and its
    /// sibling lock are gone. Otherwise a concurrent reaper of this process
    /// can find the directory without protection while its lock still exists.
    #[allow(dead_code)]
    claim: Claim,
    tmp: RepoDir,
    /// The handle of the staging directory, of kind
    /// [`Staging`](crate::repo_fs::RepoLayout::Staging). The write path
    /// ingests objects into this directory. The transaction commit renames
    /// them from it into `objects/`.
    dir: RepoDir,
    /// The descriptor of the sibling lock. The value holds it while the
    /// transaction lives, as the mark of an owned directory. Only its lock has
    /// a function, and nothing reads it.
    #[allow(dead_code)]
    lock_fd: OwnedFd,
    name: String,
}

impl StagingDir {
    /// Creates a new staging directory in `tmp/` of the repository of the
    /// root handle `root`.
    ///
    /// Each call opens `tmp/` again with [`RepoDir::ensure_layout`], which
    /// makes `tmp/` and `tmp/cache` if they are absent and refuses a symlink
    /// at each of them. Thus a `tmp/` that is removed after a transaction
    /// comes back at the next one. Then the function gets the name prefix. If
    /// `schedule` has a reap due, the function next removes the stale
    /// leftovers. The staging directory comes from
    /// [`RepoDir::make_temp_dir`], and [`lock_staging`] locks its sibling lock
    /// file. If the lock fails, the function removes the new directory. Its
    /// calls to the file system are synchronous, so the caller must run it on
    /// the blocking pool.
    pub(crate) fn create(
        root: &RepoDir,
        expiry_secs: i64,
        schedule: &ReapSchedule,
    ) -> Result<StagingDir> {
        let tmp = root.ensure_layout(RepoLayout::Tmp, false)?;

        // The prefix comes before the claim of the reap. A failed read of the
        // prefix then lists nothing and keeps the reap due.
        let prefix = staging_prefix()?;

        if schedule.claim(Instant::now(), reap_interval(expiry_secs)) {
            #[cfg(test)]
            schedule.listings.fetch_add(1, Ordering::Relaxed);
            reap_stale(&tmp, expiry_secs);
        }

        // The claim of a name in `active` comes before the `mkdirat` that
        // publishes the name, so each directory that a reaper of this process
        // can list already has a claim. In one process, the claim is the only
        // barrier that holds. The record locks are process-associated, so a
        // reaper of this process takes the sibling lock of a live directory
        // without conflict and removes the directory. A name that another
        // live transaction of this process owns stays with its owner. The
        // claim compares the names with no regard to ASCII case, because a
        // file system can fold case. Two names that differ only in ASCII case
        // then share one directory entry and one sibling lock file.
        let (name, dir, claim) = tmp.make_temp_dir(prefix, |name| {
            let mut active = active().lock().unwrap();
            if claimed(&active, name) {
                return None;
            }
            active.insert(name.to_owned(), tmp.clone());
            Some(Claim {
                name: name.to_owned(),
            })
        })?;

        let lock_name = format!("{name}-lock");
        let lock_fd = match lock_staging(&tmp, &lock_name) {
            Ok(fd) => fd,
            Err(e) => {
                let _ = tmp.remove_tree(OsStr::new(&name), false);
                drop(claim);
                return Err(e);
            }
        };

        Ok(StagingDir {
            claim,
            tmp,
            dir,
            lock_fd,
            name,
        })
    }

    /// Returns the handle of the staging directory, of kind
    /// [`Staging`](crate::repo_fs::RepoLayout::Staging).
    pub(crate) fn dir(&self) -> &RepoDir {
        &self.dir
    }

    /// Returns the handle of the `tmp/` directory of the repository, which
    /// holds the staging directory. [`create`](StagingDir::create) opened it.
    pub(crate) fn tmp(&self) -> &RepoDir {
        &self.tmp
    }
}

impl Drop for StagingDir {
    fn drop(&mut self) {
        remove_staging(&self.tmp, &self.name);
        // The fields drop after this body: first the claim in `active`, then
        // the descriptors. Their close releases the sibling lock and the
        // directory handle.
    }
}

/// Opens the sibling lock file `lock_name` in the `tmp/` handle `tmp`, and
/// takes an exclusive lock on it.
///
/// [`RepoDir::open_lock`] opens the file, and creates it if it is absent. A
/// new file gets the mode `0600`, which the umask reduces. In a
/// `bare-user-shared` repository an `fchmod` forces `0660` on a new file, so
/// the reaper of another member of the repository group can open the file for
/// write and take the lock. A file that exists keeps its mode, because another
/// member of the group can own it. The open follows no symlink, and a symlink
/// or an entry that is not a regular file at `lock_name` gives
/// [`Error::InvalidFormat`], or [`Error::Io`] if the process cannot open the
/// entry for write. The entry then stays.
///
/// The name is the sibling of the directory that [`RepoDir::make_temp_dir`]
/// created just before, so the open usually creates the file. A removal
/// unlinks a staging directory before its sibling lock. If a process ends
/// between the two steps, it leaves a lock file without its directory. A later
/// staging directory that draws the same name opens that file.
///
/// The open never reaches a lock file that this process holds. The claim of
/// [`StagingDir::create`] skips a name that is in `active` in any ASCII case,
/// and the `mkdirat` of
/// [`RepoDir::make_temp_dir`] fails on a directory that exists. As a result,
/// the name belongs to no live [`StagingDir`] of this process.
///
/// If another process holds a lock on the file, the function gives
/// [`Error::Io`] with `EAGAIN`, and the file stays for that process. If the
/// lock request fails, the function removes the file, so that a failed lock
/// leaves no orphan, and gives the error.
fn lock_staging(tmp: &RepoDir, lock_name: &str) -> Result<OwnedFd> {
    let lock_fd = tmp.open_lock(lock_name)?;
    match repo_fs::try_lock(lock_fd.as_fd(), LockKind::Exclusive) {
        Ok(true) => Ok(lock_fd),
        Ok(false) => Err(Error::Io(io::Error::from(Errno::AGAIN))),
        Err(e) => {
            let _ = tmp.remove_file(lock_name, false);
            Err(e.into())
        }
    }
}

/// Returns the prefix of the name of a new staging directory.
///
/// On Linux the prefix is `staging-<boot id>-`, with the boot id of
/// [`boot_id`]. The first successful call caches the prefix for the process.
/// A failed read caches nothing, so the next call reads the boot id again.
#[cfg(target_os = "linux")]
fn staging_prefix() -> io::Result<&'static str> {
    static PREFIX: OnceLock<String> = OnceLock::new();
    if let Some(prefix) = PREFIX.get() {
        return Ok(prefix);
    }
    let prefix = format!("staging-{}-", boot_id()?);
    Ok(PREFIX.get_or_init(|| prefix))
}

/// Returns the prefix of the name of a new staging directory.
///
/// macOS has no `/proc/sys/kernel/random/boot_id`, so the prefix is
/// `staging-`. The reaper does not read the boot id. Across processes, the
/// sibling lock tells a live staging directory from a stale one.
#[cfg(target_os = "macos")]
fn staging_prefix() -> io::Result<&'static str> {
    Ok("staging-")
}

/// Reads the current boot id from `/proc/sys/kernel/random/boot_id`.
///
/// An empty boot id gives an error. [`staging_prefix`] caches the result.
#[cfg(target_os = "linux")]
fn boot_id() -> io::Result<String> {
    let raw = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?;
    let id = raw.trim().to_owned();
    if id.is_empty() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "empty boot id"));
    }
    Ok(id)
}

/// Removes the leftover entries at the top level of the `tmp/` handle `tmp`.
///
/// [`reap_one`] gets each `staging-*` directory, and the reap of that directory
/// also gets its `-lock` sibling. A `-lock` file with no directory stays. This
/// function never touches `cache`, and it skips each name that is not UTF-8.
/// [`reap_aged`] removes each other entry, a temp entry of a write in
/// progress included, if it is older than `expiry_secs`.
///
/// The function reads the listing first, and removes entries after the read.
/// During the read, it keeps each `staging-*` directory name, and runs the age
/// test of [`older_than`] on each other entry. Of the other entries, it keeps
/// only the names of the entries that are older than `expiry_secs`. The memory
/// that it uses thus grows with the number of candidates for removal. After
/// the read, it calls [`reap_one`] on each kept staging name, and then
/// [`reap_aged`] on each kept aged name. [`reap_aged`] does the age test
/// again just before the removal.
///
/// The listing types an entry of unknown type with no follow. If the listing
/// fails, the function reaps the names that it collected before the error.
fn reap_stale(tmp: &RepoDir, expiry_secs: i64) {
    // Collect the names first, so that the removals do not change the
    // directory during the read. An `lstat` does not change the directory, so
    // the age test runs during the read.
    let mut staging: Vec<String> = Vec::new();
    let mut aged: Vec<String> = Vec::new();
    let _ = tmp.for_each_entry(|name, file_type| {
        let Ok(name) = name.to_str() else {
            return ControlFlow::Continue(());
        };
        if name == "cache" || (name.starts_with("staging-") && name.ends_with("-lock")) {
            return ControlFlow::Continue(());
        }
        if name.starts_with("staging-") && file_type == FileType::Directory {
            staging.push(name.to_owned());
        } else if older_than(tmp, name, expiry_secs) {
            aged.push(name.to_owned());
        }
        ControlFlow::Continue(())
    });
    for name in staging {
        reap_one(tmp, &name, expiry_secs);
    }
    for name in aged {
        reap_aged(tmp, &name, expiry_secs);
    }
}

/// Removes the entry `name` of the `tmp/` handle `tmp` if its mtime is older
/// than `expiry_secs`.
///
/// The function runs `lstat` on the entry just before the removal, and the
/// result of that `lstat` decides the age and the type. An entry that a
/// writer changed after the listing of [`reap_stale`] thus stays if its new
/// mtime is in the window.
///
/// It removes a directory as a whole tree with [`RepoDir::remove_tree`], which
/// does not go into a mount. It removes each other entry with one `unlinkat`:
/// a symlink goes as the link, and a FIFO goes with no open. It never follows a
/// symlink.
fn reap_aged(tmp: &RepoDir, name: &str, expiry_secs: i64) {
    let Ok(stat) = tmp.lstat(name) else {
        return;
    };
    if !expired(stat.mtime_sec, expiry_secs) {
        return;
    }
    if stat.file_type == FileType::Directory {
        let _ = tmp.remove_tree(OsStr::new(name), false);
    } else {
        let _ = tmp.remove_file(name, false);
    }
}

/// Removes one candidate staging directory if its owner is gone.
///
/// The lock file opens with [`RepoDir::open_existing_lock`], which follows no
/// symlink. A symlink, a FIFO, a socket, a device, or a directory at the lock
/// name keeps the directory and the lock entry.
fn reap_one(tmp: &RepoDir, name: &str, expiry_secs: i64) {
    // Never touch a directory that this process owns. Another descriptor holds
    // its sibling lock. The record locks are process-associated, so one open
    // and one close of that lock file release the hold. The compare ignores
    // ASCII case, as the claim does: a stale directory whose name differs
    // only in case from a claimed name shares the sibling lock file of the
    // claimed name on a file system that folds case.
    if claimed(&active().lock().unwrap(), name) {
        return;
    }
    let lock_name = format!("{name}-lock");
    match tmp.open_existing_lock(&lock_name) {
        Ok(lock_fd) => {
            // If this call gets the lock, the directory has no live owner in
            // any process. The removal of the lock file comes while the lock
            // is held.
            if matches!(
                repo_fs::try_lock(lock_fd.as_fd(), LockKind::Exclusive),
                Ok(true)
            ) {
                remove_staging(tmp, name);
            }
        }
        Err(FsError::Absent { .. }) => {
            // No lock file exists. Another process is in the middle of the
            // creation, or the directory is an orphan. Remove it only if it is
            // older than the expiry window.
            if older_than(tmp, name, expiry_secs) {
                let _ = tmp.remove_tree(OsStr::new(name), false);
            }
        }
        Err(_) => {}
    }
}

/// Returns `true` if the entry `name` of the `tmp/` handle `tmp` is older than
/// `expiry_secs`.
///
/// The age test is the same as the age test of the `ostree` command. An entry
/// expires when its age in whole seconds is more than `expiry_secs`. At
/// `expiry_secs = 0`, an entry from the current second (age 0) stays, and only
/// entries of one second or more go. As a result, the age test does not remove
/// a directory in the middle of its creation.
fn older_than(tmp: &RepoDir, name: &str, expiry_secs: i64) -> bool {
    tmp.lstat(name)
        .is_ok_and(|stat| expired(stat.mtime_sec, expiry_secs))
}

/// Returns `true` if an entry with the mtime `mtime` is older than
/// `expiry_secs`, by a strict test on whole seconds.
fn expired(mtime: i64, expiry_secs: i64) -> bool {
    let Ok(now) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    (now.as_secs() as i64 - mtime) > expiry_secs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_claimed_name_matches_with_no_regard_to_ascii_case() {
        let mut active = HashMap::new();
        active.insert(String::from("staging-abcDEF"), ());
        assert!(claimed(&active, "staging-abcDEF"));
        assert!(claimed(&active, "staging-ABCdef"));
        assert!(!claimed(&active, "staging-abcDEG"));
        assert!(!claimed(&active, "staging-abcDEF0"));
    }

    /// A scratch directory that the drop removes.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            use std::sync::atomic::AtomicU64;
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("ostrya-staging-{}-{tag}-{n}", std::process::id()));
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

    /// Creates two staging directories in a new repository, one after the
    /// other, with one schedule. Returns the number of reaps that started.
    fn listings_of_two_starts(tag: &str, expiry_secs: i64) -> usize {
        let scratch = Scratch::new(tag);
        let root = scratch.0.join("repo");
        let repo = ostrya_rt::block_on(crate::Repo::create(
            &root,
            crate::CreateOptions::new(crate::RepoMode::Archive),
        ))
        .unwrap();
        let schedule = ReapSchedule::default();
        for _ in 0..2 {
            let staging = StagingDir::create(repo.root_dir(), expiry_secs, &schedule).unwrap();
            drop(staging);
        }
        schedule.listings.load(Ordering::Relaxed)
    }

    #[test]
    fn two_starts_in_one_interval_list_tmp_once() {
        assert_eq!(listings_of_two_starts("reap-once", 86400), 1);
    }

    #[test]
    fn a_zero_expiry_lists_tmp_at_each_start() {
        assert_eq!(listings_of_two_starts("reap-each", 0), 2);
    }

    #[test]
    fn the_removal_of_an_aged_entry_tests_its_age_again() {
        let scratch = Scratch::new("reap-again");
        let root = scratch.0.join("repo");
        let repo = ostrya_rt::block_on(crate::Repo::create(
            &root,
            crate::CreateOptions::new(crate::RepoMode::Archive),
        ))
        .unwrap();
        let tmp = repo
            .root_dir()
            .ensure_layout(RepoLayout::Tmp, false)
            .unwrap();
        let old = std::time::UNIX_EPOCH + Duration::from_secs(1_577_836_800);
        for name in ["aged", "fresh"] {
            std::fs::write(root.join("tmp").join(name), b"x").unwrap();
        }
        std::fs::File::options()
            .write(true)
            .open(root.join("tmp/aged"))
            .unwrap()
            .set_modified(old)
            .unwrap();

        // The two names come as aged names from a listing. A writer changed
        // "fresh" after the listing, so its mtime is in the window.
        for name in ["aged", "fresh"] {
            reap_aged(&tmp, name, 86400);
        }
        assert!(!root.join("tmp/aged").exists(), "the aged entry goes");
        assert!(root.join("tmp/fresh").exists(), "the fresh entry stays");
    }

    #[test]
    fn a_claim_waits_for_the_interval() {
        let schedule = ReapSchedule::default();
        let interval = Duration::from_secs(300);
        let now = Instant::now();
        assert!(schedule.claim(now, interval), "the first claim is due");
        assert!(
            !schedule.claim(now, interval),
            "a claim in the interval waits"
        );
        assert!(
            !schedule.claim(now + interval - Duration::from_secs(1), interval),
            "a claim one second before the end of the interval waits"
        );
        assert!(
            schedule.claim(now + interval, interval),
            "a claim at the end of the interval is due"
        );
    }

    #[test]
    fn the_reap_interval_is_the_expiry_in_the_range_zero_to_300_seconds() {
        assert_eq!(reap_interval(-5), Duration::ZERO);
        assert_eq!(reap_interval(0), Duration::ZERO);
        assert_eq!(reap_interval(5), Duration::from_secs(5));
        assert_eq!(reap_interval(300), Duration::from_secs(300));
        assert_eq!(reap_interval(86400), Duration::from_secs(300));
    }
}
