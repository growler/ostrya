//! Measures the cost of the durability of a commit, with fsync on and with
//! fsync off.
//!
//! The program measures two things in `bare-user` repositories:
//!
//! - A commit: one transaction stages 10 000 regular files of 4 KiB, a root
//!   directory, a commit, and one ref, and then commits. The program prints
//!   the time of the staging, of the call to `commit`, and the total, for
//!   each run and each setting, and then the median of each setting.
//! - A ref write: 100 calls to `set_ref_immediate`, with `[core] fsync`
//!   forced on and forced off. The program prints the mean time of one call
//!   for each run and each setting, and then the median of each setting.
//!
//! In each part, the order of the two settings alternates from run to run.
//! With an even number of runs, each setting runs first in half of the runs.
//!
//! The program makes each repository under the base directory and removes it
//! after its run. Run it in a release build:
//!
//! ```sh
//! cargo run --release -p ostrya --example commit_durability -- [BASE] [RUNS]
//! ```
//!
//! `BASE` is the base directory, the temp directory if it is absent. `RUNS`
//! is the number of runs, 10 if it is absent. It must be 1 or more.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use ostrya::config::repo;
use ostrya::{
    Checksum, CommitOptions, CreateOptions, DirMeta, Error, FileMeta, MutableTree, OpenOptions,
    Ref, Repo, RepoMode, Result, Xattrs,
};

/// The number of files in a commit.
const FILES: u64 = 10_000;
/// The size of each file in bytes.
const FILE_SIZE: usize = 4096;
/// The number of ref writes in one run.
const REF_WRITES: u32 = 100;

/// The times of one commit.
struct CommitTimes {
    staging: Duration,
    commit: Duration,
    total: Duration,
}

/// Returns the name of a setting.
fn label(fsync: bool) -> &'static str {
    if fsync { "on" } else { "off" }
}

/// Returns the median of `values`, and sorts `values`.
fn median(values: &mut [Duration]) -> Duration {
    values.sort();
    let mid = values.len() / 2;
    if values.len() % 2 == 1 {
        values[mid]
    } else {
        (values[mid - 1] + values[mid]) / 2
    }
}

/// Makes a repository at `path`, commits the files and one ref with fsync
/// set to `fsync`, and gives the times.
async fn commit_once(path: &Path, fsync: bool) -> Result<CommitTimes> {
    let repo = Repo::create(path, CreateOptions::new(RepoMode::BareUser)).await?;
    let start = Instant::now();
    let mut txn = repo.transaction().await?;
    txn.set_fsync(fsync);

    let meta = FileMeta::regular(0, 0, 0o644);
    let mut buf = vec![0u8; FILE_SIZE];
    let mut mtree = MutableTree::new();
    for i in 0..FILES {
        // The index in the first 8 bytes makes each file different.
        buf[..8].copy_from_slice(&i.to_le_bytes());
        let checksum = txn.write_regfile_inline(None, &meta, &buf).await?;
        mtree.replace_file(&format!("f{i:05}"), checksum)?;
    }
    let dirmeta = DirMeta {
        uid: 0,
        gid: 0,
        mode: 0o40755,
        xattrs: Xattrs::default(),
    };
    mtree.set_metadata_checksum(txn.write_dirmeta(&dirmeta).await?);
    let root = txn.write_mtree(&mut mtree).await?;
    let commit = txn.write_commit(CommitOptions::default(), &root).await?;
    txn.set_ref(&Ref::local("bench"), Some(&commit));
    let staged = Instant::now();

    txn.commit().await?;
    let end = Instant::now();
    Ok(CommitTimes {
        staging: staged - start,
        commit: end - staged,
        total: end - start,
    })
}

/// Writes one ref `REF_WRITES` times outside a transaction, with `[core]
/// fsync` forced to `fsync`, and gives the mean time of one write.
async fn ref_writes(path: &Path, fsync: bool) -> Result<Duration> {
    let repo = OpenOptions::new()
        .force::<repo::Fsync>(fsync)
        .open(path)
        .await?;
    let r = Ref::local("bench");
    let start = Instant::now();
    for i in 0..REF_WRITES {
        let mut bytes = [0u8; 32];
        bytes[..4].copy_from_slice(&i.to_le_bytes());
        repo.set_ref_immediate(&r, Some(&Checksum::from_bytes(bytes)))
            .await?;
    }
    Ok(start.elapsed() / REF_WRITES)
}

/// Returns the directory of one run. `suffix` is the last part of its name.
fn run_dir(base: &Path, tag: &str, run: u32, suffix: &str) -> PathBuf {
    base.join(format!(
        "ostrya-{tag}-{}-{run}-{suffix}",
        std::process::id()
    ))
}

fn main() -> Result<()> {
    let mut args = std::env::args().skip(1);
    let base = args.next().map_or_else(std::env::temp_dir, PathBuf::from);
    let runs = match args.next() {
        Some(text) => text
            .parse::<u32>()
            .map_err(|e| std::io::Error::other(format!("bad run count {text}: {e}")))?,
        None => 10,
    };
    if runs == 0 {
        return Err(std::io::Error::other("bad run count 0: it must be 1 or more").into());
    }

    ostrya_rt::block_on(async {
        println!("base directory: {}", base.display());
        println!("commit: {FILES} regular files of {FILE_SIZE} bytes and one ref, bare-user");
        let mut staging = [Vec::new(), Vec::new()];
        let mut commit = [Vec::new(), Vec::new()];
        let mut total = [Vec::new(), Vec::new()];
        for run in 0..runs {
            let order = if run % 2 == 0 {
                [true, false]
            } else {
                [false, true]
            };
            for fsync in order {
                let path = run_dir(&base, "commit-durability", run, label(fsync));
                let times = commit_once(&path, fsync).await;
                let removed = std::fs::remove_dir_all(&path);
                let times = times?;
                removed?;
                println!(
                    "run {run} fsync {:<3} staging {:8.3} s  commit {:8.3} s  total {:8.3} s",
                    label(fsync),
                    times.staging.as_secs_f64(),
                    times.commit.as_secs_f64(),
                    times.total.as_secs_f64(),
                );
                let slot = usize::from(!fsync);
                staging[slot].push(times.staging);
                commit[slot].push(times.commit);
                total[slot].push(times.total);
            }
        }
        for fsync in [true, false] {
            let slot = usize::from(!fsync);
            println!(
                "median fsync {:<3} staging {:8.3} s  commit {:8.3} s  total {:8.3} s",
                label(fsync),
                median(&mut staging[slot]).as_secs_f64(),
                median(&mut commit[slot]).as_secs_f64(),
                median(&mut total[slot]).as_secs_f64(),
            );
        }

        println!("ref write: {REF_WRITES} calls of set_ref_immediate, bare-user");
        let mut means = [Vec::new(), Vec::new()];
        for run in 0..runs {
            let path = run_dir(&base, "ref-durability", run, "refs");
            let result = async {
                drop(Repo::create(&path, CreateOptions::new(RepoMode::BareUser)).await?);
                let order = if run % 2 == 0 {
                    [true, false]
                } else {
                    [false, true]
                };
                let mut out = Vec::new();
                for fsync in order {
                    out.push((fsync, ref_writes(&path, fsync).await?));
                }
                Ok::<_, Error>(out)
            }
            .await;
            let removed = std::fs::remove_dir_all(&path);
            let result = result?;
            removed?;
            for (fsync, mean) in result {
                println!(
                    "run {run} fsync {:<3} mean {:8.3} ms per call",
                    label(fsync),
                    mean.as_secs_f64() * 1000.0,
                );
                means[usize::from(!fsync)].push(mean);
            }
        }
        for fsync in [true, false] {
            println!(
                "median fsync {:<3} mean {:8.3} ms per call",
                label(fsync),
                median(&mut means[usize::from(!fsync)]).as_secs_f64() * 1000.0,
            );
        }
        Ok(())
    })
}
