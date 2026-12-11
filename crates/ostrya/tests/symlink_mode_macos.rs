//! The mode of a symlink object on macOS.
//!
//! A symlink on macOS has its own permission bits, and a new symlink gets the
//! mode `0o777 & !umask`. In `bare` and `bare-user-only`, the store sets the
//! recorded permission bits on the symlink object, so the `lstat` of the load
//! gives the recorded mode. A mode that a user who is not root cannot read
//! back, and a setgid bit that macOS clears, make the store fail. The umask
//! is a property of the process, so the tests that depend on it run in a
//! child process with the umask 022. The child is this test binary, which
//! runs one test alone.

#![cfg(target_os = "macos")]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Command;

use common::TmpDir;
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, DirMeta, Error,
    FileMeta, FsckOptions, MutableTree, ObjectType, Ref, Repo, RepoMode, TreeEntry, loose_path,
};
use ostrya_core::Xattrs;
use ostrya_rt::block_on;

/// The environment variable that tells a child process to run the body of
/// its test. Its value is the path of the marker file that the child writes.
const UMASK_ENV: &str = "OSTRYA_SYMLINK_MODE_UMASK_CHILD";

/// Runs `body` with the umask 022 in a child process.
///
/// In the parent, the function runs this test binary again with the test
/// `name` alone, and checks that the child passes and writes the marker
/// file. In the child, it sets the umask, runs `body`, and writes the marker.
fn under_umask_022(name: &str, body: impl FnOnce()) {
    if let Some(marker) = std::env::var_os(UMASK_ENV) {
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o022));
        body();
        std::fs::write(marker, b"ran").unwrap();
        return;
    }
    let tmp = TmpDir::new("symlink-mode-umask");
    let marker = tmp.path().join("ran");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--include-ignored"])
        .env(UMASK_ENV, &marker)
        .status()
        .expect("re-execute this test binary");
    assert!(status.success(), "the child failed: {status}");
    // If the filter matches no test name, the child runs nothing and exits
    // 0. Only the marker proves that the check ran.
    assert!(marker.exists(), "the child ran no check");
}

/// The user id and the group id of the process.
fn process_ids() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Returns the logical metadata of a symlink with the owner of the process,
/// the mode `mode`, and no xattrs.
fn link_meta(mode: u32) -> FileMeta {
    let (uid, gid) = process_ids();
    FileMeta {
        uid,
        gid,
        mode,
        xattrs: Xattrs::empty(),
    }
}

/// Stores a symlink object with the target `file` and the metadata
/// [`link_meta`] of `mode` in a new repository of mode `repo_mode` in `base`.
/// The commit on `main` holds the symlink as `link`, so fsck checks the
/// object. Returns the repository and the checksum of the object.
async fn store_link(base: &Path, repo_mode: RepoMode, mode: u32) -> (Repo, Checksum) {
    let repo = Repo::create(&base.join("repo"), CreateOptions::new(repo_mode))
        .await
        .unwrap();
    let txn = repo.transaction().await.unwrap();
    let checksum = txn
        .write_symlink("file", &link_meta(mode), None)
        .await
        .unwrap();
    let dirmeta = DirMeta {
        uid: 0,
        gid: 0,
        mode: 0o40755,
        xattrs: Xattrs::empty(),
    };
    let dirmeta = txn
        .write_metadata(ObjectType::DirMeta, None, &dirmeta.serialize().unwrap())
        .await
        .unwrap();
    let mut mtree = MutableTree::new();
    mtree.set_metadata_checksum(dirmeta);
    mtree.replace_file("link", checksum).unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(CommitOptions::default(), &root)
        .await
        .unwrap();
    txn.set_ref(&Ref::local("main"), Some(&commit));
    txn.commit().await.unwrap();
    (repo, checksum)
}

/// Returns the inode mode of the loose object `checksum` of the repository in
/// `base`, read with no follow of a symlink.
fn object_mode(base: &Path, repo_mode: RepoMode, checksum: &Checksum) -> u32 {
    let path = base
        .join("repo/objects")
        .join(loose_path(checksum, ObjectType::File, repo_mode));
    std::fs::symlink_metadata(&path).unwrap().mode()
}

/// Checks that the load of `checksum` gives the mode `mode` and that fsck
/// passes.
async fn check_load(repo: &Repo, checksum: &Checksum, mode: u32) {
    let file = repo.load_file(checksum).await.unwrap();
    assert_eq!(file.mode, mode, "mode of the load");
    let report = repo.fsck(&FsckOptions::new()).await.unwrap();
    assert!(report.is_ok(), "fsck reported {:?}", report.errors);
}

/// With the umask 022, the store of a symlink object with the mode `0o120777`
/// gives the object the mode `0o120777` in `bare` and in `bare-user-only`.
/// In `bare-user-only`, the load gives the recorded mode and fsck passes.
#[test]
fn a_stored_symlink_object_has_the_recorded_mode_under_umask_022() {
    under_umask_022(
        "a_stored_symlink_object_has_the_recorded_mode_under_umask_022",
        || {
            for repo_mode in [RepoMode::Bare, RepoMode::BareUserOnly] {
                let tmp = TmpDir::new("symlink-mode-store");
                let base = tmp.path();
                block_on(async {
                    let (repo, checksum) = store_link(base, repo_mode, 0o120777).await;
                    assert_eq!(
                        object_mode(base, repo_mode, &checksum),
                        0o120777,
                        "{repo_mode:?}: mode of the object"
                    );
                    if repo_mode == RepoMode::BareUserOnly {
                        check_load(&repo, &checksum, 0o120777).await;
                    }
                });
            }
        },
    );
}

/// With the umask 022, the load of a `bare` symlink object with the mode
/// `0o120777` gives the recorded mode, and fsck passes.
#[test]
#[ignore = "the kernel adds com.apple.provenance to each new file, and the load of a bare object \
            reads it"]
fn the_load_of_a_bare_symlink_object_gives_the_recorded_mode_under_umask_022() {
    under_umask_022(
        "the_load_of_a_bare_symlink_object_gives_the_recorded_mode_under_umask_022",
        || {
            let tmp = TmpDir::new("symlink-mode-load");
            let base = tmp.path();
            block_on(async {
                let (repo, checksum) = store_link(base, RepoMode::Bare, 0o120777).await;
                check_load(&repo, &checksum, 0o120777).await;
            });
        },
    );
}

/// Commits a source tree with the file `file` and the symlink `link` into a
/// new `bare` repository in `base`, with no xattrs. The mode callback gives
/// the symlink the mode `0o120705`, as the `--statoverride` entry
/// `=453 /link` does. No umask gives this mode. Returns the repository and
/// the checksum of the symlink object.
async fn commit_with_link_mode_0705(base: &Path) -> (Repo, Checksum) {
    let src = base.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("file"), b"file\n").unwrap();
    std::os::unix::fs::symlink("file", src.join("link")).unwrap();
    let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Bare))
        .await
        .unwrap();
    let txn = repo.transaction().await.unwrap();
    let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
    modifier.mode_callback = Some(Box::new(|path: &Path, meta: &FileMeta| {
        if path == Path::new("/link") {
            (meta.mode & 0o170000) | 0o705
        } else {
            meta.mode
        }
    }));
    let mut mtree = MutableTree::new();
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(
        dfd.as_fd(),
        Path::new("src"),
        &mut mtree,
        Some(&mut modifier),
    )
    .await
    .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(CommitOptions::default(), &root)
        .await
        .unwrap();
    txn.set_ref(&Ref::local("main"), Some(&commit));
    txn.commit().await.unwrap();
    let (tree, _) = repo.read_commit("main").await.unwrap();
    let checksum = match tree.lookup(Path::new("link")).await.unwrap() {
        Some(TreeEntry::File { checksum, .. }) => checksum,
        other => panic!("link: {other:?}"),
    };
    (repo, checksum)
}

/// A mode callback gives a symlink the mode `0o120705`. The `bare` symlink
/// object has the mode `0o120705`.
#[test]
fn a_bare_symlink_object_has_the_mode_of_the_mode_callback() {
    let tmp = TmpDir::new("symlink-mode-callback");
    let base = tmp.path();
    block_on(async {
        let (_, checksum) = commit_with_link_mode_0705(base).await;
        assert_eq!(object_mode(base, RepoMode::Bare, &checksum), 0o120705);
    });
}

/// A mode callback gives a symlink the mode `0o120705`. The load of the
/// `bare` symlink object gives this mode, and fsck passes.
#[test]
#[ignore = "the kernel adds com.apple.provenance to each new file, and the load of a bare object \
            reads it"]
fn the_load_of_a_bare_symlink_object_gives_the_mode_of_the_mode_callback() {
    let tmp = TmpDir::new("symlink-mode-callback-load");
    let base = tmp.path();
    block_on(async {
        let (repo, checksum) = commit_with_link_mode_0705(base).await;
        check_load(&repo, &checksum, 0o120705).await;
    });
}

/// Returns `true` if the process runs as root, and writes a message about the
/// skip. The checks of a refusal need a user who is not root.
fn skip_as_root() -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("skipped: root stores each mode, and the test needs a user who is not root");
    }
    root
}

/// Returns each symlink and each temp entry `.ostrya-tmp-*` below `dir`.
fn link_and_temp_entries(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            let temp = entry
                .file_name()
                .to_string_lossy()
                .starts_with(".ostrya-tmp-");
            if kind.is_dir() {
                pending.push(entry.path());
            }
            if kind.is_symlink() || temp {
                found.push(entry.path());
            }
        }
    }
    found
}

/// Writes a symlink object with the mode `mode` in a new repository of mode
/// `repo_mode` in `base`, and returns the error of the write. The function
/// checks that no symlink and no temp entry is in the repository after the
/// refusal, while the transaction is open.
async fn refused_link(base: &Path, repo_mode: RepoMode, mode: u32) -> String {
    let repo = Repo::create(&base.join("repo"), CreateOptions::new(repo_mode))
        .await
        .unwrap();
    let txn = repo.transaction().await.unwrap();
    let err = txn
        .write_symlink("file", &link_meta(mode), None)
        .await
        .expect_err("the store must refuse the mode");
    let Error::Unsupported(message) = err else {
        panic!("{repo_mode:?}: {err}");
    };
    let left = link_and_temp_entries(&base.join("repo"));
    assert!(
        left.is_empty(),
        "{repo_mode:?}: entries after the refusal: {left:?}"
    );
    message
}

/// The store of a symlink object with the mode `0o120300`, which has no owner
/// read bit, is refused in `bare` and `bare-user-only` for a user who is not
/// root. The repository holds no symlink and no temp entry after the
/// refusal.
#[test]
fn a_symlink_mode_with_no_owner_read_is_refused() {
    if skip_as_root() {
        return;
    }
    for repo_mode in [RepoMode::Bare, RepoMode::BareUserOnly] {
        let tmp = TmpDir::new("symlink-mode-no-read");
        block_on(async {
            let message = refused_link(tmp.path(), repo_mode, 0o120300).await;
            assert!(
                message.contains("the mode 0300 has no owner read permission"),
                "{repo_mode:?}: {message}"
            );
        });
    }
}

/// A directory below `/private/tmp` that is removed when the value drops.
///
/// A new directory on macOS gets the group of its parent directory, so the
/// directory has the group of `/private/tmp`.
struct ParentGroupDir(std::path::PathBuf);

impl Drop for ParentGroupDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Makes a directory with a group that the user is not in. Returns `None`
/// and writes the reason if the host has no such directory.
fn dir_of_a_foreign_group() -> Option<ParentGroupDir> {
    let parent = Path::new("/private/tmp");
    let gid = std::fs::metadata(parent).unwrap().gid();
    let mut groups: Vec<u32> = rustix::process::getgroups()
        .unwrap()
        .into_iter()
        .map(|gid| gid.as_raw())
        .collect();
    groups.push(rustix::process::getegid().as_raw());
    if groups.contains(&gid) {
        eprintln!(
            "skipped: the user is in the group {gid} of {}",
            parent.display()
        );
        return None;
    }
    let dir = ParentGroupDir(parent.join(format!("ostrya-symlink-setgid-{}", std::process::id())));
    let _ = std::fs::remove_dir_all(&dir.0);
    std::fs::create_dir(&dir.0).unwrap();
    let made = std::fs::metadata(&dir.0).unwrap().gid();
    if made != gid {
        eprintln!(
            "skipped: {} has the group {made}, and the test needs the group {gid}",
            dir.0.display()
        );
        return None;
    }
    Some(dir)
}

/// In `bare-user-only`, the store of a symlink object with the setgid mode
/// `0o122777` in a repository whose group the user is not in is refused,
/// because macOS clears the setgid bit. The repository holds no symlink and
/// no temp entry after the refusal.
///
/// In `bare`, the store sets the group of the header first, and a user who is
/// not root cannot set a group that the user is not in. So this test covers
/// `bare-user-only` alone.
#[test]
fn a_setgid_symlink_mode_that_macos_clears_is_refused() {
    if skip_as_root() {
        return;
    }
    let Some(dir) = dir_of_a_foreign_group() else {
        return;
    };
    block_on(async {
        let message = refused_link(&dir.0, RepoMode::BareUserOnly, 0o122777).await;
        assert!(
            message.contains("macOS cleared the setgid bit of the mode 2777"),
            "{message}"
        );
    });
}

/// The store of a symlink object with the setgid mode `0o122777` in a
/// repository whose group is the effective group of the process keeps the
/// mode in `bare` and in `bare-user-only`. In `bare-user-only`, the load gives
/// the recorded mode and fsck passes.
#[test]
fn a_setgid_symlink_mode_in_a_group_of_the_user_is_kept() {
    for repo_mode in [RepoMode::Bare, RepoMode::BareUserOnly] {
        let tmp = TmpDir::new("symlink-mode-setgid");
        let base = tmp.path();
        let (_, gid) = process_ids();
        std::os::unix::fs::chown(base, None, Some(gid)).unwrap();
        block_on(async {
            let (repo, checksum) = store_link(base, repo_mode, 0o122777).await;
            assert_eq!(
                object_mode(base, repo_mode, &checksum),
                0o122777,
                "{repo_mode:?}: mode of the object"
            );
            if repo_mode == RepoMode::BareUserOnly {
                check_load(&repo, &checksum, 0o122777).await;
            }
        });
    }
}
