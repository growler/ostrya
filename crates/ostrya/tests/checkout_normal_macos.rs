//! Checkouts with [`CheckoutMode::None`] on macOS.
//!
//! The tests write the source commit in memory. So a user who is not root can
//! record a foreign owner, the setuid, setgid, and sticky bits, and
//! `security.*` xattrs. The commit holds a regular file, a directory, and a
//! symlink to the file. Each entry and the root directory have a `user.*` and
//! a `security.*` xattr. Each test checks out the commit from a `bare`, a
//! `bare-user`, a `bare-user-shared`, a `bare-user-private`, and an `archive`
//! repository. The tests that need root skip if the process is not root.

#![cfg(target_os = "macos")]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use common::TmpDir;
use ostrya::{
    CheckoutMode, CheckoutOptions, Checksum, CommitOptions, CreateOptions, DirMeta, Error,
    FileMeta, MutableTree, ObjectType, Repo, RepoMode,
};
use ostrya_core::Xattrs;
use ostrya_rt::block_on;

/// The repository modes of each test.
const REPO_MODES: [RepoMode; 5] = [
    RepoMode::Bare,
    RepoMode::BareUser,
    RepoMode::BareUserShared,
    RepoMode::BareUserPrivate,
    RepoMode::Archive,
];

/// The logical mode of the symlink in the commit of each test except a round
/// trip.
const LINK_MODE: u32 = 0o127555;

/// The name and the logical mode of each entry of the commit. The empty name
/// is the root directory. The commit of a round trip gives the symlink the
/// mode [`ROUND_TRIP_LINK_MODE`] in place of [`LINK_MODE`].
const ENTRIES: [(&str, u32); 4] = [
    ("", 0o40755),
    ("dir", 0o47755),
    ("file", 0o107755),
    ("link", LINK_MODE),
];

/// The logical mode of the symlink in the commit of a round trip. The commit
/// of a source tree records this mode for each symlink.
const ROUND_TRIP_LINK_MODE: u32 = 0o120777;

/// The xattrs of each entry, as stored names and values.
fn entry_xattrs() -> Xattrs {
    Xattrs::new([
        (b"user.a\0".to_vec(), b"one".to_vec()),
        (
            b"security.selinux\0".to_vec(),
            b"system_u:object_r:etc_t:s0\0".to_vec(),
        ),
    ])
    .unwrap()
}

/// The options of each commit. The fixed timestamp makes a commit of the
/// checkout tree comparable with the source commit.
fn commit_options() -> CommitOptions {
    CommitOptions {
        subject: Some("checkout".to_owned()),
        timestamp: Some(1_700_000_000),
        ..CommitOptions::default()
    }
}

/// The user id and the group id of the process.
fn process_ids() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// Writes the commit of [`ENTRIES`] into `repo`. `owner` gives the owner of
/// each entry by its name. The symlink gets the mode `link_mode`. Each entry
/// gets the xattrs of [`entry_xattrs`].
async fn write_source(repo: &Repo, owner: impl Fn(&str) -> (u32, u32), link_mode: u32) -> Checksum {
    write_source_with(repo, owner, link_mode, &entry_xattrs()).await
}

/// Writes the commit of [`ENTRIES`] into `repo`, as [`write_source`] does.
/// Each entry gets the xattrs `xattrs`.
async fn write_source_with(
    repo: &Repo,
    owner: impl Fn(&str) -> (u32, u32),
    link_mode: u32,
    xattrs: &Xattrs,
) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let meta = |name: &str| {
        let (uid, gid) = owner(name);
        let mode = match name {
            "link" => link_mode,
            _ => ENTRIES.iter().find(|(n, _)| *n == name).unwrap().1,
        };
        FileMeta {
            uid,
            gid,
            mode,
            xattrs: xattrs.clone(),
        }
    };
    let dirmeta = |name: &str| {
        let FileMeta {
            uid,
            gid,
            mode,
            xattrs,
        } = meta(name);
        DirMeta {
            uid,
            gid,
            mode,
            xattrs,
        }
        .serialize()
        .unwrap()
    };
    let file = txn
        .write_regfile_inline(None, &meta("file"), b"file\n")
        .await
        .unwrap();
    let link = txn
        .write_symlink("file", &meta("link"), None)
        .await
        .unwrap();
    let root_meta = txn
        .write_metadata(ObjectType::DirMeta, None, &dirmeta(""))
        .await
        .unwrap();
    let dir_meta = txn
        .write_metadata(ObjectType::DirMeta, None, &dirmeta("dir"))
        .await
        .unwrap();
    let mut mtree = MutableTree::new();
    mtree.set_metadata_checksum(root_meta);
    mtree.replace_file("file", file).unwrap();
    mtree.replace_file("link", link).unwrap();
    mtree
        .ensure_dir("dir")
        .await
        .unwrap()
        .set_metadata_checksum(dir_meta);
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn.write_commit(commit_options(), &root).await.unwrap();
    txn.commit().await.unwrap();
    commit
}

/// Checks out `commit` of `repo` to `base/co` with [`CheckoutMode::None`].
async fn checkout(repo: &Repo, base: &Path, commit: &Checksum) -> ostrya::Result<()> {
    let mut opts = CheckoutOptions::new(CheckoutMode::None);
    let base_fd = std::fs::File::open(base).unwrap();
    repo.checkout_at(&mut opts, base_fd.as_fd(), Path::new("co"), commit)
        .await
}

/// Checks the owner `owner`, the mode bits, and each xattr of each entry of
/// `base/co`. The mode of the symlink is not checked under `bare`, where the
/// checkout hardlinks the symlink object.
fn check_entries(base: &Path, repo_mode: RepoMode, owner: (u32, u32)) {
    for (name, mode) in ENTRIES {
        let path = base.join("co").join(name);
        let what = format!("{repo_mode:?} {name:?}");
        let stat = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!((stat.uid(), stat.gid()), owner, "{what}: owner");
        if !(name == "link" && repo_mode == RepoMode::Bare) {
            assert_eq!(stat.mode() & 0o7777, mode & 0o7777, "{what}: mode");
        }
        for (key, value) in entry_xattrs().iter() {
            let key = std::str::from_utf8(&key[..key.len() - 1]).unwrap();
            let mut buf = [0u8; 256];
            let len = rustix::fs::lgetxattr(&path, key, &mut buf)
                .unwrap_or_else(|e| panic!("{what}: {key}: {e}"));
            assert_eq!(&buf[..len], value, "{what}: {key}");
        }
    }
}

/// A user who is not root checks out a commit with the ids of the user. Each
/// entry gets the owner, the mode bits with the setuid, setgid, and sticky
/// bits, and each xattr of the commit.
#[test]
fn a_checkout_with_the_ids_of_the_user_applies_the_mode_and_xattrs_of_each_entry() {
    let ids = process_ids();
    for repo_mode in REPO_MODES {
        let tmp = TmpDir::new("co-normal-user");
        let base = tmp.path();
        block_on(async {
            let repo = Repo::create(&base.join("repo"), CreateOptions::new(repo_mode))
                .await
                .unwrap();
            let commit = write_source(&repo, |_| ids, LINK_MODE).await;
            checkout(&repo, base, &commit).await.unwrap();
        });
        check_entries(base, repo_mode, ids);
    }
}

/// Root checks out a commit with the owner 0:0 and with a foreign owner. Each
/// entry gets the owner, the mode bits with the setuid, setgid, and sticky
/// bits, and each xattr of the commit.
#[test]
fn a_checkout_as_root_applies_the_owner_mode_and_xattrs_of_each_entry() {
    if !common::running_as_root() {
        return;
    }
    for owner in [(0, 0), (1234, 5678)] {
        for repo_mode in REPO_MODES {
            let tmp = TmpDir::new("co-normal-root");
            let base = tmp.path();
            block_on(async {
                let repo = Repo::create(&base.join("repo"), CreateOptions::new(repo_mode))
                    .await
                    .unwrap();
                let commit = write_source(&repo, |_| owner, LINK_MODE).await;
                checkout(&repo, base, &commit).await.unwrap();
            });
            check_entries(base, repo_mode, owner);
        }
    }
}

/// A user who is not root checks out a commit where one entry has a foreign
/// uid: the file, the symlink, or the directory. The checkout fails with
/// `EPERM` and leaves no temp file in the destination.
///
/// The test leaves out `bare`: a user who is not root cannot store a `bare`
/// object with a foreign owner.
#[test]
fn a_checkout_of_a_foreign_owner_by_a_user_who_is_not_root_fails_with_eperm() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root can give an entry any owner");
        return;
    }
    let (uid, gid) = process_ids();
    for foreign in ["file", "link", "dir"] {
        for repo_mode in &REPO_MODES[1..] {
            let tmp = TmpDir::new("co-normal-foreign");
            let base = tmp.path();
            let what = format!("{repo_mode:?} {foreign}");
            block_on(async {
                let repo = Repo::create(&base.join("repo"), CreateOptions::new(*repo_mode))
                    .await
                    .unwrap();
                let owner = |name: &str| {
                    if name == foreign {
                        (uid + 1, gid)
                    } else {
                        (uid, gid)
                    }
                };
                let commit = write_source(&repo, owner, LINK_MODE).await;
                match checkout(&repo, base, &commit).await {
                    Err(Error::Io(e)) => assert_eq!(
                        e.raw_os_error(),
                        Some(rustix::io::Errno::PERM.raw_os_error()),
                        "{what}: {e}"
                    ),
                    other => panic!("{what}: the checkout gives {other:?}"),
                }
            });
            for dir in [base.join("co"), base.join("co/dir")] {
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for entry in entries {
                    let name = entry.unwrap().file_name();
                    assert!(
                        ["dir", "file", "link"].contains(&name.to_str().unwrap()),
                        "{what}: {} holds {name:?}",
                        dir.display()
                    );
                }
            }
        }
    }
}

/// A checkout from a `bare` repository gives the symlink the mode of the
/// commit.
#[test]
fn a_bare_checkout_gives_the_symlink_the_mode_of_the_commit() {
    let tmp = TmpDir::new("co-normal-bare-link");
    let base = tmp.path();
    block_on(async {
        let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Bare))
            .await
            .unwrap();
        let commit = write_source(&repo, |_| process_ids(), LINK_MODE).await;
        checkout(&repo, base, &commit).await.unwrap();
    });
    let stat = std::fs::symlink_metadata(base.join("co/link")).unwrap();
    assert_eq!(stat.mode(), 0o127555);
}

/// Checks out the commit with the owner `owner` and the symlink mode
/// [`ROUND_TRIP_LINK_MODE`] from each repository mode, and commits the
/// checkout tree with the same options. Each commit gives the checksum of the
/// source commit.
fn check_round_trip(owner: (u32, u32)) {
    for repo_mode in REPO_MODES {
        let tmp = TmpDir::new("co-normal-round-trip");
        let base = tmp.path();
        block_on(async {
            let repo = Repo::create(&base.join("repo"), CreateOptions::new(repo_mode))
                .await
                .unwrap();
            let source = write_source(&repo, |_| owner, ROUND_TRIP_LINK_MODE).await;
            checkout(&repo, base, &source).await.unwrap();

            let txn = repo.transaction().await.unwrap();
            let mut mtree = MutableTree::new();
            let base_fd = std::fs::File::open(base).unwrap();
            txn.write_dfd_to_mtree(base_fd.as_fd(), Path::new("co"), &mut mtree, None)
                .await
                .unwrap();
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let commit = txn.write_commit(commit_options(), &root).await.unwrap();
            txn.commit().await.unwrap();
            assert_eq!(commit, source, "{repo_mode:?}");
        });
    }
}

/// A commit of the checkout tree of a user who is not root gives the checksum
/// of the source commit.
#[test]
fn a_commit_of_the_checkout_tree_gives_the_source_commit() {
    check_round_trip(process_ids());
}

/// A commit of the checkout tree of root, with a foreign owner, gives the
/// checksum of the source commit.
#[test]
fn a_commit_of_the_checkout_tree_as_root_with_a_foreign_owner_gives_the_source_commit() {
    if !common::running_as_root() {
        return;
    }
    check_round_trip((1234, 5678));
}

/// The xattr name that the macOS kernel adds to each file, as a stored name.
const KERNEL_XATTR: &[u8] = b"com.apple.provenance\0";

/// The value that the source commit records for [`KERNEL_XATTR`].
const KERNEL_XATTR_VALUE: &[u8] = b"ostrya-test";

/// A commit where each entry records `user.a` and the xattr that the kernel
/// adds to each file. The checkout succeeds. Each entry of the checkout tree
/// has `user.a`, and has no value or a value other than the recorded value
/// for the kernel xattr. A commit of the checkout tree gives the checksum of
/// the same source without the kernel xattr.
///
/// The kernel keeps its own value of this name when a set gives another
/// value, so the test cannot tell a skipped set from an applied set. The unit
/// test of `set_inode_xattr` and `set_link_xattrs` in `write.rs` checks the
/// skip.
///
/// The test leaves out `bare`, which refuses an object that records the
/// kernel xattr.
#[test]
fn a_checkout_keeps_the_kernel_value_of_com_apple_provenance() {
    let ids = process_ids();
    let user = (b"user.a\0".to_vec(), b"one".to_vec());
    let recorded = Xattrs::new([
        user.clone(),
        (KERNEL_XATTR.to_vec(), KERNEL_XATTR_VALUE.to_vec()),
    ])
    .unwrap();
    let plain = Xattrs::new([user]).unwrap();
    for repo_mode in &REPO_MODES[1..] {
        let tmp = TmpDir::new("co-normal-kernel-xattr");
        let base = tmp.path();
        block_on(async {
            let repo = Repo::create(&base.join("repo"), CreateOptions::new(*repo_mode))
                .await
                .unwrap();
            let source = write_source_with(&repo, |_| ids, ROUND_TRIP_LINK_MODE, &recorded).await;
            let expected = write_source_with(&repo, |_| ids, ROUND_TRIP_LINK_MODE, &plain).await;
            checkout(&repo, base, &source)
                .await
                .unwrap_or_else(|e| panic!("{repo_mode:?}: the checkout gives {e}"));

            for (name, _) in ENTRIES {
                let path = base.join("co").join(name);
                let what = format!("{repo_mode:?} {name:?}");
                let mut buf = [0u8; 256];
                let len = rustix::fs::lgetxattr(&path, "user.a", &mut buf)
                    .unwrap_or_else(|e| panic!("{what}: user.a: {e}"));
                assert_eq!(&buf[..len], b"one", "{what}: user.a");
                match rustix::fs::lgetxattr(&path, "com.apple.provenance", &mut buf) {
                    Ok(len) => assert_ne!(
                        &buf[..len],
                        KERNEL_XATTR_VALUE,
                        "{what}: com.apple.provenance"
                    ),
                    Err(rustix::io::Errno::NOATTR) => {}
                    Err(e) => panic!("{what}: com.apple.provenance: {e}"),
                }
            }

            let txn = repo.transaction().await.unwrap();
            let mut mtree = MutableTree::new();
            let base_fd = std::fs::File::open(base).unwrap();
            txn.write_dfd_to_mtree(base_fd.as_fd(), Path::new("co"), &mut mtree, None)
                .await
                .unwrap();
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let commit = txn.write_commit(commit_options(), &root).await.unwrap();
            txn.commit().await.unwrap();
            assert_ne!(source, expected, "{repo_mode:?}: the sources differ");
            assert_eq!(commit, expected, "{repo_mode:?}");
        });
    }
}
