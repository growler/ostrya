//! Commits into a `bare` repository on macOS.
//!
//! APFS lets a user who is not root set `user.*` and `security.*` xattrs on a
//! file, a directory, and a symlink, and set the setuid bit on a file that
//! the user owns. The tests commit a source tree with these attributes and
//! check that each object reads back with the recorded metadata. The test
//! that needs root commits with the owner 0:0 and with a foreign owner.
//!
//! The kernel adds the xattr `com.apple.provenance` to each object file. The
//! load leaves out this name, so each object reads back with the recorded
//! xattrs alone.

#![cfg(target_os = "macos")]

mod common;

use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::Path;

use common::{TmpDir, raw_xattr_names};
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, FileMeta,
    FsckOptions, MutableTree, ObjectType, Ref, Repo, RepoMode, TreeEntry, loose_path,
};
use ostrya_core::Xattrs;
use ostrya_rt::block_on;

/// The xattrs of each entry of the source tree, as stored names and values.
fn source_xattrs() -> Xattrs {
    Xattrs::new([
        (b"user.a\0".to_vec(), b"one".to_vec()),
        (
            b"security.selinux\0".to_vec(),
            b"system_u:object_r:etc_t:s0\0".to_vec(),
        ),
    ])
    .unwrap()
}

/// Builds the source tree in `base/src`: the file `file` with the mode
/// `0o4755`, the directory `dir`, and the symlink `link` to `file`. Each
/// entry gets the xattrs of [`source_xattrs`]. The symlink gets them with no
/// follow.
fn build_source(base: &Path) {
    let src = base.join("src");
    std::fs::create_dir_all(src.join("dir")).unwrap();
    std::fs::write(src.join("file"), b"setuid\n").unwrap();
    std::fs::set_permissions(src.join("file"), std::fs::Permissions::from_mode(0o4755)).unwrap();
    std::fs::set_permissions(src.join("dir"), std::fs::Permissions::from_mode(0o755)).unwrap();
    symlink("file", src.join("link")).unwrap();
    let flags = rustix::fs::XattrFlags::empty();
    for (name, value) in source_xattrs().iter() {
        let name = std::str::from_utf8(&name[..name.len() - 1]).unwrap();
        rustix::fs::setxattr(src.join("file"), name, value, flags).unwrap();
        rustix::fs::setxattr(src.join("dir"), name, value, flags).unwrap();
        rustix::fs::lsetxattr(src.join("link"), name, value, flags).unwrap();
    }
}

/// Commits `base/src` into `repo` on `main`. If `owner` is set, the commit
/// declares that uid and gid.
async fn commit_source(repo: &Repo, base: &Path, owner: Option<(u32, u32)>) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let mut modifier = CommitModifier::new(CommitModifierFlags::empty());
    if let Some((uid, gid)) = owner {
        modifier.owner_uid = Some(uid);
        modifier.owner_gid = Some(gid);
    }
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
    commit
}

/// Returns the checksum of the file object of the entry `name` of `main`.
async fn file_checksum(repo: &Repo, name: &str) -> Checksum {
    let (tree, _) = repo.read_commit("main").await.unwrap();
    match tree.lookup(Path::new(name)).await.unwrap() {
        Some(TreeEntry::File { checksum, .. }) => checksum,
        other => panic!("{name}: {other:?}"),
    }
}

/// Checks that each entry of `main` reads back with the owner `uid:gid`, the
/// mode of the source, and the xattrs of [`source_xattrs`], and that fsck
/// passes. Returns the checksum of the symlink object.
async fn check_entries(repo: &Repo, uid: u32, gid: u32) -> Checksum {
    let file = repo
        .load_file(&file_checksum(repo, "file").await)
        .await
        .unwrap();
    assert_eq!((file.uid, file.gid, file.mode), (uid, gid, 0o104755));
    assert_eq!(file.xattrs, source_xattrs(), "xattrs of file");

    let link_checksum = file_checksum(repo, "link").await;
    let link = repo.load_file(&link_checksum).await.unwrap();
    assert_eq!((link.uid, link.gid, link.mode), (uid, gid, 0o120777));
    assert_eq!(link.xattrs, source_xattrs(), "xattrs of link");

    let (tree, _) = repo.read_commit("main").await.unwrap();
    let Some(TreeEntry::Dir { tree: dir, .. }) = tree.lookup(Path::new("dir")).await.unwrap()
    else {
        panic!("dir is not a directory");
    };
    let meta = repo.load_dirmeta(dir.dirmeta_checksum()).await.unwrap();
    assert_eq!((meta.uid, meta.gid, meta.mode), (uid, gid, 0o40755));
    assert_eq!(meta.xattrs, source_xattrs(), "xattrs of dir");

    let report = repo.fsck(&FsckOptions::new()).await.unwrap();
    assert!(report.is_ok(), "fsck reported {:?}", report.errors);
    link_checksum
}

/// A user who is not root commits a setuid file, a directory, and a symlink
/// with `user.*` and `security.*` xattrs into a `bare` repository. Each
/// object reads back with the owner, the mode, and the xattrs of the source,
/// and the symlink object has the mode `0o120777`.
#[test]
fn bare_commit_keeps_the_mode_and_xattrs_of_each_entry() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: the test runs as a user who is not root");
        return;
    }
    let tmp = TmpDir::new("bare-macos");
    let base = tmp.path();
    build_source(base);
    let owned = rustix::fs::stat(base).unwrap();
    let root = base.join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::Bare))
            .await
            .unwrap();
        commit_source(&repo, base, None).await;
        let link = check_entries(&repo, owned.st_uid, owned.st_gid).await;
        let path = root
            .join("objects")
            .join(loose_path(&link, ObjectType::File, RepoMode::Bare));
        let stat = std::fs::symlink_metadata(&path).unwrap();
        assert_eq!(stat.mode(), 0o120777, "mode of the symlink object");
    });
}

/// Root commits the source tree into a `bare` repository with the owner 0:0
/// and with a foreign owner. Each object reads back with the declared owner,
/// and fsck passes.
#[test]
fn bare_commit_as_root_keeps_each_owner() {
    if !common::running_as_root() {
        return;
    }
    for (uid, gid) in [(0, 0), (1234, 5678)] {
        let tmp = TmpDir::new("bare-macos-root");
        let base = tmp.path();
        build_source(base);
        block_on(async {
            let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Bare))
                .await
                .unwrap();
            commit_source(&repo, base, Some((uid, gid))).await;
            check_entries(&repo, uid, gid).await;
        });
    }
}

/// A user who is not root stores a regular file and a symlink with the xattrs
/// `user.a` and `security.selinux` in a `bare` repository. The load of each
/// object gives these two xattrs alone, and fsck passes. The object file
/// can also have `com.apple.provenance`, which the kernel adds and the load
/// leaves out. The kernel of a GitHub macOS runner adds no such xattr, so the
/// test accepts an object file without it.
#[test]
fn a_bare_object_loads_without_the_provenance_xattr() {
    let tmp = TmpDir::new("bare-macos-provenance");
    let owned = rustix::fs::stat(tmp.path()).unwrap();
    let root = tmp.path().join("repo");
    let mut meta = FileMeta::regular(owned.st_uid, owned.st_gid, 0o644);
    meta.xattrs = source_xattrs();
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::Bare))
            .await
            .unwrap();
        let txn = repo.transaction().await.unwrap();
        let file = txn
            .write_regfile_inline(None, &meta, b"content\n")
            .await
            .unwrap();
        let link = txn.write_symlink("target", &meta, None).await.unwrap();
        txn.commit().await.unwrap();
        for checksum in [file, link] {
            let loaded = repo.load_file(&checksum).await.unwrap();
            assert_eq!(loaded.xattrs, source_xattrs(), "xattrs of {checksum}");
            let path =
                root.join("objects")
                    .join(loose_path(&checksum, ObjectType::File, RepoMode::Bare));
            let mut names = raw_xattr_names(&path);
            names.retain(|name| name.as_slice() != b"com.apple.provenance\0");
            names.sort();
            assert_eq!(
                names,
                [b"security.selinux\0".to_vec(), b"user.a\0".to_vec()],
                "the xattrs of the object file {checksum}"
            );
        }
        let report = repo.fsck(&FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
    });
}
