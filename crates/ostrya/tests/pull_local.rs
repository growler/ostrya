//! Local pull between two repositories.
//!
//! ostrya builds the source repositories, so these tests cover the flags and
//! the traversal without the `ostree` command. The interop tests that need the
//! `ostree` command build a source with it, or give it what ostrya pulled. If
//! the `ostree` command is absent, these tests skip.

mod common;

use std::collections::HashSet;
use std::os::fd::AsFd;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::{
    CHAIN_C, CHAIN_D, GUARD_HOLD, TmpDir, attachment_error, file_inventory, mark_partial,
    ostree_available, store_with_field2, wait_for_commit_under_guard, within, write_chain,
    write_diamond,
};
use futures_lite::future::poll_once;
use ostrya::{
    AdvertisedDelta, Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CommitState,
    CreateOptions, DeltaOptions, DeltaSuperblock, Ed25519Signer, Error, FsckOptions, LockKind,
    MutableTree, ObjectName, ObjectType, PullFlags, PullOptions, PullStats, PullVerify, Ref,
    RefSelector, Repo, RepoMode, Signer, SummaryOptions, TimestampCheck, Type, Value,
    static_delta_relative_dir,
};
use ostrya_rt::{block_on, spawn};

/// A fixed timestamp that makes the commits of a source repository reproducible.
const FIXED_TS: u64 = 1_700_000_000;

// --- helpers -------------------------------------------------------------

/// Runs the `ostree` command and asserts that it succeeds.
fn ostree(args: &[&str]) -> Vec<u8> {
    let out = Command::new("ostree")
        .args(args)
        .output()
        .expect("run ostree");
    assert!(
        out.status.success(),
        "ostree {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Builds a small source tree under `dir`: two regular files with different
/// modes, a symlink, and a nested subdirectory.
fn build_tree(dir: &Path, marker: &[u8]) {
    std::fs::create_dir_all(dir.join("subdir")).unwrap();
    std::fs::write(dir.join("hello.txt"), marker).unwrap();
    std::fs::write(dir.join("exec.sh"), b"#!/bin/sh\necho hi\n").unwrap();
    std::fs::write(dir.join("subdir/nested.txt"), b"nested\n").unwrap();
    symlink("hello.txt", dir.join("link")).unwrap();
    std::fs::set_permissions(
        dir.join("hello.txt"),
        std::fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    std::fs::set_permissions(dir.join("exec.sh"), std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Returns the `ostree.ref-binding` metadata dict that binds a commit to
/// `branch`.
fn ref_binding(branch: &str) -> Value {
    Value::Array(vec![Value::Tuple(vec![
        Value::Str("ostree.ref-binding".to_owned()),
        Value::Variant(Box::new((
            Type::parse("as").unwrap(),
            Value::Array(vec![Value::Str(branch.to_owned())]),
        ))),
    ])])
}

/// Commits subtree `sub` of `base` into `repo` under `branch`, with a fixed
/// timestamp and the ref binding of the branch.
async fn commit_tree(
    repo: &Repo,
    base: &Path,
    sub: &str,
    branch: &str,
    parent: Option<Checksum>,
) -> Checksum {
    commit_tree_with(
        repo,
        base,
        sub,
        branch,
        parent,
        CommitModifierFlags::SKIP_XATTRS,
        None,
    )
    .await
}

/// Commits subtree `sub` as [`commit_tree`] does, under the given modifier
/// flags. If `owner` is set, the commit declares that uid and gid and ignores
/// the uid and gid of the source files.
async fn commit_tree_with(
    repo: &Repo,
    base: &Path,
    sub: &str,
    branch: &str,
    parent: Option<Checksum>,
    flags: CommitModifierFlags,
    owner: Option<(u32, u32)>,
) -> Checksum {
    commit_tree_full(repo, base, sub, branch, parent, flags, owner, &[]).await
}

/// Commits subtree `sub` as [`commit_tree`] does, with the attachments
/// `related` in field 2.
///
/// The repository must hold each attachment complete.
async fn commit_tree_related(
    repo: &Repo,
    base: &Path,
    sub: &str,
    branch: &str,
    parent: Option<Checksum>,
    related: &[(&str, Checksum)],
) -> Checksum {
    commit_tree_full(
        repo,
        base,
        sub,
        branch,
        parent,
        CommitModifierFlags::SKIP_XATTRS,
        None,
        related,
    )
    .await
}

/// Commits subtree `sub` as [`commit_tree_with`] does, with the attachments
/// `related` in field 2.
#[allow(clippy::too_many_arguments)]
async fn commit_tree_full(
    repo: &Repo,
    base: &Path,
    sub: &str,
    branch: &str,
    parent: Option<Checksum>,
    flags: CommitModifierFlags,
    owner: Option<(u32, u32)>,
    related: &[(&str, Checksum)],
) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let mut modifier = CommitModifier::new(flags);
    if let Some((uid, gid)) = owner {
        modifier.owner_uid = Some(uid);
        modifier.owner_gid = Some(gid);
    }
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(dfd.as_fd(), Path::new(sub), &mut mtree, Some(&mut modifier))
        .await
        .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(
            CommitOptions {
                parent,
                subject: Some(format!("{branch} {sub}")),
                timestamp: Some(FIXED_TS),
                metadata: Some(ref_binding(branch)),
                attachments: related
                    .iter()
                    .map(|(name, checksum)| ((*name).to_owned(), *checksum))
                    .collect(),
                ..CommitOptions::default()
            },
            &root,
        )
        .await
        .unwrap();
    txn.set_ref(&Ref::local(branch), Some(&commit));
    txn.commit().await.unwrap();
    commit
}

/// Creates a repository of the given mode under `base/<name>`.
async fn make_repo(base: &Path, name: &str, mode: RepoMode) -> (PathBuf, Repo) {
    let path = base.join(name);
    let repo = Repo::create(&path, CreateOptions::new(mode)).await.unwrap();
    (path, repo)
}

/// Creates a repository of the given mode in a setgid `2775` directory owned by
/// group `gid`. The setgid bit gives `gid` to the repository root and to each
/// directory under it, so each object written there gets `gid`.
async fn make_repo_in_group(base: &Path, name: &str, mode: RepoMode, gid: u32) -> (PathBuf, Repo) {
    let parent = base.join(format!("{name}-group"));
    std::fs::create_dir(&parent).unwrap();
    std::os::unix::fs::chown(&parent, None, Some(gid)).unwrap();
    // Set the group first, because a change of the owner of a file can clear
    // its setgid bit.
    std::fs::set_permissions(&parent, std::fs::Permissions::from_mode(0o2775)).unwrap();
    let path = parent.join(name);
    let repo = Repo::create(&path, CreateOptions::new(mode)).await.unwrap();
    (path, repo)
}

/// Creates a source repository with two commits on `main`. The second commit is
/// a child of the first. Returns the path, the handle, and the two checksums.
async fn source_repo(base: &Path, mode: RepoMode) -> (PathBuf, Repo, Checksum, Checksum) {
    build_tree(&base.join("v1"), b"hello one\n");
    build_tree(&base.join("v2"), b"hello two\n");
    let (path, repo) = make_repo(base, "src", mode).await;
    let c1 = commit_tree(&repo, base, "v1", "main", None).await;
    let c2 = commit_tree(&repo, base, "v2", "main", Some(c1)).await;
    (path, repo, c1, c2)
}

/// Creates a source repository as [`source_repo`] does, with canonical
/// permissions. Each object then carries the header that a bare-user-only
/// destination stores, so that destination can import it under its own name.
async fn canonical_source_repo(base: &Path, mode: RepoMode) -> (PathBuf, Repo, Checksum, Checksum) {
    build_tree(&base.join("v1"), b"hello one\n");
    build_tree(&base.join("v2"), b"hello two\n");
    let (path, repo) = make_repo(base, "src", mode).await;
    let flags = CommitModifierFlags::SKIP_XATTRS | CommitModifierFlags::CANONICAL_PERMISSIONS;
    let c1 = commit_tree_with(&repo, base, "v1", "main", None, flags, None).await;
    let c2 = commit_tree_with(&repo, base, "v2", "main", Some(c1), flags, None).await;
    (path, repo, c1, c2)
}

/// Creates a source repository as [`source_repo`] does, with a declared
/// non-root owner. Each object then carries a uid and gid that a bare-user-only
/// destination discards. The commit declares the owner and ignores the ids of
/// the process, so the objects are the same for each user that runs the test.
async fn owned_source_repo(base: &Path, mode: RepoMode) -> (PathBuf, Repo, Checksum, Checksum) {
    build_tree(&base.join("v1"), b"hello one\n");
    build_tree(&base.join("v2"), b"hello two\n");
    let (path, repo) = make_repo(base, "src", mode).await;
    let flags = CommitModifierFlags::SKIP_XATTRS;
    let owner = Some((1000, 1000));
    let c1 = commit_tree_with(&repo, base, "v1", "main", None, flags, owner).await;
    let c2 = commit_tree_with(&repo, base, "v2", "main", Some(c1), flags, owner).await;
    (path, repo, c1, c2)
}

/// Returns the path of the `.commitmeta` file of a commit in a repository
/// directory.
fn commitmeta_path(repo_dir: &Path, commit: &Checksum) -> PathBuf {
    let hex = commit.to_hex();
    repo_dir
        .join("objects")
        .join(&hex[..2])
        .join(format!("{}.commitmeta", &hex[2..]))
}

/// Returns the `(device, inode)` of a loose object in a repository, or `None`
/// if the object is absent.
fn object_ino(repo_dir: &Path, name: &str) -> Option<(u64, u64)> {
    let path = repo_dir.join("objects").join(&name[..2]).join(&name[2..]);
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| (m.dev(), m.ino()))
}

/// Returns the permission bits of a loose object in a repository, or `None` if
/// the object is absent.
fn object_mode(repo_dir: &Path, name: &str) -> Option<u32> {
    let path = repo_dir.join("objects").join(&name[..2]).join(&name[2..]);
    std::fs::symlink_metadata(path)
        .ok()
        .map(|m| m.mode() & 0o7777)
}

/// Pulls `main` from `src` into `dst` under `flags`.
async fn pull_main(dst: &Repo, src: &Repo, flags: PullFlags) {
    dst.pull_local(
        src,
        PullOptions {
            refs: vec!["main".to_owned()],
            flags,
            ..PullOptions::default()
        },
    )
    .await
    .unwrap();
}

/// Returns the sorted names of the loose objects in a repository. Each name is
/// flattened from `<2>/<62>.<ext>` to `<64>.<ext>`.
fn object_names(repo_dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    let objects = repo_dir.join("objects");
    let Ok(fanouts) = std::fs::read_dir(&objects) else {
        return out;
    };
    for fanout in fanouts.flatten() {
        let prefix = fanout.file_name().to_string_lossy().into_owned();
        if prefix.len() != 2 {
            continue;
        }
        for entry in std::fs::read_dir(fanout.path()).unwrap().flatten() {
            out.push(format!("{prefix}{}", entry.file_name().to_string_lossy()));
        }
    }
    out.sort();
    out
}

/// Returns the content object of `commit` with the lowest checksum that is a
/// regular file with a payload. The checksum order makes the pick independent
/// of the iteration order of the traversal set.
async fn first_regular_content(repo: &Repo, commit: &Checksum) -> ostrya::ObjectName {
    let mut names: Vec<ostrya::ObjectName> = repo
        .traverse_commit(commit, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|name| name.ty == ostrya::ObjectType::File)
        .collect();
    names.sort_by_key(|name| name.checksum.to_hex());
    for name in names {
        let file = repo.load_file(&name.checksum).await.unwrap();
        if let ostrya::FileKind::Regular { size } = file.kind
            && size > 0
        {
            return name;
        }
    }
    panic!("the commit holds no regular content object with a payload");
}

/// Returns the symlink content object of `commit` with the lowest checksum. The
/// checksum order makes the pick independent of the iteration order of the
/// traversal set.
async fn symlink_content(repo: &Repo, commit: &Checksum) -> ostrya::ObjectName {
    let mut names: Vec<ostrya::ObjectName> = repo
        .traverse_commit(commit, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|name| name.ty == ostrya::ObjectType::File)
        .collect();
    names.sort_by_key(|name| name.checksum.to_hex());
    for name in names {
        if repo.load_file(&name.checksum).await.unwrap().is_symlink() {
            return name;
        }
    }
    panic!("the commit holds no symlink content object");
}

/// Returns the dirtree object of the subdirectory of `commit`. It is the one
/// dirtree that the commit reaches and that is not the root. `build_tree` makes
/// exactly one such dirtree.
async fn subdir_dirtree(repo: &Repo, commit: &Checksum) -> ostrya::ObjectName {
    let bytes = repo
        .load_object_bytes(ostrya::ObjectType::Commit, commit)
        .await
        .unwrap();
    let root = ostrya::Commit::parse(&bytes).unwrap().root_dirtree;
    repo.traverse_commit(commit, 0)
        .await
        .unwrap()
        .into_iter()
        .find(|name| name.ty == ostrya::ObjectType::DirTree && name.checksum != root)
        .expect("the commit holds a subdirectory dirtree")
}

/// Returns the absolute path of a loose object in a repository.
fn object_path(repo_dir: &Path, name: &ostrya::ObjectName, mode: RepoMode) -> PathBuf {
    repo_dir.join("objects").join(name.loose_path(mode))
}

/// Returns `true` if a loose object carries the named xattr.
fn has_xattr(path: &Path, name: &str) -> bool {
    let mut buf = [0u8; 256];
    rustix::fs::getxattr(path, name, &mut buf).is_ok()
}

/// Returns `true` if a loose object carries the `user.ostreemeta` xattr.
fn has_ostreemeta(path: &Path) -> bool {
    has_xattr(path, "user.ostreemeta")
}

/// Returns the `user.ostreemeta` xattr of a loose object.
fn ostreemeta(path: &Path) -> Vec<u8> {
    let mut buf = [0u8; 256];
    let n = rustix::fs::getxattr(path, "user.ostreemeta", &mut buf)
        .unwrap_or_else(|e| panic!("getxattr(user.ostreemeta) on {}: {e}", path.display()));
    buf[..n].to_vec()
}

/// Returns a group of the process other than `own`, or `None` if the process is
/// in one group only. A test uses it to give a source object an ownership that
/// no write into the destination repository produces.
fn other_group(own: u32) -> Option<u32> {
    let out = Command::new("id").arg("-G").output().ok()?;
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter_map(|g| g.parse::<u32>().ok())
        .find(|g| *g != own)
}

/// The environment variable that turns the multi-group skip into a failure. If
/// a harness sets it, the harness declares that a second group is available. A
/// run without a second group is then a broken harness, and the test fails.
const REQUIRE_MULTIGROUP: &str = "OSTRYA_REQUIRE_MULTIGROUP";

/// Returns a group of the process other than `own`, for a test that cannot run
/// without one. These tests are the only coverage of the ownership gate.
/// Without this check, a single-group harness reports the gate as tested when
/// no test exercised it. An example is a container that runs as root with only
/// the group `root`. If [`REQUIRE_MULTIGROUP`] is set, a missing group fails
/// the test. If it is not set, the test skips and prints a message.
fn required_other_group(own: u32) -> Option<u32> {
    if let Some(gid) = other_group(own) {
        return Some(gid);
    }
    assert!(
        std::env::var_os(REQUIRE_MULTIGROUP).is_none(),
        "{REQUIRE_MULTIGROUP} is set and the process belongs to a single group, \
         so the ownership gate cannot be exercised"
    );
    eprintln!("skipped: the process belongs to a single group");
    None
}

/// Returns the path of a loose object from the flattened `<64>.<ext>` name that
/// [`object_names`] returns.
#[cfg(target_os = "linux")]
fn flat_object_path(repo_dir: &Path, flat: &str) -> PathBuf {
    repo_dir.join("objects").join(&flat[..2]).join(&flat[2..])
}

/// Creates a repository of the given mode with `[ex-integrity] fsverity` set to
/// `fsverity`. The function reopens the repository so that it parses the
/// setting.
async fn verity_repo(base: &Path, name: &str, mode: RepoMode, fsverity: &str) -> (PathBuf, Repo) {
    let (path, repo) = make_repo(base, name, mode).await;
    drop(repo);
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!("[ex-integrity]\nfsverity={fsverity}\n"));
    std::fs::write(&config, text).unwrap();
    let repo = Repo::open(&path).await.unwrap();
    (path, repo)
}

/// Returns `true` if a loose object is sealed with fs-verity. A sealed regular
/// file refuses an open for writing. Each examined object is writable by its
/// owner, so the permissions do not cause a refused open.
#[cfg(target_os = "linux")]
fn is_sealed(path: &Path) -> bool {
    std::fs::OpenOptions::new().write(true).open(path).is_err()
}

/// Returns `true` if the file system of `base` can seal a file with fs-verity.
/// The probe commits into a `maybe` repository, which succeeds in both cases.
#[cfg(target_os = "linux")]
async fn fs_supports_verity(base: &Path) -> bool {
    build_tree(&base.join("verity-probe"), b"probe\n");
    let (path, repo) = verity_repo(base, "verity-probe-repo", RepoMode::BareUser, "maybe").await;
    commit_tree(&repo, base, "verity-probe", "probe", None).await;
    object_names(&path)
        .iter()
        .any(|flat| is_sealed(&flat_object_path(&path, flat)))
}

/// Creates a repository of the given mode with `min-free-space-percent=100`,
/// which reserves the whole file system. A transaction there starts with a
/// write budget of zero, so each object that allocates blocks makes it fail.
/// The function reopens the repository so that it parses the setting.
async fn zero_budget_repo(base: &Path, name: &str, mode: RepoMode) -> (PathBuf, Repo) {
    let (path, repo) = make_repo(base, name, mode).await;
    drop(repo);
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("min-free-space-percent=100\n");
    std::fs::write(&config, text).unwrap();
    let repo = Repo::open(&path).await.unwrap();
    (path, repo)
}

/// Returns `true` if the `.commitpartial` marker of a commit is present.
fn has_partial_marker(repo_dir: &Path, commit: &Checksum) -> bool {
    repo_dir
        .join("state")
        .join(format!("{}.commitpartial", commit.to_hex()))
        .exists()
}

// --- the basic pull ------------------------------------------------------

#[test]
fn pulls_a_ref_its_commit_and_its_tree() {
    let tmp = TmpDir::new("pull-basic");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
        assert!(
            dst.has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );
        // At depth 0, the pull does not import the parent commit.
        assert!(
            !dst.has_object(ostrya::ObjectType::Commit, &c1)
                .await
                .unwrap()
        );
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(stats.metadata_imported > 0 && stats.content_imported > 0);

        // The destination holds each object that the pulled commit reaches, and
        // no other object.
        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        for name in &reached {
            assert!(
                dst.has_object(name.ty, &name.checksum).await.unwrap(),
                "{name} missing from the destination"
            );
        }
        assert_eq!(object_names(&dst_dir).len(), reached.len());
        assert!(object_names(&src_dir).len() > reached.len());

        // A second pull imports nothing.
        let again = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(again.metadata_imported, 0);
        assert_eq!(again.content_imported, 0);
    });
}

#[test]
fn an_empty_ref_list_pulls_every_ref() {
    let tmp = TmpDir::new("pull-all-refs");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello\n");
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let a = commit_tree(&src, base, "v1", "a", None).await;
        let b = commit_tree(&src, base, "v1", "team/b", None).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, PullOptions::default()).await.unwrap();

        assert_eq!(dst.resolve_rev("a", false).await.unwrap(), Some(a));
        assert_eq!(dst.resolve_rev("team/b", false).await.unwrap(), Some(b));
    });
}

#[test]
fn a_remote_name_writes_the_ref_under_refs_remotes() {
    let tmp = TmpDir::new("pull-remote");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                remote: Some("origin".to_owned()),
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(dst_dir.join("refs/remotes/origin/main").exists());
        assert!(!dst_dir.join("refs/heads/main").exists());
        assert_eq!(
            dst.resolve_rev("origin:main", false).await.unwrap(),
            Some(c2)
        );
    });
}

#[test]
fn a_local_pull_ignores_the_mirror_flag() {
    let tmp = TmpDir::new("pull-mirror");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        // The flag applies to `Repo::pull` only. A local pull writes its refs
        // under the prefix that `remote` names, with or without the flag.
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                remote: Some("origin".to_owned()),
                flags: PullFlags::MIRROR,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(dst_dir.join("refs/remotes/origin/main").exists());
        assert!(!dst_dir.join("refs/heads/main").exists());
        assert_eq!(
            dst.resolve_rev("origin:main", false).await.unwrap(),
            Some(c2)
        );
    });
}

/// A local pull refuses a remote name that `valid_remote_name` refuses, with
/// `Error::InvalidInput`. The pull refuses the name with the default checks,
/// with a GPG check, and with no ref writes. A directory is at the path that
/// the join of the name to the destination reaches, so a read of that keyring
/// before the check gives a different error. The destination gets no object.
#[test]
fn a_local_pull_refuses_an_invalid_remote_name() {
    let tmp = TmpDir::new("pull-invalid-remote");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let decoy = base.join("x.trustedkeys.gpg");
        std::fs::create_dir(&decoy).unwrap();

        let cases = [
            PullOptions::default(),
            PullOptions {
                verify: PullVerify {
                    gpg: Some(true),
                    ..Default::default()
                },
                ..PullOptions::default()
            },
            PullOptions {
                no_ref_writes: true,
                ..PullOptions::default()
            },
        ];
        for (i, opts) in cases.into_iter().enumerate() {
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".into()],
                        remote: Some("../x".into()),
                        ..opts
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidInput(m) if m == "invalid remote name: ../x"),
                "case {i}: {err:?}"
            );
        }
        assert!(object_names(&dst_dir).is_empty());
        assert!(decoy.is_dir());
    });
}

#[test]
fn depth_follows_parent_commits() {
    let tmp = TmpDir::new("pull-depth");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                depth: -1,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        for commit in [c1, c2] {
            assert!(
                dst.has_object(ostrya::ObjectType::Commit, &commit)
                    .await
                    .unwrap()
            );
            assert_eq!(
                dst.commit_state(&commit).await.unwrap(),
                CommitState::Normal
            );
        }
    });
}

#[test]
fn depth_does_not_depend_on_ref_order() {
    let tmp = TmpDir::new("pull-depth-order");
    block_on(async {
        let base = tmp.path();
        // A chain c1 <- c2 <- c3 <- c4, with `old` at c3 and `main` at c4. At
        // depth 1, `main` reaches c3 and `old` reaches c2.
        for (sub, marker) in [
            ("v1", "one\n"),
            ("v2", "two\n"),
            ("v3", "three\n"),
            ("v4", "four\n"),
        ] {
            build_tree(&base.join(sub), marker.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let c1 = commit_tree(&src, base, "v1", "main", None).await;
        let c2 = commit_tree(&src, base, "v2", "main", Some(c1)).await;
        let c3 = commit_tree(&src, base, "v3", "old", Some(c2)).await;
        let c4 = commit_tree(&src, base, "v4", "main", Some(c3)).await;

        for (name, refs) in [
            ("forward", vec!["main".to_owned(), "old".to_owned()]),
            ("reverse", vec!["old".to_owned(), "main".to_owned()]),
        ] {
            let (_dst_dir, dst) = make_repo(base, name, RepoMode::Archive).await;
            dst.pull_local(
                &src,
                PullOptions {
                    refs,
                    depth: 1,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            for commit in [c4, c3, c2] {
                assert!(
                    dst.has_object(ostrya::ObjectType::Commit, &commit)
                        .await
                        .unwrap(),
                    "{name}: commit {commit} missing"
                );
            }
            assert!(
                !dst.has_object(ostrya::ObjectType::Commit, &c1)
                    .await
                    .unwrap(),
                "{name}: commit {c1} is past the requested depth"
            );
        }
    });
}

#[test]
fn a_deep_pull_imports_every_commits_tree() {
    let tmp = TmpDir::new("pull-deep-tree");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                depth: -1,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The two commits have different root trees and share the tree of the
        // subdirectory. A walk that descends into each dirtree once must still
        // list the full trees of both commits.
        let reached = src.traverse_commit(&c2, -1).await.unwrap();
        for name in &reached {
            assert!(
                dst.has_object(name.ty, &name.checksum).await.unwrap(),
                "{name} missing from the destination"
            );
        }
        assert_eq!(object_names(&dst_dir).len(), reached.len());
    });
}

#[test]
fn a_parent_the_source_lacks_ends_the_chain() {
    let tmp = TmpDir::new("pull-truncated");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        // Delete the parent commit object. The source then has a truncated
        // history, and the deep pull must accept it.
        std::fs::remove_file(
            src_dir
                .join("objects")
                .join(&c1.to_hex()[..2])
                .join(format!("{}.commit", &c1.to_hex()[2..])),
        )
        .unwrap();

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                depth: -1,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(
            dst.has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );
        assert!(
            !dst.has_object(ostrya::ObjectType::Commit, &c1)
                .await
                .unwrap()
        );
    });
}

#[test]
fn a_missing_ref_fails_before_anything_is_imported() {
    let tmp = TmpDir::new("pull-missing-ref");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["nosuch".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::RefNotFound(ref name) if name == "nosuch"));
        assert!(object_names(&dst_dir).is_empty());
    });
}

// --- how an object is imported -------------------------------------------

#[test]
fn a_same_mode_import_hardlinks_the_loose_object() {
    let tmp = TmpDir::new("pull-hardlink");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        assert!(!reached.is_empty());
        for name in &reached {
            let object = name.loose_path(RepoMode::Archive).replace('/', "");
            assert_eq!(
                object_ino(&src_dir, &object),
                object_ino(&dst_dir, &object),
                "{name} should share the source inode"
            );
        }
    });
}

#[test]
fn force_copy_clones_the_object_instead_of_linking() {
    let tmp = TmpDir::new("pull-force-copy");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                flags: PullFlags::FORCE_COPY,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        for name in &reached {
            let object = name.loose_path(RepoMode::BareUser).replace('/', "");
            let src_ino = object_ino(&src_dir, &object).unwrap();
            let dst_ino = object_ino(&dst_dir, &object).unwrap();
            assert_ne!(src_ino, dst_ino, "{name} should be a fresh inode");
            let src_path = src_dir
                .join("objects")
                .join(&object[..2])
                .join(&object[2..]);
            let dst_path = dst_dir
                .join("objects")
                .join(&object[..2])
                .join(&object[2..]);
            let src_meta = std::fs::symlink_metadata(&src_path).unwrap();
            let dst_meta = std::fs::symlink_metadata(&dst_path).unwrap();
            // Both repositories are bare-user, so the destination gives the
            // copy the mode that the source gave the object at its write.
            assert_eq!(
                src_meta.permissions().mode(),
                dst_meta.permissions().mode(),
                "{name} should carry the bare-user mode"
            );
            if src_meta.is_file() {
                assert_eq!(
                    std::fs::read(&src_path).unwrap(),
                    std::fs::read(&dst_path).unwrap()
                );
            }
        }

        // Each copy reads back as the object of its name. A bare-user object
        // keeps its logical metadata in an xattr, so the clone must carry it.
        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

/// A commit of a `bare` repository pulls into a `bare-user` and an `archive`
/// repository, and from the `archive` repository into a new `bare`
/// repository. Each repository resolves `main` to the same commit, reaches
/// the same objects from it, and passes fsck.
#[test]
fn a_bare_commit_pulls_through_bare_user_and_archive_into_bare() {
    let tmp = TmpDir::new("pull-bare-chain");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Bare).await;
        let (_, user) = make_repo(base, "user", RepoMode::BareUser).await;
        let (_, archive) = make_repo(base, "archive", RepoMode::Archive).await;
        let (_, bare) = make_repo(base, "bare", RepoMode::Bare).await;
        pull_main(&user, &src, PullFlags::empty()).await;
        pull_main(&archive, &src, PullFlags::empty()).await;
        pull_main(&bare, &archive, PullFlags::empty()).await;

        let want = src.traverse_commit(&c2, 0).await.unwrap();
        for (name, repo) in [
            ("bare", &src),
            ("bare-user", &user),
            ("archive", &archive),
            ("bare from archive", &bare),
        ] {
            assert_eq!(
                repo.resolve_rev("main", false).await.unwrap(),
                Some(c2),
                "{name}"
            );
            assert_eq!(repo.traverse_commit(&c2, 0).await.unwrap(), want, "{name}");
            let report = repo.fsck(&FsckOptions::new()).await.unwrap();
            assert!(report.is_ok(), "{name}: fsck reported {:?}", report.errors);
            assert_eq!(report.commits_partial, 0, "{name}");
        }
    });
}

/// Two `bare-user-private` repositories store each object in the same form,
/// inode included, so the pull links each object of the source. Under
/// `FORCE_COPY`, the pull writes each object on a new inode. In both cases a
/// content object has the mode 0400 and a metadata object the mode 0644.
#[test]
fn a_bare_user_private_source_links_into_the_same_mode() {
    let tmp = TmpDir::new("pull-private-link");
    block_on(async {
        let base = tmp.path();
        let mode = RepoMode::BareUserPrivate;
        let (src_dir, src, _c1, c2) = source_repo(base, mode).await;
        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        assert!(!reached.is_empty());

        for (dst_name, flags) in [
            ("linked", PullFlags::empty()),
            ("copied", PullFlags::FORCE_COPY),
        ] {
            let (dst_dir, dst) = make_repo(base, dst_name, mode).await;
            pull_main(&dst, &src, flags).await;
            for name in &reached {
                let object = name.loose_path(mode).replace('/', "");
                let src_ino = object_ino(&src_dir, &object).unwrap();
                let dst_ino = object_ino(&dst_dir, &object).unwrap();
                if flags.contains(PullFlags::FORCE_COPY) {
                    assert_ne!(
                        src_ino, dst_ino,
                        "{dst_name}: {name} should be a fresh inode"
                    );
                } else {
                    assert_eq!(
                        src_ino, dst_ino,
                        "{dst_name}: {name} should share the source inode"
                    );
                }
                let want = if name.ty == ObjectType::File {
                    0o400
                } else {
                    0o644
                };
                assert_eq!(
                    object_mode(&dst_dir, &object),
                    Some(want),
                    "{dst_name}: the mode of {name}"
                );
            }
            let report = dst.fsck(&FsckOptions::new()).await.unwrap();
            assert!(
                report.is_ok(),
                "{dst_name}: fsck reported {:?}",
                report.errors
            );
            assert_eq!(report.commits_partial, 0, "{dst_name}");
        }
    });
}

#[test]
fn a_refused_link_imports_a_content_object_through_its_header() {
    let tmp = TmpDir::new("pull-refused-link");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        // A bare-user object keeps its logical metadata in `user.ostreemeta`,
        // so the mode bits and xattrs of its inode tell nothing about the
        // object. Change them in the source so that they differ from the
        // logical metadata. The copy in the destination then shows which of the
        // two the import uses for its inode.
        let content = first_regular_content(&src, &c2).await;
        let src_path = object_path(&src_dir, &content, RepoMode::BareUser);
        std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        rustix::fs::setxattr(
            &src_path,
            "user.stray",
            b"1",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                flags: PullFlags::FORCE_COPY,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The import used the header of the object, so the copy carries what a
        // commit into this repository writes. That is the bare-user mode
        // derived from the logical mode, plus `user.ostreemeta`, and nothing of
        // the source inode.
        let dst_path = object_path(&dst_dir, &content, RepoMode::BareUser);
        let logical = src.load_file(&content.checksum).await.unwrap().mode;
        assert_eq!(
            std::fs::symlink_metadata(&dst_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            (logical & 0o775) | 0o400
        );
        assert!(has_ostreemeta(&dst_path));
        assert!(!has_xattr(&dst_path, "user.stray"));
        assert_eq!(
            std::fs::read(&src_path).unwrap(),
            std::fs::read(&dst_path).unwrap()
        );

        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

/// Between two archive repositories, a refused link stores the `.filez` of the
/// source unchanged, also when the destination has another `zlib-level`.
#[test]
fn a_refused_archive_link_stores_the_filez_of_the_source() {
    let tmp = TmpDir::new("pull-archive-copy");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello one\n");
        // DEFLATE level 1 and level 6 store this payload as different bytes.
        let text: String = (0..8192)
            .map(|i| format!("line {} of {}\n", i % 97, i % 13))
            .collect();
        std::fs::write(base.join("v1/big.txt"), text).unwrap();
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let c1 = commit_tree(&src, base, "v1", "main", None).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        drop(dst);
        let config = dst_dir.join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("\n[archive]\nzlib-level=1\n");
        std::fs::write(&config, text).unwrap();
        let dst = Repo::open(&dst_dir).await.unwrap();

        pull_main(&dst, &src, PullFlags::FORCE_COPY).await;

        for name in src.traverse_commit(&c1, 0).await.unwrap() {
            if name.ty != ObjectType::File {
                continue;
            }
            let src_path = object_path(&src_dir, &name, RepoMode::Archive);
            let dst_path = object_path(&dst_dir, &name, RepoMode::Archive);
            let object = name.loose_path(RepoMode::Archive).replace('/', "");
            assert_ne!(
                object_ino(&src_dir, &object),
                object_ino(&dst_dir, &object),
                "{name} should be a fresh inode"
            );
            assert_eq!(
                std::fs::read(&src_path).unwrap(),
                std::fs::read(&dst_path).unwrap(),
                "{name}"
            );
        }
        let report = dst.fsck(&FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

/// Between two archive repositories, a refused link hashes the `.filez` of
/// the source, with or without `UNTRUSTED`, and refuses an object that does
/// not hash to its name.
#[test]
fn a_refused_archive_link_rejects_a_filez_of_another_object() {
    let tmp = TmpDir::new("pull-archive-copy-corrupt");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let content = first_regular_content(&src, &c2).await;
        let mut other = None;
        for name in src.traverse_commit(&c2, 0).await.unwrap() {
            if name.ty == ObjectType::File
                && name.checksum != content.checksum
                && !src.load_file(&name.checksum).await.unwrap().is_symlink()
            {
                other = Some(name);
                break;
            }
        }
        let other = other.expect("the commit holds a second regular content object");
        std::fs::copy(
            object_path(&src_dir, &other, RepoMode::Archive),
            object_path(&src_dir, &content, RepoMode::Archive),
        )
        .unwrap();

        for flags in [PullFlags::NONE, PullFlags::UNTRUSTED] {
            let (dst_dir, dst) =
                make_repo(base, &format!("dst-{}", flags.bits()), RepoMode::Archive).await;
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        flags: flags | PullFlags::FORCE_COPY,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::ChecksumMismatch { expected, .. } if expected == content.checksum),
                "flags {flags:?}: unexpected error: {err}"
            );
            assert!(object_names(&dst_dir).is_empty());
        }
    });
}

#[test]
fn a_cloned_metadata_object_takes_the_destination_policy() {
    let tmp = TmpDir::new("pull-clone-metadata");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Bare).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Bare).await;

        // The baseline: the inode that a write into the destination gives a
        // metadata object. A commit in the destination supplies it.
        build_tree(&base.join("baseline"), b"baseline\n");
        let baseline = commit_tree(&dst, base, "baseline", "baseline", None).await;
        let want = std::fs::symlink_metadata(object_path(
            &dst_dir,
            &ostrya::ObjectName::new(baseline, ostrya::ObjectType::Commit),
            RepoMode::Bare,
        ))
        .unwrap();

        // A metadata object carries no header, so no part of the source inode
        // is authoritative. Make the source inode differ from what a write
        // produces:
        // - the mode 0600, where a write gives 0644
        // - a stray xattr
        // - a second group of the process, if it has one. A bare destination is
        //   the mode that does a chown.
        let name = ostrya::ObjectName::new(c2, ostrya::ObjectType::Commit);
        let src_path = object_path(&src_dir, &name, RepoMode::Bare);
        std::fs::set_permissions(&src_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        rustix::fs::setxattr(
            &src_path,
            "user.stray",
            b"1",
            rustix::fs::XattrFlags::empty(),
        )
        .unwrap();
        if let Some(gid) = other_group(want.gid()) {
            std::os::unix::fs::chown(&src_path, None, Some(gid)).unwrap();
        }

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                flags: PullFlags::FORCE_COPY,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The clone carries the inode policy of the destination.
        let dst_path = object_path(&dst_dir, &name, RepoMode::Bare);
        let got = std::fs::symlink_metadata(&dst_path).unwrap();
        assert_eq!(
            got.permissions().mode() & 0o7777,
            want.permissions().mode() & 0o7777
        );
        assert_eq!((got.uid(), got.gid()), (want.uid(), want.gid()));
        assert!(!has_xattr(&dst_path, "user.stray"));
        assert_eq!(
            std::fs::read(&src_path).unwrap(),
            std::fs::read(&dst_path).unwrap()
        );

        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

/// The test runs in `bare-user-shared` and in `bare-user-private`. In
/// `bare-user-private`, each content object that the pull writes also gets the
/// mode 0400.
#[test]
fn differing_ownership_refuses_the_link_and_writes_the_destinations_own() {
    let tmp = TmpDir::new("pull-owner-gate");
    block_on(async {
        // Each source repository takes the group of the test directory.
        let own = std::fs::symlink_metadata(tmp.path()).unwrap().gid();
        let Some(gid) = required_other_group(own) else {
            return;
        };
        for mode in [RepoMode::BareUserShared, RepoMode::BareUserPrivate] {
            let base = &tmp.path().join(mode.as_mode_str());
            std::fs::create_dir(base).unwrap();
            let (src_dir, src, _c1, c2) = source_repo(base, mode).await;
            assert_eq!(std::fs::symlink_metadata(&src_dir).unwrap().gid(), own);
            let (dst_dir, dst) = make_repo_in_group(base, "dst", mode, gid).await;

            // The baseline: the owner of an object that a write into the
            // destination makes. Its group is the group of the setgid
            // directory, and the group of the process differs from it.
            build_tree(&base.join("baseline"), b"baseline\n");
            let baseline = commit_tree(&dst, base, "baseline", "baseline", None).await;
            let want = std::fs::symlink_metadata(object_path(
                &dst_dir,
                &ostrya::ObjectName::new(baseline, ostrya::ObjectType::Commit),
                mode,
            ))
            .unwrap();
            assert_eq!(want.gid(), gid);
            assert_ne!(want.gid(), own);

            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            // A shared source inode brings the group of the source into the
            // destination. The group of the destination is the group that can
            // repair it, so the pull writes each object as a new inode.
            let reached = src.traverse_commit(&c2, 0).await.unwrap();
            assert!(!reached.is_empty());
            for name in &reached {
                let object = name.loose_path(mode).replace('/', "");
                assert_ne!(
                    object_ino(&src_dir, &object),
                    object_ino(&dst_dir, &object),
                    "{mode:?}: {name} should be a fresh inode"
                );
                let got = std::fs::symlink_metadata(object_path(&dst_dir, name, mode)).unwrap();
                assert_eq!(
                    (got.uid(), got.gid()),
                    (want.uid(), want.gid()),
                    "{mode:?}: {name} should carry the destination's ownership"
                );
                if mode == RepoMode::BareUserPrivate && name.ty == ObjectType::File {
                    assert_eq!(got.mode() & 0o7777, 0o400, "the mode of {name}");
                }
            }

            // The `ostree` command does not check this repository, because it
            // refuses to open a repository of this mode.
            let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
            assert!(
                report.is_ok(),
                "{mode:?}: fsck reported {:?}",
                report.errors
            );
            assert_eq!(report.commits_partial, 0, "{mode:?}");
        }
    });
}

#[test]
fn a_bare_content_object_links_whatever_the_repositories_ownership() {
    let tmp = TmpDir::new("pull-bare-owner-gate");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Bare).await;
        let own = std::fs::symlink_metadata(&src_dir).unwrap().gid();
        let Some(gid) = required_other_group(own) else {
            return;
        };
        let (dst_dir, dst) = make_repo_in_group(base, "dst", RepoMode::Bare, gid).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        assert!(!reached.is_empty());
        let mut content = 0;
        let mut metadata = 0;
        for name in &reached {
            let object = name.loose_path(RepoMode::Bare).replace('/', "");
            let got =
                std::fs::symlink_metadata(object_path(&dst_dir, name, RepoMode::Bare)).unwrap();
            if name.ty == ostrya::ObjectType::File {
                // The uid and gid of a bare content object come from the header
                // that its checksum covers. A write here produces the same inode
                // as the source inode, so the link stands.
                content += 1;
                assert_eq!(
                    object_ino(&src_dir, &object),
                    object_ino(&dst_dir, &object),
                    "{name} should share the source inode"
                );
                assert_eq!(got.gid(), own, "{name} should carry the header's group");
            } else {
                // A metadata object carries no header, so its owner is the
                // writer, and the pull refuses the link.
                metadata += 1;
                assert_ne!(
                    object_ino(&src_dir, &object),
                    object_ino(&dst_dir, &object),
                    "{name} should be a fresh inode"
                );
                assert_eq!(
                    got.gid(),
                    gid,
                    "{name} should carry the destination's group"
                );
            }
        }
        assert!(content > 0 && metadata > 0);

        // The inode of a bare object is its metadata. fsck computes each
        // checksum again, and this proves that the linked inodes equal the
        // inodes that a write here produces.
        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
        if ostree_available() {
            ostree(&[&format!("--repo={}", dst_dir.display()), "fsck"]);
        }
    });
}

#[test]
fn crossing_repository_modes_reingests_the_content() {
    let tmp = TmpDir::new("pull-cross-mode");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The commit identity does not depend on the mode, so the same
        // checksums arrive. The destination stores the content objects in its
        // own form.
        for name in src.traverse_commit(&c2, 0).await.unwrap() {
            assert!(dst.has_object(name.ty, &name.checksum).await.unwrap());
        }
        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

#[test]
fn a_bare_family_cross_mode_pull_clones_the_content() {
    let tmp = TmpDir::new("pull-bare-family");
    block_on(async {
        let base = tmp.path();
        // A bare-user-only destination imports an object only under the name
        // that its own stored form hashes to, so the source commit uses
        // canonical permissions.
        let (src_dir, src, _c1, c2) = canonical_source_repo(base, RepoMode::BareUser).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUserOnly).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The modes of the bare family store the same payload bytes for a
        // regular file. They differ only on the inode, so the pull clones the
        // object. The bytes arrive unchanged on a new inode with the policy of
        // the destination. For bare-user-only, that policy is the canonical
        // mode and no xattr.
        let content = first_regular_content(&src, &c2).await;
        let src_path = object_path(&src_dir, &content, RepoMode::BareUser);
        let dst_path = object_path(&dst_dir, &content, RepoMode::BareUserOnly);
        let flat = content.loose_path(RepoMode::BareUser).replace('/', "");
        assert_ne!(
            object_ino(&src_dir, &flat),
            object_ino(&dst_dir, &flat),
            "{content} should be a fresh inode"
        );
        assert_eq!(
            std::fs::read(&src_path).unwrap(),
            std::fs::read(&dst_path).unwrap()
        );
        assert!(has_ostreemeta(&src_path));
        assert!(!has_ostreemeta(&dst_path));
        let logical = src.load_file(&content.checksum).await.unwrap().mode;
        assert_eq!(
            std::fs::symlink_metadata(&dst_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            logical & 0o755
        );

        // The object reads back as the header of its name. That header is what
        // the writer of the destination stores for the object.
        let landed = dst.load_file(&content.checksum).await.unwrap();
        assert_eq!((landed.uid, landed.gid), (0, 0));
        assert_eq!(landed.mode, (logical & 0o755) | 0o100000);
        assert!(landed.xattrs.is_empty());

        for name in src.traverse_commit(&c2, 0).await.unwrap() {
            assert!(dst.has_object(name.ty, &name.checksum).await.unwrap());
        }
        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

#[test]
fn a_bare_user_only_destination_refuses_a_header_it_cannot_store() {
    let tmp = TmpDir::new("pull-buo-header");
    block_on(async {
        let base = tmp.path();
        // The source commit declares a non-root owner, so each object carries
        // a uid and gid that this mode discards. If the commit takes the ids of
        // the process and the test runs as root, the objects carry 0:0. This
        // mode stores 0:0, so the refusal under test does not occur.
        let (_src_dir, src, _c1, _c2) = owned_source_repo(base, RepoMode::BareUser).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUserOnly).await;

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");
        assert!(
            err.to_string()
                .contains("cannot be imported under its own name"),
            "{err}"
        );
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), None);
    });
}

#[test]
fn a_symlink_object_is_shared_between_bare_user_and_bare_user_shared() {
    let tmp = TmpDir::new("pull-symlink-share");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUserShared).await;

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The two modes store a symlink object in the same form, so the pull
        // hardlinks it. The form is a 0644 regular file that holds the target
        // plus a NUL, with the logical metadata in `user.ostreemeta`. The two
        // modes give a regular file different inode modes, so the pull clones it.
        let link = symlink_content(&src, &c2).await;
        let link_flat = link.loose_path(RepoMode::BareUser).replace('/', "");
        assert_eq!(
            object_ino(&src_dir, &link_flat),
            object_ino(&dst_dir, &link_flat),
            "{link} should share the source inode"
        );

        let content = first_regular_content(&src, &c2).await;
        let content_flat = content.loose_path(RepoMode::BareUser).replace('/', "");
        assert_ne!(
            object_ino(&src_dir, &content_flat),
            object_ino(&dst_dir, &content_flat),
            "{content} should be a fresh inode"
        );
        assert_eq!(
            std::fs::symlink_metadata(object_path(&dst_dir, &content, RepoMode::BareUserShared))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o644
        );

        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
        assert_eq!(report.commits_partial, 0);
    });
}

/// A pull between `bare-user-private` and another mode writes each content
/// object again on a new inode, with the inode policy of the destination. This
/// includes the symlink object, because no other mode stores it at 0400. The
/// inode modes of a content object:
///
/// - `bare-user-private`: 0400.
/// - `bare-user`: `(mode & 0775) | 0400` for a regular file, 0644 for a
///   symlink.
/// - `bare-user-only`: `mode & 0755` for a regular file. A symlink is a real
///   symlink.
/// - `bare-user-shared` and `archive`: 0644.
///
/// Between two modes that store `user.ostreemeta`, the destination stores the
/// `user.ostreemeta` of the source. Each destination reads back the logical
/// metadata of the source.
#[test]
fn a_cross_mode_pull_applies_the_destination_mode_in_each_direction() {
    use RepoMode::{Archive, BareUser, BareUserOnly, BareUserPrivate, BareUserShared};
    let stores_ostreemeta = |mode| matches!(mode, BareUser | BareUserShared | BareUserPrivate);
    let tmp = TmpDir::new("pull-private-cross");
    block_on(async {
        // One `bare-user-private` source serves each pair that starts in that
        // mode. A `bare-user-only` destination imports an object only under
        // the name that its own stored form hashes to, so the source commit
        // uses canonical permissions.
        let private_base = tmp.path().join("private-src");
        std::fs::create_dir(&private_base).unwrap();
        let private_src = canonical_source_repo(&private_base, BareUserPrivate).await;

        for (src_mode, dst_mode) in [
            (BareUser, BareUserPrivate),
            (BareUserPrivate, BareUser),
            (BareUserShared, BareUserPrivate),
            (BareUserPrivate, BareUserShared),
            (Archive, BareUserPrivate),
            (BareUserPrivate, Archive),
            (BareUserOnly, BareUserPrivate),
            (BareUserPrivate, BareUserOnly),
        ] {
            let what = format!("{} -> {}", src_mode.as_mode_str(), dst_mode.as_mode_str());
            let base = tmp.path().join(format!(
                "{}-{}",
                src_mode.as_mode_str(),
                dst_mode.as_mode_str()
            ));
            std::fs::create_dir(&base).unwrap();
            let built;
            let (src_dir, src, _c1, c2) = if src_mode == BareUserPrivate {
                &private_src
            } else {
                built = source_repo(&base, src_mode).await;
                &built
            };
            let (dst_dir, dst) = make_repo(&base, "dst", dst_mode).await;
            pull_main(&dst, src, PullFlags::empty()).await;

            let mut regular = 0;
            let mut symlinks = 0;
            for name in src.traverse_commit(c2, 0).await.unwrap() {
                if name.ty != ObjectType::File {
                    continue;
                }
                let src_path = object_path(src_dir, &name, src_mode);
                let dst_path = object_path(&dst_dir, &name, dst_mode);
                let src_meta = std::fs::symlink_metadata(&src_path).unwrap();
                let dst_meta = std::fs::symlink_metadata(&dst_path).unwrap();
                assert_ne!(
                    (src_meta.dev(), src_meta.ino()),
                    (dst_meta.dev(), dst_meta.ino()),
                    "{what}: {name} should be a fresh inode"
                );

                let file = src.load_file(&name.checksum).await.unwrap();
                if file.is_symlink() {
                    symlinks += 1;
                } else {
                    regular += 1;
                }
                assert_eq!(
                    dst_meta.file_type().is_symlink(),
                    dst_mode == BareUserOnly && file.is_symlink(),
                    "{what}: the file type of {name}"
                );
                let want = match dst_mode {
                    BareUserPrivate => 0o400,
                    BareUser if file.is_symlink() => 0o644,
                    BareUser => (file.mode & 0o775) | 0o400,
                    BareUserOnly if file.is_symlink() => 0o777,
                    BareUserOnly => file.mode & 0o755,
                    _ => 0o644,
                };
                assert_eq!(
                    dst_meta.mode() & 0o7777,
                    want,
                    "{what}: the inode mode of {name}"
                );
                if stores_ostreemeta(dst_mode) {
                    let stored = ostreemeta(&dst_path);
                    if stores_ostreemeta(src_mode) {
                        assert_eq!(
                            stored,
                            ostreemeta(&src_path),
                            "{what}: the user.ostreemeta of {name}"
                        );
                    }
                }
                let landed = dst.load_file(&name.checksum).await.unwrap();
                assert_eq!(
                    (landed.uid, landed.gid, landed.mode),
                    (file.uid, file.gid, file.mode),
                    "{what}: the logical metadata of {name}"
                );
            }
            // hello.txt, exec.sh, and subdir/nested.txt, and the symlink.
            assert_eq!((regular, symlinks), (3, 1), "{what}");

            let report = dst.fsck(&FsckOptions::new()).await.unwrap();
            assert!(report.is_ok(), "{what}: fsck reported {:?}", report.errors);
            assert_eq!(report.commits_partial, 0, "{what}");
        }
    });
}

/// A destination with `fsverity=yes` seals each object that a pull writes. The
/// test runs with a `bare-user` destination, with a `bare-user-private`
/// destination, and with a `bare-user-private` source and destination. A
/// `bare-user-private` content object has the mode 0400, which refuses an open
/// for writing to an owner without privilege. So the test measures the digest
/// of such an object on a read-only descriptor, and checks each other object
/// as [`is_sealed`] does.
#[cfg(target_os = "linux")]
#[test]
fn a_verity_destination_seals_every_imported_object() {
    use RepoMode::{BareUser, BareUserPrivate};
    let tmp = TmpDir::new("pull-verity");
    block_on(async {
        let base = tmp.path();
        if !fs_supports_verity(base).await {
            eprintln!("skipping: filesystem does not support fs-verity");
            return;
        }
        let user_base = base.join("bare-user-src");
        std::fs::create_dir(&user_base).unwrap();
        let user_src = source_repo(&user_base, BareUser).await;
        let private_base = base.join("bare-user-private-src");
        std::fs::create_dir(&private_base).unwrap();
        let private_src = source_repo(&private_base, BareUserPrivate).await;

        // Returns `true` if the object is sealed. A 0400 object is measured on
        // a read-only descriptor.
        let sealed = |path: &Path| {
            if std::fs::symlink_metadata(path).unwrap().mode() & 0o7777 == 0o400 {
                let file = std::fs::File::open(path).unwrap();
                ostrya_sys::measure_verity(file.as_fd()).is_ok()
            } else {
                is_sealed(path)
            }
        };

        for (src_mode, dst_mode) in [
            (BareUser, BareUser),
            (BareUser, BareUserPrivate),
            (BareUserPrivate, BareUserPrivate),
        ] {
            let what = format!("{} -> {}", src_mode.as_mode_str(), dst_mode.as_mode_str());
            let (src_dir, src, _c1, c2) = if src_mode == BareUser {
                &user_src
            } else {
                &private_src
            };
            let (dst_dir, dst) = verity_repo(
                base,
                &format!("dst-{}-{}", src_mode.as_mode_str(), dst_mode.as_mode_str()),
                dst_mode,
                "yes",
            )
            .await;

            dst.pull_local(
                src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            // bare-user and bare-user-private store each object as a regular
            // file, and this destination seals each regular-file object that
            // it writes. A hardlink cannot carry that seal. fs-verity is a
            // property of an inode, so a seal on a shared inode also seals the
            // copy of the source. As a result, each object arrives sealed on a
            // new inode, and the source stays unchanged. This includes a pull
            // between two `bare-user-private` repositories, which links each
            // object when the destination does not seal.
            let names = object_names(&dst_dir);
            assert!(!names.is_empty(), "{what}: the pull imported nothing");
            let mut content = 0;
            for flat in &names {
                let dst_path = flat_object_path(&dst_dir, flat);
                if dst_mode == BareUserPrivate {
                    let want = if flat.ends_with(".file") {
                        content += 1;
                        0o400
                    } else {
                        0o644
                    };
                    assert_eq!(
                        object_mode(&dst_dir, flat),
                        Some(want),
                        "{what}: the mode of {flat}"
                    );
                }
                assert!(
                    sealed(&dst_path),
                    "{what}: imported object not sealed: {flat}"
                );
                assert_ne!(
                    object_ino(src_dir, flat),
                    object_ino(&dst_dir, flat),
                    "{what}: {flat} should be a fresh inode"
                );
                assert!(
                    !sealed(&flat_object_path(src_dir, flat)),
                    "{what}: the pull sealed the source's copy: {flat}"
                );
            }
            if dst_mode == BareUserPrivate {
                assert!(content > 0, "{what}: the pull imported no content object");
            }
            for name in src.traverse_commit(c2, 0).await.unwrap() {
                assert!(dst.has_object(name.ty, &name.checksum).await.unwrap());
            }
            let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
            assert!(report.is_ok(), "{what}: fsck reported {:?}", report.errors);
            assert_eq!(report.commits_partial, 0, "{what}");
        }
    });
}

/// A destination with `fsverity=maybe` copies each object where its seal
/// probe succeeds, and hardlinks each object where the probe fails. The test
/// runs once below the test directory and once on tmpfs at `/dev/shm`, and
/// reads the result of the probe of each destination, so each file system
/// gives a fixed expectation.
#[test]
fn a_maybe_destination_links_where_it_cannot_seal() {
    let tmp = TmpDir::new("pull-verity-maybe");
    let shm =
        PathBuf::from("/dev/shm").join(format!("ostrya-pull-verity-maybe-{}", std::process::id()));
    // Removes the directory below `/dev/shm` also when the test panics.
    struct Cleanup {
        inner: PathBuf,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.inner);
        }
    }
    let mut bases = vec![tmp.path().to_owned()];
    let cleanup = if Path::new("/dev/shm").is_dir() {
        let _ = std::fs::remove_dir_all(&shm);
        std::fs::create_dir_all(&shm).unwrap();
        bases.push(shm.clone());
        Some(Cleanup { inner: shm })
    } else {
        eprintln!("no tmpfs at /dev/shm: the test runs below the test directory alone");
        None
    };
    let results: Vec<_> = bases
        .iter()
        .map(|base| {
            block_on(async {
                let (src_dir, src, _c1, _c2) = source_repo(base, RepoMode::BareUser).await;
                let (dst_dir, dst) = verity_repo(base, "dst", RepoMode::BareUser, "maybe").await;
                let seals = dst.seals_objects().await.unwrap();
                pull_main(&dst, &src, PullFlags::empty()).await;
                let names = object_names(&dst_dir);
                let shared: Vec<bool> = names
                    .iter()
                    .map(|flat| object_ino(&src_dir, flat) == object_ino(&dst_dir, flat))
                    .collect();
                (seals, names, shared)
            })
        })
        .collect();
    drop(cleanup);
    for (base, (seals, names, shared)) in bases.iter().zip(results) {
        assert!(
            !names.is_empty(),
            "{}: the pull imported nothing",
            base.display()
        );
        for (flat, shared) in names.iter().zip(shared) {
            assert_eq!(
                shared,
                !seals,
                "{}: {flat} shares the source inode: {shared}, the probe seals: {seals}",
                base.display()
            );
        }
    }
}

#[test]
fn a_read_only_file_imports_on_every_path() {
    let tmp = TmpDir::new("pull-readonly");
    block_on(async {
        let base = tmp.path();
        // The tree holds a file with no owner-write bit. Such a file is common
        // in a system tree. In bare-user, the logical metadata is in a
        // `user.ostreemeta` xattr, and the kernel checks the write permission of
        // the inode for that xattr. As a result, each path that applies the
        // inode policy of the destination must set the xattr before the mode
        // removes that bit.
        let tree = base.join("ro");
        std::fs::create_dir_all(&tree).unwrap();
        std::fs::write(tree.join("ro.txt"), b"read only\n").unwrap();
        std::fs::set_permissions(tree.join("ro.txt"), std::fs::Permissions::from_mode(0o444))
            .unwrap();

        let (src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let commit = commit_tree(&src, base, "ro", "main", None).await;
        let (_archive_dir, archive) = make_repo(base, "src-archive", RepoMode::Archive).await;
        let archived = commit_tree(&archive, base, "ro", "main", None).await;
        assert_eq!(commit, archived, "the commit identity is mode-independent");

        let content = first_regular_content(&src, &commit).await;
        let object = content.loose_path(RepoMode::BareUser).replace('/', "");

        // The link path shares the read-only inode of the source.
        let (link_dir, link_dst) = make_repo(base, "link", RepoMode::BareUser).await;
        pull_main(&link_dst, &src, PullFlags::NONE).await;
        assert_eq!(
            object_ino(&src_dir, &object),
            object_ino(&link_dir, &object),
            "the link path shares the inode"
        );

        // The clone path applies the inode policy of the destination.
        let (copy_dir, copy_dst) = make_repo(base, "copy", RepoMode::BareUser).await;
        pull_main(&copy_dst, &src, PullFlags::FORCE_COPY).await;
        assert_ne!(
            object_ino(&src_dir, &object),
            object_ino(&copy_dir, &object),
            "force_copy writes a fresh inode"
        );

        // A pull from an archive source writes the object through the ingest
        // path.
        let (ingest_dir, ingest_dst) = make_repo(base, "ingest", RepoMode::BareUser).await;
        pull_main(&ingest_dst, &archive, PullFlags::NONE).await;

        for (dir, dst) in [
            (&link_dir, &link_dst),
            (&copy_dir, &copy_dst),
            (&ingest_dir, &ingest_dst),
        ] {
            assert_eq!(
                object_mode(dir, &object),
                Some(0o444),
                "stored mode in {}",
                dir.display()
            );
            let file = dst.load_file(&content.checksum).await.unwrap();
            assert_eq!(
                file.mode & 0o7777,
                0o444,
                "logical mode in {}",
                dir.display()
            );
        }
    });
}

// --- free space ----------------------------------------------------------

#[test]
fn a_shared_import_debits_no_free_space() {
    let tmp = TmpDir::new("pull-budget-shared");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        // The config reserves the whole file system, so the pull has no room
        // for one new block. A same-mode pull hardlinks each object, and a
        // hardlink allocates no block.
        let (dst_dir, dst) = zero_budget_repo(base, "dst", RepoMode::BareUser).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

        let reached = src.traverse_commit(&c2, 0).await.unwrap();
        assert!(!reached.is_empty());
        for name in &reached {
            let object = name.loose_path(RepoMode::BareUser).replace('/', "");
            assert_eq!(
                object_ino(&src_dir, &object),
                object_ino(&dst_dir, &object),
                "{name} should share the source inode"
            );
        }
        // The stats count the storage that the imported objects use. The shared
        // inodes hold that storage, whatever the budget is.
        assert!(stats.content_bytes_written > 0);
        // The pull never writes the payload of a hardlinked object, so the
        // figure that the `ostree` command reports as the content written is
        // zero.
        assert_eq!(stats.content_bytes_unpacked, 0);
        assert!(!has_partial_marker(&dst_dir, &c2));
    });
}

#[test]
fn a_reingested_import_debits_the_free_space_budget() {
    let tmp = TmpDir::new("pull-budget-reingest");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        // Archive stores the payload of a regular file in a framed, deflated
        // form that the bare family does not share. The pull writes each content
        // object as a new file and charges it against the budget, which the
        // reserve keeps at zero.
        let (dst_dir, dst) = zero_budget_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();

        assert!(
            matches!(err, Error::InsufficientFreeSpace { shortfall } if shortfall > 0),
            "expected a free-space error, got {err:?}"
        );
        assert!(object_names(&dst_dir).is_empty());
        assert!(dst.resolve_rev("main", true).await.unwrap().is_none());
        assert!(!has_partial_marker(&dst_dir, &c2));
    });
}

// --- commit state --------------------------------------------------------

#[test]
fn commit_metadata_only_leaves_the_commit_partial() {
    let tmp = TmpDir::new("pull-commit-only");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::COMMIT_ONLY,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

        assert_eq!(stats.metadata_imported, 1);
        assert_eq!(stats.content_imported, 0);
        assert_eq!(
            object_names(&dst_dir),
            vec![format!("{}.commit", c2.to_hex())]
        );
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Partial);
        // The marker that the `ostree` command writes for a pull is
        // zero-length. The marker of fsck holds a state byte.
        let marker = dst_dir
            .join("state")
            .join(format!("{}.commitpartial", c2.to_hex()));
        assert_eq!(std::fs::metadata(&marker).unwrap().len(), 0);

        // A complete pull imports the remaining objects and removes the marker.
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
    });
}

#[test]
fn a_failed_pull_publishes_nothing_and_clears_the_marker() {
    let tmp = TmpDir::new("pull-failed");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        // Delete one content object that the tip commit reaches.
        let content = src
            .traverse_commit(&c2, 0)
            .await
            .unwrap()
            .into_iter()
            .find(|name| name.ty == ostrya::ObjectType::File)
            .unwrap();
        let object = content.loose_path(RepoMode::Archive);
        std::fs::remove_file(src_dir.join("objects").join(&object)).unwrap();

        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ObjectNotFound { .. }));

        assert!(object_names(&dst_dir).is_empty());
        assert!(dst.resolve_rev("main", true).await.unwrap().is_none());
        // The pull did not publish the commit, so its marker goes away with the
        // objects that the transaction discarded.
        assert!(!has_partial_marker(&dst_dir, &c2));
    });
}

#[test]
fn a_pull_leaves_an_fsck_marker_as_it_found_it() {
    let tmp = TmpDir::new("pull-fsck-marker");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let opts = || PullOptions {
            refs: vec!["main".to_owned()],
            ..PullOptions::default()
        };
        dst.pull_local(&src, opts()).await.unwrap();

        // Remove one content object from the destination, so fsck marks the
        // commit partial with its own state byte.
        let content = dst
            .traverse_commit(&c2, 0)
            .await
            .unwrap()
            .into_iter()
            .find(|name| name.ty == ostrya::ObjectType::File)
            .unwrap();
        let object = content.loose_path(RepoMode::Archive);
        std::fs::remove_file(dst_dir.join("objects").join(&object)).unwrap();
        let report = dst.fsck(&ostrya::FsckOptions::new()).await.unwrap();
        assert!(!report.is_ok());
        let marker = dst_dir
            .join("state")
            .join(format!("{}.commitpartial", c2.to_hex()));
        assert_eq!(std::fs::read(&marker).unwrap(), b"f");

        // Remove the same object from the source. The repair pull then marks
        // the commit, which it finds partial already, and fails on the missing
        // object.
        std::fs::remove_file(src_dir.join("objects").join(&object)).unwrap();
        let err = dst.pull_local(&src, opts()).await.unwrap_err();
        assert!(matches!(err, Error::ObjectNotFound { .. }));

        // The state byte of fsck stays, because the pull does not rewrite a
        // marker that it finds.
        assert_eq!(std::fs::read(&marker).unwrap(), b"f");
    });
}

/// A symlink at `state` fails the pull. The pull publishes no object and
/// writes no ref, and it writes nothing into the target of the symlink.
#[test]
fn a_symlink_at_state_fails_the_pull_before_it_publishes_an_object() {
    let tmp = TmpDir::new("pull-state-symlink");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let outside = base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let _ = std::fs::remove_dir_all(dst_dir.join("state"));
        symlink(&outside, dst_dir.join("state")).unwrap();

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err:?}");
        assert!(dst.list_objects().await.unwrap().is_empty());
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
    });
}

/// A symlink and a FIFO at the name of a marker are entries that the pull
/// finds in place. The pull does not follow or open them, and its removal of
/// the markers unlinks them. The target of the symlink stays.
#[test]
fn a_pull_unlinks_a_symlink_or_a_fifo_at_a_marker_name() {
    for case in ["symlink", "fifo"] {
        let tmp = TmpDir::new("pull-marker-entry");
        block_on(async {
            let base = tmp.path();
            let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
            let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
            std::fs::create_dir_all(dst_dir.join("state")).unwrap();
            let marker = dst_dir
                .join("state")
                .join(format!("{}.commitpartial", c2.to_hex()));
            let target = base.join("target");
            std::fs::write(&target, b"target").unwrap();
            if case == "symlink" {
                symlink(&target, &marker).unwrap();
            } else {
                common::mkfifo(&marker);
            }

            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
            assert!(std::fs::symlink_metadata(&marker).is_err(), "{case}");
            assert_eq!(std::fs::read(&target).unwrap(), b"target", "{case}");
            assert_eq!(
                dst.commit_state(&c2).await.unwrap(),
                CommitState::Normal,
                "{case}"
            );
        });
    }
}

// --- trust and checks ----------------------------------------------------

#[test]
fn untrusted_rejects_a_corrupt_source_object() {
    let tmp = TmpDir::new("pull-untrusted");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        // Use a regular file with a payload. A changed payload byte keeps the
        // object decodable and changes only its checksum. bare-user stores a
        // symlink object as its target plus a NUL, and a changed byte in such
        // an object makes the decode fail.
        let content = first_regular_content(&src, &c2).await;
        let path = src_dir
            .join("objects")
            .join(content.loose_path(RepoMode::BareUser));
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        // Trusted: the pull links the object and does not read it, so the
        // corruption goes to the destination. The `ostree` command does the
        // same.
        let (_trusted_dir, trusted) = make_repo(base, "trusted", RepoMode::BareUser).await;
        trusted
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(
            trusted
                .has_object(content.ty, &content.checksum)
                .await
                .unwrap()
        );

        // Untrusted: the pull hashes each linked object after the link, so it
        // fails.
        let (untrusted_dir, untrusted) = make_repo(base, "untrusted", RepoMode::BareUser).await;
        let err = untrusted
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::UNTRUSTED,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == content.checksum),
            "unexpected error: {err}"
        );
        assert!(object_names(&untrusted_dir).is_empty());
    });
}

#[test]
fn a_cross_mode_clone_is_trusted_and_untrusted_verifies_it() {
    let tmp = TmpDir::new("pull-clone-trust");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let content = first_regular_content(&src, &c2).await;
        let path = object_path(&src_dir, &content, RepoMode::BareUser);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        for mode in [RepoMode::BareUserShared, RepoMode::BareUserPrivate] {
            let mode_name = mode.as_mode_str();
            // A bare-family clone moves the payload and does not hash it, so a
            // trusted pull carries the corruption across modes. The same-mode
            // link does the same. A re-ingest catches the corruption.
            let (trusted_dir, trusted) =
                make_repo(base, &format!("trusted-{mode_name}"), mode).await;
            trusted
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(
                std::fs::read(object_path(&trusted_dir, &content, mode)).unwrap(),
                bytes,
                "{mode_name}"
            );

            // `UNTRUSTED` reads the staged object once, after the clone, and
            // rejects it.
            let (untrusted_dir, untrusted) =
                make_repo(base, &format!("untrusted-{mode_name}"), mode).await;
            let err = untrusted
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        flags: PullFlags::UNTRUSTED,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::ChecksumMismatch { expected, .. } if expected == content.checksum),
                "{mode_name}: unexpected error: {err}"
            );
            assert!(object_names(&untrusted_dir).is_empty(), "{mode_name}");
        }
    });
}

#[test]
fn a_reingest_rejects_a_corrupt_payload_with_or_without_untrusted() {
    let tmp = TmpDir::new("pull-reingest-trust");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let content = first_regular_content(&src, &c2).await;
        let path = object_path(&src_dir, &content, RepoMode::BareUser);
        let mut bytes = std::fs::read(&path).unwrap();
        bytes[0] ^= 0xff;
        std::fs::write(&path, &bytes).unwrap();

        // Archive stores the payload of a regular file in a framed, deflated
        // form that the bare family does not share. As a result, the object
        // crosses on the re-ingest path. That path hashes the object as it streams and
        // compares the result with the name. It rejects the corruption with or
        // without `UNTRUSTED`. For this reason, the flag can skip its own read
        // of an object that goes to this path.
        for flags in [PullFlags::NONE, PullFlags::UNTRUSTED] {
            let (dst_dir, dst) =
                make_repo(base, &format!("dst-{}", flags.bits()), RepoMode::Archive).await;
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        flags,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(err, Error::ChecksumMismatch { expected, .. } if expected == content.checksum),
                "flags {flags:?}: unexpected error: {err}"
            );
            assert!(object_names(&dst_dir).is_empty());
        }
    });
}

#[test]
fn untrusted_rejects_a_corrupt_metadata_object() {
    let tmp = TmpDir::new("pull-untrusted-meta");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        // Change the subject of the commit in place. The object still parses,
        // so the pull gets to the checksum verification and does not fail on
        // the decode.
        let path = src_dir.join("objects").join(
            ostrya::ObjectName::new(c2, ostrya::ObjectType::Commit).loose_path(RepoMode::Archive),
        );
        let mut bytes = std::fs::read(&path).unwrap();
        let subject = b"main v2";
        let at = bytes
            .windows(subject.len())
            .position(|w| w == subject)
            .expect("the commit carries its subject verbatim");
        bytes[at] = b'M';
        std::fs::write(&path, &bytes).unwrap();

        let (_untrusted_dir, untrusted) = make_repo(base, "untrusted", RepoMode::Archive).await;
        let err = untrusted
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::UNTRUSTED,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == c2),
            "unexpected error: {err}"
        );

        // Trusted: the pull links the metadata object and does not read it, so
        // the corruption goes to the destination. The `ostree` command does the
        // same.
        let (_trusted_dir, trusted) = make_repo(base, "trusted", RepoMode::Archive).await;
        trusted
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        assert!(
            trusted
                .has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );
    });
}

#[test]
fn a_ref_binding_that_omits_the_pulled_ref_is_rejected() {
    let tmp = TmpDir::new("pull-binding");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        // Add a second ref for the same commit. The binding of the commit does
        // not list that ref.
        src.set_ref_immediate(&Ref::local("other"), Some(&c2))
            .await
            .unwrap();

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["other".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");
        assert!(err.to_string().contains("other"));

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["other".to_owned()],
                flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(dst.resolve_rev("other", false).await.unwrap(), Some(c2));
    });
}

/// A pull of two refs that name one commit checks the ref binding of each
/// ref. The binding of the commit lists `main` alone, so the pull of `main`
/// and `other` fails on `other` and imports no commit. With the check off,
/// the pull writes both refs.
#[test]
fn each_ref_that_names_one_commit_gets_the_ref_binding_check() {
    let tmp = TmpDir::new("pull-binding-shared");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.set_ref_immediate(&Ref::local("other"), Some(&c2))
            .await
            .unwrap();
        let refs = vec!["main".to_owned(), "other".to_owned()];

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: refs.clone(),
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");
        assert!(err.to_string().contains("other"), "{err}");
        assert!(
            !dst.has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );

        dst.pull_local(
            &src,
            PullOptions {
                refs,
                flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
        assert_eq!(dst.resolve_rev("other", false).await.unwrap(), Some(c2));
    });
}

#[test]
fn a_commit_with_no_binding_key_is_accepted() {
    let tmp = TmpDir::new("pull-no-binding");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello\n");
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let commit = {
            let txn = src.transaction().await.unwrap();
            let mut mtree = MutableTree::new();
            let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
            let dfd = std::fs::File::open(base).unwrap();
            txn.write_dfd_to_mtree(
                dfd.as_fd(),
                Path::new("v1"),
                &mut mtree,
                Some(&mut modifier),
            )
            .await
            .unwrap();
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let commit = txn
                .write_commit(
                    CommitOptions {
                        timestamp: Some(FIXED_TS),
                        ..CommitOptions::default()
                    },
                    &root,
                )
                .await
                .unwrap();
            txn.set_ref(&Ref::local("free"), Some(&commit));
            txn.commit().await.unwrap();
            commit
        };

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["free".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(dst.resolve_rev("free", false).await.unwrap(), Some(commit));
    });
}

#[test]
fn bareuseronly_files_rejects_a_world_writable_mode() {
    let tmp = TmpDir::new("pull-bareuseronly");
    block_on(async {
        let base = tmp.path();
        let tree = base.join("v1");
        build_tree(&tree, b"hello\n");
        std::fs::set_permissions(
            tree.join("hello.txt"),
            std::fs::Permissions::from_mode(0o777),
        )
        .unwrap();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        commit_tree(&src, base, "v1", "main", None).await;

        // The flag applies the check to any destination.
        let (_flagged_dir, flagged) = make_repo(base, "flagged", RepoMode::Archive).await;
        let err = flagged
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::BAREUSERONLY_FILES,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");
        assert!(err.to_string().contains("invalid mode"));

        // A bare-user-only destination refuses the same object without the flag,
        // under its own rule. That mode cannot store the mode bits of this file.
        let (_buo_dir, buo) = make_repo(base, "buo", RepoMode::BareUserOnly).await;
        let err = buo
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");

        // Without the flag, an archive destination accepts the object.
        let (_plain_dir, plain) = make_repo(base, "plain", RepoMode::Archive).await;
        plain
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
    });
}

// --- detached metadata and local caches ----------------------------------

#[test]
fn detached_metadata_travels_with_the_commit() {
    let tmp = TmpDir::new("pull-detached");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let meta = Value::Array(vec![Value::Tuple(vec![
            Value::Str("demo".to_owned()),
            Value::Variant(Box::new((
                Type::parse("s").unwrap(),
                Value::Str("value".to_owned()),
            ))),
        ])]);
        src.write_commit_detached_metadata(&c2, Some(&meta))
            .await
            .unwrap();

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            dst.read_commit_detached_metadata(&c2).await.unwrap(),
            Some(meta)
        );
    });
}

/// Returns an `a{sv}` with two properties: a stand-in for a signature, and a
/// property that the repository keeps local.
fn two_property_metadata() -> Value {
    let entry = |key: &str, value: &str| {
        Value::Tuple(vec![
            Value::Str(key.to_owned()),
            Value::Variant(Box::new((
                Type::parse("s").unwrap(),
                Value::Str(value.to_owned()),
            ))),
        ])
    };
    Value::Array(vec![
        entry("ostree.gpgsigs", "a signature"),
        entry("build.gc-roots", "repository-local"),
    ])
}

/// Returns the value of one property of the stored detached metadata of a
/// commit.
async fn detached_property(repo: &Repo, commit: &Checksum, key: &str) -> Option<Value> {
    repo.read_commit_detached_metadata(commit)
        .await
        .unwrap()
        .and_then(|dict| dict.dict_get(key).cloned())
}

/// A dict that holds `ostrya.related` alone gives nothing to store under
/// `keep-detached-related=false`, so a destination with no `.commitmeta`
/// gets none.
#[test]
fn the_switch_stores_nothing_for_a_dict_that_holds_the_related_key_alone() {
    let tmp = TmpDir::new("pull-keep-related-alone");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.add_supplement(&c2, "layer/base", &c1).await.unwrap();
        assert_eq!(detached_keys(&src, &c2).await, ["ostrya.related"]);

        let (dst_dir, _dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let dst = with_keep_related(&dst_dir, "false").await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(
            !commitmeta_path(&dst_dir, &c2).exists(),
            "no detached metadata is written"
        );
        assert_eq!(
            dst.read_commit_detached_metadata(&c2).await.unwrap(),
            None,
            "which reads back as no metadata at all"
        );
    });
}

/// A guard holds the update lock, so the pull fails at the step that writes
/// detached metadata and refs. The pull keeps the marker of the commit that it
/// published, and writes no `.commitmeta` and no ref. The next pull completes
/// the commit and its detached metadata.
#[test]
fn a_pull_that_times_out_at_the_ref_step_keeps_its_markers() {
    let tmp = TmpDir::new("pull-ref-step-timeout");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
            .await
            .unwrap();
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        drop(dst);
        let config = dst_dir.join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("lock-timeout-secs=0\n");
        std::fs::write(&config, text).unwrap();
        let dst = Repo::open(&dst_dir).await.unwrap();

        let guard = dst.begin_update().await.unwrap();
        let opts = || PullOptions {
            refs: vec!["main".to_owned()],
            ..PullOptions::default()
        };
        let err = dst.pull_local(&src, opts()).await.unwrap_err();
        assert!(matches!(err, Error::LockTimeout { secs: 0 }), "{err:?}");
        assert!(
            dst.has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );
        assert!(has_partial_marker(&dst_dir, &c2), "the marker stays");
        assert!(
            !commitmeta_path(&dst_dir, &c2).exists(),
            "no detached metadata"
        );
        assert_eq!(
            dst.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
            None
        );
        guard.finish().await.unwrap();

        dst.pull_local(&src, opts()).await.unwrap();
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert_eq!(
            std::fs::read(commitmeta_path(&dst_dir, &c2)).unwrap(),
            std::fs::read(commitmeta_path(&src_dir, &c2)).unwrap()
        );
        assert_eq!(
            dst.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
            Some(c2)
        );
    });
}

/// One handle of a repository holds a guard, and a pull runs into a second
/// handle. The pull publishes its objects and waits at the step that writes
/// detached metadata and refs. With `lock-timeout-secs=-1`, it completes that
/// step after the guard finishes.
#[test]
fn a_pull_under_a_guard_publishes_its_objects_and_waits_at_the_ref_step() {
    let tmp = TmpDir::new("pull-under-guard");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
            .await
            .unwrap();
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        drop(dst);
        let config = dst_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(
            &config,
            text.replacen("[core]\n", "[core]\nlock-timeout-secs=-1\n", 1),
        )
        .unwrap();
        let a = Repo::open(&dst_dir).await.unwrap();
        let b = Repo::open(&dst_dir).await.unwrap();

        let guard = a.begin_update().await.unwrap();
        let mut task = spawn(async move {
            let opts = PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            };
            b.pull_local(&src, opts).await
        });
        wait_for_commit_under_guard(&a, &c2, &mut task).await;
        assert_eq!(a.resolve_ref_tip(&Ref::local("main")).await.unwrap(), None);
        assert!(has_partial_marker(&dst_dir, &c2), "the marker stays");
        assert!(
            !commitmeta_path(&dst_dir, &c2).exists(),
            "no detached metadata"
        );
        assert!(poll_once(&mut task).await.is_none(), "the pull waits");
        guard.finish().await.unwrap();

        within("the pull", task).await.unwrap();
        assert_eq!(
            a.resolve_ref_tip(&Ref::local("main")).await.unwrap(),
            Some(c2)
        );
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert_eq!(
            std::fs::read(commitmeta_path(&dst_dir, &c2)).unwrap(),
            std::fs::read(commitmeta_path(&src_dir, &c2)).unwrap()
        );
    });
}

/// Appends `[ex-ostrya] keep-detached-related=VALUE` to the config of the
/// repository at `dir`, and opens the repository again.
async fn with_keep_related(dir: &Path, value: &str) -> Repo {
    let config = dir.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!("\n[ex-ostrya]\nkeep-detached-related={value}\n"));
    std::fs::write(&config, text).unwrap();
    Repo::open(dir).await.unwrap()
}

/// Returns the keys of the stored detached metadata of a commit, in order.
async fn detached_keys(repo: &Repo, commit: &Checksum) -> Vec<String> {
    let Some(Value::Array(entries)) = repo.read_commit_detached_metadata(commit).await.unwrap()
    else {
        return Vec::new();
    };
    entries
        .iter()
        .map(|entry| entry.as_tuple().unwrap()[0].as_str().unwrap().to_owned())
        .collect()
}

/// With `keep-detached-related=false` in the destination, the pull drops
/// `ostrya.related` and stores each other property.
#[test]
fn the_switch_drops_the_related_key_and_keeps_the_rest() {
    let tmp = TmpDir::new("pull-keep-related-false");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
            .await
            .unwrap();
        src.add_supplement(&c2, "layer/base", &c1).await.unwrap();
        assert_eq!(
            detached_keys(&src, &c2).await,
            ["ostree.gpgsigs", "build.gc-roots", "ostrya.related"]
        );

        let (dst_dir, _dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let dst = with_keep_related(&dst_dir, "false").await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            dst.read_commit_detached_metadata(&c2).await.unwrap(),
            Some(two_property_metadata())
        );
    });
}

/// A dict that holds `ostrya.related` alone gives nothing to store under the
/// switch. The destination keeps the `.commitmeta` that it holds.
#[test]
fn the_switch_keeps_the_destinations_own_metadata() {
    let tmp = TmpDir::new("pull-keep-related-own");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        let local = dict_of("local.signature", "the destination's own");
        dst.write_commit_detached_metadata(&c2, Some(&local))
            .await
            .unwrap();
        let before = std::fs::read(commitmeta_path(&dst_dir, &c2)).unwrap();
        src.add_supplement(&c2, "layer/base", &c1).await.unwrap();
        assert_eq!(detached_keys(&src, &c2).await, ["ostrya.related"]);

        let dst = with_keep_related(&dst_dir, "false").await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(
            std::fs::read(commitmeta_path(&dst_dir, &c2)).unwrap(),
            before,
            "the destination's own detached metadata stands"
        );
    });
}

/// With the default switch, the pull stores the `.commitmeta` of the source
/// byte for byte, `ostrya.related` included. `true` gives the same result.
#[test]
fn the_default_switch_keeps_the_related_key() {
    for value in [None, Some("true")] {
        let tmp = TmpDir::new("pull-keep-related-default");
        block_on(async {
            let base = tmp.path();
            let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
            src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
                .await
                .unwrap();
            src.add_supplement(&c2, "layer/base", &c1).await.unwrap();

            let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
            let dst = match value {
                Some(value) => with_keep_related(&dst_dir, value).await,
                None => dst,
            };
            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            assert_eq!(
                std::fs::read(commitmeta_path(&dst_dir, &c2)).unwrap(),
                std::fs::read(commitmeta_path(&src_dir, &c2)).unwrap(),
                "{value:?}: the stored bytes are the source's, byte for byte"
            );
        });
    }
}

/// A switch that is not a boolean fails the pull before it reads the source.
/// The pull writes no object and no ref.
#[test]
fn a_switch_that_is_no_boolean_refuses_the_pull() {
    let tmp = TmpDir::new("pull-keep-related-malformed");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, _dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let dst = with_keep_related(&dst_dir, "maybe").await;

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Core(_)), "{err}");
        assert!(err.to_string().contains("keep-detached-related"), "{err}");
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(dst.list_objects().await.unwrap().is_empty());
    });
}

/// Returns an `a{sv}` with one string property.
fn dict_of(key: &str, value: &str) -> Value {
    Value::Array(vec![Value::Tuple(vec![
        Value::Str(key.to_owned()),
        Value::Variant(Box::new((
            Type::parse("s").unwrap(),
            Value::Str(value.to_owned()),
        ))),
    ])])
}

#[test]
fn a_localcache_repo_supplies_an_object_the_source_lacks() {
    let tmp = TmpDir::new("pull-localcache");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;

        // The cache holds all objects, and the source lacks one content
        // object.
        let (_cache_dir, cache) = make_repo(base, "cache", RepoMode::Archive).await;
        cache
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::FORCE_COPY,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        let content = src
            .traverse_commit(&c2, 0)
            .await
            .unwrap()
            .into_iter()
            .find(|name| name.ty == ostrya::ObjectType::File)
            .unwrap();
        std::fs::remove_file(
            src_dir
                .join("objects")
                .join(content.loose_path(RepoMode::Archive)),
        )
        .unwrap();

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                localcache_repos: vec![cache.clone()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(dst.has_object(content.ty, &content.checksum).await.unwrap());
    });
}

#[test]
fn a_localcache_supplied_dirtree_is_descended_into() {
    let tmp = TmpDir::new("pull-cache-dirtree");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;

        // The cache holds all objects, and the source lacks the dirtree of the
        // subdirectory. Only the cache can then name the objects under it.
        let (_cache_dir, cache) = make_repo(base, "cache", RepoMode::Archive).await;
        cache
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::FORCE_COPY,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        let dirtree = subdir_dirtree(&src, &c2).await;
        std::fs::remove_file(object_path(&src_dir, &dirtree, RepoMode::Archive)).unwrap();

        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                localcache_repos: vec![cache.clone()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        // The full tree arrives, with the content under the dirtree from the
        // cache, and the published commit is complete.
        let reached = cache.traverse_commit(&c2, 0).await.unwrap();
        for name in &reached {
            assert!(
                dst.has_object(name.ty, &name.checksum).await.unwrap(),
                "{name} missing from the destination"
            );
        }
        assert_eq!(object_names(&dst_dir).len(), reached.len());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));

        // Without a cache, no repository names the objects under the missing
        // dirtree. The pull cannot reach them, so it fails and publishes no
        // commit with a hole.
        let (bare_dir, bare) = make_repo(base, "dst2", RepoMode::Archive).await;
        let err = bare
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ObjectNotFound { .. }));
        assert!(bare.resolve_rev("main", true).await.unwrap().is_none());
        assert!(!has_partial_marker(&bare_dir, &c2));
    });
}

// --- interop with the ostree command ------------------------------------

#[cfg(target_os = "linux")]
#[test]
fn pulls_from_a_tool_built_repository_and_the_tool_reads_the_result() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("pull-interop");
    block_on(async {
        let base = tmp.path();
        let tree = base.join("v1");
        build_tree(&tree, b"hello interop\n");
        let src_dir = base.join("src");
        let src_arg = format!("--repo={}", src_dir.display());
        ostree(&[&src_arg, "init", "--mode=archive"]);
        let tip = String::from_utf8(ostree(&[
            &src_arg,
            "commit",
            "-b",
            "main",
            "--timestamp=2020-01-01 00:00:00 +0000",
            &format!("--tree=dir={}", tree.display()),
        ]))
        .unwrap()
        .trim()
        .to_owned();

        for (name, mode) in [
            ("dst-archive", RepoMode::Archive),
            ("dst-bare-user", RepoMode::BareUser),
        ] {
            let src = Repo::open(&src_dir).await.unwrap();
            let (dst_dir, dst) = make_repo(base, name, mode).await;
            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            let dst_arg = format!("--repo={}", dst_dir.display());
            // The `ostree` command resolves the ref, reads the tree, and
            // verifies each object that ostrya imported.
            let resolved = String::from_utf8(ostree(&[&dst_arg, "rev-parse", "main"])).unwrap();
            assert_eq!(resolved.trim(), tip, "{name}");
            ostree(&[&dst_arg, "fsck"]);
            let listing = String::from_utf8(ostree(&[&dst_arg, "ls", "-R", "main"])).unwrap();
            assert!(listing.contains("/hello.txt"), "{name}: {listing}");
            let content = ostree(&[&dst_arg, "cat", "main", "/hello.txt"]);
            assert_eq!(content, b"hello interop\n", "{name}");
        }
    });
}

#[cfg(target_os = "linux")]
#[test]
fn the_tool_validates_a_bare_family_cross_mode_clone() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("pull-interop-clone");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Bare).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        // bare and bare-user store the same payload for a regular file and
        // differ on the inode, so each regular file crosses on the clone path.
        // The `ostree` command checks the result of the inode policy of the
        // destination. Its fsck computes the checksum of each object again from
        // the stored form. For bare-user, that form is the payload plus the
        // `user.ostreemeta` that the clone wrote.
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        let dst_arg = format!("--repo={}", dst_dir.display());
        let resolved = String::from_utf8(ostree(&[&dst_arg, "rev-parse", "main"])).unwrap();
        assert_eq!(resolved.trim(), c2.to_hex());
        ostree(&[&dst_arg, "fsck"]);
        assert_eq!(
            ostree(&[&dst_arg, "cat", "main", "/hello.txt"]),
            b"hello two\n"
        );
        let listing = String::from_utf8(ostree(&[&dst_arg, "ls", "-R", "main"])).unwrap();
        assert!(listing.contains("/link -> hello.txt"), "{listing}");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn the_tool_pulls_from_a_repository_the_port_wrote() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("pull-interop-reverse");
    block_on(async {
        let base = tmp.path();
        let (src_dir, _src, _c1, c2) = source_repo(base, RepoMode::Archive).await;

        let dst_dir = base.join("tool-dst");
        let dst_arg = format!("--repo={}", dst_dir.display());
        ostree(&[&dst_arg, "init", "--mode=bare-user"]);
        ostree(&[&dst_arg, "pull-local", &src_dir.to_string_lossy(), "main"]);
        let resolved = String::from_utf8(ostree(&[&dst_arg, "rev-parse", "main"])).unwrap();
        assert_eq!(resolved.trim(), c2.to_hex());
        ostree(&[&dst_arg, "fsck"]);
    });
}

// --- signature verification ----------------------------------------------

/// The fixed ed25519 keypair that signs the signed sources.
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
/// A second public key, which stands for a key that the destination does not
/// trust.
const OTHER_PUBLIC_B64: &str = "8+dqdDZWIesQQO95CRCSoSm2543BNK7FgOVwPyuUquU=";

/// Creates a destination repository under `base/dst` with the remote `origin`
/// in its config. The `[remote]` section gets the keys of `extra`. A local
/// pull reads no URL, so the section states only the verification policy.
async fn dest_with_remote(base: &Path, extra: &str) -> Repo {
    let (path, repo) = make_repo(base, "dst", RepoMode::Archive).await;
    drop(repo);
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "\n[remote \"origin\"]\nurl=file:///dev/null\n{extra}"
    ));
    std::fs::write(&config, text).unwrap();
    Repo::open(&path).await.unwrap()
}

/// Pulls `main` from `src` into `dst` with the options of `opts`.
async fn pull_main_with(dst: &Repo, src: &Repo, opts: PullOptions) -> Result<(), Error> {
    dst.pull_local(
        src,
        PullOptions {
            refs: vec!["main".to_owned()],
            ..opts
        },
    )
    .await
    .map(|_| ())
}

/// Creates a destination as [`dest_with_remote`] does. The remote turns the
/// GPG check of the commits off and trusts the ed25519 key `public`.
async fn dest_trusting(base: &Path, public: &str) -> Repo {
    dest_with_remote(
        base,
        &format!("gpg-verify=false\nverification-ed25519-key={public}\n"),
    )
    .await
}

/// Returns the options of a pull of `main` under the remote `origin`, with
/// the signature policy `verify`.
fn origin_pull(verify: PullVerify) -> PullOptions {
    PullOptions {
        refs: vec!["main".to_owned()],
        remote: Some("origin".to_owned()),
        verify,
        ..PullOptions::default()
    }
}

/// Asserts that `dst` holds no local ref, no ref `origin:main`, not the
/// commit `commit`, and no object. Each caller pulls into an empty
/// destination, so an object in `dst` comes from the pull.
async fn assert_nothing_pulled(dst: &Repo, commit: &Checksum) {
    assert!(dst.list_refs(None).await.unwrap().is_empty());
    assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), None);
    assert!(!dst.has_object(ObjectType::Commit, commit).await.unwrap());
    assert!(dst.list_objects().await.unwrap().is_empty());
}

/// A local pull reads the verification keys of the remote section that it
/// names. If the config has no section for the remote, the pull checks
/// nothing, so a remote name can serve as a ref namespace alone.
#[test]
fn a_remote_with_no_section_checks_nothing() {
    let tmp = TmpDir::new("pull-local-verify-no-section");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_path, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// A remote section that leaves `gpg-verify` at its default, or sets it to
/// `true`, turns on the GPG check of the commits. The source commits carry no
/// signature, so the pull fails and imports nothing. A build without the GPG
/// engine refuses the check before it reads the source.
#[test]
fn the_gpg_verify_of_a_section_checks_the_commits() {
    let tmp = TmpDir::new("pull-local-verify-section-gpg");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        for extra in ["", "gpg-verify=true\n"] {
            let dst = dest_with_remote(base, extra).await;
            let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap_err();
            #[cfg(feature = "verify-gpg")]
            assert!(
                matches!(&err, Error::Signature(m)
                    if m.contains("GPG verification is enabled, but it carries no signature")),
                "{extra:?}: {err}"
            );
            #[cfg(not(feature = "verify-gpg"))]
            assert!(
                matches!(&err, Error::Unsupported(m) if m.contains("verify-gpg")),
                "{extra:?}: {err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
            drop(dst);
            std::fs::remove_dir_all(base.join("dst")).unwrap();
        }
    });
}

/// `gpg-verify-summary=true` in the remote section turns on the GPG check of
/// the summary of the source. The source publishes no summary, so the pull
/// fails and imports nothing.
#[test]
fn gpg_verify_summary_of_a_section_checks_the_summary() {
    let tmp = TmpDir::new("pull-local-verify-section-gpg-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_with_remote(base, "gpg-verify=false\ngpg-verify-summary=true\n").await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        #[cfg(feature = "verify-gpg")]
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary is published")),
            "{err}"
        );
        #[cfg(not(feature = "verify-gpg"))]
        assert!(
            matches!(&err, Error::Unsupported(m) if m.contains("verify-gpg")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
    });
}

/// `sign-verify` in the remote section turns on the sign-api check of the
/// commits. The pull refuses an unsigned commit and accepts it after the
/// trusted key signs it.
#[test]
fn sign_verify_of_a_section_checks_the_commits() {
    let tmp = TmpDir::new("pull-local-verify-section-sign");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\nsign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m)
                if m.contains("sign-api verification is enabled, but it carries no signature")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;

        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&c2, &signer).await.unwrap();
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// A pull refuses a commit with more than 64 signatures under the key of one
/// engine, also with a signature of the trusted key in the last place. The
/// pull writes no object and no ref.
#[test]
fn sign_verify_refuses_more_than_64_signatures_of_one_engine() {
    let tmp = TmpDir::new("pull-local-verify-sign-limit");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let payload = src
            .load_object_bytes(ObjectType::Commit, &c2)
            .await
            .unwrap();
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let mut dict = Value::Array(Vec::new());
        for i in 0..64u8 {
            ostrya::sign::append_signature(&mut dict, "ostree.sign.ed25519", vec![i; 64]).unwrap();
        }
        let valid = signer.sign(&payload).await.unwrap();
        ostrya::sign::append_signature(&mut dict, "ostree.sign.ed25519", valid).unwrap();
        src.write_commit_detached_metadata(&c2, Some(&dict))
            .await
            .unwrap();
        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\nsign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m)
                if m == "the signature dict holds more than 64 signatures under \
                         'ostree.sign.ed25519'"),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
    });
}

/// A remote of a `.conf` file of the remotes directory that the key of
/// `config` names gives its keys to the pull. The pull refuses an unsigned
/// commit and accepts it after the trusted key signs it.
#[test]
fn a_remote_of_the_remotes_dir_checks_the_commits() {
    let tmp = TmpDir::new("pull-local-remotes-dir");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (path, repo) = make_repo(base, "dst", RepoMode::Archive).await;
        drop(repo);
        let config = path.join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        text.push_str("\n[ex-ostrya]\nremotes-config-dir=remotes.d\n");
        std::fs::write(&config, text).unwrap();
        std::fs::create_dir(path.join("remotes.d")).unwrap();
        std::fs::write(
            path.join("remotes.d/origin.conf"),
            format!(
                "[remote \"origin\"]\nurl=file:///dev/null\ngpg-verify=false\n\
                 sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .unwrap();
        let dst = Repo::open(&path).await.unwrap();
        assert_eq!(
            dst.config()
                .section::<ostrya::config::remote::Group>("origin")
                .unwrap()
                .source(),
            ostrya::RemoteSource::File("origin.conf")
        );

        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m)
                if m.contains("sign-api verification is enabled, but it carries no signature")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;

        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&c2, &signer).await.unwrap();
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// `sign-verify-summary` in the remote section turns on the sign-api check
/// of the summary of the source. The pull refuses a summary with no
/// `summary.sig` and accepts it after the trusted key signs it.
#[test]
fn sign_verify_summary_of_a_section_checks_the_summary() {
    let tmp = TmpDir::new("pull-local-verify-section-sign-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\nsign-verify-summary=ed25519\n\
                 verification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary.sig")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;

        src.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// A field of `PullVerify` that is set wins over the key of the remote
/// section. `Some(false)` turns a configured check off, and `Some(true)`
/// turns on a check that the section turns off.
#[test]
fn a_set_field_wins_over_the_section() {
    let tmp = TmpDir::new("pull-local-verify-field-wins");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;

        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=true\nsign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let off = PullVerify {
            gpg: Some(false),
            sign: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, origin_pull(off)).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
        drop(dst);
        std::fs::remove_dir_all(base.join("dst")).unwrap();

        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\nsign-verify=false\nverification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let on = PullVerify {
            sign: Some(true),
            ..PullVerify::default()
        };
        let err = pull_main_with(&dst, &src, origin_pull(on))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m)
                if m.contains("sign-api verification is enabled, but it carries no signature")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
        drop(dst);
        std::fs::remove_dir_all(base.join("dst")).unwrap();

        // The source publishes no summary, so each summary check that
        // applies fails.
        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\ngpg-verify-summary=true\nsign-verify-summary=ed25519\n\
                 verification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let off = PullVerify {
            gpg_summary: Some(false),
            sign_summary: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, origin_pull(off)).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// If a local pull must verify, it reads the keys from the remote that it
/// names. The signed commits of the source pass under the key that signed
/// them. Under another key, the pull fails and imports nothing.
#[test]
fn a_local_pull_checks_the_commits_when_asked() {
    let tmp = TmpDir::new("pull-local-verify-asked");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&c1, &signer).await.unwrap();
        src.sign_commit(&c2, &signer).await.unwrap();

        let dst = dest_trusting(base, PUBLIC_B64).await;
        let asked = || PullOptions {
            remote: Some("origin".to_owned()),
            verify: PullVerify {
                sign: Some(true),
                ..PullVerify::default()
            },
            depth: -1,
            ..PullOptions::default()
        };
        pull_main_with(&dst, &src, asked()).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
        drop(dst);

        std::fs::remove_dir_all(base.join("dst")).unwrap();
        let dst = dest_trusting(base, OTHER_PUBLIC_B64).await;
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("is from a trusted key")),
            "{err}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(
            !dst.has_object(ostrya::ObjectType::Commit, &c2)
                .await
                .unwrap()
        );
    });
}

/// The switch applies after the signature verification, on the metadata of
/// the source. The verified pull passes, and the stored commit keeps its
/// signature and loses `ostrya.related`.
#[test]
fn the_switch_applies_after_the_signature_check() {
    let tmp = TmpDir::new("pull-local-switch-after-verify");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&c1, &signer).await.unwrap();
        src.sign_commit(&c2, &signer).await.unwrap();
        src.add_supplement(&c2, "layer/base", &c1).await.unwrap();
        assert_eq!(
            detached_keys(&src, &c2).await,
            ["ostree.sign.ed25519", "ostrya.related"]
        );

        let dst = dest_trusting(base, PUBLIC_B64).await;
        drop(dst);
        let dst = with_keep_related(&base.join("dst"), "false").await;
        let opts = PullOptions {
            remote: Some("origin".to_owned()),
            verify: PullVerify {
                sign: Some(true),
                ..PullVerify::default()
            },
            depth: -1,
            ..PullOptions::default()
        };
        pull_main_with(&dst, &src, opts).await.unwrap();

        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2),
            "the pull verified the signature and published the ref"
        );
        assert_eq!(
            detached_keys(&dst, &c2).await,
            ["ostree.sign.ed25519"],
            "and stored the signature without the related key"
        );
    });
}

/// The summary verification reads the `summary` and `summary.sig` of the
/// source repository. If the source publishes no signature, the error names
/// the missing file.
#[test]
fn a_local_pull_checks_the_source_summary_when_asked() {
    let tmp = TmpDir::new("pull-local-verify-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.regenerate_summary(&ostrya::SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..ostrya::SummaryOptions::default()
        })
        .await
        .unwrap();

        let dst = dest_trusting(base, PUBLIC_B64).await;
        let asked = || PullOptions {
            remote: Some("origin".to_owned()),
            verify: PullVerify {
                sign_summary: Some(true),
                ..PullVerify::default()
            },
            ..PullOptions::default()
        };
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary.sig")),
            "{err}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());

        src.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        pull_main_with(&dst, &src, asked()).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// Under the summary verification, a missing `summary` or `summary.sig` stops
/// the pull:
///
/// - With no `summary`, the pull does not open `summary.sig`. A directory
///   there would fail the open as a file that is not a regular file.
/// - With no `summary.sig`, the pull refuses the source. The pull reads
///   `summary` before `summary.sig`, so a sparse `summary` one byte past the
///   read cap of 64 MiB fails the read first.
#[test]
fn a_summary_check_refuses_a_missing_file() {
    let tmp = TmpDir::new("pull-local-verify-summary-missing");
    let base = tmp.path();
    block_on(async {
        let (src_path, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_trusting(base, PUBLIC_B64).await;
        let asked = || PullOptions {
            remote: Some("origin".to_owned()),
            verify: PullVerify {
                sign_summary: Some(true),
                ..PullVerify::default()
            },
            ..PullOptions::default()
        };

        std::fs::create_dir(src_path.join("summary.sig")).unwrap();
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary is published")),
            "{err}"
        );
        std::fs::remove_dir(src_path.join("summary.sig")).unwrap();

        let summary = std::fs::File::create(src_path.join("summary")).unwrap();
        summary.set_len((64 << 20) + 1).unwrap();
        drop(summary);
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m == "summary is larger than its cap of 67108864 bytes"),
            "{err}"
        );
        std::fs::write(src_path.join("summary"), b"").unwrap();
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary.sig is published")),
            "{err}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
    });
}

/// A local pull verifies the detached metadata that it keeps in place. If the
/// source holds no `.commitmeta`, the pull keeps the `.commitmeta` of the
/// destination and verifies that stored signature. If the source holds the
/// zero-length "no metadata" marker, the marker replaces the signature, so the
/// pull fails.
#[test]
fn a_local_pull_checks_the_metadata_it_leaves_in_place() {
    let tmp = TmpDir::new("pull-local-verify-stored-meta");
    let base = tmp.path();
    block_on(async {
        let (src_path, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&c1, &signer).await.unwrap();
        src.sign_commit(&c2, &signer).await.unwrap();

        let dst = dest_trusting(base, PUBLIC_B64).await;
        let asked = || PullOptions {
            remote: Some("origin".to_owned()),
            verify: PullVerify {
                sign: Some(true),
                ..PullVerify::default()
            },
            depth: -1,
            ..PullOptions::default()
        };
        pull_main_with(&dst, &src, asked()).await.unwrap();
        assert!(
            dst.read_commit_detached_metadata(&c2)
                .await
                .unwrap()
                .is_some()
        );

        // Delete the two signature files from the source. The copies in the
        // destination stay, so the second pull passes with them.
        for commit in [c1, c2] {
            let hex = commit.to_hex();
            let path = src_path
                .join("objects")
                .join(&hex[..2])
                .join(format!("{}.commitmeta", &hex[2..]));
            std::fs::remove_file(&path).unwrap();
        }
        pull_main_with(&dst, &src, asked()).await.unwrap();
        assert!(
            dst.read_commit_detached_metadata(&c2)
                .await
                .unwrap()
                .is_some()
        );

        // The source now holds the zero-length marker. A copy of it replaces
        // the signature of the destination, so the pull fails.
        src.write_commit_detached_metadata(&c2, None).await.unwrap();
        let err = pull_main_with(&dst, &src, asked()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("carries no signature")),
            "{err}"
        );
    });
}

/// The keys of each verification come from the config of a remote. If a pull
/// sets a verification and names no remote, it fails before it reads the
/// source. The `ostree` command refuses the same combination.
#[test]
fn a_check_without_a_remote_name_is_refused() {
    let tmp = TmpDir::new("pull-local-verify-no-remote");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_path, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = pull_main_with(
            &dst,
            &src,
            PullOptions {
                verify: PullVerify {
                    sign: Some(true),
                    ..PullVerify::default()
                },
                ..PullOptions::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m.contains("name a remote")),
            "{err}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
    });
}

// --- trust groups ----------------------------------------------------------

/// The secret key of [`OTHER_PUBLIC_B64`].
const OTHER_SECRET_B64: &str =
    "5ILWxT+l9G/u3h0BptRpmSi35C9uog7YDdD+Fp1Xk+Hz52p0NlYh6xBA73kJEJKhKbbnjcE0rsWA5XA/K5Sq5Q==";
/// Returns the keys of a trust group that trusts the ed25519 key
/// [`PUBLIC_B64`].
fn ed25519_group() -> String {
    format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n")
}

/// Creates a destination as [`dest_with_remote`] does. The remote section
/// holds `trust=t` and the keys of `extra`. The trust group
/// `[ex-ostrya trust "t"]` holds the keys of `group`.
async fn dest_with_trust(base: &Path, extra: &str, group: &str) -> Repo {
    dest_with_remote(
        base,
        &format!("trust=t\n{extra}[ex-ostrya trust \"t\"]\n{group}"),
    )
    .await
}

/// Removes the destination under `base/dst`.
fn remove_dst(dst: Repo, base: &Path) {
    drop(dst);
    std::fs::remove_dir_all(base.join("dst")).unwrap();
}

/// Pulls `main` of a source under `base` into a destination whose remote
/// names the trust group `group`, with no other verification key. `own` is a
/// key that the group trusts, and `other` is a key that it does not trust.
///
/// An unsigned commit and a commit of `other` are refused, and the pull
/// imports nothing. A commit of `own` is pulled.
async fn assert_the_group_checks_the_commits(
    base: &Path,
    group: &str,
    own: &dyn Signer,
    other: &dyn Signer,
) {
    let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
    let pull = || origin_pull(PullVerify::default());

    let dst = dest_with_trust(base, "", group).await;
    let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
    assert!(
        matches!(&err, Error::Signature(m)
            if m.contains("sign-api verification is enabled, but it carries no signature")),
        "{err}"
    );
    assert_nothing_pulled(&dst, &c2).await;

    src.sign_commit(&c2, other).await.unwrap();
    let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
    assert!(
        matches!(&err, Error::Signature(m) if m.contains("no sign-api signature is from a trusted key")),
        "{err}"
    );
    assert_nothing_pulled(&dst, &c2).await;

    src.write_commit_detached_metadata(&c2, None).await.unwrap();
    src.sign_commit(&c2, own).await.unwrap();
    pull_main_with(&dst, &src, pull()).await.unwrap();
    assert_eq!(
        dst.resolve_rev("origin:main", true).await.unwrap(),
        Some(c2)
    );
}

/// A remote with `trust=t` takes the keys of the commits from the trust group
/// `[ex-ostrya trust "t"]`, with an ed25519 group and with an spki group. The
/// pull refuses an unsigned commit and a commit of another key, and pulls a
/// commit of the key of the group. The remote leaves `gpg-verify` out, and
/// the pull makes no GPG check.
#[test]
fn a_trust_group_checks_the_commits_of_a_local_pull() {
    let tmp = TmpDir::new("pull-local-trust-commits");
    let base = tmp.path();
    block_on(async {
        let own = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let other = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        assert_the_group_checks_the_commits(base, &ed25519_group(), &own, &other).await;
    });
    #[cfg(feature = "sign-spki")]
    {
        use ostrya::SpkiSigner;
        let base = base.join("spki");
        std::fs::create_dir(&base).unwrap();
        block_on(async {
            let own = SpkiSigner::from_base64(SPKI_SECRET_B64).unwrap();
            let other = SpkiSigner::from_base64(SPKI_OTHER_SECRET_B64).unwrap();
            let group = format!(
                "sign-verify=spki\nverification-spki-key={}\n",
                ostrya::base64::encode(&own.public_key_der())
            );
            assert_the_group_checks_the_commits(&base, &group, &own, &other).await;
        });
    }
}

/// A P-256 secret key, base64 of the PKCS#8 DER.
#[cfg(feature = "sign-spki")]
const SPKI_SECRET_B64: &str = concat!(
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2L708EsnnzHER0SYasMNIUcG",
    "v63QapC/3kVsoPerzKGhRANCAATxfzfHKUPeJtyLTGMUoxHhvBS1NT9guWhUQPGiZRLZIcB8Wc3",
    "csdVU1iOiTRmbZGKJTtekOdEAbVRrx5HxIpst",
);
/// A second P-256 secret key, base64 of the PKCS#8 DER.
#[cfg(feature = "sign-spki")]
const SPKI_OTHER_SECRET_B64: &str = concat!(
    "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgU5tYPz/hTTxfsSTPOxD/H9U+",
    "IkBj5qWV4/H3D1NBfRChRANCAAQPyTr9rh2d6WiYOi3oxNiE3ppTP2g5JP2xX9D7rEKnzixp",
    "MqVuqA9XnzQr5GlCYd71m/D7BnYIqS4MytNawYrR",
);

/// A `trust` value that names no trust group, the empty value, and a value
/// with a `"` are refused before the pull reads the source.
#[test]
fn a_trust_value_that_names_no_group_is_refused() {
    let tmp = TmpDir::new("pull-local-trust-value");
    let base = tmp.path();
    block_on(async {
        let (src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        // The source has no ref directory, so a pull that read the source
        // before the refusal would fail on the ref.
        std::fs::rename(src_path.join("refs"), base.join("refs-aside")).unwrap();
        for (value, reason) in [
            (
                "nope",
                "[remote \"origin\"] trust=nope names no [ex-ostrya trust \"nope\"] group"
                    .to_owned(),
            ),
            (
                "",
                "malformed [remote \"origin\"] trust value '': the value names a trust \
                 group, is not empty, and holds no '\"' and no control character"
                    .to_owned(),
            ),
            (
                "a\"b",
                "malformed [remote \"origin\"] trust value 'a\"b': the value names a trust \
                 group, is not empty, and holds no '\"' and no control character"
                    .to_owned(),
            ),
        ] {
            let dst = dest_with_remote(
                base,
                &format!(
                    "trust={value}\n[ex-ostrya trust \"t\"]\n{}",
                    ed25519_group()
                ),
            )
            .await;
            let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m) if *m == reason),
                "{value:?}: {err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
            remove_dst(dst, base);
        }
    });
}

/// With a trust group, `Some(true)` in `gpg` or `sign` is refused before the
/// pull reads the source. `Some(false)` in `sign` turns the sign-api axis of
/// the group off, so the pull takes an unsigned commit.
#[test]
fn a_trust_group_takes_no_switch_that_turns_on_a_commit_check() {
    let tmp = TmpDir::new("pull-local-trust-switches");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_with_trust(base, "", &ed25519_group()).await;
        let gpg = PullVerify {
            gpg: Some(true),
            ..PullVerify::default()
        };
        let sign = PullVerify {
            sign: Some(true),
            ..PullVerify::default()
        };
        for (verify, check) in [(gpg, "the GPG check"), (sign, "the sign-api check")] {
            let err = pull_main_with(&dst, &src, origin_pull(verify))
                .await
                .unwrap_err();
            let reason = format!(
                "remote 'origin' takes its commit keys from [ex-ostrya trust \"t\"], so a \
                 pull cannot turn on {check} of the commits"
            );
            assert!(
                matches!(&err, Error::InvalidInput(m) if *m == reason),
                "{err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
        }

        let off = PullVerify {
            sign: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, origin_pull(off)).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// Beside `trust=t`, the remote section must not turn on a commit check, and
/// must hold no key source that no summary check reads. The pull refuses
/// each such key before it reads the source. `gpg-verify=false`,
/// `sign-verify=false`, and an empty `sign-verify` turn no check on, and the
/// pull takes a commit of the key of the group.
#[test]
fn a_trust_group_refuses_the_commit_keys_of_the_remote() {
    let tmp = TmpDir::new("pull-local-trust-remote-keys");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let head = "[remote \"origin\"] sets trust=t and";
        let commit_check = "the trust group sets the commit checks";
        for (extra, reason) in [
            (
                "gpg-verify=true\n".to_owned(),
                format!(
                    "{head} gpg-verify=true: {commit_check}, so set gpg-verify=false or remove the key"
                ),
            ),
            (
                "sign-verify=true\n".to_owned(),
                format!("{head} sign-verify=true: {commit_check}, so remove sign-verify"),
            ),
            (
                "sign-verify=ed25519\n".to_owned(),
                format!("{head} sign-verify=ed25519: {commit_check}, so remove sign-verify"),
            ),
            (
                "gpgkeypath=/nonexistent.gpg\n".to_owned(),
                format!(
                    "{head} gpgkeypath, and gpg-verify-summary is not true, so no check \
                     reads it"
                ),
            ),
            (
                format!("verification-ed25519-key={OTHER_PUBLIC_B64}\n"),
                format!(
                    "{head} holds 'verification-ed25519-key', and sign-verify-summary does \
                     not select ed25519, so no check reads it"
                ),
            ),
            (
                "sign-verify-summary=spki\nverification-ed25519-file=/nonexistent.keys\n"
                    .to_owned(),
                format!(
                    "{head} holds 'verification-ed25519-file', and sign-verify-summary does \
                     not select ed25519, so no check reads it"
                ),
            ),
        ] {
            let dst = dest_with_trust(base, &extra, &ed25519_group()).await;
            let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m) if *m == reason),
                "{extra:?}: {err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
            remove_dst(dst, base);
        }

        src.sign_commit(&c2, &Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        for extra in [
            "gpg-verify=false\n",
            "sign-verify=false\n",
            "sign-verify=\n",
        ] {
            let dst = dest_with_trust(base, extra, &ed25519_group()).await;
            pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap();
            assert_eq!(
                dst.resolve_rev("origin:main", true).await.unwrap(),
                Some(c2),
                "{extra:?}"
            );
            remove_dst(dst, base);
        }
    });
}

/// Beside `trust=t`, the summary keys of the remote set the summary check.
/// The group trusts key A, and the remote trusts key B for the summary. A
/// summary of B is accepted, and a summary of A is refused, so the summary
/// check does not take the key of the group.
///
/// The rule on the key sources of the remote reads the config, so
/// `sign_summary: Some(false)` over `sign-verify-summary=true` and its key is
/// accepted, and the pull checks no summary.
#[test]
fn a_trust_group_keeps_the_summary_check_of_the_remote() {
    let tmp = TmpDir::new("pull-local-trust-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let own = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let other = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        src.sign_commit(&c2, &own).await.unwrap();
        let summarize = || async {
            src.regenerate_summary(&SummaryOptions {
                last_modified: Some(FIXED_TS),
                ..SummaryOptions::default()
            })
            .await
            .unwrap();
        };
        summarize().await;
        src.sign_summary(&other).await.unwrap();

        let summary_keys =
            format!("sign-verify-summary=ed25519\nverification-ed25519-key={OTHER_PUBLIC_B64}\n");
        let dst = dest_with_trust(base, &summary_keys, &ed25519_group()).await;
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
        remove_dst(dst, base);

        summarize().await;
        src.sign_summary(&own).await.unwrap();
        let dst = dest_with_trust(base, &summary_keys, &ed25519_group()).await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no sign-api signature is from a trusted key")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
        remove_dst(dst, base);

        // An unsigned summary: the check that the config turns on refuses it,
        // and the override turns the check off.
        summarize().await;
        let dst = dest_with_trust(
            base,
            &format!("sign-verify-summary=true\nverification-ed25519-key={OTHER_PUBLIC_B64}\n"),
            &ed25519_group(),
        )
        .await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary.sig")),
            "{err}"
        );
        let off = PullVerify {
            sign_summary: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, origin_pull(off)).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
    });
}

/// Beside `trust=t`, a summary key of the remote that is not valid is
/// refused before the pull reads a key source of the group. The group names
/// a key file that does not exist, so a read of it gives a different error.
#[test]
fn a_trust_group_refuses_a_malformed_summary_key_before_it_reads_keys() {
    let tmp = TmpDir::new("pull-local-trust-summary-key");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_with_trust(
            base,
            "gpg-verify=false\ngpg-verify-summary=maybe\n",
            "sign-verify=ed25519\nverification-ed25519-file=/nonexistent/keys\n",
        )
        .await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Core(_))
                && err.to_string().contains(
                    "value 'maybe' for remote \"origin\".gpg-verify-summary is not a boolean"
                ),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
    });
}

// --- the trust group option -------------------------------------------------

/// Creates a destination repository under `base/dst` with no remote section.
/// The config holds the trust group `[ex-ostrya trust "t"]` with the keys of
/// `group`.
async fn dest_with_group(base: &Path, group: &str) -> Repo {
    let (path, repo) = make_repo(base, "dst", RepoMode::Archive).await;
    drop(repo);
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!("\n[ex-ostrya trust \"t\"]\n{group}"));
    std::fs::write(&config, text).unwrap();
    Repo::open(&path).await.unwrap()
}

/// Returns the options of a pull of `main` with the trust group `group`, the
/// remote `remote`, and the signature policy `verify`.
fn group_pull(group: &str, remote: Option<&str>, verify: PullVerify) -> PullOptions {
    PullOptions {
        refs: vec!["main".to_owned()],
        remote: remote.map(str::to_owned),
        verify,
        trust_group: Some(group.to_owned()),
        ..PullOptions::default()
    }
}

/// Pulls `main` of a source under `base` with the trust group option `t` and
/// no remote. The config holds the group with the keys of `group`, and no
/// remote section. `own` is a key that the group trusts, and `other` is a key
/// that it does not trust.
///
/// An unsigned commit and a commit of `other` are refused, and the pull
/// imports nothing. A commit of `own` is pulled into the local ref `main`.
/// A pull under the remote `origin`, which has no section, writes the ref
/// `origin:main`.
async fn assert_the_option_checks_the_commits(
    base: &Path,
    group: &str,
    own: &dyn Signer,
    other: &dyn Signer,
) {
    let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
    let pull = || group_pull("t", None, PullVerify::default());

    let dst = dest_with_group(base, group).await;
    let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
    assert!(
        matches!(&err, Error::Signature(m)
            if m.contains("sign-api verification is enabled, but it carries no signature")),
        "{err}"
    );
    assert_nothing_pulled(&dst, &c2).await;

    src.sign_commit(&c2, other).await.unwrap();
    let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
    assert!(
        matches!(&err, Error::Signature(m) if m.contains("no sign-api signature is from a trusted key")),
        "{err}"
    );
    assert_nothing_pulled(&dst, &c2).await;

    src.write_commit_detached_metadata(&c2, None).await.unwrap();
    src.sign_commit(&c2, own).await.unwrap();
    pull_main_with(&dst, &src, pull()).await.unwrap();
    assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
    assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), None);
    remove_dst(dst, base);

    let dst = dest_with_group(base, group).await;
    pull_main_with(
        &dst,
        &src,
        group_pull("t", Some("origin"), PullVerify::default()),
    )
    .await
    .unwrap();
    assert_eq!(
        dst.resolve_rev("origin:main", true).await.unwrap(),
        Some(c2)
    );
    assert_eq!(dst.resolve_rev("main", true).await.unwrap(), None);
}

/// The trust group option of a local pull takes the keys of the commits from
/// the group, with an ed25519 group and with an spki group. The pull needs no
/// remote. It refuses an unsigned commit and a commit of another key, and
/// pulls a commit of the key of the group.
#[test]
fn the_trust_group_option_checks_the_commits_of_a_local_pull() {
    let tmp = TmpDir::new("pull-local-trust-option-commits");
    let base = tmp.path();
    block_on(async {
        let own = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let other = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        assert_the_option_checks_the_commits(base, &ed25519_group(), &own, &other).await;
    });
    #[cfg(feature = "sign-spki")]
    {
        use ostrya::SpkiSigner;
        let base = base.join("spki");
        std::fs::create_dir(&base).unwrap();
        block_on(async {
            let own = SpkiSigner::from_base64(SPKI_SECRET_B64).unwrap();
            let other = SpkiSigner::from_base64(SPKI_OTHER_SECRET_B64).unwrap();
            let group = format!(
                "sign-verify=spki\nverification-spki-key={}\n",
                ostrya::base64::encode(&own.public_key_der())
            );
            assert_the_option_checks_the_commits(&base, &group, &own, &other).await;
        });
    }
}

/// The trust group option wins over the key `trust` of the remote, and the
/// pull does not read the key. A remote whose key names a group of another
/// key refuses the commit without the option, and the option takes the
/// commit. A key that names no group and an empty key are not read.
#[test]
fn the_trust_group_option_wins_over_the_remote_key() {
    let tmp = TmpDir::new("pull-local-trust-option-wins");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.sign_commit(&c2, &Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        let groups = format!(
            "[ex-ostrya trust \"other\"]\nsign-verify=ed25519\n\
             verification-ed25519-key={OTHER_PUBLIC_B64}\n\
             [ex-ostrya trust \"t\"]\n{}",
            ed25519_group()
        );

        let dst = dest_with_remote(base, &format!("gpg-verify=false\ntrust=other\n{groups}")).await;
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no sign-api signature is from a trusted key")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
        pull_main_with(
            &dst,
            &src,
            group_pull("t", Some("origin"), PullVerify::default()),
        )
        .await
        .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
        remove_dst(dst, base);

        for key in ["trust=nope\n", "trust=\n"] {
            let dst = dest_with_remote(base, &format!("{key}{groups}")).await;
            pull_main_with(
                &dst,
                &src,
                group_pull("t", Some("origin"), PullVerify::default()),
            )
            .await
            .unwrap();
            assert_eq!(
                dst.resolve_rev("origin:main", true).await.unwrap(),
                Some(c2),
                "{key:?}"
            );
            remove_dst(dst, base);
        }
    });
}

/// The trust group option refuses a name that names no group, the empty
/// name, and a name with a `"` or a control character, with
/// [`Error::InvalidInput`]. It refuses a group that fails the check of a trust
/// group with [`Error::InvalidFormat`]. Each refusal comes before the pull
/// reads the source.
#[test]
fn the_trust_group_option_refuses_a_bad_name() {
    let tmp = TmpDir::new("pull-local-trust-option-name");
    let base = tmp.path();
    block_on(async {
        let (src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        // The source has no ref directory, so a pull that read the source
        // before the refusal would fail on the ref.
        std::fs::rename(src_path.join("refs"), base.join("refs-aside")).unwrap();
        let dst = dest_with_group(base, &ed25519_group()).await;
        let malformed = |name: &str| {
            format!(
                "malformed trust group name '{name}': the name is not empty, and holds no \
                 '\"' and no control character"
            )
        };
        for (name, reason) in [
            (
                "nope",
                "the pull names the trust group 'nope', and the config has no \
                 [ex-ostrya trust \"nope\"] group"
                    .to_owned(),
            ),
            ("", malformed("")),
            ("a\"b", malformed("a\"b")),
            ("a\nb", malformed("a\nb")),
        ] {
            for remote in [None, Some("origin")] {
                let err =
                    pull_main_with(&dst, &src, group_pull(name, remote, PullVerify::default()))
                        .await
                        .unwrap_err();
                assert!(
                    matches!(&err, Error::InvalidInput(m) if *m == reason),
                    "{name:?} {remote:?}: {err}"
                );
                assert_nothing_pulled(&dst, &c2).await;
            }
        }
        remove_dst(dst, base);

        let dst = dest_with_group(
            base,
            &format!("{}gpg-verify-summary=true\n", ed25519_group()),
        )
        .await;
        let err = pull_main_with(&dst, &src, group_pull("t", None, PullVerify::default()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidFormat(m)
                if m == "[ex-ostrya trust \"t\"] holds 'gpg-verify-summary', and a trust \
                         group sets a commit policy alone"),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
    });
}

/// With the trust group option, `Some(true)` in `gpg` or `sign` is refused
/// before the pull reads the source, with no remote and with a remote that
/// has no section. `Some(false)` in `sign` turns the sign-api axis of the
/// group off, so the pull takes an unsigned commit.
#[test]
fn the_trust_group_option_takes_no_switch_that_turns_on_a_commit_check() {
    let tmp = TmpDir::new("pull-local-trust-option-switches");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dst = dest_with_group(base, &ed25519_group()).await;
        let gpg = PullVerify {
            gpg: Some(true),
            ..PullVerify::default()
        };
        let sign = PullVerify {
            sign: Some(true),
            ..PullVerify::default()
        };
        for (verify, check) in [(gpg, "the GPG check"), (sign, "the sign-api check")] {
            for remote in [None, Some("origin")] {
                let err = pull_main_with(&dst, &src, group_pull("t", remote, verify))
                    .await
                    .unwrap_err();
                let reason = format!(
                    "the pull takes its commit keys from [ex-ostrya trust \"t\"], so it \
                     cannot turn on {check} of the commits"
                );
                assert!(
                    matches!(&err, Error::InvalidInput(m) if *m == reason),
                    "{remote:?}: {err}"
                );
                assert_nothing_pulled(&dst, &c2).await;
            }
        }

        let off = PullVerify {
            sign: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, group_pull("t", None, off))
            .await
            .unwrap();
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
    });
}

/// With the trust group option, the section of the remote must not turn on a
/// commit check, and must hold no key source that no summary check reads.
/// The section holds no key `trust`. The pull refuses each such key before
/// it reads the source. An absent `gpg-verify`, `gpg-verify=false`, and
/// `sign-verify=false` turn no check on, and the pull takes a commit of the
/// key of the group.
#[test]
fn the_trust_group_option_refuses_the_commit_keys_of_the_remote() {
    let tmp = TmpDir::new("pull-local-trust-option-remote-keys");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let group = format!("[ex-ostrya trust \"t\"]\n{}", ed25519_group());
        let head = "the pull takes its commit keys from [ex-ostrya trust \"t\"], and \
                    [remote \"origin\"]";
        let commit_check = "the trust group sets the commit checks";
        for (extra, reason) in [
            (
                "gpg-verify=true\n".to_owned(),
                format!(
                    "{head} sets gpg-verify=true: {commit_check}, so set gpg-verify=false or \
                     remove the key"
                ),
            ),
            (
                "sign-verify=true\n".to_owned(),
                format!("{head} sets sign-verify=true: {commit_check}, so remove sign-verify"),
            ),
            (
                "sign-verify=ed25519\n".to_owned(),
                format!("{head} sets sign-verify=ed25519: {commit_check}, so remove sign-verify"),
            ),
            (
                "gpgkeypath=/nonexistent.gpg\n".to_owned(),
                format!(
                    "{head} sets gpgkeypath, and gpg-verify-summary is not true, so no check \
                     reads it"
                ),
            ),
            (
                format!("verification-ed25519-key={OTHER_PUBLIC_B64}\n"),
                format!(
                    "{head} holds 'verification-ed25519-key', and sign-verify-summary does \
                     not select ed25519, so no check reads it"
                ),
            ),
            (
                "sign-verify-summary=spki\nverification-ed25519-file=/nonexistent.keys\n"
                    .to_owned(),
                format!(
                    "{head} holds 'verification-ed25519-file', and sign-verify-summary does \
                     not select ed25519, so no check reads it"
                ),
            ),
        ] {
            let dst = dest_with_remote(base, &format!("{extra}{group}")).await;
            let err = pull_main_with(
                &dst,
                &src,
                group_pull("t", Some("origin"), PullVerify::default()),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m) if *m == reason),
                "{extra:?}: {err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
            remove_dst(dst, base);
        }

        src.sign_commit(&c2, &Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        for extra in ["", "gpg-verify=false\n", "sign-verify=false\n"] {
            let dst = dest_with_remote(base, &format!("{extra}{group}")).await;
            pull_main_with(
                &dst,
                &src,
                group_pull("t", Some("origin"), PullVerify::default()),
            )
            .await
            .unwrap();
            assert_eq!(
                dst.resolve_rev("origin:main", true).await.unwrap(),
                Some(c2),
                "{extra:?}"
            );
            remove_dst(dst, base);
        }
    });
}

/// With the trust group option and no remote, the pull checks no summary: a
/// source with an unsigned summary and a source with a summary of a key that
/// no config trusts are pulled with no summary field set. `Some(true)` in a
/// summary field needs a remote, and `Some(false)` is accepted.
#[test]
fn the_trust_group_option_with_no_remote_checks_no_summary() {
    let tmp = TmpDir::new("pull-local-trust-option-no-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.sign_commit(&c2, &Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        src.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();

        let dst = dest_with_group(base, &ed25519_group()).await;
        for (field, verify) in [
            (
                "gpg_summary",
                PullVerify {
                    gpg_summary: Some(true),
                    ..PullVerify::default()
                },
            ),
            (
                "sign_summary",
                PullVerify {
                    sign_summary: Some(true),
                    ..PullVerify::default()
                },
            ),
        ] {
            let err = pull_main_with(&dst, &src, group_pull("t", None, verify))
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::Pull(m)
                    if m == "a signature check takes its keys from a remote's \
                             configuration, so the pull has to name a remote"),
                "{field}: {err}"
            );
            assert_nothing_pulled(&dst, &c2).await;
        }

        pull_main_with(&dst, &src, group_pull("t", None, PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
        remove_dst(dst, base);

        src.sign_summary(&Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap())
            .await
            .unwrap();
        let dst = dest_with_group(base, &ed25519_group()).await;
        pull_main_with(&dst, &src, group_pull("t", None, PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
        remove_dst(dst, base);

        let dst = dest_with_group(base, &ed25519_group()).await;
        let off = PullVerify {
            sign_summary: Some(false),
            ..PullVerify::default()
        };
        pull_main_with(&dst, &src, group_pull("t", None, off))
            .await
            .unwrap();
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
    });
}

/// With the trust group option, the summary keys of the remote set the
/// summary check. The group trusts key A, and the remote trusts key B for
/// the summary. A summary of B is accepted, and a summary of A is refused.
#[test]
fn the_trust_group_option_keeps_the_summary_check_of_the_remote() {
    let tmp = TmpDir::new("pull-local-trust-option-summary");
    let base = tmp.path();
    block_on(async {
        let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let own = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let other = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        src.sign_commit(&c2, &own).await.unwrap();
        let summarize = || async {
            src.regenerate_summary(&SummaryOptions {
                last_modified: Some(FIXED_TS),
                ..SummaryOptions::default()
            })
            .await
            .unwrap();
        };
        let remote = format!(
            "sign-verify-summary=ed25519\nverification-ed25519-key={OTHER_PUBLIC_B64}\n\
             [ex-ostrya trust \"t\"]\n{}",
            ed25519_group()
        );
        let pull = || group_pull("t", Some("origin"), PullVerify::default());

        summarize().await;
        src.sign_summary(&other).await.unwrap();
        let dst = dest_with_remote(base, &remote).await;
        pull_main_with(&dst, &src, pull()).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(c2)
        );
        remove_dst(dst, base);

        summarize().await;
        src.sign_summary(&own).await.unwrap();
        let dst = dest_with_remote(base, &remote).await;
        let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no sign-api signature is from a trusted key")),
            "{err}"
        );
        assert_nothing_pulled(&dst, &c2).await;
    });
}

/// The durability options change the sync calls of a pull and no byte that it
/// writes. Each combination of the two options gives the same objects, the
/// same refs, and the same statistics. This is true for linked objects
/// (`archive` to `archive`) and for re-ingested objects (`archive` to
/// `bare-user`). The CLI tests read the sync calls under `strace`.
#[test]
fn pull_local_durability_options_change_no_byte() {
    let tmp = TmpDir::new("pull-durability");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        for mode in [RepoMode::Archive, RepoMode::BareUser] {
            let mut answer = None;
            for (disable_fsync, per_object_fsync) in
                [(false, false), (true, false), (false, true), (true, true)]
            {
                let name = format!("dst-{mode:?}-{disable_fsync}-{per_object_fsync}");
                let (dst_dir, dst) = make_repo(base, &name, mode).await;
                let stats = dst
                    .pull_local(
                        &src,
                        PullOptions {
                            refs: vec!["main".to_owned()],
                            disable_fsync,
                            per_object_fsync,
                            ..PullOptions::default()
                        },
                    )
                    .await
                    .unwrap();
                // The elapsed time is the only figure that a second run
                // changes.
                let seen = (
                    file_inventory(&dst_dir, "objects"),
                    dst.list_refs(None).await.unwrap(),
                    ostrya::PullStats {
                        elapsed: std::time::Duration::ZERO,
                        ..stats
                    },
                );
                match &answer {
                    None => answer = Some(seen),
                    Some(first) => assert_eq!(
                        &seen, first,
                        "{mode:?} disable_fsync={disable_fsync} \
                         per_object_fsync={per_object_fsync} changed what the pull wrote",
                    ),
                }
            }
        }
    });
}

/// A local pull takes no subpath. It refuses the option before it reads the
/// source, and imports nothing.
#[test]
fn a_local_pull_refuses_subpaths() {
    let tmp = TmpDir::new("pull-subpath-refused");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    subpaths: vec!["/".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(dst.list_objects().await.unwrap().is_empty());
    });
}

/// A local pull refuses a depth less than -1 before it reads the source, and
/// imports nothing.
#[test]
fn a_local_pull_refuses_a_depth_below_minus_one() {
    let tmp = TmpDir::new("pull-depth-refused");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        for depth in [-2, -3, i32::MIN] {
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        depth,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap_err();
            match &err {
                Error::InvalidInput(msg) => {
                    assert!(msg.contains(&format!("depth {depth} is below -1")), "{msg}")
                }
                other => panic!("{depth}: {other:?}"),
            }
        }
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(dst.list_objects().await.unwrap().is_empty());
    });
}

/// Returns a listed delta. Each byte names the checksum of 32 equal bytes,
/// and `None` is a delta from scratch.
fn listed_delta(from: Option<u8>, to: u8, digest: u8) -> AdvertisedDelta {
    AdvertisedDelta {
        from: from.map(|byte| Checksum::from_bytes([byte; 32])),
        to: Checksum::from_bytes([to; 32]),
        superblock: Checksum::from_bytes([digest; 32]),
    }
}

/// A local pull refuses a `static_deltas` list that it cannot take before it
/// reads the source: two digests for one delta and `disable_static_deltas`
/// with `InvalidInput`, subpaths with `Unsupported` before the list check,
/// and an invalid collection ref name with `InvalidRefspec`. It writes no
/// object, no ref, no state, and no staging directory.
#[test]
fn a_local_pull_refuses_a_static_delta_list_it_cannot_take() {
    let tmp = TmpDir::new("pull-static-delta-list-refused");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let inventory = |dir: &Path| {
            let mut out = file_inventory(dir, "objects");
            out.extend(file_inventory(dir, "refs"));
            out.extend(file_inventory(dir, "state"));
            out
        };
        let before = inventory(&dst_dir);
        let main = || PullOptions {
            refs: vec!["main".to_owned()],
            ..PullOptions::default()
        };
        let two_digests = format!(
            "static delta {}-{} is listed with two superblock digests",
            Checksum::from_bytes([1; 32]).to_hex(),
            Checksum::from_bytes([2; 32]).to_hex()
        );
        let cases = [
            (
                PullOptions {
                    static_deltas: Some(vec![
                        listed_delta(Some(1), 2, 3),
                        listed_delta(Some(1), 2, 4),
                    ]),
                    ..main()
                },
                Error::InvalidInput(two_digests),
            ),
            (
                PullOptions {
                    static_deltas: Some(vec![listed_delta(Some(1), 2, 3)]),
                    disable_static_deltas: true,
                    ..main()
                },
                Error::InvalidInput(
                    "a pull with static_deltas takes no disable_static_deltas option".to_owned(),
                ),
            ),
            (
                PullOptions {
                    static_deltas: Some(vec![
                        listed_delta(Some(1), 2, 3),
                        listed_delta(Some(1), 2, 4),
                    ]),
                    subpaths: vec!["/".to_owned()],
                    ..main()
                },
                Error::Unsupported("a local pull takes no subpath".to_owned()),
            ),
            (
                PullOptions {
                    refs: vec![format!("@{COLLECTION}:a:b")],
                    no_ref_writes: true,
                    static_deltas: Some(vec![listed_delta(Some(1), 2, 3)]),
                    ..PullOptions::default()
                },
                Error::InvalidRefspec(format!("@{COLLECTION}:a:b")),
            ),
        ];
        for (opts, expected) in cases {
            let err = dst.pull_local(&src, opts).await.unwrap_err();
            match (&expected, &err) {
                (Error::InvalidInput(want), Error::InvalidInput(got))
                | (Error::Unsupported(want), Error::Unsupported(got))
                | (Error::InvalidRefspec(want), Error::InvalidRefspec(got)) => {
                    assert_eq!(got, want)
                }
                _ => panic!("{expected:?}: {err:?}"),
            }
        }
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(dst.list_objects().await.unwrap().is_empty());
        assert_eq!(inventory(&dst_dir), before);
        let staging = std::fs::read_dir(dst_dir.join("tmp"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|name| name.starts_with("staging-"))
            .collect::<Vec<_>>();
        assert!(staging.is_empty(), "{staging:?}");
    });
}

/// A local pull of a requested ref name that fails the ref-name rule gives
/// `InvalidRefspec`, and writes no object, no ref, and no state.
#[test]
fn a_local_pull_refuses_a_requested_name_outside_the_ref_name_rule() {
    let tmp = TmpDir::new("pull-name-rule");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let inventory = |dir: &Path| {
            let mut out = file_inventory(dir, "objects");
            out.extend(file_inventory(dir, "refs"));
            out.extend(file_inventory(dir, "state"));
            out
        };
        let before = inventory(&dst_dir);
        for name in ["a b", "a*", "-a", "a/.b", "a:b:c"] {
            let opts = PullOptions {
                refs: vec![name.to_owned()],
                ..PullOptions::default()
            };
            match dst.pull_local(&src, opts).await {
                Err(Error::InvalidRefspec(got)) => assert_eq!(got, name),
                other => panic!("{name:?}: {other:?}"),
            }
            assert_eq!(inventory(&dst_dir), before, "{name:?}");
        }
    });
}

// --- static deltas -------------------------------------------------------

/// Generates a delta in `repo` with a fixed timestamp under `opts`, and
/// returns its directory.
async fn delta_with(
    repo: &Repo,
    from: Option<&Checksum>,
    to: &Checksum,
    opts: DeltaOptions,
) -> PathBuf {
    let dir = repo
        .generate_static_delta(
            from,
            to,
            &DeltaOptions {
                timestamp: Some(FIXED_TS),
                ..opts
            },
        )
        .await
        .unwrap();
    repo.path().join(dir)
}

/// Regenerates the summary of `repo` with a fixed timestamp.
async fn summarize(repo: &Repo) {
    repo.regenerate_summary(&SummaryOptions {
        last_modified: Some(FIXED_TS),
        ..SummaryOptions::default()
    })
    .await
    .unwrap();
}

/// Creates an archive source as [`source_repo`] does, with the from-scratch
/// delta to the second commit, its index, and a summary. Returns the values of
/// [`source_repo`] and the directory of the delta.
async fn delta_source(base: &Path) -> (PathBuf, Repo, Checksum, Checksum, PathBuf) {
    let (path, repo, c1, c2) = source_repo(base, RepoMode::Archive).await;
    let dir = delta_with(&repo, None, &c2, DeltaOptions::default()).await;
    repo.reindex_static_deltas().await.unwrap();
    summarize(&repo).await;
    (path, repo, c1, c2, dir)
}

/// Returns the options of a pull of `main` that requires static deltas.
fn required(flags: PullFlags) -> PullOptions {
    PullOptions {
        refs: vec!["main".to_owned()],
        flags,
        require_static_deltas: true,
        ..PullOptions::default()
    }
}

/// Creates a destination under `base/<name>` that holds `commit` of `src`
/// complete, with no ref.
async fn dst_holding(base: &Path, name: &str, src: &Repo, commit: &Checksum) -> (PathBuf, Repo) {
    let (path, dst) = make_repo(base, name, RepoMode::BareUser).await;
    hold_commit(&dst, src, commit).await;
    (path, dst)
}

/// Pulls `commit` of `src` into `dst` complete, with its attachments. The
/// operand is the checksum of the commit, which writes no ref, so `dst` keeps
/// no ref.
async fn hold_commit(dst: &Repo, src: &Repo, commit: &Checksum) {
    dst.pull_local(
        src,
        PullOptions {
            refs: vec![commit.to_hex()],
            ..PullOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(dst.list_refs(None).await.unwrap().is_empty());
}

/// Returns the sum of the sizes of the files under `dir`.
fn tree_size(dir: &Path) -> u64 {
    let mut total = 0;
    for entry in std::fs::read_dir(dir).unwrap().flatten() {
        let meta = entry.metadata().unwrap();
        total += if meta.is_dir() {
            tree_size(&entry.path())
        } else {
            meta.len()
        };
    }
    total
}

/// Asserts that a failed pull left `dst` with no ref, no object, and no marker
/// for `commit`.
async fn assert_nothing_left(dst_dir: &Path, dst: &Repo, commit: &Checksum) {
    assert!(dst.list_refs(None).await.unwrap().is_empty());
    assert!(dst.list_objects().await.unwrap().is_empty());
    assert!(!has_partial_marker(dst_dir, commit));
}

/// By default, a local pull reads no delta. A source with a corrupt and
/// unreadable delta tree gives the same pull as with deltas disabled.
#[test]
fn a_local_pull_reads_no_delta_by_default() {
    let tmp = TmpDir::new("pull-delta-default");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2, dir) = delta_source(base).await;
        std::fs::write(dir.join("superblock"), b"not a superblock").unwrap();
        let deltas = src_dir.join("deltas");
        std::fs::set_permissions(&deltas, std::fs::Permissions::from_mode(0o000)).unwrap();
        for (name, disable_static_deltas) in [("plain", false), ("disabled", true)] {
            let (_dst_dir, dst) = make_repo(base, name, RepoMode::BareUser).await;
            let stats = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        disable_static_deltas,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(stats.delta_parts, 0, "{name}");
            assert_eq!(stats.metadata_fetched, 0, "{name}");
            assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        }
        std::fs::set_permissions(&deltas, std::fs::Permissions::from_mode(0o755)).unwrap();
    });
}

/// A pull that requires static deltas applies the from-scratch delta of the
/// source. It stores the same objects as a plain import, the commit is
/// complete, and the counts are those of a fetch.
#[test]
fn a_required_delta_applies_from_scratch() {
    let tmp = TmpDir::new("pull-delta-scratch");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2, dir) = delta_source(base).await;
        let (_plain_dir, plain) = make_repo(base, "plain", RepoMode::BareUser).await;
        pull_main(&plain, &src, PullFlags::empty()).await;

        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(
            dst.list_objects().await.unwrap(),
            plain.list_objects().await.unwrap()
        );
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        let index_dir = src_dir.join("delta-indexes");
        assert_eq!(
            PullStats {
                elapsed: std::time::Duration::ZERO,
                ..stats
            },
            PullStats {
                metadata_imported: stats.metadata_imported,
                content_imported: stats.content_imported,
                content_bytes_written: stats.content_bytes_written,
                metadata_fetched: 2,
                content_fetched: 0,
                delta_parts: 1,
                bytes_transferred: tree_size(&dir) + tree_size(&index_dir),
                ..PullStats::default()
            }
        );
    });
}

/// A destination that holds the source commit of a from-to delta takes that
/// delta. This is true with or without a remote name, and for each ref that
/// it holds.
#[test]
fn a_required_from_to_delta_applies() {
    let tmp = TmpDir::new("pull-delta-from-to");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dir = delta_with(&src, Some(&c1), &c2, DeltaOptions::default()).await;
        summarize(&src).await;
        for remote in [None, Some("origin")] {
            let name = format!("dst-{}", remote.unwrap_or("local"));
            let (_dst_dir, dst) = dst_holding(base, &name, &src, &c1).await;
            let stats = dst
                .pull_local(
                    &src,
                    PullOptions {
                        remote: remote.map(str::to_owned),
                        ..required(PullFlags::empty())
                    },
                )
                .await
                .unwrap();
            assert_eq!(stats.delta_parts, 1, "{remote:?}");
            // The summary lists the delta and the source publishes no index.
            // The read of the index finds nothing, and the count still
            // includes it.
            assert_eq!(stats.metadata_fetched, 2, "{remote:?}");
            assert_eq!(stats.bytes_transferred, tree_size(&dir), "{remote:?}");
            assert_eq!(stats.content_bytes_unpacked, 0, "{remote:?}");
            assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
            assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        }
    });
}

/// If no advertised delta makes the commit from what the destination holds, a
/// pull that requires static deltas fails and writes nothing.
#[test]
fn a_required_delta_that_is_not_published_is_refused() {
    let tmp = TmpDir::new("pull-delta-none-found");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        delta_with(&src, Some(&c1), &c2, DeltaOptions::default()).await;
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("pull: Static deltas required, but none found for main to {c2}")
        );
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A pull that requires static deltas fails on a source with no summary. The
/// source holds a delta and its index, and the pull still fails.
#[test]
fn a_required_delta_needs_a_summary() {
    let tmp = TmpDir::new("pull-delta-no-summary");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        delta_with(&src, None, &c2, DeltaOptions::default()).await;
        src.reindex_static_deltas().await.unwrap();
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            "pull: Fetch configured to require static deltas, but no summary deltas or \
             delta index found"
        );
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A pull that requires static deltas reads only an archive source.
#[test]
fn a_required_delta_refuses_a_source_outside_archive_mode() {
    let tmp = TmpDir::new("pull-delta-bare-source");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        delta_with(&src, None, &c2, DeltaOptions::default()).await;
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("bare-user"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// If a superblock does not match the digest in the summary, the pull fails.
/// If a part file does not match its checksum, the pull also fails. Neither
/// pull publishes anything.
#[test]
fn a_tampered_delta_fails_and_publishes_nothing() {
    let tmp = TmpDir::new("pull-delta-tampered");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2, dir) = delta_source(base).await;

        let superblock = dir.join("superblock");
        let original = std::fs::read(&superblock).unwrap();
        let mut changed = original.clone();
        *changed.last_mut().unwrap() ^= 0xff;
        std::fs::write(&superblock, &changed).unwrap();
        let (dst_dir, dst) = make_repo(base, "sb", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
        std::fs::write(&superblock, &original).unwrap();

        let part = dir.join("0");
        let mut bytes = std::fs::read(&part).unwrap();
        let middle = bytes.len() / 2;
        bytes[middle] ^= 0xff;
        std::fs::write(&part, &bytes).unwrap();
        let (dst_dir, dst) = make_repo(base, "part", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A pull into a destination that holds the commit does not fail. No delta
/// makes the commit from what the destination holds, and the pull still
/// passes.
#[test]
fn a_required_delta_pull_of_a_held_commit_is_not_refused() {
    let tmp = TmpDir::new("pull-delta-held");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        delta_with(&src, Some(&c1), &c2, DeltaOptions::default()).await;
        summarize(&src).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        pull_main(&dst, &src, PullFlags::empty()).await;
        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 0);
        assert_eq!(stats.metadata_fetched, 0);
    });
}

/// A commit-only pull that requires static deltas looks for no delta and does
/// not fail. It counts the commit object as fetched.
#[test]
fn a_required_delta_commit_only_pull_takes_the_commit_loose() {
    let tmp = TmpDir::new("pull-delta-commit-only");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let stats = dst
            .pull_local(&src, required(PullFlags::COMMIT_ONLY))
            .await
            .unwrap();
        let hex = c2.to_hex();
        let commit_file = src_dir
            .join("objects")
            .join(&hex[..2])
            .join(format!("{}.commit", &hex[2..]));
        assert_eq!(stats.metadata_fetched, 1);
        assert_eq!(
            stats.bytes_transferred,
            std::fs::metadata(commit_file).unwrap().len()
        );
        assert!(has_partial_marker(&dst_dir, &c2));
    });
}

/// A pull that requires static deltas applies the delta into an `archive`
/// destination, and the destination passes its fsck.
#[test]
fn a_required_delta_applies_into_archive() {
    let tmp = TmpDir::new("pull-delta-archive");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2, _dir) = delta_source(base).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 1);
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// `BAREUSERONLY_FILES` applies to an object from a local delta. The pull
/// refuses the object and publishes nothing.
#[test]
fn bareuseronly_files_rejects_a_local_delta_object_outside_0775() {
    let tmp = TmpDir::new("pull-delta-mode-bits");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello\n");
        std::fs::set_permissions(
            base.join("v1/exec.sh"),
            std::fs::Permissions::from_mode(0o4755),
        )
        .unwrap();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let c1 = commit_tree_with(
            &src,
            base,
            "v1",
            "main",
            None,
            CommitModifierFlags::SKIP_XATTRS,
            None,
        )
        .await;
        delta_with(&src, None, &c1, DeltaOptions::default()).await;
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::BAREUSERONLY_FILES))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("invalid mode"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c1).await;
    });
}

/// Each of these two deltas delivers the full commit:
/// - a delta of several parts, one of which carries a 256 KiB file
/// - a delta with its parts inline in the superblock
///
/// Only a part that the pull reads as a file counts.
#[test]
fn multi_part_and_inline_deltas_apply() {
    let tmp = TmpDir::new("pull-delta-parts");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello\n");
        let mut big = Vec::with_capacity(256 * 1024);
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        while big.len() < 256 * 1024 {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            big.extend_from_slice(&state.to_le_bytes());
        }
        std::fs::write(base.join("v1/big"), &big).unwrap();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let c1 = commit_tree(&src, base, "v1", "main", None).await;
        summarize(&src).await;
        for (name, inline) in [("parts", false), ("inline", true)] {
            delta_with(
                &src,
                None,
                &c1,
                DeltaOptions {
                    max_chunk_size: 1,
                    inline,
                    ..DeltaOptions::default()
                },
            )
            .await;
            summarize(&src).await;
            let (_dst_dir, dst) = make_repo(base, name, RepoMode::BareUser).await;
            let stats = dst
                .pull_local(&src, required(PullFlags::empty()))
                .await
                .unwrap();
            if inline {
                assert_eq!(stats.delta_parts, 0, "{name}");
            } else {
                assert!(stats.delta_parts > 1, "{name}: {stats:?}");
            }
            assert_eq!(dst.commit_state(&c1).await.unwrap(), CommitState::Normal);
            assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
            assert_eq!(
                dst.list_objects().await.unwrap(),
                src.traverse_commit(&c1, 0).await.unwrap()
            );
        }
    });
}

/// If the destination holds the commit object partial, the pull looks for a
/// delta. If the source advertises no delta, a pull that requires static
/// deltas fails and keeps the commit partial. If the source advertises the
/// from-scratch delta, the ref names that commit. The pull then does not use
/// the delta, fetches the objects loose, and does not fail.
#[test]
fn a_required_delta_pull_of_a_partial_commit_looks_for_a_delta() {
    let tmp = TmpDir::new("pull-delta-partial");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "none", RepoMode::BareUser).await;
        pull_main(&dst, &src, PullFlags::COMMIT_ONLY).await;
        let held = dst.list_objects().await.unwrap();
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("pull: Static deltas required, but none found for main to {c2}")
        );
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert!(has_partial_marker(&dst_dir, &c2));

        delta_with(&src, None, &c2, DeltaOptions::default()).await;
        src.reindex_static_deltas().await.unwrap();
        summarize(&src).await;
        let (dst_dir, dst) = make_repo(base, "scratch", RepoMode::BareUser).await;
        pull_main(&dst, &src, PullFlags::COMMIT_ONLY).await;
        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 0);
        assert!(stats.content_fetched > 0, "{stats:?}");
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
    });
}

/// A pull that requires static deltas refuses a source with no summary before
/// it reads the mode of the source. It refuses a source outside archive mode
/// before it resolves a ref. The `ostree` command refuses in the same order.
#[test]
fn a_required_delta_pull_refuses_in_the_tool_order() {
    let tmp = TmpDir::new("pull-delta-refusal-order");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::BareUser).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let absent = || PullOptions {
            refs: vec!["absent".to_owned()],
            ..required(PullFlags::empty())
        };
        let err = dst.pull_local(&src, absent()).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            "pull: Fetch configured to require static deltas, but no summary deltas or \
             delta index found"
        );
        summarize(&src).await;
        let err = dst.pull_local(&src, absent()).await.unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
    });
}

/// The pull refuses a FIFO at the summary path of the source. The read does
/// not wait for a writer.
#[test]
fn a_required_delta_pull_refuses_a_summary_that_is_not_a_regular_file() {
    let tmp = TmpDir::new("pull-delta-summary-fifo");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        common::mkfifo(&src_dir.join("summary"));
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("not a regular file"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// The pull reads the files of the source with no symlink followed. A FIFO
/// or a symlink at `summary`, at a superblock, at an index file, or at a part
/// file fails the pull with no wait for a writer, and the pull publishes
/// nothing.
#[test]
fn a_required_delta_pull_refuses_a_fifo_or_a_symlink_in_the_source() {
    let tmp = TmpDir::new("pull-delta-source-special");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2, dir) = delta_source(base).await;
        let delta_dir = static_delta_relative_dir(None, &c2);
        let index = src_dir.join("delta-indexes").join(format!(
            "{}.index",
            delta_dir.strip_prefix("deltas/").unwrap()
        ));
        let files = [
            src_dir.join("summary"),
            dir.join("superblock"),
            index,
            dir.join("0"),
        ];
        for (i, file) in files.iter().enumerate() {
            let saved = base.join(format!("saved-{i}"));
            std::fs::rename(file, &saved).unwrap();
            for special in ["fifo", "symlink"] {
                match special {
                    "fifo" => {
                        common::mkfifo(file);
                    }
                    _ => std::os::unix::fs::symlink(&saved, file).unwrap(),
                }
                let (dst_dir, dst) =
                    make_repo(base, &format!("dst-{i}-{special}"), RepoMode::BareUser).await;
                let err = dst
                    .pull_local(&src, required(PullFlags::empty()))
                    .await
                    .unwrap_err();
                let expected = match special {
                    "fifo" => "is not a regular file",
                    _ => "passes through a symlink",
                };
                assert!(
                    matches!(&err, Error::InvalidFormat(m) if m.contains(expected)),
                    "{} {special}: {err}",
                    file.display()
                );
                assert_nothing_left(&dst_dir, &dst, &c2).await;
                std::fs::remove_file(file).unwrap();
            }
            std::fs::rename(&saved, file).unwrap();
        }
    });
}

/// The pull refuses a part file that is longer than the size in the
/// superblock, and publishes nothing.
#[test]
fn a_part_file_past_its_declared_size_is_refused() {
    let tmp = TmpDir::new("pull-delta-grown-part");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2, dir) = delta_source(base).await;
        let mut part = std::fs::OpenOptions::new()
            .append(true)
            .open(dir.join("0"))
            .unwrap();
        std::io::Write::write_all(&mut part, &[0u8; 4096]).unwrap();
        drop(part);
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("declared for it"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

// --- writing no ref ------------------------------------------------------

/// Asserts that `commit` is complete in `dst`: its state is normal, it has no
/// `.commitpartial` marker, and each object that it reaches in `src` is
/// present.
async fn assert_complete(src: &Repo, dst: &Repo, dst_dir: &Path, commit: &Checksum) {
    assert_eq!(dst.commit_state(commit).await.unwrap(), CommitState::Normal);
    assert!(!has_partial_marker(dst_dir, commit));
    for name in &src.traverse_commit(commit, 0).await.unwrap() {
        assert!(
            dst.has_object(name.ty, &name.checksum).await.unwrap(),
            "{name} missing from the destination"
        );
    }
}

/// A pull that writes no ref keeps the ref of the destination unchanged. It
/// stores the pulled commit complete, with its detached metadata.
#[test]
fn a_pull_with_no_ref_writes_keeps_the_ref_and_completes_the_commit() {
    let tmp = TmpDir::new("pull-no-ref-writes");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
            .await
            .unwrap();
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let txn = dst.transaction().await.unwrap();
        txn.set_ref(&Ref::local("main"), Some(&c1));
        txn.commit().await.unwrap();
        let refs = file_inventory(&dst_dir, "refs");

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                no_ref_writes: true,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(file_inventory(&dst_dir, "refs"), refs);
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c1));
        assert_complete(&src, &dst, &dst_dir, &c2).await;
        assert_eq!(
            dst.read_commit_detached_metadata(&c2).await.unwrap(),
            Some(two_property_metadata())
        );
    });
}

/// A pull that writes no ref also writes no ref under the remote prefix.
#[test]
fn a_pull_with_no_ref_writes_writes_no_remote_ref() {
    let tmp = TmpDir::new("pull-no-ref-writes-remote");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let refs = file_inventory(&dst_dir, "refs");

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                remote: Some("origin".to_owned()),
                no_ref_writes: true,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(file_inventory(&dst_dir, "refs"), refs);
        assert!(!dst_dir.join("refs/remotes/origin").exists());
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), None);
        assert_complete(&src, &dst, &dst_dir, &c2).await;
    });
}

/// A pull that writes no ref still obeys `depth` and completes each commit of
/// the chain.
#[test]
fn a_pull_with_no_ref_writes_completes_every_parent_under_depth() {
    let tmp = TmpDir::new("pull-no-ref-writes-depth");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let refs = file_inventory(&dst_dir, "refs");

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                depth: -1,
                no_ref_writes: true,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_eq!(file_inventory(&dst_dir, "refs"), refs);
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), None);
        for commit in [&c1, &c2] {
            assert_complete(&src, &dst, &dst_dir, commit).await;
        }
    });
}

// --- collection refs -----------------------------------------------------

/// The collection id that the collection-ref tests read.
const COLLECTION: &str = "org.example.Os";

/// Returns the options of a pull that writes no ref. The pull reads each name
/// of `refs` as the operand `@COLLECTION:NAME`, under the remote name
/// `origin`.
fn collection_pull(refs: &[&str]) -> PullOptions {
    PullOptions {
        refs: refs
            .iter()
            .map(|name| format!("@{COLLECTION}:{name}"))
            .collect(),
        remote: Some("origin".to_owned()),
        no_ref_writes: true,
        ..PullOptions::default()
    }
}

/// Points the collection ref `name` of `collection` in `repo` at `commit`.
async fn set_ref(repo: &Repo, collection: &str, name: &str, commit: &Checksum) {
    let txn = repo.transaction().await.unwrap();
    txn.set_ref(&Ref::collection(collection, name), Some(commit));
    txn.commit().await.unwrap();
}

/// Creates an archive source under `base/thin` with a copy of some objects of
/// the archive `src` at `src_dir`. The copy holds only the objects that `c2`
/// reaches and `c1` does not reach. The collection ref `main` of
/// [`COLLECTION`] points at `c2`. Returns the path, a handle opened after the
/// copy, and the objects that the two commits share.
async fn thin_source(
    base: &Path,
    src_dir: &Path,
    src: &Repo,
    c1: &Checksum,
    c2: &Checksum,
) -> (PathBuf, Repo, HashSet<ObjectName>) {
    let old = src.traverse_commit(c1, 0).await.unwrap();
    let new = src.traverse_commit(c2, 0).await.unwrap();
    let (path, thin) = make_repo(base, "thin", RepoMode::Archive).await;
    for name in new.difference(&old) {
        let to = object_path(&path, name, RepoMode::Archive);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(object_path(src_dir, name, RepoMode::Archive), &to).unwrap();
    }
    set_ref(&thin, COLLECTION, "main", c2).await;
    drop(thin);
    let thin = Repo::open(&path).await.unwrap();
    let shared = old.intersection(&new).copied().collect();
    (path, thin, shared)
}

/// Copies the files under `from` to `to`, and creates the directories.
fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// The source holds only the objects that the new commit adds. A pull of a
/// collection ref from it takes the shared objects from the destination. It
/// reads no object that the destination holds, and the commit is complete.
#[test]
fn a_collection_pull_takes_the_shared_objects_from_the_destination() {
    let tmp = TmpDir::new("pull-collection-thin");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_thin_dir, thin, shared) = thin_source(base, &src_dir, &src, &c1, &c2).await;
        assert!(shared.contains(&subdir_dirtree(&src, &c2).await));
        assert!(shared.iter().any(|name| name.ty == ObjectType::File));
        for name in &shared {
            assert!(!thin.has_object(name.ty, &name.checksum).await.unwrap());
        }
        let held = thin.list_objects().await.unwrap();
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &c1).await;
        let refs = file_inventory(&dst_dir, "refs");

        let stats = dst
            .pull_local(&thin, collection_pull(&["main"]))
            .await
            .unwrap();

        assert_eq!(file_inventory(&dst_dir, "refs"), refs);
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        let mut expected = src.traverse_commit(&c1, 0).await.unwrap();
        expected.extend(src.traverse_commit(&c2, 0).await.unwrap());
        assert_eq!(dst.list_objects().await.unwrap(), expected);
        let content = held.iter().filter(|n| n.ty == ObjectType::File).count();
        assert_eq!(stats.content_imported as usize, content);
        assert_eq!(stats.metadata_imported as usize, held.len() - content);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// The same pull into an empty destination fails, because no repository holds
/// the shared objects. The pull publishes nothing.
#[test]
fn a_collection_pull_from_a_thin_source_into_an_empty_destination_fails() {
    let tmp = TmpDir::new("pull-collection-thin-empty");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_thin_dir, thin, _shared) = thin_source(base, &src_dir, &src, &c1, &c2).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        let err = dst
            .pull_local(&thin, collection_pull(&["main"]))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::ObjectNotFound { .. }), "{err:?}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A collection pull from a source with no collection id reads only the
/// collection ref. It does not read the ref of the same name under
/// `refs/heads`.
#[test]
fn a_collection_pull_reads_the_ref_under_refs_mirrors() {
    let tmp = TmpDir::new("pull-collection-mirrors");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        assert_eq!(src.resolve_rev("main", false).await.unwrap(), Some(c2));
        set_ref(&src, COLLECTION, "main", &c1).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, collection_pull(&["main"]))
            .await
            .unwrap();

        assert_complete(&src, &dst, &dst_dir, &c1).await;
        assert!(!dst.has_object(ObjectType::Commit, &c2).await.unwrap());
    });
}

/// If the source has no collection ref for a name, the pull fails with
/// `@ID:NAME`. This is also true in these cases:
/// - the source, which has no collection id, holds the name under
///   `refs/heads`
/// - the source holds the name under another collection
/// - the name is a checksum, which the pull reads as a ref name
#[test]
fn an_absent_collection_ref_is_not_found() {
    let tmp = TmpDir::new("pull-collection-absent");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        set_ref(&src, "org.example.Other", "main", &c2).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let hex = c2.to_hex();

        for name in ["main", hex.as_str()] {
            let err = dst
                .pull_local(&src, collection_pull(&[name]))
                .await
                .unwrap_err();
            match err {
                Error::RefNotFound(pair) => assert_eq!(pair, format!("@{COLLECTION}:{name}")),
                other => panic!("{name}: {other:?}"),
            }
            assert_nothing_left(&dst_dir, &dst, &c2).await;
        }
    });
}

/// Creates an archive source under `base/src` whose collection id is
/// [`COLLECTION`], with one commit bound to the collection and to `name`.
/// The write of the collection ref writes the local ref `name`, and the
/// source holds no mirror ref. Returns the path, the handle, and the commit.
async fn own_collection_source(base: &Path, name: &str) -> (PathBuf, Repo, Checksum) {
    let path = base.join("src");
    let src = Repo::create(
        &path,
        CreateOptions::new(RepoMode::Archive).collection_id(COLLECTION),
    )
    .await
    .unwrap();
    let commit = commit_collection_ref(
        &src,
        base,
        "va",
        name,
        None,
        bound_to(COLLECTION),
        Some(&[name]),
    )
    .await;
    assert!(
        !path
            .join(format!("refs/mirrors/{COLLECTION}/{name}"))
            .exists()
    );
    assert!(path.join(format!("refs/heads/{name}")).is_file());
    (path, src, commit)
}

/// A source whose collection id is the id of the pull holds the refs of the
/// collection under `refs/heads`. The pull reads a name there when the
/// source holds no collection ref for it, and writes the collection ref.
#[test]
fn a_collection_pull_reads_the_local_ref_of_a_source_of_the_collection() {
    let tmp = TmpDir::new("pull-collection-own-source");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commit) = own_collection_source(base, "app/a").await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, collection_write_pull(&["app/a"]))
            .await
            .unwrap();

        let cref = Ref::collection(COLLECTION, "app/a");
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(commit));
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_complete(&src, &dst, &dst_dir, &commit).await;
    });
}

/// In a source whose collection id is the id of the pull, the pull reads the
/// local ref, and ignores `refs/mirrors/ID/` of that id. A name with no local
/// ref fails with `@ID:NAME`, also when the mirror directory holds it, and
/// the pull writes nothing.
#[test]
fn a_source_of_the_collection_gives_its_local_ref_beside_a_mirror_ref() {
    let tmp = TmpDir::new("pull-collection-own-source-mirror");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, local) = own_collection_source(base, "app/a").await;
        let mirrored = commit_collection_ref(
            &src,
            base,
            "vb",
            "app/b",
            None,
            bound_to(COLLECTION),
            Some(&["app/a", "app/none"]),
        )
        .await;
        assert_ne!(mirrored, local);
        for name in ["app/a", "app/none"] {
            let mirror = src_dir.join(format!("refs/mirrors/{COLLECTION}/{name}"));
            std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
            std::fs::write(&mirror, format!("{}\n", mirrored.to_hex())).unwrap();
        }
        assert_eq!(src.resolve_rev("app/a", false).await.unwrap(), Some(local));
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(&src, collection_write_pull(&["app/none"]))
            .await
            .unwrap_err();
        match err {
            Error::RefNotFound(pair) => assert_eq!(pair, format!("@{COLLECTION}:app/none")),
            other => panic!("{other:?}"),
        }
        assert_nothing_left(&dst_dir, &dst, &mirrored).await;
        assert!(dst.list_mirror_refs().await.unwrap().is_empty());

        dst.pull_local(&src, collection_write_pull(&["app/a"]))
            .await
            .unwrap();

        let cref = Ref::collection(COLLECTION, "app/a");
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(local));
        assert_complete(&src, &dst, &dst_dir, &local).await;
        assert!(!dst.has_object(ObjectType::Commit, &mirrored).await.unwrap());
    });
}

/// In a source whose collection id is the id of the pull, a local ref file
/// that the pull cannot read fails the pull with [`Error::Io`], and the pull
/// writes nothing.
#[test]
fn an_unreadable_local_ref_of_a_source_of_the_collection_fails_the_pull() {
    if is_root() {
        eprintln!("skipping: root reads a directory of mode 0000");
        return;
    }
    let tmp = TmpDir::new("pull-collection-own-source-eacces");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, commit) = own_collection_source(base, "app/a").await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let dir = src_dir.join("refs/heads/app");
        let mode = std::fs::metadata(&dir).unwrap().permissions();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o000)).unwrap();

        let result = dst
            .pull_local(&src, collection_write_pull(&["app/a"]))
            .await;
        std::fs::set_permissions(&dir, mode).unwrap();

        match result {
            Err(Error::Io(e)) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            other => panic!("{other:?}"),
        }
        assert_nothing_left(&dst_dir, &dst, &commit).await;
        assert!(dst.list_mirror_refs().await.unwrap().is_empty());
    });
}

/// A collection pull that requires static deltas and writes no ref takes the
/// delta from the commit of the collection ref that the operand names in the
/// destination, and not from the ref under the remote name. The pull keeps
/// the collection ref unchanged.
#[test]
fn a_collection_pull_takes_a_required_delta() {
    let tmp = TmpDir::new("pull-collection-delta");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let delta = delta_with(&src, Some(&c1), &c2, DeltaOptions::default()).await;
        let (thin_dir, thin, _shared) = thin_source(base, &src_dir, &src, &c1, &c2).await;
        copy_tree(
            &delta,
            &thin_dir.join(delta.strip_prefix(&src_dir).unwrap()),
        );
        thin.reindex_static_deltas().await.unwrap();
        summarize(&thin).await;
        let (_dst_dir, dst) = dst_holding(base, "dst", &src, &c1).await;
        let cref = Ref::collection(COLLECTION, "main");
        let txn = dst.transaction().await.unwrap();
        txn.set_ref(&cref, Some(&c1));
        txn.commit().await.unwrap();

        let stats = dst
            .pull_local(
                &thin,
                PullOptions {
                    require_static_deltas: true,
                    ..collection_pull(&["main"])
                },
            )
            .await
            .unwrap();

        assert_eq!(stats.delta_parts, 1);
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(c1));
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), None);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// The ref-binding check reads the name of the collection ref. The pull
/// refuses a commit bound to `main` under `other`. With the check off, the
/// pull takes the commit.
#[test]
fn a_collection_pull_checks_the_ref_binding_against_the_name() {
    let tmp = TmpDir::new("pull-collection-binding");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        set_ref(&src, COLLECTION, "other", &c2).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(&src, collection_pull(&["other"]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err}");
        assert!(err.to_string().contains("other"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;

        dst.pull_local(
            &src,
            PullOptions {
                flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                ..collection_pull(&["other"])
            },
        )
        .await
        .unwrap();
        assert_complete(&src, &dst, &dst_dir, &c2).await;
    });
}

/// Returns a metadata entry `key` with the value `value` of type `ty`.
fn metadata_entry(key: &str, ty: &str, value: Value) -> Value {
    Value::Tuple(vec![
        Value::Str(key.to_owned()),
        Value::Variant(Box::new((Type::parse(ty).unwrap(), value))),
    ])
}

/// Returns the `ostree.collection-binding` entry that binds a commit to `id`,
/// as the type and the value that [`commit_collection_ref`] takes.
fn bound_to(id: &str) -> Option<(&'static str, Value)> {
    Some(("s", Value::Str(id.to_owned())))
}

/// Commits the tree that [`build_tree`] builds under `base/<sub>` into
/// `repo`, with the parent `parent`. The commit gets the
/// `ostree.collection-binding` entry `collection`, as a type and a value, and
/// the `ostree.ref-binding` list `refs`. `None` writes no key. The collection
/// ref `name` of [`COLLECTION`] then points at the commit.
async fn commit_collection_ref(
    repo: &Repo,
    base: &Path,
    sub: &str,
    name: &str,
    parent: Option<Checksum>,
    collection: Option<(&str, Value)>,
    refs: Option<&[&str]>,
) -> Checksum {
    commit_collection_ref_full(repo, base, sub, name, parent, collection, refs, &[]).await
}

/// Commits the tree under `base/<sub>` as [`commit_collection_ref`] does, with
/// the attachments `related` in field 2.
///
/// The repository must hold each attachment complete.
#[allow(clippy::too_many_arguments)]
async fn commit_collection_ref_full(
    repo: &Repo,
    base: &Path,
    sub: &str,
    name: &str,
    parent: Option<Checksum>,
    collection: Option<(&str, Value)>,
    refs: Option<&[&str]>,
    related: &[(&str, Checksum)],
) -> Checksum {
    build_tree(&base.join(sub), sub.as_bytes());
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(dfd.as_fd(), Path::new(sub), &mut mtree, Some(&mut modifier))
        .await
        .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let mut metadata = Vec::new();
    if let Some((ty, value)) = collection {
        metadata.push(metadata_entry("ostree.collection-binding", ty, value));
    }
    if let Some(refs) = refs {
        let refs = refs.iter().map(|r| Value::Str((*r).to_owned())).collect();
        metadata.push(metadata_entry(
            "ostree.ref-binding",
            "as",
            Value::Array(refs),
        ));
    }
    let commit = txn
        .write_commit(
            CommitOptions {
                parent,
                subject: Some(format!("{name} {sub}")),
                timestamp: Some(FIXED_TS),
                metadata: Some(Value::Array(metadata)),
                attachments: related
                    .iter()
                    .map(|(name, checksum)| ((*name).to_owned(), *checksum))
                    .collect(),
                ..CommitOptions::default()
            },
            &root,
        )
        .await
        .unwrap();
    txn.set_ref(&Ref::collection(COLLECTION, name), Some(&commit));
    txn.commit().await.unwrap();
    commit
}

/// Returns the options of a pull that reads each name of `refs` as the
/// operand `@COLLECTION:NAME` and writes the refs, under the remote name
/// `origin`.
fn collection_write_pull(refs: &[&str]) -> PullOptions {
    PullOptions {
        no_ref_writes: false,
        ..collection_pull(refs)
    }
}

/// Returns the objects, the refs, and the state files of the repository at
/// `dir`.
fn repo_inventory(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = file_inventory(dir, "objects");
    out.extend(file_inventory(dir, "refs"));
    out.extend(file_inventory(dir, "state"));
    out
}

/// Holds the `objects` and `state` directories of a repository at mode
/// `0555`, so a write of an object or a marker fails with `EACCES` for a user
/// other than root. A pull that fails with its own error under the guard
/// makes its checks before it writes an object or a marker. Root writes into
/// a directory of mode `0555`, so as root the guard changes no mode. The guard
/// gives each directory its mode again when it drops.
struct ReadOnlyStore {
    /// Each directory and its mode before the guard.
    held: Vec<(PathBuf, std::fs::Permissions)>,
}

impl ReadOnlyStore {
    /// Makes the `objects` and `state` directories of the repository at
    /// `repo_dir` read-only.
    fn new(repo_dir: &Path) -> ReadOnlyStore {
        let mut held = Vec::new();
        if is_root() {
            eprintln!("not checking the write order: root writes a directory of mode 0555");
            return ReadOnlyStore { held };
        }
        for dir in ["objects", "state"] {
            let path = repo_dir.join(dir);
            let mode = std::fs::metadata(&path).unwrap().permissions();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o555)).unwrap();
            held.push((path, mode));
        }
        ReadOnlyStore { held }
    }
}

impl Drop for ReadOnlyStore {
    fn drop(&mut self) {
        for (path, mode) in self.held.drain(..) {
            let _ = std::fs::set_permissions(path, mode);
        }
    }
}

/// A collection pull that writes refs writes each ref under `refs/mirrors`.
/// It writes no ref under `refs/heads` or under the remote name, and it copies
/// the detached metadata of each commit.
#[test]
fn a_collection_pull_with_ref_writes_writes_the_collection_refs() {
    let tmp = TmpDir::new("pull-collection-write");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let mut pulled = Vec::new();
        for (sub, name) in [("va", "app/a"), ("vb", "app/b")] {
            let commit = commit_collection_ref(
                &src,
                base,
                sub,
                name,
                None,
                bound_to(COLLECTION),
                Some(&[name]),
            )
            .await;
            let meta = Value::Array(vec![metadata_entry(
                "build.name",
                "s",
                Value::Str(name.to_owned()),
            )]);
            src.write_commit_detached_metadata(&commit, Some(&meta))
                .await
                .unwrap();
            pulled.push((name, commit));
        }
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        dst.pull_local(&src, collection_write_pull(&["app/a", "app/b"]))
            .await
            .unwrap();

        for (name, commit) in &pulled {
            let cref = Ref::collection(COLLECTION, *name);
            assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(*commit));
            assert_complete(&src, &dst, &dst_dir, commit).await;
            assert_eq!(
                std::fs::read(commitmeta_path(&dst_dir, commit)).unwrap(),
                std::fs::read(commitmeta_path(&src_dir, commit)).unwrap(),
                "{name}"
            );
        }
        let mut mirrors = dst.list_mirror_refs().await.unwrap();
        mirrors.sort();
        let expected: Vec<_> = pulled
            .iter()
            .map(|(name, commit)| (COLLECTION.to_owned(), (*name).to_owned(), *commit))
            .collect();
        assert_eq!(mirrors, expected);
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(file_inventory(&dst_dir, "refs/remotes").is_empty());
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// If the collection id is the own id of the destination, and the destination
/// holds no collection ref of the name, the pull writes the ref under
/// `refs/heads` and no ref under `refs/mirrors`.
#[test]
fn a_collection_pull_into_the_own_collection_writes_refs_heads() {
    let tmp = TmpDir::new("pull-collection-own");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let commit = commit_collection_ref(
            &src,
            base,
            "va",
            "app/a",
            None,
            bound_to(COLLECTION),
            Some(&["app/a"]),
        )
        .await;
        let dst_dir = base.join("dst");
        let dst = Repo::create(
            &dst_dir,
            CreateOptions::new(RepoMode::BareUser).collection_id(COLLECTION),
        )
        .await
        .unwrap();

        dst.pull_local(&src, collection_write_pull(&["app/a"]))
            .await
            .unwrap();

        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            vec![("app/a".to_owned(), commit)]
        );
        assert!(file_inventory(&dst_dir, "refs/mirrors").is_empty());
        assert!(file_inventory(&dst_dir, "refs/remotes").is_empty());
        let cref = Ref::collection(COLLECTION, "app/a");
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(commit));
        assert_complete(&src, &dst, &dst_dir, &commit).await;
    });
}

/// If the collection id is the own id of the destination, and the destination
/// holds `refs/mirrors/ID/NAME`, written by hand, the pull writes the local
/// ref of the name. The mirror ref keeps its commit, and the resolve and the
/// listing of the collection ref read the local ref.
#[test]
fn a_collection_pull_into_the_own_collection_writes_the_local_ref_beside_a_mirror_ref() {
    let tmp = TmpDir::new("pull-collection-own-mirror");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let mut commits = Vec::new();
        for (sub, name) in [("vm", "app/m"), ("vh", "app/h"), ("va", "app/a")] {
            let refs: &[&str] = &[name];
            commits.push(
                commit_collection_ref(
                    &src,
                    base,
                    sub,
                    name,
                    None,
                    bound_to(COLLECTION),
                    Some(refs),
                )
                .await,
            );
        }
        let (held, local, commit) = (commits[0], commits[1], commits[2]);
        let dst_dir = base.join("dst");
        let dst = Repo::create(
            &dst_dir,
            CreateOptions::new(RepoMode::BareUser).collection_id(COLLECTION),
        )
        .await
        .unwrap();
        for c in [held, local] {
            hold_commit(&dst, &src, &c).await;
        }
        let mirror = dst_dir.join(format!("refs/mirrors/{COLLECTION}/app/a"));
        std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        std::fs::write(&mirror, format!("{}\n", held.to_hex())).unwrap();
        dst.set_ref_immediate(&Ref::local("app/a"), Some(&local))
            .await
            .unwrap();

        dst.pull_local(&src, collection_write_pull(&["app/a"]))
            .await
            .unwrap();

        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            vec![("app/a".to_owned(), commit)]
        );
        assert_eq!(
            dst.list_mirror_refs().await.unwrap(),
            vec![(COLLECTION.to_owned(), "app/a".to_owned(), held)]
        );
        let cref = Ref::collection(COLLECTION, "app/a");
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(commit));
        let all = RefSelector::parse([]).unwrap();
        assert_eq!(
            dst.list_collection_refs_in(COLLECTION, &all).await.unwrap(),
            vec![("app/a".to_owned(), commit)]
        );
        assert_complete(&src, &dst, &dst_dir, &commit).await;
    });
}

/// One local pull takes a plain operand and `@ID:NAME` operands of two
/// collections. It writes `refs/heads/main`, `refs/mirrors/X/a`, and
/// `refs/mirrors/Y/b`. Into a destination whose `[core] collection-id` is X,
/// the operand `@X:a` writes `refs/heads/a`, and no ref under
/// `refs/mirrors/X/`.
#[test]
fn a_local_pull_reads_a_collection_ref_operand() {
    let tmp = TmpDir::new("pull-collection-operands");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, main) = source_repo(base, RepoMode::BareUser).await;
        let a = commit_collection_ref(
            &src,
            base,
            "va",
            "a",
            None,
            bound_to(COLLECTION),
            Some(&["a"]),
        )
        .await;
        let b = commit_collection_ref(
            &src,
            base,
            "vb",
            "b",
            None,
            bound_to("org.example.Other"),
            Some(&["b"]),
        )
        .await;
        set_ref(&src, "org.example.Other", "b", &b).await;
        let operands = || PullOptions {
            refs: vec![
                "main".to_owned(),
                format!("@{COLLECTION}:a"),
                "@org.example.Other:b".to_owned(),
            ],
            ..PullOptions::default()
        };

        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        dst.pull_local(&src, operands()).await.unwrap();
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            vec![("main".to_owned(), main)]
        );
        let mut mirrors = dst.list_mirror_refs().await.unwrap();
        mirrors.sort();
        assert_eq!(
            mirrors,
            vec![
                (COLLECTION.to_owned(), "a".to_owned(), a),
                ("org.example.Other".to_owned(), "b".to_owned(), b),
            ]
        );
        for commit in [&main, &a, &b] {
            assert_complete(&src, &dst, &dst_dir, commit).await;
        }

        let own_dir = base.join("own");
        let own = Repo::create(
            &own_dir,
            CreateOptions::new(RepoMode::BareUser).collection_id(COLLECTION),
        )
        .await
        .unwrap();
        own.pull_local(&src, operands()).await.unwrap();
        assert_eq!(
            own.list_refs(None).await.unwrap(),
            vec![("a".to_owned(), a), ("main".to_owned(), main)]
        );
        assert_eq!(
            own.list_mirror_refs().await.unwrap(),
            vec![("org.example.Other".to_owned(), "b".to_owned(), b)]
        );
        assert!(file_inventory(&own_dir, &format!("refs/mirrors/{COLLECTION}")).is_empty());
    });
}

/// Into a destination whose `[core] collection-id` is X, with no remote, the
/// names `main` and `@X:main` both write `refs/heads/main`. The pull refuses
/// the pair before it reads the source, and writes no object and no ref. The
/// pull requires static deltas and the source holds no summary: if the check
/// comes after the first read of the source, the error is that of the absent
/// summary. The pull refuses the name `main^`, which is not a ref name,
/// before it reads the source, with [`Error::InvalidRefspec`]. A name given two
/// times, the pair under a remote, and the pair with no ref writes are no
/// error.
#[test]
fn a_local_pull_refuses_two_names_that_write_one_ref() {
    let tmp = TmpDir::new("pull-collection-one-place");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, main) = source_repo(base, RepoMode::Archive).await;
        let mirror = commit_collection_ref(
            &src,
            base,
            "vc",
            "main",
            None,
            bound_to(COLLECTION),
            Some(&["main"]),
        )
        .await;
        let dst_dir = base.join("dst");
        let dst = Repo::create(
            &dst_dir,
            CreateOptions::new(RepoMode::BareUser).collection_id(COLLECTION),
        )
        .await
        .unwrap();
        let before = repo_inventory(&dst_dir);
        let operand = format!("@{COLLECTION}:main");
        let opts = |refs: &[&str]| PullOptions {
            refs: refs.iter().map(|name| (*name).to_owned()).collect(),
            ..PullOptions::default()
        };

        for (refs, deltas) in [
            (["main", operand.as_str()], false),
            ([operand.as_str(), "main"], false),
            (["main", operand.as_str()], true),
        ] {
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        require_static_deltas: deltas,
                        ..opts(&refs)
                    },
                )
                .await
                .unwrap_err();
            match err {
                Error::Pull(msg) => assert_eq!(
                    msg,
                    format!(
                        "the refs {} and {} write one ref refs/heads/main",
                        refs[0], refs[1]
                    )
                ),
                other => panic!("{refs:?} {deltas}: {other:?}"),
            }
            assert_eq!(repo_inventory(&dst_dir), before, "{refs:?} {deltas}");
        }

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    require_static_deltas: true,
                    ..opts(&["main^"])
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRefspec(name) if name == "main^"),
            "{err:?}"
        );
        assert_eq!(repo_inventory(&dst_dir), before);

        dst.pull_local(
            &src,
            PullOptions {
                no_ref_writes: true,
                ..opts(&["main", &operand])
            },
        )
        .await
        .unwrap();
        assert!(dst.list_refs(None).await.unwrap().is_empty());

        dst.pull_local(&src, opts(&["main", "main"])).await.unwrap();
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            vec![("main".to_owned(), main)]
        );

        dst.pull_local(
            &src,
            PullOptions {
                remote: Some("origin".to_owned()),
                ..opts(&["main", &operand])
            },
        )
        .await
        .unwrap();
        assert_eq!(
            dst.list_remote_refs().await.unwrap(),
            vec![("origin:main".to_owned(), main)]
        );
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            vec![("main".to_owned(), mirror)]
        );
    });
}

/// A collection pull that writes refs refuses a tip with no collection
/// binding. It writes no object, no ref, and no marker. The pull makes the
/// check before its first write: under [`ReadOnlyStore`], a later check gives
/// an I/O error.
#[test]
fn a_collection_pull_with_ref_writes_refuses_an_unbound_tip() {
    let tmp = TmpDir::new("pull-collection-unbound");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let commit =
            commit_collection_ref(&src, base, "va", "app/a", None, None, Some(&["app/a"])).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let before = repo_inventory(&dst_dir);
        let _store = ReadOnlyStore::new(&dst_dir);

        let err = dst
            .pull_local(&src, collection_write_pull(&["app/a"]))
            .await
            .unwrap_err();

        match err {
            Error::Pull(msg) => assert_eq!(
                msg,
                format!(
                    "commit {commit}: no collection binding metadata for the requested \
                     collection '{COLLECTION}'"
                )
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(repo_inventory(&dst_dir), before);
        assert!(dst.list_mirror_refs().await.unwrap().is_empty());
        assert_nothing_left(&dst_dir, &dst, &commit).await;
    });
}

/// A collection pull that writes refs refuses a tip bound to another
/// collection, and a tip whose collection binding is not a string. It writes
/// no object, no ref, and no marker. The pull makes the check before its
/// first write: under [`ReadOnlyStore`], a later check gives an I/O error.
#[test]
fn a_collection_pull_with_ref_writes_refuses_a_tip_bound_elsewhere() {
    let tmp = TmpDir::new("pull-collection-bound-elsewhere");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let other = commit_collection_ref(
            &src,
            base,
            "va",
            "app/a",
            None,
            bound_to("org.example.Other"),
            Some(&["app/a"]),
        )
        .await;
        let number = commit_collection_ref(
            &src,
            base,
            "vb",
            "app/b",
            None,
            Some(("u", Value::U32(7))),
            Some(&["app/b"]),
        )
        .await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let before = repo_inventory(&dst_dir);
        let _store = ReadOnlyStore::new(&dst_dir);

        for (name, commit, expected) in [
            (
                "app/a",
                other,
                format!(
                    "commit {other}: collection binding 'org.example.Other' is not the \
                     requested collection '{COLLECTION}'"
                ),
            ),
            (
                "app/b",
                number,
                format!("commit {number}: collection binding metadata is not a string"),
            ),
        ] {
            match dst.pull_local(&src, collection_write_pull(&[name])).await {
                Err(Error::Pull(msg)) => assert_eq!(msg, expected, "{name}"),
                other => panic!("{name}: {other:?}"),
            }
            assert_eq!(repo_inventory(&dst_dir), before, "{name}");
            assert_nothing_left(&dst_dir, &dst, &commit).await;
        }
    });
}

/// A collection pull that writes no ref reads no collection binding. It takes
/// an unbound tip, a tip bound to another collection, and a tip whose binding
/// is not a string, and it keeps the refs of the destination unchanged.
#[test]
fn a_collection_pull_with_no_ref_writes_reads_no_collection_binding() {
    let tmp = TmpDir::new("pull-collection-no-writes-binding");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let mut tips = Vec::new();
        for (sub, name, collection) in [
            ("va", "app/a", None),
            ("vb", "app/b", bound_to("org.example.Other")),
            ("vc", "app/c", Some(("u", Value::U32(7)))),
        ] {
            let commit =
                commit_collection_ref(&src, base, sub, name, None, collection, Some(&[name])).await;
            tips.push(commit);
        }
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let refs = file_inventory(&dst_dir, "refs");

        dst.pull_local(&src, collection_pull(&["app/a", "app/b", "app/c"]))
            .await
            .unwrap();

        assert_eq!(file_inventory(&dst_dir, "refs"), refs);
        for commit in &tips {
            assert_complete(&src, &dst, &dst_dir, commit).await;
        }
    });
}

/// With ref writes, `DISABLE_VERIFY_BINDINGS` skips the ref-binding check
/// alone. A tip whose ref binding does not name the ref passes. An unbound tip
/// and a tip bound to another collection still fail. Without the flag, the
/// ref binding fails the first tip.
#[test]
fn disable_verify_bindings_skips_the_ref_binding_alone_in_a_collection_pull() {
    let tmp = TmpDir::new("pull-collection-disable-bindings");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::BareUser).await;
        let misnamed = commit_collection_ref(
            &src,
            base,
            "va",
            "app/a",
            None,
            bound_to(COLLECTION),
            Some(&["app/other"]),
        )
        .await;
        let unbound =
            commit_collection_ref(&src, base, "vb", "app/b", None, None, Some(&["app/b"])).await;
        let elsewhere = commit_collection_ref(
            &src,
            base,
            "vc",
            "app/c",
            None,
            bound_to("org.example.Other"),
            Some(&["app/c"]),
        )
        .await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let disabled = |name: &str| PullOptions {
            flags: PullFlags::DISABLE_VERIFY_BINDINGS,
            ..collection_write_pull(&[name])
        };

        for (name, commit, opts, expected) in [
            (
                "app/a",
                misnamed,
                collection_write_pull(&["app/a"]),
                "ref binding",
            ),
            (
                "app/b",
                unbound,
                disabled("app/b"),
                "no collection binding metadata",
            ),
            (
                "app/c",
                elsewhere,
                disabled("app/c"),
                "is not the requested collection",
            ),
        ] {
            match dst.pull_local(&src, opts).await {
                Err(Error::Pull(msg)) => assert!(msg.contains(expected), "{name}: {msg}"),
                other => panic!("{name}: {other:?}"),
            }
            assert_nothing_left(&dst_dir, &dst, &commit).await;
        }
        assert!(dst.list_mirror_refs().await.unwrap().is_empty());

        dst.pull_local(&src, disabled("app/a")).await.unwrap();
        let cref = Ref::collection(COLLECTION, "app/a");
        assert_eq!(dst.resolve_ref_tip(&cref).await.unwrap(), Some(misnamed));
        assert_complete(&src, &dst, &dst_dir, &misnamed).await;
    });
}

/// Creates an archive source under `base/src` with two commits of the
/// collection ref `main` of [`COLLECTION`]: `c1`, bound to the collection and
/// to `main`, and its child `c2`, with the collection binding `tip` and the
/// ref binding `tip_refs`. Returns the handle and the two commits.
async fn collection_chain_source(
    base: &Path,
    tip: Option<(&str, Value)>,
    tip_refs: &[&str],
) -> (Repo, Checksum, Checksum) {
    let (_path, src) = make_repo(base, "src", RepoMode::Archive).await;
    let c1 = commit_collection_ref(
        &src,
        base,
        "v1",
        "main",
        None,
        bound_to(COLLECTION),
        Some(&["main"]),
    )
    .await;
    let c2 = commit_collection_ref(&src, base, "v2", "main", Some(c1), tip, Some(tip_refs)).await;
    (src, c1, c2)
}

/// Generates the delta of each `(from, to)` of `steps` in `src`, with its
/// index and a summary, as [`publish_deltas`] does. Returns the entry of each
/// delta for a list, in order.
async fn publish_listed(
    src: &Repo,
    steps: &[(Option<Checksum>, Checksum)],
) -> Vec<AdvertisedDelta> {
    let dirs = publish_deltas(src, steps).await;
    steps
        .iter()
        .zip(dirs)
        .map(|((from, to), dir)| AdvertisedDelta {
            from: *from,
            to: *to,
            superblock: Checksum::sha256(&std::fs::read(dir.join("superblock")).unwrap()),
        })
        .collect()
}

/// Returns the two delta pulls of `main` that write the collection refs: one
/// that requires the deltas of the summary, and one with the list `list`.
fn collection_delta_pulls(list: &[AdvertisedDelta]) -> [(&'static str, PullOptions); 2] {
    [
        (
            "required",
            PullOptions {
                require_static_deltas: true,
                ..collection_write_pull(&["main"])
            },
        ),
        (
            "list",
            PullOptions {
                static_deltas: Some(list.to_vec()),
                ..collection_write_pull(&["main"])
            },
        ),
    ]
}

/// The place where a destination holds the ref `main` before a collection
/// pull.
#[derive(Clone, Copy, Debug)]
enum HeldAt {
    /// The collection ref `main` of [`COLLECTION`].
    Mirror,
    /// The local ref `main`, in a destination whose `[core] collection-id` is
    /// [`COLLECTION`].
    Own,
    /// `refs/mirrors/COLLECTION/main`, written by hand, and no local ref
    /// `main`, in a destination whose `[core] collection-id` is
    /// [`COLLECTION`].
    OwnMirror,
    /// The local ref `main`, and `refs/mirrors/COLLECTION/main` at
    /// [`unheld_commit`], written by hand, in a destination whose
    /// `[core] collection-id` is [`COLLECTION`].
    OwnBoth,
    /// The ref `main` under the remote name `origin` and the local ref `main`,
    /// in a destination with no collection id.
    Elsewhere,
}

/// Returns a commit checksum that no repository of the tests holds.
fn unheld_commit() -> Checksum {
    Checksum::from_bytes([0xa5; 32])
}

/// Creates a destination under `base/<name>` that holds each commit of `held`
/// of `src` complete, with the ref `main` at `at` naming `tip`.
async fn dst_with_main(
    base: &Path,
    name: &str,
    src: &Repo,
    held: &[Checksum],
    at: HeldAt,
    tip: &Checksum,
) -> (PathBuf, Repo) {
    let path = base.join(name);
    let mut opts = CreateOptions::new(RepoMode::BareUser);
    if matches!(at, HeldAt::Own | HeldAt::OwnMirror | HeldAt::OwnBoth) {
        opts = opts.collection_id(COLLECTION);
    }
    let dst = Repo::create(&path, opts).await.unwrap();
    for commit in held {
        hold_commit(&dst, src, commit).await;
    }
    let mirror = path.join(format!("refs/mirrors/{COLLECTION}/main"));
    let write_mirror = |commit: &Checksum| {
        std::fs::create_dir_all(mirror.parent().unwrap()).unwrap();
        std::fs::write(&mirror, format!("{}\n", commit.to_hex())).unwrap();
    };
    let txn = dst.transaction().await.unwrap();
    match at {
        HeldAt::Mirror => {
            txn.set_ref(&Ref::collection(COLLECTION, "main"), Some(tip));
        }
        HeldAt::OwnMirror => write_mirror(tip),
        HeldAt::OwnBoth => {
            write_mirror(&unheld_commit());
            txn.set_ref(&Ref::local("main"), Some(tip));
        }
        HeldAt::Own => txn.set_ref(&Ref::local("main"), Some(tip)),
        HeldAt::Elsewhere => {
            txn.set_ref(&Ref::remote("origin", "main"), Some(tip));
            txn.set_ref(&Ref::local("main"), Some(tip));
        }
    }
    txn.commit().await.unwrap();
    (path, dst)
}

/// Checks that the pull kept `refs/mirrors/COLLECTION/main` of the
/// destination at `dst_dir` at [`unheld_commit`], and then removes that
/// file, so that fsck finds no ref to an absent commit.
fn clear_unheld_mirror(dst_dir: &Path, name: &str) {
    let mirror = dst_dir.join(format!("refs/mirrors/{COLLECTION}/main"));
    let text = std::fs::read_to_string(&mirror).unwrap();
    assert_eq!(text.trim(), unheld_commit().to_hex(), "{name}");
    std::fs::remove_file(&mirror).unwrap();
}

/// Delta discovery reads the current commit of the ref at the place where the
/// pull writes the ref: the collection ref, or, if the id is the
/// `[core] collection-id` of the destination, the local ref. The source
/// holds the delta from scratch to `c2` alone, and each destination holds
/// `c1` complete. If the ref at that place names `c1`, the pull does not take
/// the delta from scratch, and it imports `c2` loose. If `c1` is under the
/// remote name and under `refs/heads` alone, or under
/// `refs/mirrors/COLLECTION/` of the own id alone, the ref at the place names
/// no commit, and the pull takes the delta from scratch. If
/// `refs/heads/main` names `c1` and `refs/mirrors/COLLECTION/main` names a
/// commit that the destination does not hold, the pull reads the local ref:
/// a read of the mirror ref takes the delta from scratch. Each case runs with
/// the deltas of the summary and with a list.
#[test]
fn a_collection_delta_pull_reads_the_from_commit_at_the_written_ref() {
    let tmp = TmpDir::new("pull-collection-delta-place");
    block_on(async {
        let base = tmp.path();
        let (src, c1, c2) = collection_chain_source(base, bound_to(COLLECTION), &["main"]).await;
        let list = publish_listed(&src, &[(None, c2)]).await;

        for (path, _) in collection_delta_pulls(&list) {
            for (at, parts) in [
                (HeldAt::Mirror, 0),
                (HeldAt::Own, 0),
                (HeldAt::OwnMirror, 1),
                (HeldAt::OwnBoth, 0),
                (HeldAt::Elsewhere, 1),
            ] {
                let name = format!("{path}-{at:?}");
                let (dst_dir, dst) = dst_with_main(base, &name, &src, &[c1], at, &c1).await;

                let opts = collection_delta_pulls(&list)
                    .into_iter()
                    .find(|(named, _)| *named == path)
                    .unwrap()
                    .1;
                let stats = dst.pull_local(&src, opts).await.unwrap();

                assert_eq!(stats.delta_parts, parts, "{name}");
                let cref = Ref::collection(COLLECTION, "main");
                assert_eq!(
                    dst.resolve_ref_tip(&cref).await.unwrap(),
                    Some(c2),
                    "{name}"
                );
                if let HeldAt::Elsewhere = at {
                    for held in ["origin:main", "main"] {
                        assert_eq!(
                            dst.resolve_rev(held, false).await.unwrap(),
                            Some(c1),
                            "{name} {held}"
                        );
                    }
                }
                if let HeldAt::OwnBoth = at {
                    clear_unheld_mirror(&dst_dir, &name);
                }
                assert_complete(&src, &dst, &dst_dir, &c2).await;
                assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
            }
        }
    });
}

/// The search for the delta of an attachment reads the paired entry from the
/// commit that the ref names at the place where the pull writes the ref. In a
/// destination whose `[core] collection-id` is the id, that place is the
/// local ref, also when `refs/mirrors/COLLECTION/main` names another commit.
/// T1 names D1 as `boot/uki`, and its child T2 names D2. Each destination
/// holds T1 and D1 complete. The source holds the delta `<T1>-<T2>` and the
/// delta from scratch to D2. If the ref at that place names T1, the paired
/// entry D1 is held complete, and the pull imports D2 loose. If T1 is under
/// the remote name and under `refs/heads` alone, or under
/// `refs/mirrors/COLLECTION/` of the own id alone, the pull finds no paired
/// entry, and it takes the delta from scratch to D2. Each case runs with the
/// deltas of the summary and with a list.
#[test]
fn a_collection_pull_reads_the_paired_entry_of_an_attachment_at_the_written_ref() {
    let tmp = TmpDir::new("pull-collection-dependency-place");
    block_on(async {
        let base = tmp.path();
        for sub in ["uki1", "uki2"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (_path, src) = make_repo(base, "src", RepoMode::Archive).await;
        let d1 = commit_tree(&src, base, "uki1", "dep/uki", None).await;
        let d2 = commit_tree(&src, base, "uki2", "dep/uki", Some(d1)).await;
        let t1 = commit_collection_ref_full(
            &src,
            base,
            "main1",
            "main",
            None,
            bound_to(COLLECTION),
            Some(&["main"]),
            &[("boot/uki", d1)],
        )
        .await;
        let t2 = commit_collection_ref_full(
            &src,
            base,
            "main2",
            "main",
            Some(t1),
            bound_to(COLLECTION),
            Some(&["main"]),
            &[("boot/uki", d2)],
        )
        .await;
        let list = publish_listed(&src, &[(Some(t1), t2), (None, d2)]).await;

        for (path, _) in collection_delta_pulls(&list) {
            for (at, parts) in [
                (HeldAt::Mirror, 1),
                (HeldAt::Own, 1),
                (HeldAt::OwnMirror, 2),
                (HeldAt::OwnBoth, 1),
                (HeldAt::Elsewhere, 2),
            ] {
                let name = format!("{path}-{at:?}");
                let (dst_dir, dst) = dst_with_main(base, &name, &src, &[t1, d1], at, &t1).await;

                let opts = collection_delta_pulls(&list)
                    .into_iter()
                    .find(|(named, _)| *named == path)
                    .unwrap()
                    .1;
                let stats = dst.pull_local(&src, opts).await.unwrap();

                assert_eq!(stats.delta_parts, parts, "{name}");
                if let HeldAt::OwnBoth = at {
                    clear_unheld_mirror(&dst_dir, &name);
                }
                for commit in [t2, d2] {
                    assert_complete(&src, &dst, &dst_dir, &commit).await;
                }
                assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
            }
        }
    });
}

/// A delta pull that writes the collection refs refuses an unbound tip, both
/// with the deltas of the summary and with a list. It writes no object, no
/// ref, and no marker. The pull makes the check before its first write: under
/// [`ReadOnlyStore`], a later check gives an I/O error.
#[test]
fn a_collection_delta_pull_refuses_an_unbound_tip() {
    let tmp = TmpDir::new("pull-collection-delta-unbound");
    block_on(async {
        let base = tmp.path();
        let (src, c1, c2) = collection_chain_source(base, None, &["main"]).await;
        let list = publish_listed(&src, &[(Some(c1), c2)]).await;

        for (case, opts) in collection_delta_pulls(&list) {
            let (dst_dir, dst) = dst_holding(base, case, &src, &c1).await;
            set_ref(&dst, COLLECTION, "main", &c1).await;
            let before = repo_inventory(&dst_dir);
            let store = ReadOnlyStore::new(&dst_dir);

            match dst.pull_local(&src, opts).await {
                Err(Error::Pull(msg)) => assert_eq!(
                    msg,
                    format!(
                        "commit {c2}: no collection binding metadata for the requested \
                         collection '{COLLECTION}'"
                    ),
                    "{case}"
                ),
                other => panic!("{case}: {other:?}"),
            }
            drop(store);
            assert_eq!(repo_inventory(&dst_dir), before, "{case}");
        }
    });
}

/// With ref writes, `DISABLE_VERIFY_BINDINGS` skips the ref-binding check
/// alone in a delta pull, with the deltas of the summary and with a list. A
/// tip whose ref binding does not name the ref passes, and an unbound tip
/// still fails.
#[test]
fn disable_verify_bindings_skips_the_ref_binding_alone_in_a_collection_delta_pull() {
    let tmp = TmpDir::new("pull-collection-delta-disable-bindings");
    block_on(async {
        for (tip, collection, refs) in [
            ("misnamed", bound_to(COLLECTION), &["other"][..]),
            ("unbound", None, &["main"][..]),
        ] {
            let base = tmp.path().join(tip);
            std::fs::create_dir(&base).unwrap();
            let (src, c1, c2) = collection_chain_source(&base, collection, refs).await;
            let list = publish_listed(&src, &[(Some(c1), c2)]).await;

            for (path, opts) in collection_delta_pulls(&list) {
                let (dst_dir, dst) = dst_holding(&base, path, &src, &c1).await;
                set_ref(&dst, COLLECTION, "main", &c1).await;
                let opts = PullOptions {
                    flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                    ..opts
                };

                let result = dst.pull_local(&src, opts).await;

                let cref = Ref::collection(COLLECTION, "main");
                let at = dst.resolve_ref_tip(&cref).await.unwrap();
                match (tip, result) {
                    ("misnamed", Ok(_)) => {
                        assert_eq!(at, Some(c2), "{tip} {path}");
                        assert_complete(&src, &dst, &dst_dir, &c2).await;
                    }
                    ("unbound", Err(Error::Pull(msg))) => {
                        assert!(
                            msg.contains("no collection binding metadata"),
                            "{tip} {path}: {msg}"
                        );
                        assert_eq!(at, Some(c1), "{tip} {path}");
                    }
                    (_, other) => panic!("{tip} {path}: {other:?}"),
                }
            }
        }
    });
}

/// A collection ref path to a directory fails the read of the ref with
/// [`Error::NotARef`]. A collection ref path through a file holds no ref, and
/// the pull fails with [`Error::RefNotFound`]. This is also true for the path
/// under `refs/heads` of a source whose collection id is the id of the
/// operand: there, `refs/heads/app` is a ref file, and the name `app/a` goes
/// through it.
#[test]
fn a_collection_ref_path_through_a_directory_or_a_file_fails_the_read() {
    let tmp = TmpDir::new("pull-collection-not-a-ref");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        set_ref(&src, COLLECTION, "main/sub", &c2).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        for (name, directory) in [("main", true), ("main/sub/x", false)] {
            let err = dst
                .pull_local(&src, collection_pull(&[name]))
                .await
                .unwrap_err();
            match err {
                Error::NotARef { .. } if directory => {}
                Error::RefNotFound(_) if !directory => {}
                other => panic!("{name}: {other:?}"),
            }
            assert_nothing_left(&dst_dir, &dst, &c2).await;
        }

        let own_base = base.join("own");
        std::fs::create_dir(&own_base).unwrap();
        let (_own_dir, own, app) = own_collection_source(&own_base, "app").await;
        let err = dst
            .pull_local(&own, collection_pull(&["app/a"]))
            .await
            .unwrap_err();
        match err {
            Error::RefNotFound(_) => {}
            other => panic!("app/a: {other:?}"),
        }
        assert_nothing_left(&dst_dir, &dst, &app).await;
    });
}

/// An `@ID:NAME` operand is a ref name. An abbreviated checksum after `@ID:`
/// is part of the ref name, so the pull refuses it when the source has no
/// such ref. The pull refuses `@ID:main^` with `Error::InvalidRefspec` and
/// the operand as given, before it reads the source. Each refusal writes
/// nothing.
#[test]
fn a_local_pull_reads_a_collection_operand_as_a_ref_name() {
    let tmp = TmpDir::new("pull-collection-revision");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        set_ref(&src, COLLECTION, "main", &c2).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let hex = c2.to_hex();

        let name = &hex[..10];
        let err = dst
            .pull_local(&src, collection_pull(&[name]))
            .await
            .unwrap_err();
        match err {
            Error::RefNotFound(pair) => assert_eq!(pair, format!("@{COLLECTION}:{name}")),
            other => panic!("{name}: {other:?}"),
        }
        assert_nothing_left(&dst_dir, &dst, &c2).await;

        let err = dst
            .pull_local(&src, collection_pull(&["main^"]))
            .await
            .unwrap_err();
        match err {
            Error::InvalidRefspec(given) => assert_eq!(given, format!("@{COLLECTION}:main^")),
            other => panic!("main^: {other:?}"),
        }
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// The pull refuses an `@ID:NAME` operand with an invalid collection id, or
/// with a name that fails the ref-name rule, before it reads the source, with
/// and without ref writes. The error holds the operand. The pull requires
/// static deltas and the source holds no summary. If the check comes after the
/// first read of the source, the error is that of the absent summary, as for
/// the valid operand.
#[test]
fn an_invalid_collection_id_or_name_is_refused_before_the_source_is_read() {
    let tmp = TmpDir::new("pull-collection-invalid");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let before = repo_inventory(&dst_dir);
        for no_ref_writes in [true, false] {
            let opts = |id: &str, name: &str| PullOptions {
                refs: vec![format!("@{id}:{name}")],
                no_ref_writes,
                require_static_deltas: true,
                ..PullOptions::default()
            };

            let err = dst.pull_local(&src, opts(COLLECTION, "main")).await;
            assert!(
                matches!(err, Err(Error::Pull(_))),
                "{no_ref_writes}: {err:?}"
            );

            for (id, name) in [
                ("", "main"),
                ("..", "main"),
                ("a/b", "main"),
                ("a", "main"),
                ("1org.x", "main"),
                (COLLECTION, "a:b"),
                (COLLECTION, "x:"),
                (COLLECTION, ":y"),
                (COLLECTION, "^"),
                (COLLECTION, "a b"),
                (COLLECTION, "-a"),
            ] {
                match dst.pull_local(&src, opts(id, name)).await {
                    Err(Error::InvalidRefspec(pair)) => assert_eq!(
                        pair,
                        format!("@{id}:{name}"),
                        "{no_ref_writes} {id:?} {name:?}"
                    ),
                    other => panic!("{no_ref_writes} {id:?} {name:?}: {other:?}"),
                }
                assert_eq!(
                    repo_inventory(&dst_dir),
                    before,
                    "{no_ref_writes} {id:?} {name:?}"
                );
            }
        }
    });
}

// --- what the destination holds ------------------------------------------

/// Returns `true` if the tests run as root. Root can read a file of mode
/// `0000`.
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// Gives a loose object of `repo_dir` mode `0000`, so a read of it fails with
/// `EACCES` for a user other than root.
fn make_unreadable(repo_dir: &Path, name: &ObjectName, mode: RepoMode) {
    std::fs::set_permissions(
        object_path(repo_dir, name, mode),
        std::fs::Permissions::from_mode(0o000),
    )
    .unwrap();
}

/// A content object of mode 0000 in a `bare-user` source fails a pull into
/// an `archive` destination, a pull with `FORCE_COPY` into a `bare-user`
/// destination, and an untrusted pull into a `bare-user` destination. The
/// untrusted pull links the object and fails at the read of the link. A
/// dirmeta object of mode 0000 fails an untrusted pull into an `archive`
/// destination. Each error is an [`Error::Io`] of the kind
/// `PermissionDenied`, and its text names the path of the object in the
/// source. No pull writes a ref.
#[test]
fn an_unreadable_source_object_names_its_path() {
    if is_root() {
        eprintln!("skipping: root reads a file of mode 0000");
        return;
    }
    let tmp = TmpDir::new("pull-unreadable-object");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let content = nested_content(&src, &c2).await;
        let dirmeta = src
            .traverse_commit(&c2, 0)
            .await
            .unwrap()
            .into_iter()
            .find(|name| name.ty == ObjectType::DirMeta)
            .expect("the commit holds a dirmeta");
        let cases = [
            ("archive", RepoMode::Archive, PullFlags::NONE, content),
            ("copy", RepoMode::BareUser, PullFlags::FORCE_COPY, content),
            ("link", RepoMode::BareUser, PullFlags::UNTRUSTED, content),
            (
                "untrusted",
                RepoMode::Archive,
                PullFlags::UNTRUSTED,
                dirmeta,
            ),
        ];
        for (name, mode, flags, object) in cases {
            let path = object_path(&src_dir, &object, RepoMode::BareUser);
            let permissions = std::fs::metadata(&path).unwrap().permissions();
            make_unreadable(&src_dir, &object, RepoMode::BareUser);
            let (_, dst) = make_repo(base, name, mode).await;
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec!["main".to_owned()],
                        flags,
                        ..PullOptions::default()
                    },
                )
                .await
                .unwrap_err();
            match err {
                Error::Io(e) => {
                    assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied, "{name}");
                    assert_eq!(
                        e.to_string(),
                        format!("{}: Permission denied", path.display()),
                        "{name}"
                    );
                }
                other => panic!("{name}: {other:?}"),
            }
            assert!(dst.list_refs(None).await.unwrap().is_empty(), "{name}");
            std::fs::set_permissions(&path, permissions).unwrap();
        }
    });
}

/// Creates a destination of `mode` under `base/<name>` that holds `commit` of
/// `src` complete, with no ref. The pull copies each object, so the
/// destination shares no inode with the source. A mode change in the source
/// then does not reach the destination.
async fn dst_copy_holding(
    base: &Path,
    name: &str,
    mode: RepoMode,
    src: &Repo,
    commit: &Checksum,
) -> (PathBuf, Repo) {
    let (path, dst) = make_repo(base, name, mode).await;
    dst.pull_local(
        src,
        PullOptions {
            refs: vec![commit.to_hex()],
            flags: PullFlags::DISABLE_VERIFY_BINDINGS | PullFlags::FORCE_COPY,
            no_ref_writes: true,
            ..PullOptions::default()
        },
    )
    .await
    .unwrap();
    assert!(dst.list_refs(None).await.unwrap().is_empty());
    (path, dst)
}

/// Asserts that a dirtree of the destination is a separate inode from the same
/// dirtree in the source.
fn assert_own_inode(src_dir: &Path, dst_dir: &Path, dirtree: &ObjectName, dst_mode: RepoMode) {
    let ino = |path: PathBuf| {
        let meta = std::fs::symlink_metadata(path).unwrap();
        (meta.dev(), meta.ino())
    };
    assert_ne!(
        ino(object_path(src_dir, dirtree, RepoMode::Archive)),
        ino(object_path(dst_dir, dirtree, dst_mode)),
        "{dirtree} is one inode in the source and the destination"
    );
}

/// Returns the content object of `nested.txt`, the one file of the
/// subdirectory that `build_tree` makes.
async fn nested_content(repo: &Repo, commit: &Checksum) -> ObjectName {
    let subdir = subdir_dirtree(repo, commit).await;
    let dirtree = repo.load_dirtree(&subdir.checksum).await.unwrap();
    let (_, file) = dirtree
        .files
        .into_iter()
        .find(|(name, _)| name == "nested.txt")
        .expect("the subdirectory holds nested.txt");
    ObjectName::new(file, ObjectType::File)
}

/// A pull of a commit that the destination holds complete reads no object of
/// its tree. The test makes these objects unreadable:
/// - each dirtree, dirmeta, and content object of the commit in the source
/// - each dirtree of the commit in the destination
///
/// A walk of the tree then fails where it reads its root, and the pull
/// imports only the detached metadata. If the destination holds the commit
/// partial, the same pull walks the tree and fails on the first unreadable
/// dirtree.
#[test]
fn a_commit_the_destination_holds_complete_reads_no_object_of_its_tree() {
    if is_root() {
        eprintln!("skipping: root reads a file of mode 0000");
        return;
    }
    let tmp = TmpDir::new("pull-held-commit");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = dst_copy_holding(base, "dst", RepoMode::BareUser, &src, &c2).await;
        let (partial_dir, partial) = make_repo(base, "partial", RepoMode::BareUser).await;
        partial
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    flags: PullFlags::COMMIT_ONLY | PullFlags::FORCE_COPY,
                    no_ref_writes: true,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            partial.commit_state(&c2).await.unwrap(),
            CommitState::Partial
        );
        src.write_commit_detached_metadata(&c2, Some(&two_property_metadata()))
            .await
            .unwrap();
        let tree = src.traverse_commit(&c2, 0).await.unwrap();
        let mut held: Vec<(PathBuf, std::fs::Permissions)> = Vec::new();
        for name in tree.iter().filter(|name| name.ty == ObjectType::DirTree) {
            assert_own_inode(&src_dir, &dst_dir, name, RepoMode::BareUser);
            let path = object_path(&dst_dir, name, RepoMode::BareUser);
            held.push((
                path.clone(),
                std::fs::metadata(&path).unwrap().permissions(),
            ));
            make_unreadable(&dst_dir, name, RepoMode::BareUser);
        }
        assert!(held.len() > 1, "the commit holds a root and a subdirectory");
        for name in &tree {
            if name.ty != ObjectType::Commit {
                make_unreadable(&src_dir, name, RepoMode::Archive);
            }
        }
        let opts = || PullOptions {
            refs: vec!["main".to_owned()],
            no_ref_writes: true,
            ..PullOptions::default()
        };

        let stats = dst.pull_local(&src, opts()).await.unwrap();

        assert_eq!(stats.content_imported, 0);
        assert_eq!(
            dst.read_commit_detached_metadata(&c2).await.unwrap(),
            Some(two_property_metadata())
        );
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        for (path, permissions) in held {
            std::fs::set_permissions(path, permissions).unwrap();
        }
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());

        let err = partial.pull_local(&src, opts()).await.unwrap_err();
        match err {
            Error::Io(e) => assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied),
            other => panic!("{other:?}"),
        }
        assert!(has_partial_marker(&partial_dir, &c2));
    });
}

/// The pull reads a dirtree from the destination if the destination holds it.
/// Each dirtree that the two commits share is unreadable in the source. A pull
/// of the second commit into a destination with the first commit completes it.
#[test]
fn a_dirtree_the_destination_holds_is_read_from_the_destination() {
    if is_root() {
        eprintln!("skipping: root reads a file of mode 0000");
        return;
    }
    for mode in [RepoMode::Archive, RepoMode::BareUser] {
        let tmp = TmpDir::new("pull-held-dirtree");
        block_on(async {
            let base = tmp.path();
            let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
            let (dst_dir, dst) = dst_copy_holding(base, "dst", mode, &src, &c1).await;
            let old = src.traverse_commit(&c1, 0).await.unwrap();
            let new = src.traverse_commit(&c2, 0).await.unwrap();
            let shared: Vec<ObjectName> = old
                .intersection(&new)
                .filter(|name| name.ty == ObjectType::DirTree)
                .copied()
                .collect();
            assert!(shared.contains(&subdir_dirtree(&src, &c2).await));
            for name in &shared {
                assert_own_inode(&src_dir, &dst_dir, name, mode);
                make_unreadable(&src_dir, name, RepoMode::Archive);
            }

            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

            assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
            assert!(!has_partial_marker(&dst_dir, &c2));
            for name in &new {
                assert!(
                    dst.has_object(name.ty, &name.checksum).await.unwrap(),
                    "{mode:?}: {name} missing from the destination"
                );
            }
            assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
            assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        });
    }
}

/// The walk descends into a dirtree that the destination holds. The pull
/// imports a content object under it from the source if the destination
/// lacks the object. The dirtree in the source is unreadable.
#[test]
fn a_hole_below_a_dirtree_the_destination_holds_is_filled_from_the_source() {
    if is_root() {
        eprintln!("skipping: root reads a file of mode 0000");
        return;
    }
    let tmp = TmpDir::new("pull-held-dirtree-hole");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = dst_copy_holding(base, "dst", RepoMode::BareUser, &src, &c1).await;
        let nested = nested_content(&src, &c2).await;
        std::fs::remove_file(object_path(&dst_dir, &nested, RepoMode::BareUser)).unwrap();
        let new = src.traverse_commit(&c2, 0).await.unwrap();
        let subdir = subdir_dirtree(&src, &c2).await;
        assert_own_inode(&src_dir, &dst_dir, &subdir, RepoMode::BareUser);
        make_unreadable(&src_dir, &subdir, RepoMode::Archive);

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert!(dst.has_object(nested.ty, &nested.checksum).await.unwrap());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        for name in &new {
            assert!(
                dst.has_object(name.ty, &name.checksum).await.unwrap(),
                "{name} missing from the destination"
            );
        }
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// The walk also descends into a dirtree that the destination holds and no
/// source holds. If neither the destination nor a source holds a content
/// object under it, the pull fails with [`Error::ObjectNotFound`]. The pull
/// does not change the destination.
/// After the source gets the object, the same pull imports it.
#[test]
fn a_hole_below_a_dirtree_no_source_holds_fails_the_pull() {
    let tmp = TmpDir::new("pull-held-dirtree-thin");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (thin_dir, thin, shared) = thin_source(base, &src_dir, &src, &c1, &c2).await;
        let subdir = subdir_dirtree(&src, &c2).await;
        let nested = nested_content(&src, &c2).await;
        assert!(shared.contains(&subdir));
        assert!(shared.contains(&nested));
        let (dst_dir, dst) = dst_copy_holding(base, "dst", RepoMode::BareUser, &src, &c1).await;
        std::fs::remove_file(object_path(&dst_dir, &nested, RepoMode::BareUser)).unwrap();
        let before = object_names(&dst_dir);

        let err = dst
            .pull_local(&thin, collection_pull(&["main"]))
            .await
            .unwrap_err();

        match err {
            Error::ObjectNotFound { checksum, ty } => {
                assert_eq!(ObjectName::new(checksum, ty), nested)
            }
            other => panic!("{other:?}"),
        }
        assert!(!dst.has_object(ObjectType::Commit, &c2).await.unwrap());
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert_eq!(object_names(&dst_dir), before);

        let to = object_path(&thin_dir, &nested, RepoMode::Archive);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(object_path(&src_dir, &nested, RepoMode::Archive), &to).unwrap();

        dst.pull_local(&thin, collection_pull(&["main"]))
            .await
            .unwrap();

        assert!(dst.has_object(nested.ty, &nested.checksum).await.unwrap());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// The destination holds a dirtree as a dangling symlink. The pull reads the
/// dirtree from the destination and fails with [`Error::InvalidFormat`],
/// because the read refuses the symlink. The source holds the dirtree, and
/// the pull still fails. The pull publishes no commit object, no marker, and
/// no ref.
#[test]
fn a_dangling_symlink_at_a_dirtree_the_destination_holds_fails_the_pull() {
    let tmp = TmpDir::new("pull-held-dirtree-symlink");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = dst_copy_holding(base, "dst", RepoMode::BareUser, &src, &c1).await;
        let subdir = subdir_dirtree(&src, &c2).await;
        assert!(src.traverse_commit(&c1, 0).await.unwrap().contains(&subdir));
        let path = object_path(&dst_dir, &subdir, RepoMode::BareUser);
        std::fs::remove_file(&path).unwrap();
        symlink(dst_dir.join("absent"), &path).unwrap();

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();

        let expected = format!(
            "objects/{} passes through a symlink; ostrya refuses a symlink in the repository",
            subdir.loose_path(RepoMode::BareUser)
        );
        match err {
            Error::InvalidFormat(m) => assert_eq!(m, expected),
            other => panic!("{other:?}"),
        }
        assert!(!dst.has_object(ObjectType::Commit, &c2).await.unwrap());
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(dst.list_refs(None).await.unwrap().is_empty());
    });
}

/// A pull of a commit that the destination holds complete does not walk its
/// tree, so a content object that the destination lost stays absent. fsck
/// marks the commit partial, and the next pull walks the tree and imports the
/// object.
#[test]
fn a_hole_in_a_commit_held_complete_is_filled_after_fsck_marks_it() {
    let tmp = TmpDir::new("pull-held-commit-hole");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = dst_copy_holding(base, "dst", RepoMode::BareUser, &src, &c2).await;
        let nested = nested_content(&src, &c2).await;
        std::fs::remove_file(object_path(&dst_dir, &nested, RepoMode::BareUser)).unwrap();
        let opts = || PullOptions {
            refs: vec!["main".to_owned()],
            no_ref_writes: true,
            ..PullOptions::default()
        };

        let stats = dst.pull_local(&src, opts()).await.unwrap();

        assert_eq!(stats.content_imported, 0);
        assert!(!dst.has_object(nested.ty, &nested.checksum).await.unwrap());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);

        assert!(!dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Partial);

        let stats = dst.pull_local(&src, opts()).await.unwrap();

        assert_eq!(stats.content_imported, 1);
        assert!(dst.has_object(nested.ty, &nested.checksum).await.unwrap());
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &c2));
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

// --- chains of static deltas ---------------------------------------------

/// Creates an archive source under `base/src` with one commit on `main` for
/// each name of `names`. Each commit is a child of the commit before it, and
/// holds the small tree with its name as the marker. The source holds no
/// summary and no delta.
async fn chain_source(base: &Path, names: &[&str]) -> (PathBuf, Repo, Vec<Checksum>) {
    let (path, repo) = make_repo(base, "src", RepoMode::Archive).await;
    let mut commits: Vec<Checksum> = Vec::new();
    for name in names {
        build_tree(&base.join(name), format!("{name}\n").as_bytes());
        let parent = commits.last().copied();
        commits.push(commit_tree(&repo, base, name, "main", parent).await);
    }
    (path, repo, commits)
}

/// Generates the delta of each step of `steps` in `src`. Returns the entry of
/// each delta for a list, with the SHA-256 of its superblock, and the
/// directory of each delta.
async fn chain_list(
    src: &Repo,
    steps: &[(Checksum, Checksum)],
) -> (Vec<AdvertisedDelta>, Vec<PathBuf>) {
    let mut list = Vec::new();
    let mut dirs = Vec::new();
    for (from, to) in steps {
        let (delta, dir) = listed_step(src, from, to, DeltaOptions::default()).await;
        list.push(delta);
        dirs.push(dir);
    }
    (list, dirs)
}

/// Generates the delta from `from` to `to` in `src` under `opts`. Returns the
/// entry of the delta for a list, with the SHA-256 of its superblock, and the
/// directory of the delta.
async fn listed_step(
    src: &Repo,
    from: &Checksum,
    to: &Checksum,
    opts: DeltaOptions,
) -> (AdvertisedDelta, PathBuf) {
    let dir = delta_with(src, Some(from), to, opts).await;
    let bytes = std::fs::read(dir.join("superblock")).unwrap();
    let delta = AdvertisedDelta {
        from: Some(*from),
        to: *to,
        superblock: Checksum::sha256(&bytes),
    };
    (delta, dir)
}

/// Returns `len` bytes of a fixed xorshift sequence, which a compressor
/// cannot make smaller.
fn incompressible(len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len + 8);
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    while out.len() < len {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        out.extend_from_slice(&state.to_le_bytes());
    }
    out.truncate(len);
    out
}

/// Returns the number of part files in the delta directory `dir`.
fn part_files(dir: &Path) -> usize {
    std::fs::read_dir(dir)
        .unwrap()
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .file_name()
                .to_str()
                .is_some_and(|name| name.parse::<u32>().is_ok())
        })
        .count()
}

/// Returns the options of a pull of `main` with the list `list`.
fn chain_pull(list: Vec<AdvertisedDelta>) -> PullOptions {
    PullOptions {
        refs: vec!["main".to_owned()],
        static_deltas: Some(list),
        ..PullOptions::default()
    }
}

/// Returns the options of a pull with the list `list` under the remote
/// `origin`, which checks the signapi signature of each commit.
fn signed_chain_pull(list: Vec<AdvertisedDelta>) -> PullOptions {
    PullOptions {
        remote: Some("origin".to_owned()),
        verify: PullVerify {
            sign: Some(true),
            ..PullVerify::default()
        },
        ..chain_pull(list)
    }
}

/// Creates a destination under `base/dst` that checks the commits of the
/// remote `origin` against the key of `PUBLIC_B64`. The destination holds
/// `commit` of `src` complete, with no ref.
async fn signed_dst_holding(base: &Path, src: &Repo, commit: &Checksum) -> (PathBuf, Repo) {
    let dst = dest_trusting(base, PUBLIC_B64).await;
    hold_commit(&dst, src, commit).await;
    (base.join("dst"), dst)
}

/// Signs each commit of `commits` in `repo` with the key of `SECRET_B64`.
async fn sign_commits(repo: &Repo, commits: &[Checksum]) {
    let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
    for commit in commits {
        repo.sign_commit(commit, &signer).await.unwrap();
    }
}

/// Asserts that the repository at `dst_dir` keeps no `.commitpartial` marker
/// and no staging directory.
fn assert_no_markers(dst_dir: &Path) {
    let markers: Vec<String> = std::fs::read_dir(dst_dir.join("state"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".commitpartial"))
        .collect();
    assert!(markers.is_empty(), "{markers:?}");
    let staging: Vec<String> = std::fs::read_dir(dst_dir.join("tmp"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.starts_with("staging-"))
        .collect();
    assert!(staging.is_empty(), "{staging:?}");
}

/// A local pull applies a chain of two static deltas from the commit that the
/// destination holds, with no summary and with `require_static_deltas` off.
/// The intermediate commit and the target end complete with no marker. The
/// pull reads the two superblocks and their part files, and no loose object.
#[test]
fn a_chain_of_two_steps_is_applied() {
    let tmp = TmpDir::new("pull-chain-two-steps");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c"]).await;
        let [a, b, c] = commits[..] else {
            unreachable!()
        };
        let (list, dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;

        let stats = dst.pull_local(&src, chain_pull(list)).await.unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c));
        for commit in [b, c] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.metadata_fetched, 2);
        assert_eq!(
            stats.delta_parts as usize,
            dirs.iter().map(|dir| part_files(dir)).sum::<usize>()
        );
        assert_eq!(
            stats.bytes_transferred,
            dirs.iter().map(|dir| tree_size(dir)).sum::<u64>()
        );
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// The source does not hold the superblock of the middle step of the one
/// chain of the list. Under `require_static_deltas`, the pull fails and
/// publishes nothing. Without it, the pull imports the target loose and
/// applies no part.
#[test]
fn a_missing_superblock_in_the_middle_of_a_local_chain() {
    let tmp = TmpDir::new("pull-chain-missing-superblock");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        let (list, dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        std::fs::remove_file(dirs[1].join("superblock")).unwrap();
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let required = PullOptions {
            require_static_deltas: true,
            ..chain_pull(list.clone())
        };
        let err = dst.pull_local(&src, required).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("pull: Static deltas required, but none found for main to {d}")
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);

        let stats = dst.pull_local(&src, chain_pull(list)).await.unwrap();
        assert_eq!(stats.delta_parts, 0);
        assert!(stats.content_fetched > 0, "{stats:?}");
        assert_complete(&src, &dst, &dst_dir, &d).await;
        assert_no_markers(&dst_dir);
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(d));
    });
}

/// A listed digest that the superblock of a step does not have fails the pull
/// before the transaction opens. The pull publishes no ref, writes no object,
/// and leaves no marker.
#[test]
fn a_wrong_listed_digest_fails_a_local_pull() {
    let tmp = TmpDir::new("pull-chain-wrong-digest");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        let (mut list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        list[1].superblock = Checksum::from_bytes([0xee; 32]);
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let err = dst.pull_local(&src, chain_pull(list)).await.unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }), "{err:?}");
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);
    });
}

/// An intermediate commit with no valid signature fails the pull before the
/// transaction opens: the pull publishes nothing, writes no object, and leaves
/// no marker and no staging directory. With verification off, the same list
/// passes into another destination. After the source signs that commit, the
/// pull under verification passes.
#[test]
fn an_unsigned_intermediate_commit_fails_a_local_pull() {
    let tmp = TmpDir::new("pull-chain-unsigned-intermediate");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        sign_commits(&src, &[a, c, d]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = signed_dst_holding(base, &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let err = dst
            .pull_local(&src, signed_chain_pull(list.clone()))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.starts_with(&format!("commit {b}: "))
                && !m.contains("static delta")),
            "{err:?}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);

        let (off_dir, off) = dst_holding(base, "dst-off", &src, &a).await;
        off.pull_local(&src, chain_pull(list.clone()))
            .await
            .unwrap();
        assert_eq!(off.resolve_rev("main", false).await.unwrap(), Some(d));
        for commit in [b, c, d] {
            assert_complete(&src, &off, &off_dir, &commit).await;
        }
        assert_no_markers(&off_dir);

        sign_commits(&src, &[b]).await;
        dst.pull_local(&src, signed_chain_pull(list)).await.unwrap();
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), Some(d));
        for commit in [b, c, d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
    });
}

/// A pull of depth 1 through a chain under a signature policy passes. The
/// parent of the target is an intermediate commit. The pull counts the
/// `.commitmeta` of that commit once: three superblocks and the
/// `.commitmeta` of B, C, and D make six metadata reads.
#[test]
fn depth_one_through_a_local_chain_under_verification() {
    let tmp = TmpDir::new("pull-chain-depth-verify");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        sign_commits(&src, &[a, b, c, d]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = signed_dst_holding(base, &src, &a).await;

        let opts = PullOptions {
            depth: 1,
            ..signed_chain_pull(list)
        };
        let stats = dst.pull_local(&src, opts).await.unwrap();

        assert_eq!(stats.metadata_fetched, 6);
        assert_eq!(stats.content_fetched, 0);
        for commit in [b, c, d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        let detached = dst.read_commit_detached_metadata(&c).await.unwrap();
        assert!(detached.is_some());
        assert_eq!(
            detached,
            src.read_commit_detached_metadata(&c).await.unwrap()
        );
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), Some(d));
    });
}

/// A pull through a chain of static deltas under verification applies the
/// switch of the destination. Discovery applies it to the `.commitmeta` of
/// each commit of the chain, and the pull stores each signature without
/// `ostrya.related`.
#[test]
fn the_switch_applies_through_a_local_chain_under_verification() {
    let tmp = TmpDir::new("pull-chain-keep-related");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c"]).await;
        let [a, b, c] = commits[..] else {
            unreachable!()
        };
        sign_commits(&src, &[a, b, c]).await;
        for commit in [b, c] {
            src.add_supplement(&commit, "layer/base", &a).await.unwrap();
        }
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, _dst) = signed_dst_holding(base, &src, &a).await;
        let dst = with_keep_related(&dst_dir, "false").await;

        dst.pull_local(&src, signed_chain_pull(list)).await.unwrap();

        for commit in [b, c] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
            assert_eq!(
                detached_keys(&src, &commit).await,
                ["ostree.sign.ed25519", "ostrya.related"]
            );
            assert_eq!(detached_keys(&dst, &commit).await, ["ostree.sign.ed25519"]);
            assert_eq!(
                detached_property(&dst, &commit, "ostree.sign.ed25519").await,
                detached_property(&src, &commit, "ostree.sign.ed25519").await
            );
        }
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), Some(c));
    });
}

/// A requested target is also an intermediate commit of the chain of another
/// target. The pull writes both refs. The binding check applies to the ref that
/// names the intermediate commit: a ref that the binding of that commit does
/// not list fails the pull.
#[test]
fn a_local_target_that_is_an_intermediate_commit_of_another_target() {
    let tmp = TmpDir::new("pull-chain-target-in-level");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        for name in ["a", "b", "c", "d"] {
            build_tree(&base.join(name), format!("{name}\n").as_bytes());
        }
        let a = commit_tree(&src, base, "a", "main", None).await;
        let b = commit_tree(&src, base, "b", "main", Some(a)).await;
        let c = commit_tree(&src, base, "c", "mid", Some(b)).await;
        let d = commit_tree(&src, base, "d", "main", Some(c)).await;
        let txn = src.transaction().await.unwrap();
        txn.set_ref(&Ref::local("alias"), Some(&c));
        txn.commit().await.unwrap();
        sign_commits(&src, &[a, b, c, d]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = signed_dst_holding(base, &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let alias = PullOptions {
            refs: vec!["main".to_owned(), "alias".to_owned()],
            ..signed_chain_pull(list.clone())
        };
        let err = dst.pull_local(&src, alias).await.unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m.contains("'alias'")),
            "{err:?}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);

        let opts = PullOptions {
            refs: vec!["main".to_owned(), "mid".to_owned()],
            ..signed_chain_pull(list)
        };
        dst.pull_local(&src, opts).await.unwrap();
        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), Some(d));
        assert_eq!(dst.resolve_rev("origin:mid", true).await.unwrap(), Some(c));
        for commit in [b, c, d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
    });
}

/// The intermediate commit C has the ref binding `mid`, and the pull requests
/// `main` alone. The pull checks only the signatures of C, so it passes under
/// verification. It writes no ref for C.
#[test]
fn a_local_intermediate_commit_bound_to_another_ref_passes() {
    let tmp = TmpDir::new("pull-chain-intermediate-binding");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        for name in ["a", "b", "c", "d"] {
            build_tree(&base.join(name), format!("{name}\n").as_bytes());
        }
        let a = commit_tree(&src, base, "a", "main", None).await;
        let b = commit_tree(&src, base, "b", "main", Some(a)).await;
        let c = commit_tree(&src, base, "c", "mid", Some(b)).await;
        let d = commit_tree(&src, base, "d", "main", Some(c)).await;
        sign_commits(&src, &[a, b, c, d]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = signed_dst_holding(base, &src, &a).await;

        dst.pull_local(&src, signed_chain_pull(list)).await.unwrap();

        assert_eq!(dst.resolve_rev("origin:main", true).await.unwrap(), Some(d));
        assert_eq!(dst.resolve_rev("origin:mid", true).await.unwrap(), None);
        for commit in [b, c, d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
    });
}

/// A local pull with a list reads only a source in `archive` mode. It refuses
/// a `bare-user` source with no summary before it resolves a ref.
#[test]
fn a_local_chain_refuses_a_source_outside_archive_mode() {
    let tmp = TmpDir::new("pull-chain-bare-source");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let opts = PullOptions {
            refs: vec!["absent".to_owned()],
            ..chain_pull(vec![listed_delta(Some(1), 2, 3)])
        };
        let err = dst.pull_local(&src, opts).await.unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err}");
        assert!(err.to_string().contains("bare-user"), "{err}");
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A pull with an empty list finds no chain and imports the commit loose.
/// The fetch counters count what it reads from the source.
#[test]
fn an_empty_local_list_imports_loose_and_counts_the_reads() {
    let tmp = TmpDir::new("pull-chain-empty-list");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;

        let stats = dst.pull_local(&src, chain_pull(Vec::new())).await.unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
        assert_complete(&src, &dst, &dst_dir, &c2).await;
        assert_eq!(stats.delta_parts, 0);
        assert!(stats.content_fetched > 0, "{stats:?}");
        assert_eq!(stats.content_fetched, stats.content_imported);
        assert_eq!(stats.metadata_fetched, stats.metadata_imported);
        assert!(stats.bytes_transferred > 0, "{stats:?}");
    });
}

/// A pull with an empty list under `require_static_deltas` finds no chain to
/// the target and fails. It needs no summary, and it publishes nothing.
#[test]
fn an_empty_local_list_fails_under_require() {
    let tmp = TmpDir::new("pull-chain-empty-list-required");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let opts = PullOptions {
            require_static_deltas: true,
            ..chain_pull(Vec::new())
        };
        let err = dst.pull_local(&src, opts).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("pull: Static deltas required, but none found for main to {c2}")
        );
        assert_nothing_left(&dst_dir, &dst, &c2).await;
    });
}

/// A commit-only pull ignores the list, also a list that names no commit of
/// the source. It needs no summary, also under `require_static_deltas`.
#[test]
fn a_commit_only_local_pull_ignores_the_list() {
    let tmp = TmpDir::new("pull-chain-commit-only");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        for require_static_deltas in [false, true] {
            let name = format!("dst-{require_static_deltas}");
            let (_dst_dir, dst) = make_repo(base, &name, RepoMode::BareUser).await;
            let opts = PullOptions {
                flags: PullFlags::COMMIT_ONLY,
                require_static_deltas,
                ..chain_pull(vec![listed_delta(Some(1), 2, 3)])
            };
            let stats = dst.pull_local(&src, opts).await.unwrap();
            assert_eq!(stats.delta_parts, 0, "{name}");
            assert_eq!(
                dst.commit_state(&c2).await.unwrap(),
                CommitState::Partial,
                "{name}"
            );
            assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
        }
    });
}

/// A later step of a chain patches against an object that an earlier level
/// hands over loose. The delta from A to B hands over the large file of B as
/// a fallback. The delta from B to C reads that file as the source of an
/// edit. The walk of the first level imports the fallback before the pull
/// applies the later step.
#[test]
fn a_later_local_step_reads_a_fallback_of_an_earlier_step() {
    let tmp = TmpDir::new("pull-chain-fallback-barrier");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let big = incompressible(300_000);
        let mut edited = big.clone();
        edited[150_000..150_016].copy_from_slice(&[0x5a; 16]);
        build_tree(&base.join("a"), b"a\n");
        build_tree(&base.join("b"), b"a\n");
        std::fs::write(base.join("b/big"), &big).unwrap();
        build_tree(&base.join("c"), b"a\n");
        std::fs::write(base.join("c/big"), &edited).unwrap();
        let a = commit_tree(&src, base, "a", "main", None).await;
        let b = commit_tree(&src, base, "b", "main", Some(a)).await;
        let c = commit_tree(&src, base, "c", "main", Some(b)).await;
        let (ab, ab_dir) = listed_step(
            &src,
            &a,
            &b,
            DeltaOptions {
                min_fallback_size: 100_000,
                ..DeltaOptions::default()
            },
        )
        .await;
        let (bc, bc_dir) = listed_step(
            &src,
            &b,
            &c,
            DeltaOptions {
                min_fallback_size: 0,
                ..DeltaOptions::default()
            },
        )
        .await;
        let ab_superblock =
            DeltaSuperblock::parse(std::fs::read(ab_dir.join("superblock")).unwrap()).unwrap();
        assert_eq!(ab_superblock.fallbacks().len(), 1);
        let bc_superblock =
            DeltaSuperblock::parse(std::fs::read(bc_dir.join("superblock")).unwrap()).unwrap();
        let mut reads = 0;
        for index in 0..bc_superblock.parts().len() {
            reads += bc_superblock
                .part_stats(index, &bc_dir)
                .await
                .unwrap()
                .ops
                .set_read_source;
        }
        assert!(reads > 0, "the delta from B to C reads no source object");
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;

        let stats = dst
            .pull_local(&src, chain_pull(vec![ab, bc]))
            .await
            .unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c));
        for commit in [b, c] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        assert_eq!(stats.content_fetched, 1, "{stats:?}");
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// A part file of the step from B to C does not decode. The pull fails in
/// the second level, after it wrote the markers. It removes each marker, and
/// publishes no ref and no object.
#[test]
fn a_failure_inside_a_local_level_clears_the_markers() {
    let tmp = TmpDir::new("pull-chain-fail-in-level");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        let (list, dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        assert!(part_files(&dirs[1]) > 0);
        let part = dirs[1].join("0");
        let mut bytes = std::fs::read(&part).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        std::fs::write(&part, bytes).unwrap();
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let err = dst.pull_local(&src, chain_pull(list)).await.unwrap_err();

        assert!(matches!(err, Error::InvalidFormat(_)), "{err:?}");
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);
    });
}

/// The intermediate commits B and C are signed, and the target D is not. The
/// pull refuses D in discovery, before its transaction opens. It writes no
/// marker and no object, so it applies no part.
#[test]
fn an_unsigned_local_target_fails_before_the_transaction() {
    let tmp = TmpDir::new("pull-chain-unsigned-target");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        sign_commits(&src, &[a, b, c]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = signed_dst_holding(base, &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let err = dst
            .pull_local(&src, signed_chain_pull(list))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Signature(_)), "{err:?}");
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);
    });
}

/// The requested ref names the target of a chain, and the ref binding of the
/// target lists another ref. The pull refuses the target in discovery, before
/// its transaction opens. It writes no ref, no marker, and no object, so it
/// applies no part.
#[test]
fn a_local_target_refused_by_its_ref_binding_applies_no_part() {
    let tmp = TmpDir::new("pull-chain-target-binding");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        let txn = src.transaction().await.unwrap();
        txn.set_ref(&Ref::local("alias"), Some(&d));
        txn.commit().await.unwrap();
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let opts = PullOptions {
            refs: vec!["alias".to_owned()],
            ..chain_pull(list)
        };
        let err = dst.pull_local(&src, opts).await.unwrap_err();

        assert!(
            matches!(&err, Error::Pull(m) if m.contains("'alias'")),
            "{err:?}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);
    });
}

/// The source holds no commit object of the target of a chain, and the ref
/// binding of the target lists another ref. A pull that reads static deltas
/// checks that the source holds the commit of each target before discovery.
/// So the pull fails with `Error::ObjectNotFound` for the target, and
/// discovery does not read the target from its superblock.
#[test]
fn a_local_target_that_the_source_lacks_fails_before_discovery() {
    let tmp = TmpDir::new("pull-chain-target-binding-first");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, commits) = chain_source(base, &["a", "b", "c", "d"]).await;
        let [a, b, c, d] = commits[..] else {
            unreachable!()
        };
        let txn = src.transaction().await.unwrap();
        txn.set_ref(&Ref::local("alias"), Some(&d));
        txn.commit().await.unwrap();
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (c, d)]).await;
        let name = ostrya::ObjectName::new(d, ostrya::ObjectType::Commit);
        std::fs::remove_file(object_path(&src_dir, &name, RepoMode::Archive)).unwrap();
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let opts = PullOptions {
            refs: vec!["alias".to_owned()],
            ..chain_pull(list)
        };
        let err = dst.pull_local(&src, opts).await.unwrap_err();

        assert!(
            matches!(
                &err,
                Error::ObjectNotFound { checksum, ty: ObjectType::Commit } if *checksum == d
            ),
            "{err:?}"
        );
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert_no_markers(&dst_dir);
    });
}

/// A local pull makes no timestamp check, also for the target of a chain
/// that discovery checks. The destination holds a commit newer than the
/// target, and the pull with that commit as the timestamp check passes.
#[test]
fn a_local_chain_pull_makes_no_timestamp_check() {
    let tmp = TmpDir::new("pull-chain-no-timestamp");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, commits) = chain_source(base, &["a", "b", "c"]).await;
        let [a, b, c] = commits[..] else {
            unreachable!()
        };
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        build_tree(&base.join("newer"), b"newer\n");
        let newer = {
            let txn = dst.transaction().await.unwrap();
            let mut mtree = MutableTree::new();
            let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
            let dfd = std::fs::File::open(base).unwrap();
            txn.write_dfd_to_mtree(
                dfd.as_fd(),
                Path::new("newer"),
                &mut mtree,
                Some(&mut modifier),
            )
            .await
            .unwrap();
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let commit = txn
                .write_commit(
                    CommitOptions {
                        timestamp: Some(FIXED_TS + 100),
                        ..CommitOptions::default()
                    },
                    &root,
                )
                .await
                .unwrap();
            txn.commit().await.unwrap();
            commit
        };

        let opts = PullOptions {
            timestamp_check: TimestampCheck::Rev(newer),
            ..chain_pull(list)
        };
        let stats = dst.pull_local(&src, opts).await.unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c));
        assert!(stats.delta_parts > 0, "{stats:?}");
        for commit in [b, c] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
    });
}

/// Two targets share the first step of their chains. The pull reads the
/// superblock and each part file of the shared step once, and writes both
/// refs.
#[test]
fn two_local_targets_share_a_step() {
    let tmp = TmpDir::new("pull-chain-shared-step");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        for name in ["a", "b", "c", "d"] {
            build_tree(&base.join(name), format!("{name}\n").as_bytes());
        }
        let a = commit_tree(&src, base, "a", "main", None).await;
        let b = commit_tree(&src, base, "b", "main", Some(a)).await;
        let c = commit_tree(&src, base, "c", "main", Some(b)).await;
        let d = commit_tree(&src, base, "d", "other", Some(b)).await;
        let (list, dirs) = chain_list(&src, &[(a, b), (b, c), (b, d)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;

        let opts = PullOptions {
            refs: vec!["main".to_owned(), "other".to_owned()],
            ..chain_pull(list)
        };
        let stats = dst.pull_local(&src, opts).await.unwrap();

        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c));
        assert_eq!(dst.resolve_rev("other", false).await.unwrap(), Some(d));
        for commit in [b, c, d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.metadata_fetched, 3);
        assert_eq!(
            stats.delta_parts as usize,
            dirs.iter().map(|dir| part_files(dir)).sum::<usize>()
        );
        assert_eq!(
            stats.bytes_transferred,
            dirs.iter().map(|dir| tree_size(dir)).sum::<u64>()
        );
    });
}

/// A commit-only pull ignores the list, so it reads a source outside
/// `archive` mode. The commit stays partial with its marker.
#[test]
fn a_commit_only_local_pull_with_a_list_reads_a_bare_source() {
    let tmp = TmpDir::new("pull-chain-commit-only-bare");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::BareUser).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::BareUser).await;
        let opts = PullOptions {
            flags: PullFlags::COMMIT_ONLY,
            ..chain_pull(vec![listed_delta(Some(1), 2, 3)])
        };

        let stats = dst.pull_local(&src, opts).await.unwrap();

        assert_eq!(stats.delta_parts, 0);
        assert_eq!(dst.commit_state(&c2).await.unwrap(), CommitState::Partial);
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
    });
}

// --- attachments --------------------------------------------------------

/// Creates an archive source under `base/src`. `dep/uki` names the
/// attachment, and `main` names the tip, whose field 2 names the attachment
/// as `boot/uki`. Returns the path, the source, the tip, and the attachment.
async fn build_attachment_source(base: &Path) -> (PathBuf, Repo, Checksum, Checksum) {
    build_tree(&base.join("uki"), b"uki\n");
    build_tree(&base.join("main"), b"main\n");
    let (path, src) = make_repo(base, "src", RepoMode::Archive).await;
    let att = commit_tree(&src, base, "uki", "dep/uki", None).await;
    let tip = commit_tree_related(&src, base, "main", "main", None, &[("boot/uki", att)]).await;
    (path, src, tip, att)
}

/// Points the ref `name` of `repo` at `commit`.
async fn move_ref(repo: &Repo, name: &str, commit: &Checksum) {
    let txn = repo.transaction().await.unwrap();
    txn.set_ref(&Ref::local(name), Some(commit));
    txn.commit().await.unwrap();
}

/// Removes the loose commit object of `commit` from the archive repository
/// at `repo_dir`.
fn remove_commit_object(repo_dir: &Path, commit: &Checksum) {
    let name = ObjectName::new(*commit, ObjectType::Commit);
    std::fs::remove_file(object_path(repo_dir, &name, RepoMode::Archive)).unwrap();
}

/// Puts an empty directory in place of the loose commit object of `commit`
/// in the archive repository at `repo_dir`. A read of the object then fails
/// with an error that is not `Error::ObjectNotFound`.
fn spoil_commit_object(repo_dir: &Path, commit: &Checksum) {
    remove_commit_object(repo_dir, commit);
    let name = ObjectName::new(*commit, ObjectType::Commit);
    std::fs::create_dir(object_path(repo_dir, &name, RepoMode::Archive)).unwrap();
}

/// Asserts that a failed pull left nothing in `dst`: no object, no local
/// ref, no remote ref, and no file under `state/`.
async fn assert_left_nothing(dst: &Repo) {
    assert!(dst.list_objects().await.unwrap().is_empty());
    assert!(dst.list_refs(None).await.unwrap().is_empty());
    assert!(dst.list_remote_refs().await.unwrap().is_empty());
    assert_eq!(file_inventory(dst.path(), "state"), Vec::new());
}

/// Returns the keys of a remote section that turns the GPG check off and
/// checks each commit against the ed25519 key of `PUBLIC_B64`.
fn signed_remote() -> String {
    format!("gpg-verify=false\nsign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n")
}

/// Returns the options of a pull of `main` that applies an empty list of
/// static deltas, so the fetch counters count each read from the source.
fn counted_pull() -> PullOptions {
    chain_pull(Vec::new())
}

/// A pull imports the attachment that field 2 of the pulled commit names,
/// complete, and writes no ref for it. The import counts hold the objects of
/// the attachment. A repeat pull imports nothing.
#[test]
fn a_local_pull_imports_the_attachment_of_the_commit() {
    let tmp = TmpDir::new("pull-local-dependency");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let main = || PullOptions {
            refs: vec!["main".to_owned()],
            ..PullOptions::default()
        };
        let stats = dst.pull_local(&src, main()).await.unwrap();

        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &att).await;
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        let mut expected = src.traverse_commit(&tip, 0).await.unwrap();
        expected.extend(src.traverse_commit(&att, 0).await.unwrap());
        assert_eq!(dst.list_objects().await.unwrap(), expected);
        let content = expected
            .iter()
            .filter(|name| name.ty == ObjectType::File)
            .count();
        assert_eq!(stats.content_imported as usize, content);
        assert_eq!(stats.metadata_imported as usize, expected.len() - content);
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [("main".to_owned(), tip)]
        );

        let repeated = dst.pull_local(&src, main()).await.unwrap();
        assert_eq!(
            (repeated.metadata_imported, repeated.content_imported),
            (0, 0)
        );
    });
}

/// The destination holds the tip complete and does not hold the commit
/// object of its attachment. A repeat pull follows the attachment of the tip
/// and imports that commit object alone.
#[test]
fn a_local_pull_follows_the_attachment_of_a_tip_held_complete() {
    let tmp = TmpDir::new("pull-local-dependency-tip-held");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap();
        remove_commit_object(&dst_dir, &att);
        assert!(!dst.has_object(ObjectType::Commit, &att).await.unwrap());
        assert_eq!(dst.commit_state(&tip).await.unwrap(), CommitState::Normal);

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();

        assert_eq!((stats.metadata_imported, stats.content_imported), (1, 0));
        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &att).await;
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// A pull with depth follows the attachments of each parent that it takes.
/// At depth 0 it takes no parent, so it imports the attachment of the tip
/// alone.
#[test]
fn a_local_pull_with_depth_imports_the_attachments_of_the_parents() {
    let tmp = TmpDir::new("pull-local-dependency-parent");
    block_on(async {
        let base = tmp.path();
        for sub in ["d1", "d2", "p", "t"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let d1 = commit_tree(&src, base, "d1", "dep/d1", None).await;
        let d2 = commit_tree(&src, base, "d2", "dep/d2", None).await;
        let parent = commit_tree_related(&src, base, "p", "main", None, &[("boot/d1", d1)]).await;
        let tip =
            commit_tree_related(&src, base, "t", "main", Some(parent), &[("boot/d2", d2)]).await;

        for depth in [0, 1] {
            let (dst_dir, dst) = make_repo(base, &format!("dst-{depth}"), RepoMode::Archive).await;
            pull_main_with(
                &dst,
                &src,
                PullOptions {
                    depth,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
            assert_complete(&src, &dst, &dst_dir, &tip).await;
            assert_complete(&src, &dst, &dst_dir, &d2).await;
            for commit in [parent, d1] {
                assert_eq!(
                    dst.has_object(ObjectType::Commit, &commit).await.unwrap(),
                    depth == 1,
                    "depth {depth}: {commit}"
                );
            }
            if depth == 1 {
                assert_complete(&src, &dst, &dst_dir, &d1).await;
            }
            assert_eq!(
                dst.list_refs(None).await.unwrap(),
                [("main".to_owned(), tip)]
            );
        }
    });
}

/// An attachment that two pulled commits name is imported one time. The
/// attachment has a `.commitmeta`, and the pull counts it one time.
#[test]
fn an_attachment_that_two_local_commits_name_is_imported_once() {
    let tmp = TmpDir::new("pull-local-dependency-once");
    block_on(async {
        let base = tmp.path();
        for sub in ["uki", "p", "t"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let att = commit_tree(&src, base, "uki", "dep/uki", None).await;
        src.write_commit_detached_metadata(&att, Some(&two_property_metadata()))
            .await
            .unwrap();
        let parent = commit_tree_related(&src, base, "p", "main", None, &[("boot/uki", att)]).await;
        commit_tree_related(&src, base, "t", "main", Some(parent), &[("boot/uki", att)]).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    depth: 1,
                    ..counted_pull()
                },
            )
            .await
            .unwrap();

        assert_complete(&src, &dst, &dst_dir, &att).await;
        assert_eq!(stats.metadata_fetched, stats.metadata_imported + 1);
        assert_eq!(
            dst.read_commit_detached_metadata(&att).await.unwrap(),
            Some(two_property_metadata())
        );
    });
}

/// A pull imports an attachment at depth 0, also under a pull of the whole
/// history. The parent of the attachment stays in the source.
#[test]
fn a_local_attachment_is_imported_at_depth_zero() {
    let tmp = TmpDir::new("pull-local-dependency-depth");
    block_on(async {
        let base = tmp.path();
        for sub in ["old", "uki", "main"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let old = commit_tree(&src, base, "old", "dep/uki", None).await;
        let att = commit_tree(&src, base, "uki", "dep/uki", Some(old)).await;
        let tip = commit_tree_related(&src, base, "main", "main", None, &[("boot/uki", att)]).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        pull_main_with(
            &dst,
            &src,
            PullOptions {
                depth: -1,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &att).await;
        assert!(!dst.has_object(ObjectType::Commit, &old).await.unwrap());
    });
}

/// A pull does not import a supplement: the commit that `ostrya.related`
/// names. The key travels with the detached metadata of the commit.
#[test]
fn a_local_pull_does_not_import_a_supplement() {
    let tmp = TmpDir::new("pull-local-build-source");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, _att) = build_attachment_source(base).await;
        build_tree(&base.join("base"), b"base\n");
        let source = commit_tree(&src, base, "base", "other/base", None).await;
        src.add_supplement(&tip, "layer/base", &source)
            .await
            .unwrap();
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap();

        assert_eq!(
            dst.read_commit_relations(&tip).await.unwrap().supplements,
            [("layer/base".to_owned(), source)]
        );
        assert!(!dst.has_object(ObjectType::Commit, &source).await.unwrap());
    });
}

/// A commit-only pull imports no attachment. A later full pull imports it
/// and completes the tip.
#[test]
fn a_commit_only_local_pull_imports_no_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-commit-only");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        pull_main(&dst, &src, PullFlags::COMMIT_ONLY).await;
        assert!(dst.has_object(ObjectType::Commit, &tip).await.unwrap());
        assert!(!dst.has_object(ObjectType::Commit, &att).await.unwrap());

        pull_main(&dst, &src, PullFlags::NONE).await;
        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &att).await;
    });
}

/// A commit-only pull checks the format of field 2: a defective entry fails
/// it. It follows no attachment, so an attachment that no repository holds
/// does not fail it.
#[test]
fn a_commit_only_local_pull_checks_the_format_of_field_2() {
    let tmp = TmpDir::new("pull-local-dependency-commit-only-check");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        let short: &[u8] = &att.as_bytes()[..31];
        let defective = store_with_field2(&src, &tip, &[("boot/uki", short)]).await;
        move_ref(&src, "main", &defective).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let commit_only = || PullOptions {
            flags: PullFlags::COMMIT_ONLY,
            ..PullOptions::default()
        };

        let err = pull_main_with(&dst, &src, commit_only()).await.unwrap_err();
        assert_eq!(
            attachment_error(err),
            (
                Some(defective),
                "entry 0 (boot/uki) has a checksum of 31 bytes, not 32".to_owned()
            )
        );
        assert_left_nothing(&dst).await;

        let absent = [7u8; 32];
        let head = store_with_field2(&src, &tip, &[("lib/x", &absent)]).await;
        move_ref(&src, "main", &head).await;
        pull_main_with(&dst, &src, commit_only()).await.unwrap();
        assert!(dst.has_object(ObjectType::Commit, &head).await.unwrap());
    });
}

/// Under `PullFlags::UNTRUSTED`, an attachment whose bytes do not hash to the
/// checksum in field 2 of the tip fails the pull with
/// `Error::ChecksumMismatch` for that checksum, and the pull leaves nothing.
/// The source holds the bytes of a different commit with an empty field 2 at
/// the path of the attachment. The walk hashes the bytes that it reads, so
/// the hash finds the defect before the walk reads field 2. The pull checks
/// no signature of the attachment, so under a remote with `sign-verify` and a
/// signed tip the pull fails with the same error.
#[test]
fn a_local_attachment_with_wrong_bytes_fails_an_untrusted_pull() {
    let tmp = TmpDir::new("pull-local-dependency-wrong-bytes");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        sign_commits(&src, &[tip]).await;
        build_tree(&base.join("other"), b"other\n");
        let donor = commit_tree(&src, base, "other", "other/x", None).await;
        let donor_bytes = std::fs::read(object_path(
            &src_dir,
            &ObjectName::new(donor, ObjectType::Commit),
            RepoMode::Archive,
        ))
        .unwrap();
        std::fs::write(
            object_path(
                &src_dir,
                &ObjectName::new(att, ObjectType::Commit),
                RepoMode::Archive,
            ),
            donor_bytes,
        )
        .unwrap();

        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let err = pull_main_with(
            &dst,
            &src,
            PullOptions {
                flags: PullFlags::UNTRUSTED,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == att),
            "{err}"
        );
        assert_left_nothing(&dst).await;
        drop(dst);
        std::fs::remove_dir_all(base.join("dst")).unwrap();

        let dst = dest_with_remote(base, &signed_remote()).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    flags: PullFlags::UNTRUSTED,
                    ..origin_pull(PullVerify::default())
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == att),
            "verified: {err}"
        );
        assert_left_nothing(&dst).await;
    });
}

/// The pull checks no signature of an attachment. Under a remote with
/// `sign-verify` and a signed tip, an unsigned attachment passes the pull, and
/// the destination holds no detached metadata for it. An attachment that a key
/// signed that the destination does not trust passes too, and the destination
/// holds the `.commitmeta` of the source.
#[test]
fn a_local_attachment_with_no_trusted_signature_passes_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-signature");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        sign_commits(&src, &[tip]).await;
        let meta = |dir: &Path| {
            dir.join("objects")
                .join(ObjectName::new(att, ObjectType::Commit).loose_path(RepoMode::Archive))
                .with_extension("commitmeta")
        };

        let dst = dest_with_remote(base, &signed_remote()).await;
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_complete(&src, &dst, &base.join("dst"), &att).await;
        assert!(!meta(&base.join("dst")).exists());
        drop(dst);
        std::fs::remove_dir_all(base.join("dst")).unwrap();

        src.sign_commit(&att, &Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap())
            .await
            .unwrap();
        let dst = dest_with_remote(base, &signed_remote()).await;
        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_complete(&src, &dst, &base.join("dst"), &att).await;
        assert_eq!(
            std::fs::read(meta(&base.join("dst"))).unwrap(),
            std::fs::read(meta(&src_dir)).unwrap()
        );
    });
}

/// An attachment that this repository holds complete keeps the detached
/// metadata of this repository: the pull copies no `.commitmeta` for it. A
/// pull that takes the attachment as a target copies the `.commitmeta` of the
/// source.
#[test]
fn a_local_attachment_held_complete_keeps_its_detached_metadata() {
    let tmp = TmpDir::new("pull-local-dependency-held-meta");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _tip, att) = build_attachment_source(base).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(dst.commit_state(&att).await.unwrap(), CommitState::Normal);
        assert_eq!(dst.read_commit_detached_metadata(&att).await.unwrap(), None);

        src.write_commit_detached_metadata(&att, Some(&two_property_metadata()))
            .await
            .unwrap();
        pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(dst.read_commit_detached_metadata(&att).await.unwrap(), None);

        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["dep/uki".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            dst.read_commit_detached_metadata(&att).await.unwrap(),
            Some(two_property_metadata())
        );
    });
}

/// An attachment that the pull also takes as a target gets the check of a
/// target. Under a remote with `sign-verify` and a signed tip, an unsigned
/// attachment that a requested ref names fails the pull, and the pull leaves
/// nothing.
#[test]
fn a_local_attachment_that_is_also_a_target_is_checked() {
    let tmp = TmpDir::new("pull-local-dependency-target-signature");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        sign_commits(&src, &[tip]).await;
        let dst = dest_with_remote(base, &signed_remote()).await;

        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned(), "dep/uki".to_owned()],
                    ..origin_pull(PullVerify::default())
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains(&format!("commit {att}"))),
            "{err}"
        );
        assert_left_nothing(&dst).await;
    });
}

/// A parent that the depth of the pull takes gets the check of a parent, also
/// if field 2 of the tip names it. Under a remote with `sign-verify`, a signed
/// tip, and an unsigned parent, a pull at depth 0 takes the parent as an
/// attachment alone and passes. A pull at depth 1 refuses the parent.
#[test]
fn a_local_attachment_that_is_also_a_parent_is_checked() {
    let tmp = TmpDir::new("pull-local-dependency-parent-signature");
    block_on(async {
        let base = tmp.path();
        for sub in ["p", "t"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let parent = commit_tree(&src, base, "p", "main", None).await;
        let tip =
            commit_tree_related(&src, base, "t", "main", Some(parent), &[("boot/p", parent)]).await;
        sign_commits(&src, &[tip]).await;

        for depth in [0, 1] {
            let dst = dest_with_remote(base, &signed_remote()).await;
            let pulled = pull_main_with(
                &dst,
                &src,
                PullOptions {
                    depth,
                    ..origin_pull(PullVerify::default())
                },
            )
            .await;
            if depth == 0 {
                pulled.unwrap();
                assert_complete(&src, &dst, &base.join("dst"), &parent).await;
            } else {
                let err = pulled.unwrap_err();
                assert!(
                    matches!(&err, Error::Signature(m) if m.contains(&format!("commit {parent}"))),
                    "depth {depth}: {err}"
                );
                assert_left_nothing(&dst).await;
            }
            drop(dst);
            std::fs::remove_dir_all(base.join("dst")).unwrap();
        }
    });
}

/// An attachment that neither the source nor the destination holds fails the
/// pull with `Error::InvalidRelations`. The error names the commit that names
/// the attachment, and the pull leaves nothing.
#[test]
fn a_missing_local_attachment_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-missing");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        remove_commit_object(&src_dir, &att);
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap_err();
        assert_eq!(
            attachment_error(err),
            (
                Some(tip),
                format!(
                    "attachment boot/uki names commit {att}, which neither a source nor this repository holds"
                )
            )
        );
        assert_left_nothing(&dst).await;
    });
}

/// A field 2 entry with an empty name or with a checksum that is not 32
/// bytes fails the pull with `Error::InvalidRelations`, and the pull leaves
/// nothing.
#[test]
fn a_defective_local_attachment_entry_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-defective");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let short: &[u8] = &att.as_bytes()[..31];
        for (entry, reason) in [
            (
                ("boot/uki", short),
                "entry 0 (boot/uki) has a checksum of 31 bytes, not 32",
            ),
            (("", att.as_bytes()), "entry 0 has an empty name"),
        ] {
            let defective = store_with_field2(&src, &tip, &[entry]).await;
            move_ref(&src, "main", &defective).await;
            let err = pull_main_with(&dst, &src, PullOptions::default())
                .await
                .unwrap_err();
            assert_eq!(attachment_error(err), (Some(defective), reason.to_owned()));
            assert_left_nothing(&dst).await;
        }
    });
}

/// An attachment that names attachments of its own brings them in, also if
/// the walk takes that commit as a target. Each commit ends complete, and the
/// pull writes the requested refs alone.
#[test]
fn a_nested_local_attachment_is_imported_with_its_attachments() {
    let tmp = TmpDir::new("pull-local-dependency-nested");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        build_tree(&base.join("other"), b"other\n");
        let other = commit_tree(&src, base, "other", "other", None).await;
        // `other` names a commit with an attachment, and `main` names a commit
        // whose attachment is that commit.
        let nested = store_with_field2(&src, &other, &[("lib/c", att.as_bytes())]).await;
        let head = store_with_field2(&src, &tip, &[("lib/b", nested.as_bytes())]).await;
        move_ref(&src, "other", &nested).await;
        move_ref(&src, "main", &head).await;

        for (at, refs) in [&["main"][..], &["main", "other"]].into_iter().enumerate() {
            let (dst_dir, dst) = make_repo(base, &format!("dst-{at}"), RepoMode::Archive).await;
            dst.pull_local(
                &src,
                PullOptions {
                    refs: refs.iter().map(|r| (*r).to_owned()).collect(),
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
            for commit in [head, nested, att] {
                assert_complete(&src, &dst, &dst_dir, &commit).await;
            }
            assert_no_markers(&dst_dir);
            let expected: Vec<(String, Checksum)> = [("main", head), ("other", nested)]
                .into_iter()
                .take(refs.len())
                .map(|(name, commit)| (name.to_owned(), commit))
                .collect();
            assert_eq!(dst.list_refs(None).await.unwrap(), expected, "{refs:?}");
        }
    });
}

/// One tip names an absent commit and a commit `upper` whose own attachment
/// is absent too. The walk reads each level before the level below it, so the
/// absent commit of level 1 gives the error in both orders of field 2. With
/// `upper` alone, the error names `upper`, which names the absent commit of
/// level 2. A first entry that names the parent of the tip needs no read. The
/// pull leaves nothing.
#[test]
fn a_missing_attachment_of_a_level_fails_before_the_level_below() {
    let tmp = TmpDir::new("pull-local-dependency-first-failure");
    block_on(async {
        let base = tmp.path();
        for sub in ["p", "t", "x", "n", "d"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let parent = commit_tree(&src, base, "p", "main", None).await;
        let plain = commit_tree(&src, base, "t", "main", Some(parent)).await;
        let absent = commit_tree(&src, base, "x", "dep/x", None).await;
        remove_commit_object(&src_dir, &absent);
        let deep = commit_tree(&src, base, "d", "dep/d", None).await;
        let upper = commit_tree_related(&src, base, "n", "dep/n", None, &[("lib/d", deep)]).await;
        remove_commit_object(&src_dir, &deep);
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let opts = || PullOptions {
            depth: 1,
            ..PullOptions::default()
        };

        for (first, second) in [(absent, upper), (upper, absent)] {
            let tip = store_with_field2(
                &src,
                &plain,
                &[
                    ("a/p", parent.as_bytes()),
                    ("b/x", first.as_bytes()),
                    ("c/y", second.as_bytes()),
                ],
            )
            .await;
            move_ref(&src, "main", &tip).await;

            let err = pull_main_with(&dst, &src, opts()).await.unwrap_err();
            let entry = if first == absent { "b/x" } else { "c/y" };
            assert_eq!(
                attachment_error(err),
                (
                    Some(tip),
                    format!(
                        "attachment {entry} names commit {absent}, which neither a source nor this repository holds"
                    )
                )
            );
            assert_left_nothing(&dst).await;
        }

        let tip = store_with_field2(
            &src,
            &plain,
            &[("a/p", parent.as_bytes()), ("b/x", upper.as_bytes())],
        )
        .await;
        move_ref(&src, "main", &tip).await;
        let err = pull_main_with(&dst, &src, opts()).await.unwrap_err();
        assert_eq!(
            attachment_error(err),
            (
                Some(upper),
                format!(
                    "attachment lib/d names commit {deep}, which neither a source nor this repository holds"
                )
            )
        );
        assert_left_nothing(&dst).await;
    });
}

/// The tip of `main` names the tip of `other` as an attachment, and `other`
/// names an attachment of its own. With `other` as a target too, the walk of
/// the chains takes `other`, and the pull takes its attachment. With `main`
/// alone, `other` is an attachment of level 1, and its attachment is of level
/// 2. In both, each commit ends complete, and the pull writes the requested
/// refs alone.
#[test]
fn an_attachment_that_the_walk_takes_brings_its_attachments() {
    let tmp = TmpDir::new("pull-local-dependency-held-nested");
    block_on(async {
        let base = tmp.path();
        for sub in ["t", "o", "d"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let plain = commit_tree(&src, base, "t", "main", None).await;
        let inner = commit_tree(&src, base, "d", "dep/d", None).await;
        let other = commit_tree_related(&src, base, "o", "other", None, &[("lib/d", inner)]).await;
        let tip = store_with_field2(&src, &plain, &[("a/x", other.as_bytes())]).await;
        move_ref(&src, "main", &tip).await;

        for (at, refs) in [&["main", "other"][..], &["main"]].into_iter().enumerate() {
            let (dst_dir, dst) = make_repo(base, &format!("dst-{at}"), RepoMode::Archive).await;
            dst.pull_local(
                &src,
                PullOptions {
                    refs: refs.iter().map(|r| (*r).to_owned()).collect(),
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
            for commit in [tip, other, inner] {
                assert_complete(&src, &dst, &dst_dir, &commit).await;
            }
            assert_no_markers(&dst_dir);
            let expected: Vec<(String, Checksum)> = [("main", tip), ("other", other)]
                .into_iter()
                .take(refs.len())
                .map(|(name, commit)| (name.to_owned(), commit))
                .collect();
            assert_eq!(dst.list_refs(None).await.unwrap(), expected, "{refs:?}");
        }
    });
}

/// A parent that the source does not hold ends its chain. If a pulled commit
/// names the parent as an attachment, the pull fails with
/// `Error::InvalidRelations`, which names that commit.
#[test]
fn an_absent_local_parent_that_is_an_attachment_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-absent-parent");
    block_on(async {
        let base = tmp.path();
        for sub in ["p", "t"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let parent = commit_tree(&src, base, "p", "main", None).await;
        let plain = commit_tree(&src, base, "t", "main", Some(parent)).await;
        let tip = store_with_field2(&src, &plain, &[("boot/p", parent.as_bytes())]).await;
        move_ref(&src, "main", &tip).await;
        remove_commit_object(&src_dir, &parent);
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let opts = || PullOptions {
            depth: 1,
            ..PullOptions::default()
        };

        let err = pull_main_with(&dst, &src, opts()).await.unwrap_err();
        assert_eq!(
            attachment_error(err),
            (
                Some(tip),
                format!(
                    "attachment boot/p names commit {parent}, which neither a source nor this repository holds"
                )
            )
        );
        assert_left_nothing(&dst).await;

        // With no commit that names it, the absent parent ends its chain.
        move_ref(&src, "main", &plain).await;
        pull_main_with(&dst, &src, opts()).await.unwrap();
        assert!(!dst.has_object(ObjectType::Commit, &parent).await.unwrap());
    });
}

/// An attachment that the destination holds partial is imported whole, and
/// the pull removes its marker.
#[test]
fn a_local_attachment_held_partial_is_completed() {
    let tmp = TmpDir::new("pull-local-dependency-partial");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _tip, att) = build_attachment_source(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["dep/uki".to_owned()],
                flags: PullFlags::COMMIT_ONLY,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(dst.commit_state(&att).await.unwrap(), CommitState::Partial);

        pull_main(&dst, &src, PullFlags::NONE).await;

        assert_complete(&src, &dst, &dst_dir, &att).await;
    });
}

/// The tip names its own parent as an attachment. At depth 0 the attachment
/// brings the parent in, and at depth 1 the walk does. In both, the pull
/// takes the parent one time, with no parent of its own, and counts its
/// `.commitmeta` one time.
#[test]
fn a_local_parent_that_is_an_attachment_is_imported_once() {
    let tmp = TmpDir::new("pull-local-dependency-parent-once");
    block_on(async {
        let base = tmp.path();
        for sub in ["g", "p", "t"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let grand = commit_tree(&src, base, "g", "main", None).await;
        let parent = commit_tree(&src, base, "p", "main", Some(grand)).await;
        src.write_commit_detached_metadata(&parent, Some(&two_property_metadata()))
            .await
            .unwrap();
        commit_tree_related(&src, base, "t", "main", Some(parent), &[("boot/p", parent)]).await;

        for depth in [0, 1] {
            let (dst_dir, dst) = make_repo(base, &format!("dst-{depth}"), RepoMode::Archive).await;
            let stats = dst
                .pull_local(
                    &src,
                    PullOptions {
                        depth,
                        ..counted_pull()
                    },
                )
                .await
                .unwrap();
            assert_complete(&src, &dst, &dst_dir, &parent).await;
            assert!(!dst.has_object(ObjectType::Commit, &grand).await.unwrap());
            assert_eq!(
                stats.metadata_fetched,
                stats.metadata_imported + 1,
                "depth {depth}"
            );
        }
    });
}

/// A content object of the attachment alone is missing from the source. The
/// import fails after the pull wrote the marker of each commit, and the pull
/// removes each marker and publishes nothing.
#[test]
fn a_failure_in_the_import_of_an_attachment_clears_its_marker() {
    let tmp = TmpDir::new("pull-local-dependency-import-fails");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        let own = src.traverse_commit(&tip, 0).await.unwrap();
        let only_att: Vec<ObjectName> = src
            .traverse_commit(&att, 0)
            .await
            .unwrap()
            .into_iter()
            .filter(|name| name.ty == ObjectType::File && !own.contains(name))
            .collect();
        assert!(!only_att.is_empty());
        std::fs::remove_file(object_path(&src_dir, &only_att[0], RepoMode::Archive)).unwrap();
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap_err();

        assert!(matches!(err, Error::ObjectNotFound { .. }), "{err:?}");
        assert_left_nothing(&dst).await;
    });
}

/// A localcache repository supplies an attachment that the source does not
/// hold. An attachment that the destination holds complete, and that no
/// source holds, needs no source.
#[test]
fn an_attachment_comes_from_a_localcache_or_the_destination() {
    let tmp = TmpDir::new("pull-local-dependency-localcache");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        let (_cache_dir, cache) = make_repo(base, "cache", RepoMode::Archive).await;
        hold_commit(&cache, &src, &att).await;
        let (held_dir, held) = make_repo(base, "held", RepoMode::Archive).await;
        hold_commit(&held, &src, &att).await;
        remove_commit_object(&src_dir, &att);

        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        pull_main_with(
            &dst,
            &src,
            PullOptions {
                localcache_repos: vec![cache],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_eq!(dst.commit_state(&att).await.unwrap(), CommitState::Normal);
        assert!(!has_partial_marker(&dst_dir, &att));

        pull_main_with(&held, &src, PullOptions::default())
            .await
            .unwrap();
        assert_complete(&src, &held, &held_dir, &tip).await;
        assert_eq!(held.commit_state(&att).await.unwrap(), CommitState::Normal);
        assert!(held.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// One tip names three attachments. The source alone holds the first, a
/// localcache repository alone holds the second, and the destination alone
/// holds the third, complete. The pull reads the first two from the
/// repository that holds each one, and skips the third. Each one ends
/// complete in the destination.
#[test]
fn a_local_pull_reads_each_attachment_from_the_repository_that_holds_it() {
    let tmp = TmpDir::new("pull-local-dependency-holders");
    block_on(async {
        let base = tmp.path();
        for sub in ["s", "c", "d", "main"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let in_src = commit_tree(&src, base, "s", "dep/s", None).await;
        let in_cache = commit_tree(&src, base, "c", "dep/c", None).await;
        let in_dst = commit_tree(&src, base, "d", "dep/d", None).await;
        let tip = commit_tree_related(
            &src,
            base,
            "main",
            "main",
            None,
            &[("a/s", in_src), ("b/c", in_cache), ("c/d", in_dst)],
        )
        .await;
        let (_cache_dir, cache) = make_repo(base, "cache", RepoMode::Archive).await;
        hold_commit(&cache, &src, &in_cache).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &in_dst).await;
        remove_commit_object(&src_dir, &in_cache);
        remove_commit_object(&src_dir, &in_dst);

        pull_main_with(
            &dst,
            &src,
            PullOptions {
                localcache_repos: vec![cache],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();

        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &in_src).await;
        for att in [in_cache, in_dst] {
            assert_eq!(dst.commit_state(&att).await.unwrap(), CommitState::Normal);
            assert!(!has_partial_marker(&dst_dir, &att));
        }
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [("main".to_owned(), tip)]
        );
    });
}

/// A tip names two attachments. The destination alone holds the first,
/// complete, so the pull does not read it. Two repositories hold the second:
/// the earlier one in the order source, localcache, destination holds a copy
/// that does not read, and the later one holds a good copy. The copy in the
/// destination is partial, so the pull reads the second attachment. The pull
/// fails on the defective copy. Thus the pull reads the source before a
/// localcache and a localcache before the destination, and it starts the
/// search of each attachment at the source.
#[test]
fn a_local_pull_reads_an_attachment_from_its_first_holder() {
    let tmp = TmpDir::new("pull-local-dependency-holder-order");
    block_on(async {
        let base = tmp.path();
        for sub in ["t", "d", "c", "e"] {
            build_tree(&base.join(sub), sub.as_bytes());
        }
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let plain = commit_tree(&src, base, "t", "main", None).await;
        let in_dst = commit_tree(&src, base, "d", "dep/d", None).await;
        // Defective in the source, good in the localcache.
        let in_cache = commit_tree(&src, base, "c", "dep/c", None).await;
        // Defective in the localcache, good in the destination.
        let past_cache = commit_tree(&src, base, "e", "dep/e", None).await;
        let (cache_dir, cache) = make_repo(base, "cache", RepoMode::Archive).await;
        hold_commit(&cache, &src, &in_cache).await;
        hold_commit(&cache, &src, &past_cache).await;
        spoil_commit_object(&cache_dir, &past_cache);
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &in_dst).await;
        hold_commit(&dst, &src, &past_cache).await;
        mark_partial(&dst, &past_cache);
        remove_commit_object(&src_dir, &in_dst);
        remove_commit_object(&src_dir, &past_cache);
        spoil_commit_object(&src_dir, &in_cache);

        for second in [in_cache, past_cache] {
            let tip = store_with_field2(
                &src,
                &plain,
                &[("a/d", in_dst.as_bytes()), ("b/x", second.as_bytes())],
            )
            .await;
            move_ref(&src, "main", &tip).await;

            let err = pull_main_with(
                &dst,
                &src,
                PullOptions {
                    localcache_repos: vec![cache.clone()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m) if m.ends_with(".commit is not a regular file")),
                "{second}: {err:?}"
            );
            assert!(dst.list_refs(None).await.unwrap().is_empty());
        }
    });
}

/// Returns the options of a pull of `branch`.
fn pull_of(branch: &str) -> PullOptions {
    PullOptions {
        refs: vec![branch.to_owned()],
        ..PullOptions::default()
    }
}

/// A pull of R of the chain R -> C -> D takes C and D, complete, with no
/// marker and no ref for C or D. A pull that reads static deltas keeps the
/// entries of field 2, and gives the same result.
#[test]
fn a_local_pull_takes_the_full_set_of_attachments() {
    let tmp = TmpDir::new("pull-local-attachment-chain");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let chain = write_chain(&src, base, "main").await;

        for (name, opts) in [("plain", pull_of("main")), ("counted", counted_pull())] {
            let (dst_dir, dst) = make_repo(base, name, RepoMode::Archive).await;
            dst.pull_local(&src, opts).await.unwrap();
            for commit in [chain.r, chain.c, chain.d] {
                assert_complete(&src, &dst, &dst_dir, &commit).await;
            }
            assert_no_markers(&dst_dir);
            assert_eq!(
                dst.list_refs(None).await.unwrap(),
                [("main".to_owned(), chain.r)],
                "{name}"
            );
            // The fsck finds no defect of an object, and no finding on an
            // attachment.
            let report = dst.fsck(&FsckOptions::default()).await.unwrap();
            assert!(
                report.errors.is_empty() && report.failure.is_none(),
                "{name}: {report:?}"
            );
            assert!(report.attachment_errors.is_empty(), "{name}: {report:?}");
        }
    });
}

/// In the diamond, A and B both name D. The pull takes D one time: it counts
/// the `.commitmeta` of D one time. Each commit ends complete, and the pull
/// writes the ref of R alone.
#[test]
fn an_attachment_that_two_attachments_name_crosses_once() {
    let tmp = TmpDir::new("pull-local-attachment-diamond");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let diamond = write_diamond(&src, base, "main").await;
        src.write_commit_detached_metadata(&diamond.d, Some(&two_property_metadata()))
            .await
            .unwrap();
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let stats = dst.pull_local(&src, counted_pull()).await.unwrap();

        for commit in [diamond.r, diamond.a, diamond.b, diamond.d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_eq!(stats.metadata_fetched, stats.metadata_imported + 1);
        assert_eq!(
            dst.read_commit_detached_metadata(&diamond.d).await.unwrap(),
            Some(two_property_metadata())
        );
        assert_no_markers(&dst_dir);
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [("main".to_owned(), diamond.r)]
        );
    });
}

/// The destination holds C of the chain R -> C -> D complete. The pull of R
/// reads field 2 of C from the commit object of the destination. With the
/// commit object of D gone from the source and from the destination, the
/// pull fails, the error names C as the commit that names D, and the pull
/// writes nothing.
#[test]
fn a_missing_attachment_below_an_attachment_held_complete_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-attachment-held");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let chain = write_chain(&src, base, "main").await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &chain.c).await;
        assert_complete(&src, &dst, &dst_dir, &chain.d).await;
        remove_commit_object(&src_dir, &chain.d);
        remove_commit_object(&dst_dir, &chain.d);
        let before = repo_inventory(&dst_dir);

        let err = dst.pull_local(&src, pull_of("main")).await.unwrap_err();

        assert_eq!(
            attachment_error(err),
            (
                Some(chain.c),
                format!(
                    "attachment {CHAIN_D} names commit {}, which neither a source nor this \
                     repository holds",
                    chain.d
                )
            )
        );
        assert_eq!(repo_inventory(&dst_dir), before);
    });
}

/// In two chains R -> C -> D, the source does not hold D of `main`, and holds
/// D of `other` partial. The pull of each ref fails, the error names C as the
/// commit that names D, and the pull leaves nothing.
#[test]
fn a_missing_attachment_below_an_attachment_names_its_commit() {
    let tmp = TmpDir::new("pull-local-attachment-broken-bottom");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let main = write_chain(&src, base, "main").await;
        let other = write_chain(&src, base, "other").await;
        remove_commit_object(&src_dir, &main.d);
        mark_partial(&src, &other.d);
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        for (branch, chain, end) in [
            (
                "main",
                &main,
                "which neither a source nor this repository holds",
            ),
            ("other", &other, "which is partial"),
        ] {
            let err = dst.pull_local(&src, pull_of(branch)).await.unwrap_err();
            assert_eq!(
                attachment_error(err),
                (
                    Some(chain.c),
                    format!("attachment {CHAIN_D} names commit {}, {end}", chain.d)
                ),
                "{branch}"
            );
            assert_left_nothing(&dst).await;
        }
    });
}

/// The walk skips C of the chain R -> C -> D, which the destination holds
/// complete. Then C becomes partial before the transaction of the pull opens.
/// The pull checks C again after the open, fails with the error that names
/// R, and writes no object, no marker, and no ref.
///
/// An exclusive transaction of a second handle holds the pull at the open.
/// The source does not hold the commit objects of C and D, and the
/// destination holds C and D complete. So a walk that sees C partial reads C
/// from the destination, takes C as an attachment of the pull, and passes.
#[test]
fn an_attachment_that_the_walk_skips_is_checked_again_after_the_open() {
    let tmp = TmpDir::new("pull-local-attachment-recheck");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let chain = write_chain(&src, base, "main").await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &chain.c).await;
        remove_commit_object(&src_dir, &chain.c);
        remove_commit_object(&src_dir, &chain.d);
        let before = dst.list_objects().await.unwrap();
        let pulling = Repo::open(&dst_dir).await.unwrap();

        let held = dst
            .transaction_with_lock(LockKind::Exclusive)
            .await
            .unwrap();
        let mut task = spawn(async move { pulling.pull_local(&src, pull_of("main")).await });
        ostrya_rt::Timer::after(GUARD_HOLD).await;
        assert!(poll_once(&mut task).await.is_none(), "the pull waits");
        mark_partial(&dst, &chain.c);
        held.abort().await.unwrap();

        let err = within("the pull", task).await.unwrap_err();
        assert_eq!(
            attachment_error(err),
            (
                Some(chain.r),
                format!(
                    "attachment {CHAIN_C} names commit {}, which this repository no longer \
                     holds complete",
                    chain.c
                )
            )
        );
        assert_eq!(dst.list_objects().await.unwrap(), before);
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_eq!(
            file_inventory(&dst_dir, "state"),
            [(format!("state/{}.commitpartial", chain.c), Vec::new())]
        );
    });
}

/// With `keep-detached-related=false` in the destination, the pull drops
/// `ostrya.related` from the detached metadata of an attachment and stores
/// each other property.
#[test]
fn the_switch_drops_the_related_key_of_an_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-switch");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        src.write_commit_detached_metadata(&att, Some(&two_property_metadata()))
            .await
            .unwrap();
        src.add_supplement(&att, "layer/base", &tip).await.unwrap();
        assert_eq!(
            detached_keys(&src, &att).await,
            ["ostree.gpgsigs", "build.gc-roots", "ostrya.related"]
        );
        let (dst_dir, _dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let dst = with_keep_related(&dst_dir, "false").await;

        pull_main_with(&dst, &src, PullOptions::default())
            .await
            .unwrap();

        assert_eq!(
            dst.read_commit_detached_metadata(&att).await.unwrap(),
            Some(two_property_metadata())
        );
    });
}

/// A pull of a collection ref imports the attachment of the commit, and
/// writes no ref.
#[test]
fn a_collection_pull_imports_an_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-collection");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        set_ref(&src, COLLECTION, "main", &tip).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, collection_pull(&["main"]))
            .await
            .unwrap();

        assert_complete(&src, &dst, &dst_dir, &tip).await;
        assert_complete(&src, &dst, &dst_dir, &att).await;
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert!(dst.list_remote_refs().await.unwrap().is_empty());
    });
}

/// The intermediate commit B of a chain of static deltas names an attachment.
/// The pull imports the attachment loose. A target that names B as an
/// attachment gives the same result: the delta of its step makes B, and the
/// pull takes the attachment of B.
#[test]
fn an_attachment_of_an_intermediate_commit_is_imported() {
    let tmp = TmpDir::new("pull-local-dependency-chain");
    block_on(async {
        let base = tmp.path();
        for sub in ["a", "b", "c", "uki"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let a = commit_tree(&src, base, "a", "main", None).await;
        let att = commit_tree(&src, base, "uki", "dep/uki", None).await;
        let b = commit_tree_related(&src, base, "b", "main", Some(a), &[("boot/uki", att)]).await;
        let c = commit_tree(&src, base, "c", "main", Some(b)).await;
        // The commit that names B is a copy of C with its own field 2.
        let naming = store_with_field2(&src, &c, &[("lib/b", b.as_bytes())]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c), (b, naming)]).await;

        for (target, name) in [(c, "dst"), (naming, "nested")] {
            move_ref(&src, "main", &target).await;
            let (dst_dir, dst) = dst_holding(base, name, &src, &a).await;
            dst.pull_local(&src, chain_pull(list.clone()))
                .await
                .unwrap();
            for commit in [b, target, att] {
                assert_complete(&src, &dst, &dst_dir, &commit).await;
            }
            assert_no_markers(&dst_dir);
            // The fsck finds no defect of an object, and no finding on an
            // attachment.
            let report = dst.fsck(&FsckOptions::default()).await.unwrap();
            assert!(
                report.errors.is_empty() && report.failure.is_none(),
                "{report:?}"
            );
            assert!(report.attachment_errors.is_empty(), "{report:?}");
            assert_eq!(
                dst.list_refs(None).await.unwrap(),
                [("main".to_owned(), target)]
            );
        }
    });
}

/// The target names the intermediate commit B of its chain as an attachment.
/// The source holds no commit object of B, so only the delta of its step
/// makes B. The pull reads no commit of B and imports it from its delta.
#[test]
fn an_intermediate_commit_that_is_an_attachment_comes_from_its_delta() {
    let tmp = TmpDir::new("pull-local-dependency-chain-level");
    block_on(async {
        let base = tmp.path();
        for sub in ["a", "b", "c"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let a = commit_tree(&src, base, "a", "main", None).await;
        let b = commit_tree(&src, base, "b", "main", Some(a)).await;
        let c = commit_tree_related(&src, base, "c", "main", Some(b), &[("lib/b", b)]).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        remove_commit_object(&src_dir, &b);

        dst.pull_local(&src, chain_pull(list)).await.unwrap();

        for commit in [b, c] {
            assert_eq!(
                dst.commit_state(&commit).await.unwrap(),
                CommitState::Normal
            );
        }
        assert_no_markers(&dst_dir);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}

/// Field 2 of the intermediate commit B of a chain of static deltas has an
/// entry with a checksum of 31 bytes. Discovery reads field 2 from the
/// superblock of the step, and the pull fails with `Error::InvalidRelations`
/// before its transaction opens.
#[test]
fn a_defective_entry_of_an_intermediate_commit_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-chain-defective");
    block_on(async {
        let base = tmp.path();
        for sub in ["a", "b", "c"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let a = commit_tree(&src, base, "a", "main", None).await;
        let plain = commit_tree(&src, base, "b", "main", Some(a)).await;
        let short: &[u8] = &a.as_bytes()[..31];
        let b = store_with_field2(&src, &plain, &[("boot/a", short)]).await;
        let c = commit_tree(&src, base, "c", "main", Some(b)).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let held = dst.list_objects().await.unwrap();

        let err = dst.pull_local(&src, chain_pull(list)).await.unwrap_err();

        assert_eq!(
            attachment_error(err),
            (
                Some(b),
                "entry 0 (boot/a) has a checksum of 31 bytes, not 32".to_owned()
            )
        );
        assert_eq!(dst.list_objects().await.unwrap(), held);
        assert!(dst.list_refs(None).await.unwrap().is_empty());
        assert_no_markers(&dst_dir);
    });
}

/// A pull that requires static deltas applies the from-scratch delta of the
/// tip. The tip names an attachment that has no delta, so the pull fails
/// before its transaction opens. The message names the entry, the ref, and
/// the attachment.
#[test]
fn a_required_delta_pull_refuses_an_attachment_with_no_delta() {
    let tmp = TmpDir::new("pull-local-dependency-required");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        delta_with(&src, None, &tip, DeltaOptions::default()).await;
        src.reindex_static_deltas().await.unwrap();
        summarize(&src).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap_err();

        match err {
            Error::Pull(message) => assert_eq!(
                message,
                format!("Static deltas required, but none found for boot/uki of main to {att}")
            ),
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dst).await;
    });
}

/// The intermediate commit B of a chain of static deltas names an attachment,
/// and the depth of the pull also takes B as the parent of the target. The
/// pull imports the attachment one time, complete.
#[test]
fn an_attachment_of_an_intermediate_commit_that_the_depth_reaches_is_imported_once() {
    let tmp = TmpDir::new("pull-local-dependency-chain-depth");
    block_on(async {
        let base = tmp.path();
        for sub in ["a", "b", "c", "uki"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let a = commit_tree(&src, base, "a", "main", None).await;
        let att = commit_tree(&src, base, "uki", "dep/uki", None).await;
        let b = commit_tree_related(&src, base, "b", "main", Some(a), &[("boot/uki", att)]).await;
        let c = commit_tree(&src, base, "c", "main", Some(b)).await;
        let (list, _dirs) = chain_list(&src, &[(a, b), (b, c)]).await;
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &a).await;
        let before = dst.list_objects().await.unwrap();

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    depth: 1,
                    ..chain_pull(list)
                },
            )
            .await
            .unwrap();

        for commit in [b, c, att] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        let after = dst.list_objects().await.unwrap();
        let mut expected = before.clone();
        for commit in [b, c, att] {
            expected.extend(src.traverse_commit(&commit, 0).await.unwrap());
        }
        assert_eq!(after, expected);
        assert_eq!(
            (stats.metadata_imported + stats.content_imported) as usize,
            after.len() - before.len()
        );
    });
}

// --- static deltas of attachments ---------------------------------------

/// Creates an archive source under `base/src` with two commits of an
/// attachment, D1 and D2, and two commits on `main`, T1 and T2. T1 names D1
/// as `boot/uki`, and T2, a child of T1, names D2 as `boot/uki`. The ref
/// `main` names T1. Returns the source and `[T1, D1, T2, D2]`.
async fn build_attachment_generations(base: &Path) -> (Repo, [Checksum; 4]) {
    for sub in ["uki1", "uki2", "main1", "main2"] {
        build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
    }
    let (_path, src) = make_repo(base, "src", RepoMode::Archive).await;
    let d1 = commit_tree(&src, base, "uki1", "dep/uki", None).await;
    let d2 = commit_tree(&src, base, "uki2", "dep/uki", Some(d1)).await;
    let t1 = commit_tree_related(&src, base, "main1", "main", None, &[("boot/uki", d1)]).await;
    let t2 = commit_tree_related(&src, base, "main2", "main", Some(t1), &[("boot/uki", d2)]).await;
    move_ref(&src, "main", &t1).await;
    (src, [t1, d1, t2, d2])
}

/// Generates the delta from each `(from, to)` of `steps` in `src`, then the
/// delta index and the summary. Returns the directory of each delta, in
/// order.
async fn publish_deltas(src: &Repo, steps: &[(Option<Checksum>, Checksum)]) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    for (from, to) in steps {
        dirs.push(delta_with(src, from.as_ref(), to, DeltaOptions::default()).await);
    }
    src.reindex_static_deltas().await.unwrap();
    summarize(src).await;
    dirs
}

/// Replaces the superblock of the delta in `dir` with bytes that do not have
/// the digest of the index. A pull that takes the delta fails with
/// `Error::ChecksumMismatch`.
fn spoil_superblock(dir: &Path) {
    std::fs::write(dir.join("superblock"), b"not a superblock").unwrap();
}

/// Returns the options of a pull of `refs`.
fn pull_refs(refs: &[&str]) -> PullOptions {
    PullOptions {
        refs: refs.iter().map(|name| (*name).to_owned()).collect(),
        ..PullOptions::default()
    }
}

/// Returns the options of a pull of `refs` that requires static deltas.
fn required_refs(refs: &[&str]) -> PullOptions {
    PullOptions {
        require_static_deltas: true,
        ..pull_refs(refs)
    }
}

/// The pull of T2 takes the delta of its attachment D2 from the paired entry
/// D1: the entry `boot/uki` of T1, which the ref `main` names before the
/// pull. The from-scratch delta of D2 has a spoiled superblock, so a pull
/// that took it would fail. No content object of D2 is imported loose.
#[test]
fn a_local_attachment_delta_from_its_paired_entry_is_taken() {
    let tmp = TmpDir::new("pull-local-dependency-delta-paired");
    block_on(async {
        let base = tmp.path();
        let (src, [t1, d1, t2, d2]) = build_attachment_generations(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(&src, pull_refs(&["main"])).await.unwrap();
        move_ref(&src, "main", &t2).await;
        let dirs = publish_deltas(&src, &[(Some(t1), t2), (Some(d1), d2), (None, d2)]).await;
        spoil_superblock(&dirs[2]);

        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();

        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.delta_parts, 2);
        for commit in [t2, d2] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_no_markers(&dst_dir);
        assert!(dst.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [("main".to_owned(), t2)]
        );
    });
}

/// The destination holds D1 complete under no ref, so no paired entry
/// exists. The pull takes the delta `<D1>-<D2>` from the commit that it holds
/// complete, before the from-scratch delta of D2, whose superblock is
/// spoiled.
#[test]
fn a_local_attachment_delta_from_another_held_commit_is_taken() {
    let tmp = TmpDir::new("pull-local-dependency-delta-held");
    block_on(async {
        let base = tmp.path();
        let (src, [_, d1, t2, d2]) = build_attachment_generations(base).await;
        move_ref(&src, "main", &t2).await;
        let dirs = publish_deltas(&src, &[(None, t2), (Some(d1), d2), (None, d2)]).await;
        spoil_superblock(&dirs[2]);
        let (dst_dir, dst) = dst_holding(base, "dst", &src, &d1).await;

        let stats = dst
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();

        assert_eq!(stats.content_fetched, 0);
        assert_complete(&src, &dst, &dst_dir, &d2).await;
        assert_no_markers(&dst_dir);
    });
}

/// The pull takes the from-scratch delta of an attachment if it holds no
/// paired entry complete: here the destination is empty. If the paired entry
/// is held complete, the pull does not take the from-scratch delta and
/// imports the attachment loose. That delta counts as found, so the pull
/// passes.
#[test]
fn the_from_scratch_delta_of_a_local_attachment_needs_no_paired_entry_held() {
    let tmp = TmpDir::new("pull-local-dependency-delta-scratch");
    block_on(async {
        let base = tmp.path();
        let (src, [t1, _, t2, d2]) = build_attachment_generations(base).await;
        let (paired_dir, paired) = make_repo(base, "paired", RepoMode::Archive).await;
        paired.pull_local(&src, pull_refs(&["main"])).await.unwrap();
        move_ref(&src, "main", &t2).await;
        publish_deltas(&src, &[(None, t2), (Some(t1), t2), (None, d2)]).await;
        let own = src.traverse_commit(&t2, 0).await.unwrap();
        let only_att = src
            .traverse_commit(&d2, 0)
            .await
            .unwrap()
            .into_iter()
            .filter(|name| name.ty == ObjectType::File && !own.contains(name))
            .count();
        assert!(only_att > 0);

        let (fresh_dir, fresh) = make_repo(base, "fresh", RepoMode::Archive).await;
        let stats = fresh
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.delta_parts, 2);
        assert_complete(&src, &fresh, &fresh_dir, &d2).await;

        let stats = paired
            .pull_local(&src, required(PullFlags::empty()))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 1);
        assert_eq!(stats.content_fetched as usize, only_att);
        assert_complete(&src, &paired, &paired_dir, &d2).await;
        assert_no_markers(&paired_dir);
    });
}

/// Two targets name one attachment D, with the paired entries DA and DB.
/// With the delta `<DB>-<D>` alone, the pull of `[left, right]` finds it in
/// the step `<c>-<to>`. With both deltas and a spoiled `<DB>-<D>`, the pull of
/// `[left, right]` takes `<DA>-<D>` and passes, and the pull of
/// `[right, left]` takes `<DB>-<D>` and fails.
#[test]
fn the_first_local_target_gives_the_from_of_an_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-delta-targets");
    block_on(async {
        let base = tmp.path();
        for sub in ["da", "db", "d", "a1", "b1", "a2", "b2"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let da = commit_tree(&src, base, "da", "dep/a", None).await;
        let db = commit_tree(&src, base, "db", "dep/b", None).await;
        let d = commit_tree(&src, base, "d", "dep/d", None).await;
        let a1 = commit_tree_related(&src, base, "a1", "left", None, &[("boot/uki", da)]).await;
        let b1 = commit_tree_related(&src, base, "b1", "right", None, &[("boot/uki", db)]).await;
        let mut dsts = Vec::new();
        for name in ["one", "two", "three"] {
            let (dir, dst) = make_repo(base, name, RepoMode::Archive).await;
            dst.pull_local(&src, pull_refs(&["left", "right"]))
                .await
                .unwrap();
            dsts.push((dir, dst));
        }
        let a2 = commit_tree_related(&src, base, "a2", "left", Some(a1), &[("boot/uki", d)]).await;
        let b2 = commit_tree_related(&src, base, "b2", "right", Some(b1), &[("boot/uki", d)]).await;
        let dirs = publish_deltas(&src, &[(Some(a1), a2), (Some(b1), b2), (Some(db), d)]).await;

        let stats = dsts[0]
            .1
            .pull_local(&src, required_refs(&["left", "right"]))
            .await
            .unwrap();
        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.delta_parts, 3);

        publish_deltas(&src, &[(Some(da), d)]).await;
        spoil_superblock(&dirs[2]);
        let stats = dsts[1]
            .1
            .pull_local(&src, required_refs(&["left", "right"]))
            .await
            .unwrap();
        assert_eq!(stats.content_fetched, 0);
        let err = dsts[2]
            .1
            .pull_local(&src, required_refs(&["right", "left"]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ChecksumMismatch { .. }), "{err:?}");

        for (dir, dst) in &dsts[..2] {
            for commit in [a2, b2, d] {
                assert_complete(&src, dst, dir, &commit).await;
            }
        }
    });
}

/// The operand `other@<T2>` writes the ref `other`, which names no commit
/// in the destination, so an attachment gets no paired entry, and the pull
/// takes its from-scratch delta. The pull of commit operands alone reads no
/// summary, and requests each delta by name. A pull of `main` holds the
/// paired entry D1 complete and imports the attachment loose.
#[test]
fn a_local_pull_by_checksum_takes_the_from_scratch_delta_of_an_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-delta-checksum");
    block_on(async {
        let base = tmp.path();
        let (src, [_, _, t2, d2]) = build_attachment_generations(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(&src, pull_refs(&["main"])).await.unwrap();
        move_ref(&src, "main", &t2).await;
        publish_deltas(&src, &[(None, t2), (None, d2)]).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                    ..required_refs(&[&format!("other@{t2}")])
                },
            )
            .await
            .unwrap();

        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.delta_parts, 2);
        assert_complete(&src, &dst, &dst_dir, &d2).await;
    });
}

/// Under `disable_static_deltas`, a pull that requires static deltas reads
/// no delta, also for an attachment that has one, and imports it loose.
#[test]
fn a_local_pull_with_disabled_deltas_reads_no_attachment_delta() {
    let tmp = TmpDir::new("pull-local-dependency-delta-disabled");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        publish_deltas(&src, &[(None, tip), (None, att)]).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    disable_static_deltas: true,
                    ..required(PullFlags::empty())
                },
            )
            .await
            .unwrap();

        assert_eq!(stats.delta_parts, 0);
        assert_complete(&src, &dst, &dst_dir, &att).await;
    });
}

/// With a list of static deltas, the pull takes the list entry to an
/// attachment from its paired entry, in one step, and imports no content of
/// the attachment loose. Under `require_static_deltas`, a list with no entry
/// to the attachment fails the pull before its transaction opens.
#[test]
fn a_local_list_pull_takes_the_listed_delta_of_an_attachment() {
    let tmp = TmpDir::new("pull-local-dependency-delta-list");
    block_on(async {
        let base = tmp.path();
        let (src, [t1, d1, t2, d2]) = build_attachment_generations(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(&src, pull_refs(&["main"])).await.unwrap();
        let (refused_dir, refused) = make_repo(base, "refused", RepoMode::Archive).await;
        refused
            .pull_local(&src, pull_refs(&["main"]))
            .await
            .unwrap();
        move_ref(&src, "main", &t2).await;
        let (list, _dirs) = chain_list(&src, &[(t1, t2), (d1, d2)]).await;

        let stats = dst
            .pull_local(&src, chain_pull(list.clone()))
            .await
            .unwrap();

        assert_eq!(stats.content_fetched, 0);
        assert_eq!(stats.delta_parts, 2);
        assert_complete(&src, &dst, &dst_dir, &d2).await;
        assert_no_markers(&dst_dir);

        let held = refused.list_objects().await.unwrap();
        let err = refused
            .pull_local(
                &src,
                PullOptions {
                    require_static_deltas: true,
                    ..chain_pull(list[..1].to_vec())
                },
            )
            .await
            .unwrap_err();
        match err {
            Error::Pull(message) => assert_eq!(
                message,
                format!("Static deltas required, but none found for boot/uki of main to {d2}")
            ),
            other => panic!("{other:?}"),
        }
        assert_eq!(refused.list_objects().await.unwrap(), held);
        assert_eq!(
            refused.list_refs(None).await.unwrap(),
            [("main".to_owned(), t1)]
        );
        assert_no_markers(&refused_dir);
    });
}

/// With a list of static deltas and no requirement, an attachment with no
/// entry in the list comes as loose objects, and the pull passes. The pull
/// applies the listed delta of the target.
#[test]
fn a_local_list_pull_imports_an_attachment_with_no_listed_delta_loose() {
    let tmp = TmpDir::new("pull-local-dependency-delta-list-loose");
    block_on(async {
        let base = tmp.path();
        let (src, [t1, _, t2, d2]) = build_attachment_generations(base).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        dst.pull_local(&src, pull_refs(&["main"])).await.unwrap();
        move_ref(&src, "main", &t2).await;
        let (list, _dirs) = chain_list(&src, &[(t1, t2)]).await;

        let stats = dst.pull_local(&src, chain_pull(list)).await.unwrap();

        assert_eq!(stats.delta_parts, 1);
        assert!(stats.content_fetched > 0, "{stats:?}");
        assert_complete(&src, &dst, &dst_dir, &t2).await;
        assert_complete(&src, &dst, &dst_dir, &d2).await;
        assert_no_markers(&dst_dir);
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [("main".to_owned(), t2)]
        );
    });
}

/// The superblock type string, for a test that rewrites a superblock.
const SUPERBLOCK_SIG: &str = "(a{sv}tayay(a{sv}aya(say)sstayay)aya(uayttay)a(yaytt))";

/// The superblock of an attachment delta must give the commit that field 2
/// names. The source holds two changed superblocks in turn in the directory of
/// the delta of the attachment:
///
/// - the superblock of the attachment, with the commit of another tree in
///   place of the attachment commit. The parse of the superblock finds that
///   the commit does not hash to the `to` of the superblock, and the pull
///   fails with [`Error::InvalidFormat`].
/// - the superblock of the delta of another commit. The `to` of the
///   superblock is not the attachment, and the pull fails with
///   [`Error::Pull`].
///
/// A list names the delta with the digest of the changed bytes, so no digest
/// check catches the superblock first. Each pull fails with or without a
/// remote that checks the commits against a key that signed the tip, and
/// leaves nothing.
#[test]
fn a_local_attachment_delta_that_gives_another_commit_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-delta-other-commit");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, tip, att) = build_attachment_source(base).await;
        sign_commits(&src, &[tip]).await;
        build_tree(&base.join("other"), b"other\n");
        let donor = commit_tree(&src, base, "other", "other/x", None).await;
        let dir = delta_with(&src, None, &att, DeltaOptions::default()).await;
        let donor_dir = delta_with(&src, None, &donor, DeltaOptions::default()).await;

        let ty = Type::parse(SUPERBLOCK_SIG).unwrap();
        let Value::Tuple(mut fields) =
            ostrya::from_bytes(&ty, &std::fs::read(dir.join("superblock")).unwrap()).unwrap()
        else {
            panic!("a superblock is a tuple");
        };
        fields[4] = ostrya::from_bytes(
            &Type::parse("(a{sv}aya(say)sstayay)").unwrap(),
            &std::fs::read(object_path(
                &src_dir,
                &ObjectName::new(donor, ObjectType::Commit),
                RepoMode::Archive,
            ))
            .unwrap(),
        )
        .unwrap();
        let embedded = ostrya_core::to_bytes(&ty, &Value::Tuple(fields)).unwrap();
        let other = std::fs::read(donor_dir.join("superblock")).unwrap();

        for (case, bytes) in [("embedded", embedded), ("other", other)] {
            std::fs::write(dir.join("superblock"), &bytes).unwrap();
            let list = vec![AdvertisedDelta {
                from: None,
                to: att,
                superblock: Checksum::sha256(&bytes),
            }];
            for (tag, extra) in [("unverified", None), ("verified", Some(signed_remote()))] {
                let case_base = base.join(format!("{case}-{tag}"));
                std::fs::create_dir(&case_base).unwrap();
                let (dst, opts) = match &extra {
                    None => (
                        make_repo(&case_base, "dst", RepoMode::Archive).await.1,
                        chain_pull(list.clone()),
                    ),
                    Some(extra) => (
                        dest_with_remote(&case_base, extra).await,
                        PullOptions {
                            static_deltas: Some(list.clone()),
                            ..origin_pull(PullVerify::default())
                        },
                    ),
                };
                let err = dst.pull_local(&src, opts).await.unwrap_err();
                match (case, &err) {
                    ("embedded", Error::InvalidFormat(m)) => {
                        assert!(m.contains("embedded commit"), "{case} {tag}: {err}");
                    }
                    ("other", Error::Pull(m)) => {
                        assert!(m.contains(&donor.to_hex()), "{case} {tag}: {err}");
                    }
                    _ => panic!("{case} {tag}: {err:?}"),
                }
                assert_left_nothing(&dst).await;
            }
        }
    });
}

/// The pull checks no signature of the superblock of an attachment delta. A
/// key that the destination does not trust signs the delta of the
/// attachment, and the pull under a remote that checks the commits against
/// the key that signed the tip takes the delta. A pull that takes the
/// attachment as a target too checks the superblock, and fails with
/// [`Error::Signature`].
#[test]
fn a_local_attachment_delta_signed_by_an_untrusted_key_passes_the_pull() {
    let tmp = TmpDir::new("pull-local-dependency-delta-untrusted");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, tip, att) = build_attachment_source(base).await;
        sign_commits(&src, &[tip]).await;
        let dir = delta_with(&src, None, &att, DeltaOptions::default()).await;
        src.sign_static_delta(&dir, &Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap())
            .await
            .unwrap();
        delta_with(&src, None, &tip, DeltaOptions::default()).await;
        src.reindex_static_deltas().await.unwrap();
        summarize(&src).await;

        let attachment = base.join("dependency");
        std::fs::create_dir(&attachment).unwrap();
        let dst = dest_with_remote(&attachment, &signed_remote()).await;
        let stats = dst
            .pull_local(
                &src,
                PullOptions {
                    require_static_deltas: true,
                    ..origin_pull(PullVerify::default())
                },
            )
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 2);
        assert_complete(&src, &dst, &attachment.join("dst"), &att).await;
        assert_no_markers(&attachment.join("dst"));

        let target = base.join("target");
        std::fs::create_dir(&target).unwrap();
        let dst = dest_with_remote(&target, &signed_remote()).await;
        let err = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned(), "dep/uki".to_owned()],
                    require_static_deltas: true,
                    ..origin_pull(PullVerify::default())
                },
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("static delta")),
            "{err}"
        );
        assert_left_nothing(&dst).await;
    });
}

// --- commit operands ------------------------------------------------------

/// The collection id of the commit operand tests that is not [`COLLECTION`].
const OTHER_COLLECTION: &str = "org.example.Other";

/// The commits of [`binding_source`]. No commit has a ref binding.
struct Bindings {
    /// The commit bound to [`COLLECTION`].
    own: Checksum,
    /// The commit bound to [`OTHER_COLLECTION`].
    other: Checksum,
    /// The commit with no collection binding.
    none: Checksum,
}

/// Creates an archive source under `base/src` with three commits, each under
/// a collection ref of [`COLLECTION`], and returns the path, the source, and
/// the commits.
async fn binding_source(base: &Path) -> (PathBuf, Repo, Bindings) {
    let (path, src) = make_repo(base, "src", RepoMode::Archive).await;
    let own =
        commit_collection_ref(&src, base, "own", "own", None, bound_to(COLLECTION), None).await;
    let other = commit_collection_ref(
        &src,
        base,
        "other",
        "other",
        None,
        bound_to(OTHER_COLLECTION),
        None,
    )
    .await;
    let none = commit_collection_ref(&src, base, "none", "none", None, None, None).await;
    (path, src, Bindings { own, other, none })
}

/// Creates an archive repository under `base/<name>` with the collection id
/// `id`, or with none.
async fn repo_of_collection(base: &Path, name: &str, id: Option<&str>) -> (PathBuf, Repo) {
    let path = base.join(name);
    let mut opts = CreateOptions::new(RepoMode::Archive);
    if let Some(id) = id {
        opts = opts.collection_id(id);
    }
    let repo = Repo::create(&path, opts).await.unwrap();
    (path, repo)
}

/// Returns the options of a pull of the operands `refs`.
fn operand_pull(refs: &[&str]) -> PullOptions {
    pull_refs(refs)
}

/// Returns the path of each ref file of `repo`, sorted.
fn ref_files(repo: &Repo) -> Vec<String> {
    file_inventory(repo.path(), "refs")
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

/// Asserts that a pull failed with `Error::Pull` and a message that holds
/// `part`.
fn assert_refused<T: std::fmt::Debug>(result: Result<T, Error>, part: &str) {
    match result {
        Err(Error::Pull(message)) if message.contains(part) => {}
        other => panic!("expected a refusal with {part:?}, got {other:?}"),
    }
}

/// Sets `[core] indexed-deltas=true` in the config of the repository at
/// `dir`, and returns a new handle of it.
async fn state_indexed_deltas(dir: &Path) -> Repo {
    let config = dir.join("config");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(
        &config,
        text.replacen("[core]\n", "[core]\nindexed-deltas=true\n", 1),
    )
    .unwrap();
    Repo::open(dir).await.unwrap()
}

/// The collection-binding check of a `NAME@CHECKSUM` and of a
/// `REMOTE:NAME@CHECKSUM` operand compares with the collection id of the
/// destination:
///
/// - with an id, a commit bound to it passes, and a commit bound to another
///   id and a commit with no binding key are refused;
/// - with no id, a commit with no binding key passes, and each bound commit
///   is refused;
/// - `DISABLE_VERIFY_BINDINGS` keeps the check, and a refusal writes
///   nothing;
/// - under `no_ref_writes`, the pull makes no such check, and writes no ref.
#[test]
fn the_collection_binding_of_a_ref_at_checksum_operand_is_checked() {
    let tmp = TmpDir::new("pull-local-operand-collection");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, bound) = binding_source(base).await;
        let all = [bound.own, bound.other, bound.none];
        let mut count = 0;
        for (own, passes) in [(Some(COLLECTION), bound.own), (None, bound.none)] {
            for (name, written) in [
                ("main", Ref::local("main")),
                ("r:main", Ref::remote("r", "main")),
            ] {
                for flags in [PullFlags::default(), PullFlags::DISABLE_VERIFY_BINDINGS] {
                    count += 1;
                    let (dst_dir, dst) =
                        repo_of_collection(base, &format!("dst{count}"), own).await;
                    let opts = |commit: &Checksum| PullOptions {
                        flags,
                        ..operand_pull(&[&format!("{name}@{commit}")])
                    };
                    dst.pull_local(&src, opts(&passes)).await.unwrap();
                    assert_complete(&src, &dst, &dst_dir, &passes).await;
                    assert_eq!(
                        dst.resolve_ref_tip(&written).await.unwrap(),
                        Some(passes),
                        "{own:?} {name} {flags:?}"
                    );
                    let before = repo_inventory(&dst_dir);
                    for commit in all.iter().filter(|commit| **commit != passes) {
                        assert_refused(
                            dst.pull_local(&src, opts(commit)).await,
                            "collection binding",
                        );
                        assert_eq!(repo_inventory(&dst_dir), before, "{own:?} {name} {commit}");
                    }
                }
                count += 1;
                let (dst_dir, dst) = repo_of_collection(base, &format!("dst{count}"), own).await;
                for commit in &all {
                    dst.pull_local(
                        &src,
                        PullOptions {
                            no_ref_writes: true,
                            ..operand_pull(&[&format!("{name}@{commit}")])
                        },
                    )
                    .await
                    .unwrap();
                    assert_complete(&src, &dst, &dst_dir, commit).await;
                }
                assert_eq!(ref_files(&dst), Vec::<String>::new(), "{own:?} {name}");
            }
        }
    });
}

/// An `@ID:NAME@CHECKSUM` operand writes the collection ref of `ID`, or the
/// local ref if `ID` is the collection id of the destination. The binding of
/// the commit must state `ID`: a commit bound to another id and a commit with
/// no binding key are refused, also under `DISABLE_VERIFY_BINDINGS`.
#[test]
fn an_id_ref_at_checksum_operand_needs_the_binding_of_its_id() {
    let tmp = TmpDir::new("pull-local-operand-id");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, bound) = binding_source(base).await;
        for (dst_name, own, written) in [
            ("plain", None, format!("refs/mirrors/{COLLECTION}/main")),
            ("own", Some(COLLECTION), "refs/heads/main".to_owned()),
        ] {
            let (dst_dir, dst) = repo_of_collection(base, dst_name, own).await;
            let operand = |commit: &Checksum| {
                ostrya::commit_operand(&Ref::collection(COLLECTION, "main"), commit)
            };
            dst.pull_local(&src, operand_pull(&[&operand(&bound.own)]))
                .await
                .unwrap();
            assert_complete(&src, &dst, &dst_dir, &bound.own).await;
            assert_eq!(ref_files(&dst), [written], "{dst_name}");
            let before = repo_inventory(&dst_dir);
            for commit in [bound.other, bound.none] {
                for flags in [PullFlags::default(), PullFlags::DISABLE_VERIFY_BINDINGS] {
                    let result = dst
                        .pull_local(
                            &src,
                            PullOptions {
                                flags,
                                ..operand_pull(&[&operand(&commit)])
                            },
                        )
                        .await;
                    assert_refused(result, "collection binding");
                    assert_eq!(repo_inventory(&dst_dir), before, "{dst_name} {commit}");
                }
            }
        }
    });
}

/// A `CHECKSUM` operand fetches the commit complete with no ref. The pull
/// makes no ref-binding check of it and no collection-binding check, also
/// with a remote whose section states another `collection-id`, and in a
/// repository with no collection id. Here one commit is bound to `main` and
/// to [`COLLECTION`], and the other has no binding key. The pull writes no
/// ref named by the checksum: with no flag, under
/// `DISABLE_VERIFY_BINDINGS`, and with the remote name `origin`. A commit
/// operand whose commit the source does not hold fails with
/// `Error::ObjectNotFound`.
#[test]
fn a_checksum_operand_writes_no_ref_and_gets_no_binding_check() {
    let tmp = TmpDir::new("pull-local-operand-bare");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let bound = commit_collection_ref(
            &src,
            base,
            "bound",
            "bound",
            None,
            bound_to(COLLECTION),
            Some(&["main"]),
        )
        .await;
        let unbound =
            commit_collection_ref(&src, base, "unbound", "unbound", None, None, None).await;
        let dst = dest_with_remote(
            base,
            &format!("gpg-verify=false\ncollection-id={OTHER_COLLECTION}\n"),
        )
        .await;
        let dst_dir = dst.path().to_path_buf();

        for (flags, remote) in [
            (PullFlags::default(), None),
            (PullFlags::DISABLE_VERIFY_BINDINGS, None),
            (PullFlags::default(), Some("origin".to_owned())),
        ] {
            for commit in [bound, unbound] {
                dst.pull_local(
                    &src,
                    PullOptions {
                        flags,
                        remote: remote.clone(),
                        ..operand_pull(&[&commit.to_hex()])
                    },
                )
                .await
                .unwrap();
                assert_complete(&src, &dst, &dst_dir, &commit).await;
                assert_eq!(
                    ref_files(&dst),
                    Vec::<String>::new(),
                    "{flags:?} {remote:?}"
                );
            }
        }

        // A commit that the source does not hold fails the pull.
        let absent = Checksum::from_bytes([0x77; 32]);
        for operand in [absent.to_hex(), format!("main@{absent}")] {
            match dst.pull_local(&src, operand_pull(&[&operand])).await {
                Err(Error::ObjectNotFound { .. }) => {}
                other => panic!("{operand}: {other:?}"),
            }
        }
    });
}

/// The local pull makes no timestamp check, so a `CHECKSUM` operand under
/// `TimestampCheck::CurrentRef` passes. The pull takes the commit complete
/// and writes no ref.
#[test]
fn a_checksum_operand_passes_under_the_current_ref_timestamp_check() {
    let tmp = TmpDir::new("pull-local-operand-current-ref");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(
            &src,
            PullOptions {
                timestamp_check: TimestampCheck::CurrentRef,
                ..operand_pull(&[&c2.to_hex()])
            },
        )
        .await
        .unwrap();

        assert_complete(&src, &dst, &dst_dir, &c2).await;
        assert_eq!(ref_files(&dst), Vec::<String>::new());
    });
}

/// An abbreviated checksum is a ref name. With no ref of that name in the
/// source, the pull fails with `Error::RefNotFound` and the name, and
/// imports nothing. A ref of the source whose name is the abbreviation gives
/// its commit, and the pull writes the ref of that name. The commit is bound
/// to `main`, so the pull passes under `DISABLE_VERIFY_BINDINGS`.
#[test]
fn an_abbreviated_checksum_is_a_ref_name() {
    let tmp = TmpDir::new("pull-local-operand-abbreviated");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let hex = c2.to_hex();
        let abbreviated = &hex[..10];
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        let err = dst
            .pull_local(&src, operand_pull(&[abbreviated]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if name == abbreviated),
            "{err:?}"
        );
        assert!(dst.list_objects().await.unwrap().is_empty());

        move_ref(&src, abbreviated, &c1).await;
        dst.pull_local(
            &src,
            PullOptions {
                flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                ..operand_pull(&[abbreviated])
            },
        )
        .await
        .unwrap();
        assert_complete(&src, &dst, &dst_dir, &c1).await;
        assert!(!dst.has_object(ObjectType::Commit, &c2).await.unwrap());
        assert_eq!(
            dst.list_refs(None).await.unwrap(),
            [(abbreviated.to_owned(), c1)]
        );
    });
}

/// Two operands that write one ref stop the pull before it reads the source,
/// and the error names both operands as given. The source here holds no
/// commit and no ref, so a check after the first read of the source fails
/// with another error. The cases are two commits for one ref, a ref beside a
/// commit for it, two `REMOTE:NAME@CHECKSUM` operands, the same with the
/// remote option, and the plain form beside the `@OWN:` form.
#[test]
fn two_commit_operands_for_one_ref_are_refused_before_the_source_is_read() {
    let tmp = TmpDir::new("pull-local-operand-one-ref");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let c1 = Checksum::from_bytes([0x11; 32]);
        let c2 = Checksum::from_bytes([0x22; 32]);
        let (_plain_dir, plain) = repo_of_collection(base, "plain", None).await;
        let (_own_dir, own) = repo_of_collection(base, "own", Some(COLLECTION)).await;
        let at = |name: &str, commit: &Checksum| format!("{name}@{commit}");
        for (dst, remote, first, second, path) in [
            (
                &plain,
                None,
                at("main", &c1),
                at("main", &c2),
                "refs/heads/main",
            ),
            (
                &plain,
                None,
                "main".to_owned(),
                at("main", &c1),
                "refs/heads/main",
            ),
            (
                &plain,
                None,
                at("r:main", &c1),
                at("r:main", &c2),
                "refs/remotes/r/main",
            ),
            (
                &plain,
                Some("origin"),
                at("main", &c1),
                at("main", &c2),
                "refs/remotes/origin/main",
            ),
            (
                &own,
                None,
                at("main", &c1),
                at(&format!("@{COLLECTION}:main"), &c1),
                "refs/heads/main",
            ),
        ] {
            let result = dst
                .pull_local(
                    &src,
                    PullOptions {
                        remote: remote.map(str::to_owned),
                        ..operand_pull(&[&first, &second])
                    },
                )
                .await;
            match result {
                Err(Error::Pull(message)) => assert_eq!(
                    message,
                    format!("the refs {first} and {second} write one ref {path}")
                ),
                other => panic!("{first} {second}: {other:?}"),
            }
            assert!(dst.list_objects().await.unwrap().is_empty());
        }
    });
}

/// The same operand two times is one operand. Under `no_ref_writes`, the
/// pull makes no check that two operands write one ref, and fetches the
/// commit of each operand. The operands `<C>` and `<C>@<C>` give one target,
/// which writes the ref `<C>` and gets the ref-binding check of `<C>`.
#[test]
fn commit_operands_for_one_ref_that_the_pull_takes() {
    let tmp = TmpDir::new("pull-local-operand-one-ref-taken");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let at = |name: &str, commit: &Checksum| format!("{name}@{commit}");

        let (twice_dir, twice) = make_repo(base, "twice", RepoMode::Archive).await;
        twice
            .pull_local(&src, operand_pull(&[&at("main", &c1), &at("main", &c1)]))
            .await
            .unwrap();
        assert_complete(&src, &twice, &twice_dir, &c1).await;
        assert_eq!(
            twice.list_refs(None).await.unwrap(),
            [("main".to_owned(), c1)]
        );

        let (both_dir, both) = make_repo(base, "both", RepoMode::Archive).await;
        both.pull_local(
            &src,
            PullOptions {
                no_ref_writes: true,
                ..operand_pull(&["main", &at("main", &c1)])
            },
        )
        .await
        .unwrap();
        for commit in [c1, c2] {
            assert_complete(&src, &both, &both_dir, &commit).await;
        }
        assert_eq!(ref_files(&both), Vec::<String>::new());

        let (named_dir, named) = make_repo(base, "named", RepoMode::Archive).await;
        let hex = c2.to_hex();
        let operands = [hex.clone(), at(&hex, &c2)];
        let operands: Vec<&str> = operands.iter().map(String::as_str).collect();
        assert_refused(
            named.pull_local(&src, operand_pull(&operands)).await,
            "ref binding",
        );
        assert!(named.list_objects().await.unwrap().is_empty());
        named
            .pull_local(
                &src,
                PullOptions {
                    flags: PullFlags::DISABLE_VERIFY_BINDINGS,
                    ..operand_pull(&operands)
                },
            )
            .await
            .unwrap();
        assert_complete(&src, &named, &named_dir, &c2).await;
        assert_eq!(named.list_refs(None).await.unwrap(), [(hex, c2)]);
    });
}

/// The pull refuses a malformed operand with `Error::InvalidRefspec` and the
/// operand as given, before it reads the source, with and without
/// `no_ref_writes`. The source holds no ref `main`, so a check after the
/// first read of the source fails with `Error::RefNotFound` for the operand
/// `main` before it.
#[test]
fn a_malformed_commit_operand_is_refused_before_the_source_is_read() {
    let tmp = TmpDir::new("pull-local-operand-malformed");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let before = repo_inventory(&dst_dir);
        let hex = "5a".repeat(32);
        let upper = hex.to_uppercase();
        for no_ref_writes in [false, true] {
            for operand in [
                "main@".to_owned(),
                format!("main@{}", &hex[..10]),
                format!("main@{}", &hex[..63]),
                format!("main@{upper}"),
                format!("main@{hex}^"),
                format!("main@{hex}x"),
                format!("a@b@{hex}"),
                format!("@{hex}"),
                format!("@{COLLECTION}:@{hex}"),
                format!("@:main@{hex}"),
                format!("main^@{hex}"),
            ] {
                let result = dst
                    .pull_local(
                        &src,
                        PullOptions {
                            no_ref_writes,
                            ..operand_pull(&["main", &operand])
                        },
                    )
                    .await;
                match result {
                    Err(Error::InvalidRefspec(given)) => {
                        assert_eq!(given, operand, "{no_ref_writes}")
                    }
                    other => panic!("{operand} {no_ref_writes}: {other:?}"),
                }
                assert_eq!(repo_inventory(&dst_dir), before, "{operand}");
            }
        }
    });
}

/// A plain `@ID:<C>` operand beside the `CHECKSUM` operand `<C>`: the first
/// is the collection ref of the source whose name is the hex form of C, and
/// writes the collection ref. The second writes no ref.
#[test]
fn a_collection_ref_named_by_a_checksum_beside_that_checksum() {
    let tmp = TmpDir::new("pull-local-operand-id-hex");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let commit = commit_collection_ref(
            &src,
            base,
            "hexed",
            "hexed",
            None,
            bound_to(COLLECTION),
            None,
        )
        .await;
        let hex = commit.to_hex();
        set_ref(&src, COLLECTION, &hex, &commit).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, operand_pull(&[&format!("@{COLLECTION}:{hex}"), &hex]))
            .await
            .unwrap();

        assert_complete(&src, &dst, &dst_dir, &commit).await;
        assert_eq!(
            ref_files(&dst),
            [format!("refs/mirrors/{COLLECTION}/{hex}")]
        );
    });
}

/// A pull whose operands are all commit operands reads no summary of the
/// source, so the summary policy does not apply to it. Here the policy
/// requires a signed summary, and the source has a summary with no
/// signature. A pull of a ref fails. Under `require_static_deltas`, a
/// directory in place of the summary fails a pull with a ref operand, and a
/// pull of commit operands alone takes the delta by name.
#[test]
fn a_local_pull_of_commit_operands_alone_reads_no_summary() {
    let tmp = TmpDir::new("pull-local-operand-no-summary");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        delta_with(&src, None, &c2, DeltaOptions::default()).await;
        summarize(&src).await;
        let dst = dest_with_remote(
            base,
            &format!(
                "gpg-verify=false\nsign-verify-summary=ed25519\n\
                 verification-ed25519-key={PUBLIC_B64}\n"
            ),
        )
        .await;
        let dst_dir = dst.path().to_path_buf();
        let origin = |refs: &[&str]| PullOptions {
            remote: Some("origin".to_owned()),
            ..operand_pull(refs)
        };

        let err = dst.pull_local(&src, origin(&["main"])).await.unwrap_err();
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("no summary.sig")),
            "{err}"
        );
        dst.pull_local(&src, origin(&[&c2.to_hex()])).await.unwrap();
        dst.pull_local(&src, origin(&[&format!("main@{c2}")]))
            .await
            .unwrap();
        assert_complete(&src, &dst, &dst_dir, &c2).await;
        assert_eq!(
            dst.resolve_rev("origin:main", false).await.unwrap(),
            Some(c2)
        );

        std::fs::remove_file(src_dir.join("summary")).unwrap();
        std::fs::create_dir(src_dir.join("summary")).unwrap();
        let (_required_dir, required) = make_repo(base, "required", RepoMode::Archive).await;
        let err = required
            .pull_local(
                &src,
                PullOptions {
                    no_ref_writes: true,
                    ..required_refs(&["main", &format!("main@{c2}")])
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err:?}");
        let stats = required
            .pull_local(&src, required_refs(&[&format!("main@{c2}")]))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 1);
        assert_eq!(
            required.list_refs(None).await.unwrap(),
            [("main".to_owned(), c2)]
        );
    });
}

/// A pull of commit operands alone that requires static deltas, from a
/// source with no summary:
///
/// - with no index key, the pull reads the from-scratch delta by name, and
///   with no such delta it fails with the error of a delta that is not
///   found;
/// - with `[core] indexed-deltas=true`, the pull reads the delta index of the
///   commit, and with no index it fails, also where the superblock is there;
/// - a pull with a ref operand beside a commit operand needs the summary.
#[test]
fn required_deltas_of_a_local_commit_operand_need_no_summary() {
    let tmp = TmpDir::new("pull-local-operand-required");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let operand = format!("main@{c2}");

        let (_none_dir, none) = make_repo(base, "none", RepoMode::Archive).await;
        assert_refused(
            none.pull_local(&src, required_refs(&[&operand])).await,
            &format!("Static deltas required, but none found for main to {c2}"),
        );
        assert!(none.list_objects().await.unwrap().is_empty());

        delta_with(&src, None, &c2, DeltaOptions::default()).await;
        let (by_name_dir, by_name) = make_repo(base, "by-name", RepoMode::Archive).await;
        let stats = by_name
            .pull_local(&src, required_refs(&[&operand]))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 1);
        assert_complete(&src, &by_name, &by_name_dir, &c2).await;

        let (_mixed_dir, mixed) = make_repo(base, "mixed", RepoMode::Archive).await;
        assert_refused(
            mixed
                .pull_local(
                    &src,
                    PullOptions {
                        no_ref_writes: true,
                        ..required_refs(&["main", &operand])
                    },
                )
                .await,
            "no summary deltas or delta index found",
        );

        let src = state_indexed_deltas(&src_dir).await;
        let (_unindexed_dir, unindexed) = make_repo(base, "unindexed", RepoMode::Archive).await;
        assert_refused(
            unindexed.pull_local(&src, required_refs(&[&operand])).await,
            "Static deltas required, but none found",
        );
        src.reindex_static_deltas().await.unwrap();
        let (indexed_dir, indexed) = make_repo(base, "indexed", RepoMode::Archive).await;
        let stats = indexed
            .pull_local(&src, required_refs(&[&operand]))
            .await
            .unwrap();
        assert_eq!(stats.delta_parts, 1);
        assert_complete(&src, &indexed, &indexed_dir, &c2).await;
    });
}

/// Under `require_static_deltas`, a `CHECKSUM` operand takes no delta. The
/// pull refuses it before it reads the source if this repository does not
/// hold the commit complete, and writes nothing. A commit that this
/// repository holds complete passes. With `disable_static_deltas` or under
/// `COMMIT_ONLY`, the rule does not apply.
#[test]
fn a_required_delta_refuses_a_checksum_operand_that_is_not_held() {
    let tmp = TmpDir::new("pull-local-operand-required-bare");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, c1, c2) = source_repo(base, RepoMode::Archive).await;
        let (_empty_dir, empty) = make_repo(base, "empty", RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let hex = c2.to_hex();

        for source in [&src, &empty] {
            assert_refused(
                dst.pull_local(source, required_refs(&[&hex])).await,
                &format!(
                    "Static deltas required, but a commit named by its checksum takes none: {c2}"
                ),
            );
            assert_left_nothing(&dst).await;
        }

        let (disabled_dir, disabled) = make_repo(base, "disabled", RepoMode::Archive).await;
        disabled
            .pull_local(
                &src,
                PullOptions {
                    disable_static_deltas: true,
                    ..required_refs(&[&hex])
                },
            )
            .await
            .unwrap();
        assert_complete(&src, &disabled, &disabled_dir, &c2).await;

        let (_commit_only_dir, commit_only) =
            make_repo(base, "commit-only", RepoMode::Archive).await;
        commit_only
            .pull_local(
                &src,
                PullOptions {
                    flags: PullFlags::COMMIT_ONLY,
                    ..required_refs(&[&hex])
                },
            )
            .await
            .unwrap();
        assert_eq!(
            commit_only.commit_state(&c2).await.unwrap(),
            CommitState::Partial
        );

        hold_commit(&dst, &src, &c1).await;
        dst.pull_local(&src, required_refs(&[&c1.to_hex()]))
            .await
            .unwrap();
        assert_complete(&src, &dst, &dst_dir, &c1).await;
        assert_eq!(ref_files(&dst), Vec::<String>::new());
    });
}

/// A pull that reads static deltas checks that the source holds the commit
/// of each target before it looks for a delta. The source here does not hold
/// the commit object of C, and holds the from-scratch delta of C with a
/// spoiled superblock, so a pull that read the delta would fail with another
/// error. `main@<C>` fails with `Error::ObjectNotFound` for C under
/// `require_static_deltas` and with a list of static deltas, and the pull
/// writes nothing.
#[test]
fn a_commit_that_the_source_lacks_fails_before_the_delta_search() {
    let tmp = TmpDir::new("pull-local-operand-absent-delta");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dir = delta_with(&src, None, &c2, DeltaOptions::default()).await;
        let listed = AdvertisedDelta {
            from: None,
            to: c2,
            superblock: Checksum::sha256(&std::fs::read(dir.join("superblock")).unwrap()),
        };
        spoil_superblock(&dir);
        remove_commit_object(&src_dir, &c2);
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let before = repo_inventory(&dst_dir);
        let operand = format!("main@{c2}");

        for (case, opts) in [
            ("required", required_refs(&[&operand])),
            (
                "list",
                PullOptions {
                    static_deltas: Some(vec![listed]),
                    ..operand_pull(&[&operand])
                },
            ),
        ] {
            match dst.pull_local(&src, opts).await {
                Err(Error::ObjectNotFound { checksum, ty }) => {
                    assert_eq!((checksum, ty), (c2, ObjectType::Commit), "{case}")
                }
                other => panic!("{case}: {other:?}"),
            }
            assert_eq!(repo_inventory(&dst_dir), before, "{case}");
        }
    });
}

/// Under `no_ref_writes`, an operand that gives no valid ref takes no source
/// of a delta from a ref. With the remote option `r`, `o:main@<C>` gives no
/// valid ref. The commit of C names `main` in its ref binding, so the pull
/// runs under `DISABLE_VERIFY_BINDINGS`. The pull takes the from-scratch
/// delta of C, under `require_static_deltas` and with a list of static
/// deltas, and writes no ref. Without `no_ref_writes`, the pull refuses the
/// operand with `Error::InvalidRefspec`.
#[test]
fn an_operand_with_no_valid_ref_takes_a_delta_under_no_ref_writes() {
    let tmp = TmpDir::new("pull-local-operand-no-ref-delta");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        let dir = delta_with(&src, None, &c2, DeltaOptions::default()).await;
        let listed = AdvertisedDelta {
            from: None,
            to: c2,
            superblock: Checksum::sha256(&std::fs::read(dir.join("superblock")).unwrap()),
        };
        let operand = format!("o:main@{c2}");
        let with_remote = |opts: PullOptions| PullOptions {
            remote: Some("r".to_owned()),
            no_ref_writes: true,
            flags: PullFlags::DISABLE_VERIFY_BINDINGS,
            ..opts
        };

        for (case, opts) in [
            ("required", with_remote(required_refs(&[&operand]))),
            (
                "list",
                with_remote(PullOptions {
                    static_deltas: Some(vec![listed]),
                    ..operand_pull(&[&operand])
                }),
            ),
        ] {
            let (dst_dir, dst) = make_repo(base, case, RepoMode::Archive).await;
            let stats = dst.pull_local(&src, opts).await.unwrap();
            assert_eq!(stats.delta_parts, 1, "{case}");
            assert_complete(&src, &dst, &dst_dir, &c2).await;
            assert_eq!(ref_files(&dst), Vec::<String>::new(), "{case}");
        }

        let (dst_dir, dst) = make_repo(base, "refused", RepoMode::Archive).await;
        let before = repo_inventory(&dst_dir);
        let result = dst
            .pull_local(
                &src,
                PullOptions {
                    no_ref_writes: false,
                    ..with_remote(required_refs(&[&operand]))
                },
            )
            .await;
        match result {
            Err(Error::InvalidRefspec(given)) => assert_eq!(given, "r:o:main"),
            other => panic!("{other:?}"),
        }
        assert_eq!(repo_inventory(&dst_dir), before);
    });
}

/// The destination holds C of the chain R -> C -> D complete, and D absent
/// or partial. The pull of R, by its checksum and by the ref `main`, reads
/// field 2 of C from the destination, and takes D complete. The pull copies
/// nothing of C: the `.commitmeta` that the source holds for C stays out of
/// the destination.
#[test]
fn a_local_pull_takes_an_attachment_below_an_attachment_held_complete() {
    let tmp = TmpDir::new("pull-local-attachment-below-held");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let chain = write_chain(&src, base, "main").await;
        let mut count = 0;
        for operand in [chain.r.to_hex(), "main".to_owned()] {
            for partial in [false, true] {
                count += 1;
                let (dst_dir, dst) =
                    make_repo(base, &format!("dst{count}"), RepoMode::Archive).await;
                hold_commit(&dst, &src, &chain.c).await;
                if partial {
                    mark_partial(&dst, &chain.d);
                } else {
                    remove_commit_object(&dst_dir, &chain.d);
                }
                src.write_commit_detached_metadata(&chain.c, Some(&two_property_metadata()))
                    .await
                    .unwrap();

                dst.pull_local(&src, operand_pull(&[&operand]))
                    .await
                    .unwrap();

                for commit in [chain.r, chain.c, chain.d] {
                    assert_complete(&src, &dst, &dst_dir, &commit).await;
                }
                assert_no_markers(&dst_dir);
                assert_eq!(
                    dst.read_commit_detached_metadata(&chain.c).await.unwrap(),
                    None,
                    "{operand} {partial}"
                );
                let refs = dst.list_refs(None).await.unwrap();
                if operand == "main" {
                    assert_eq!(refs, [("main".to_owned(), chain.r)]);
                } else {
                    assert!(refs.is_empty(), "{refs:?}");
                }
                src.write_commit_detached_metadata(&chain.c, None)
                    .await
                    .unwrap();
            }
        }
    });
}

/// In the diamond, the destination holds A and B complete, and not D, which
/// both name. The pull of R reads field 2 of A and of B, and takes D one
/// time: it counts the `.commitmeta` of D one time.
#[test]
fn an_attachment_that_two_held_attachments_name_crosses_once() {
    let tmp = TmpDir::new("pull-local-attachment-held-diamond");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let diamond = write_diamond(&src, base, "main").await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &diamond.a).await;
        hold_commit(&dst, &src, &diamond.b).await;
        remove_commit_object(&dst_dir, &diamond.d);
        src.write_commit_detached_metadata(&diamond.d, Some(&two_property_metadata()))
            .await
            .unwrap();

        let stats = dst.pull_local(&src, counted_pull()).await.unwrap();

        for commit in [diamond.r, diamond.a, diamond.b, diamond.d] {
            assert_complete(&src, &dst, &dst_dir, &commit).await;
        }
        assert_eq!(stats.metadata_fetched, stats.metadata_imported + 1);
        assert_eq!(
            dst.read_commit_detached_metadata(&diamond.d).await.unwrap(),
            Some(two_property_metadata())
        );
        assert_no_markers(&dst_dir);
    });
}

/// The destination holds C' complete, a copy of C whose field 2 holds an
/// entry with a checksum of 3 bytes. The pull of R', which names C', reads
/// field 2 of C' from the destination, fails with the error that names C',
/// and writes nothing.
#[test]
fn a_defective_entry_of_an_attachment_held_complete_fails_the_pull() {
    let tmp = TmpDir::new("pull-local-attachment-held-defective");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src) = make_repo(base, "src", RepoMode::Archive).await;
        let chain = write_chain(&src, base, "main").await;
        let defective: &[(&str, &[u8])] = &[(CHAIN_D, &[1, 2, 3])];
        let held = store_with_field2(&src, &chain.c, defective).await;
        let tip = store_with_field2(&src, &chain.r, &[(CHAIN_C, held.as_bytes())]).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        hold_commit(&dst, &src, &chain.c).await;
        assert_eq!(store_with_field2(&dst, &chain.c, defective).await, held);
        assert_eq!(dst.commit_state(&held).await.unwrap(), CommitState::Normal);
        let before = repo_inventory(&dst_dir);

        let err = dst
            .pull_local(&src, operand_pull(&[&tip.to_hex()]))
            .await
            .unwrap_err();

        assert_eq!(attachment_error(err).0, Some(held));
        assert_eq!(repo_inventory(&dst_dir), before);
    });
}

// --- the ref read --------------------------------------------------------

/// Creates a source as [`source_repo`] does, writes its summary, and then
/// commits a third commit on `main`. So the summary lists the second commit,
/// and the ref file names the third. Returns the path, the handle, the
/// commit of the summary, and the commit of the ref file.
async fn stale_source(base: &Path) -> (PathBuf, Repo, Checksum, Checksum) {
    let (path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
    src.regenerate_summary(&SummaryOptions {
        last_modified: Some(FIXED_TS),
        ..SummaryOptions::default()
    })
    .await
    .unwrap();
    build_tree(&base.join("v3"), b"hello three\n");
    let c3 = commit_tree(&src, base, "v3", "main", Some(c2)).await;
    (path, src, c2, c3)
}

/// A local pull reads the commit of a ref from the summary of the source
/// first. If the ref file names a newer commit, the pull takes the commit
/// of the summary. With no summary, the pull reads the ref file.
#[test]
fn a_local_pull_reads_the_summary_first() {
    let tmp = TmpDir::new("pull-local-summary-first");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, listed, newer) = stale_source(base).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        pull_main(&dst, &src, PullFlags::default()).await;
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(listed));

        // The summary does not list `new`, so the pull reads its ref file.
        let unlisted = commit_tree(&src, base, "v1", "new", None).await;
        dst.pull_local(&src, operand_pull(&["new"])).await.unwrap();
        assert_eq!(dst.resolve_rev("new", false).await.unwrap(), Some(unlisted));
        let err = dst
            .pull_local(&src, operand_pull(&["absent"]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if name == "absent"),
            "{err:?}"
        );

        std::fs::remove_file(src_dir.join("summary")).unwrap();
        pull_main(&dst, &src, PullFlags::default()).await;
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(newer));
    });
}

/// Signs the summary of `src` with the key of [`SECRET_B64`].
async fn sign_summary_of(src: &Repo) {
    src.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
        .await
        .unwrap();
}

/// Returns the keys of a remote section that verifies the summary with the
/// key of [`PUBLIC_B64`], and no commit.
fn summary_policy() -> String {
    format!(
        "gpg-verify=false\nsign-verify=false\nsign-verify-summary=true\n\
         verification-ed25519-key={PUBLIC_B64}\n"
    )
}

/// Under `sign-verify-summary`, the checked summary of the source is the
/// list of its refs. The pull takes the commit of `main` from the summary,
/// also if the ref file names a newer commit. A ref that the summary does
/// not list fails the pull with `Error::RefNotFound`, and the pull reads no
/// ref file: the ref file of `garbage` holds no checksum, and a read of it
/// fails with another error. The rule holds for an `@ID:NAME` name too. A
/// source with no `summary`, with no `summary.sig`, or with a summary that
/// another key signed fails the check. Each refusal writes nothing.
#[test]
fn a_checked_summary_is_the_list_of_refs_of_a_local_pull() {
    let tmp = TmpDir::new("pull-local-summary-list");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, listed, _newer) = stale_source(base).await;
        sign_summary_of(&src).await;
        commit_tree(&src, base, "v1", "new", None).await;
        std::fs::write(src_dir.join("refs/heads/garbage"), b"no checksum\n").unwrap();
        set_ref(&src, COLLECTION, "x", &listed).await;
        let dst = dest_with_remote(base, &summary_policy()).await;
        let dst_dir = base.join("dst");
        let before = repo_inventory(&dst_dir);

        let collection = format!("@{COLLECTION}:x");
        for name in ["new", "garbage", collection.as_str()] {
            let err = dst
                .pull_local(
                    &src,
                    PullOptions {
                        refs: vec![name.to_owned()],
                        ..origin_pull(PullVerify::default())
                    },
                )
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::RefNotFound(given) if given == name),
                "{name}: {err:?}"
            );
            assert_eq!(repo_inventory(&dst_dir), before, "{name}");
        }

        pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(listed)
        );

        // The summary checks fail before the pull reads a ref.
        let refused = |expected: &'static str| {
            move |err: Error| {
                assert!(
                    matches!(&err, Error::Signature(m) if m.contains(expected)),
                    "{expected}: {err:?}"
                );
            }
        };
        let other = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        std::fs::remove_file(src_dir.join("refs/heads/garbage")).unwrap();
        src.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        src.sign_summary(&other).await.unwrap();
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        refused("is from a trusted key")(err);
        std::fs::remove_file(src_dir.join("summary.sig")).unwrap();
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        refused("no summary.sig")(err);
        std::fs::remove_file(src_dir.join("summary")).unwrap();
        let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
            .await
            .unwrap_err();
        refused("no summary is published")(err);
    });
}

/// With no name, a local pull takes each ref under `refs/heads` of the
/// source, and reads the commit of each one from the summary first. The
/// summary lists `main` at an older commit than its ref file, and does not
/// list `other`, so the pull reads `other` from its ref file. Under
/// `sign-verify-summary`, the unlisted `other` fails the pull with
/// `Error::RefNotFound`, and the pull writes nothing. With no unlisted ref,
/// the pull passes and writes the commit of the summary.
#[test]
fn a_local_pull_with_no_name_reads_each_ref_from_the_summary() {
    let tmp = TmpDir::new("pull-local-summary-no-name");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, listed, _newer) = stale_source(base).await;
        sign_summary_of(&src).await;
        let other = commit_tree(&src, base, "v1", "other", None).await;

        let (_plain_dir, plain) = make_repo(base, "plain", RepoMode::Archive).await;
        plain
            .pull_local(&src, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(
            plain.list_refs(None).await.unwrap(),
            [("main".to_owned(), listed), ("other".to_owned(), other)]
        );

        let dst = dest_with_remote(base, &summary_policy()).await;
        let dst_dir = base.join("dst");
        let before = repo_inventory(&dst_dir);
        let all = || PullOptions {
            remote: Some("origin".to_owned()),
            ..PullOptions::default()
        };
        let err = dst.pull_local(&src, all()).await.unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if name == "other"),
            "{err:?}"
        );
        assert_eq!(repo_inventory(&dst_dir), before);

        std::fs::remove_file(src_dir.join("refs/heads/other")).unwrap();
        dst.pull_local(&src, all()).await.unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(listed)
        );
    });
}

/// A pull of an alias reads the commit that the summary lists for the
/// alias. With no summary, the pull reads the ref file of the alias, which
/// gives the commit of its target. The commit binds `main`, so the pull
/// runs under `DISABLE_VERIFY_BINDINGS`.
#[test]
fn a_local_pull_of_an_alias_reads_the_summary_first() {
    let tmp = TmpDir::new("pull-local-summary-alias");
    block_on(async {
        let base = tmp.path();
        let (_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        src.set_ref_alias_immediate(&Ref::local("al"), &Ref::local("main"))
            .await
            .unwrap();
        src.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        build_tree(&base.join("v3"), b"hello three\n");
        let c3 = commit_tree(&src, base, "v3", "main", Some(c2)).await;
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let alias = || PullOptions {
            flags: PullFlags::DISABLE_VERIFY_BINDINGS,
            ..operand_pull(&["al"])
        };

        dst.pull_local(&src, alias()).await.unwrap();
        assert_eq!(dst.resolve_rev("al", false).await.unwrap(), Some(c2));

        std::fs::remove_file(base.join("src/summary")).unwrap();
        dst.pull_local(&src, alias()).await.unwrap();
        assert_eq!(dst.resolve_rev("al", false).await.unwrap(), Some(c3));
    });
}

/// A plain name of a local pull is a ref name. The pull refuses
/// `origin:main` and `main^` with `Error::InvalidRefspec` and the name as
/// given, with and without ref writes, before it reads the source. The
/// source has no summary and the pull requires static deltas, so a check
/// after the first read of the source fails with another error.
#[test]
fn a_local_pull_reads_a_plain_name_as_a_ref_name() {
    let tmp = TmpDir::new("pull-local-plain-name");
    block_on(async {
        let base = tmp.path();
        let (_src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let before = repo_inventory(&dst_dir);
        for no_ref_writes in [false, true] {
            for name in ["origin:main", "main^"] {
                let opts = PullOptions {
                    refs: vec![name.to_owned()],
                    no_ref_writes,
                    require_static_deltas: true,
                    ..PullOptions::default()
                };
                match dst.pull_local(&src, opts).await {
                    Err(Error::InvalidRefspec(given)) => assert_eq!(given, name),
                    other => panic!("{name} {no_ref_writes}: {other:?}"),
                }
                assert_eq!(repo_inventory(&dst_dir), before, "{name} {no_ref_writes}");
            }
        }
    });
}

/// With no name, a local pull reads no ref file of a head that the summary
/// lists. The ref file of `main` holds no checksum, and a read of it fails.
/// The summary lists `main`, so the pull takes the commit of the summary,
/// with the summary verification off and on.
#[test]
fn a_local_pull_with_no_name_reads_no_listed_ref_file() {
    let tmp = TmpDir::new("pull-local-no-name-listed-junk");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, listed, _newer) = stale_source(base).await;
        sign_summary_of(&src).await;
        std::fs::write(src_dir.join("refs/heads/main"), b"junk\n").unwrap();

        let (_plain_dir, plain) = make_repo(base, "plain", RepoMode::Archive).await;
        plain
            .pull_local(&src, PullOptions::default())
            .await
            .unwrap();
        assert_eq!(
            plain.list_refs(None).await.unwrap(),
            [("main".to_owned(), listed)]
        );

        let dst = dest_with_remote(base, &summary_policy()).await;
        dst.pull_local(
            &src,
            PullOptions {
                remote: Some("origin".to_owned()),
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            dst.resolve_rev("origin:main", true).await.unwrap(),
            Some(listed)
        );
    });
}

/// A local pull of a ref reads and parses the `summary` of the source with
/// no static delta and no summary verification. A `summary` that is a FIFO,
/// a symlink, larger than 64 MiB, or malformed fails the pull, with a named
/// ref and with no name, and the pull writes nothing. The read does not wait
/// for a writer of the FIFO. The oversize `summary` is a sparse file one byte
/// past the read cap.
#[test]
fn a_local_pull_of_a_ref_refuses_a_bad_summary() {
    let tmp = TmpDir::new("pull-local-bad-summary");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, _c2) = source_repo(base, RepoMode::Archive).await;
        let (dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let before = repo_inventory(&dst_dir);
        let summary = src_dir.join("summary");
        let target = base.join("summary-target");
        std::fs::write(&target, b"").unwrap();
        for case in ["fifo", "symlink", "oversize", "malformed"] {
            match case {
                "fifo" => {
                    common::mkfifo(&summary);
                }
                "symlink" => symlink(&target, &summary).unwrap(),
                "oversize" => {
                    let file = std::fs::File::create(&summary).unwrap();
                    file.set_len((64 << 20) + 1).unwrap();
                }
                _ => std::fs::write(&summary, b"junk").unwrap(),
            }
            for refs in [vec!["main".to_owned()], Vec::new()] {
                let opts = PullOptions {
                    refs: refs.clone(),
                    ..PullOptions::default()
                };
                let err = dst.pull_local(&src, opts).await.unwrap_err();
                let refused = match case {
                    "fifo" => {
                        matches!(&err, Error::InvalidFormat(m) if m.contains("is not a regular file"))
                    }
                    "symlink" => {
                        matches!(&err, Error::InvalidFormat(m) if m.contains("passes through a symlink"))
                    }
                    "oversize" => matches!(&err, Error::InvalidFormat(m)
                        if m == "summary is larger than its cap of 67108864 bytes"),
                    _ => matches!(&err, Error::Core(_) | Error::InvalidFormat(_)),
                };
                assert!(refused, "{case} {refs:?}: {err:?}");
                assert_eq!(repo_inventory(&dst_dir), before, "{case} {refs:?}");
            }
            std::fs::remove_file(&summary).unwrap();
        }
    });
}

/// A local pull of commit operands alone reads no `summary` of the source.
/// So a malformed `summary` does not fail the pull of `CHECKSUM` or of
/// `NAME@CHECKSUM`.
#[test]
fn a_local_pull_of_commit_operands_reads_no_summary() {
    let tmp = TmpDir::new("pull-local-operands-no-summary");
    block_on(async {
        let base = tmp.path();
        let (src_dir, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        std::fs::write(src_dir.join("summary"), b"junk").unwrap();
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;
        let hex = c2.to_hex();
        let at = format!("main@{hex}");
        dst.pull_local(&src, operand_pull(&[&hex, &at]))
            .await
            .unwrap();
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(c2));
    });
}

/// With no summary verification, a local pull of `@ID:NAME` reads the commit
/// from the summary first. The summary of a source of the collection `ID`
/// lists the ref in field 0, and the summary of a source of no collection
/// lists the mirror ref in its collection map. In each source, the ref file
/// names a newer commit than the summary. The pull writes no ref, and takes
/// the commit of the summary.
#[test]
fn a_local_pull_reads_a_collection_ref_from_the_summary_first() {
    let tmp = TmpDir::new("pull-local-collection-summary-first");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello one\n");
        build_tree(&base.join("v3"), b"hello three\n");
        for (name, id) in [("own", Some(COLLECTION)), ("mirror", None)] {
            let (_src_dir, src) = repo_of_collection(base, name, id).await;
            let listed = commit_tree(&src, base, "v1", "main", None).await;
            if id.is_none() {
                set_ref(&src, COLLECTION, "main", &listed).await;
            }
            src.regenerate_summary(&SummaryOptions {
                last_modified: Some(FIXED_TS),
                ..SummaryOptions::default()
            })
            .await
            .unwrap();
            let newer = commit_tree(&src, base, "v3", "main", Some(listed)).await;
            if id.is_none() {
                set_ref(&src, COLLECTION, "main", &newer).await;
            }
            let (_dst_dir, dst) = make_repo(base, &format!("dst-{name}"), RepoMode::Archive).await;

            dst.pull_local(&src, collection_pull(&["main"]))
                .await
                .unwrap();
            assert!(
                dst.has_object(ObjectType::Commit, &listed).await.unwrap(),
                "{name}"
            );
            assert!(
                !dst.has_object(ObjectType::Commit, &newer).await.unwrap(),
                "{name}"
            );
        }
    });
}

/// The collection id of a source with no `[core] collection-id` is the
/// `ostree.summary.collection-id` of its summary. The summary does not list
/// `x`, so with no summary verification, the pull of `@ID:x` reads the ref
/// file `refs/heads/x` of the source, and the ref file
/// `refs/mirrors/ID/x` is absent.
#[test]
fn the_summary_gives_the_collection_id_of_a_source_with_none() {
    let tmp = TmpDir::new("pull-local-summary-collection-id");
    block_on(async {
        let base = tmp.path();
        build_tree(&base.join("v1"), b"hello one\n");
        let (src_dir, src) = repo_of_collection(base, "src", Some(COLLECTION)).await;
        commit_tree(&src, base, "v1", "main", None).await;
        src.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        build_tree(&base.join("v2"), b"hello two\n");
        let unlisted = commit_tree(&src, base, "v2", "x", None).await;
        drop(src);
        let config = src_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        let kept: String = text
            .lines()
            .filter(|line| !line.starts_with("collection-id"))
            .map(|line| format!("{line}\n"))
            .collect();
        assert_ne!(kept, text);
        std::fs::write(&config, kept).unwrap();
        let src = Repo::open(&src_dir).await.unwrap();
        assert_eq!(src.config().collection_id(), None);
        assert!(!src_dir.join("refs/mirrors").join(COLLECTION).exists());
        let (_dst_dir, dst) = make_repo(base, "dst", RepoMode::Archive).await;

        dst.pull_local(&src, collection_pull(&["x"])).await.unwrap();
        assert!(dst.has_object(ObjectType::Commit, &unlisted).await.unwrap());
    });
}

/// The X.509 certificate chains of the spki engine: the admission check of a
/// local pull, and the existing check of `Repo::verify_commit`.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
mod x509 {
    use std::sync::Arc;

    use ostrya::sign::{Verifier, X509Check};
    use ostrya::spki::{SpkiVerifier, X509Chain, X509Trust, spki_secret_keys, x509_certificates};

    use super::*;

    /// Returns the bytes of the X.509 fixture file `name`.
    fn fixture(name: &str) -> Vec<u8> {
        std::fs::read(x509_path(name)).unwrap()
    }

    /// Returns the path of the X.509 fixture file `name`.
    fn x509_path(name: &str) -> PathBuf {
        common::fixture_root().join("../x509").join(name)
    }

    /// Signs `commit` of `repo` with the leaf `leaf` and its chain.
    async fn sign_with_chain(repo: &Repo, commit: &Checksum, leaf: &str) {
        let signer = spki_secret_keys(fixture(&format!("leaf-{leaf}.key.pem")), "k")
            .unwrap()
            .remove(0);
        let chain = X509Chain::from_pem(&fixture(&format!("chain-{leaf}.pem")), "c").unwrap();
        let signer = signer.with_x509(vec![chain], Vec::new()).unwrap();
        repo.sign_commit(commit, &signer).await.unwrap();
    }

    /// Returns the config of a remote that trusts the fixture root for the
    /// URI of the leaf `leaf`, with no raw key.
    fn trusting_root(leaf: &str) -> String {
        format!(
            "gpg-verify=false\nsign-verify=spki\nverification-spki-ca-file={}\n\
             verification-spki-identity=uri:https://example.org/leaf-{leaf}\n",
            x509_path("root.pem").display()
        )
    }

    /// A remote with an anchor and no raw key trusts the key of a chain to
    /// the anchor.
    #[test]
    fn a_remote_with_an_anchor_and_no_raw_key_admits_a_chain() {
        let tmp = TmpDir::new("pull-local-x509-anchor");
        let base = tmp.path();
        block_on(async {
            let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
            sign_with_chain(&src, &c2, "p256").await;
            let dst = dest_with_remote(base, &trusting_root("p256")).await;
            pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap();
            assert_eq!(
                dst.resolve_rev("origin:main", true).await.unwrap(),
                Some(c2)
            );
        });
    }

    /// A local pull with `--remote` refuses a commit whose leaf certificate
    /// is expired. The refusal names the certificate and the system time,
    /// and the pull imports nothing. `Repo::verify_commit` with the existing
    /// check passes the commit with a warning.
    #[test]
    fn an_expired_leaf_fails_admission_and_warns_in_the_existing_check() {
        let tmp = TmpDir::new("pull-local-x509-expired");
        let base = tmp.path();
        block_on(async {
            let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
            sign_with_chain(&src, &c2, "expired").await;
            let dst = dest_with_remote(base, &trusting_root("expired")).await;
            let err = pull_main_with(&dst, &src, origin_pull(PullVerify::default()))
                .await
                .unwrap_err();
            let Error::Signature(message) = &err else {
                panic!("{err}");
            };
            assert!(
                message.contains(
                    "no sign-api signature is from a trusted key: certificate \
                     \"CN=ostrya test leaf expired\" expired at 2001-01-01T00:00:00Z; \
                     system time "
                ),
                "{message}"
            );
            assert_nothing_pulled(&dst, &c2).await;

            let anchors = x509_certificates(&fixture("root.pem"), "root").unwrap();
            let trust = X509Trust::new(anchors, ["uri:https://example.org/leaf-expired"]).unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, X509Check::Existing);
            let verifier: Arc<dyn Verifier> = Arc::new(verifier);
            let outcome = src.verify_commit(&c2, &[verifier]).await.unwrap();
            assert!(outcome.valid);
            let info = &outcome.signatures[0];
            assert!(info.expired);
            assert_eq!(info.warnings.len(), 1);
            assert!(
                info.warnings[0].starts_with(
                    "certificate \"CN=ostrya test leaf expired\" expired at 2001-01-01T00:00:00Z"
                ),
                "{:?}",
                info.warnings
            );
        });
    }

    /// A local pull with a trust group whose X.509 anchor is the fixture
    /// root refuses a commit whose leaf certificate is expired, and imports
    /// nothing. The refusal names the certificate and the system time. A
    /// commit whose chain is valid lands.
    #[test]
    fn a_trust_group_refuses_an_expired_leaf() {
        let tmp = TmpDir::new("pull-local-x509-trust-group");
        let base = tmp.path();
        block_on(async {
            let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
            sign_with_chain(&src, &c2, "expired").await;
            let group = format!(
                "sign-verify=spki\nverification-spki-ca-file={}\n\
                 verification-spki-identity=uri:https://example.org/leaf-p256;\
                 uri:https://example.org/leaf-expired\n",
                x509_path("root.pem").display()
            );
            let dst = dest_with_group(base, &group).await;
            let pull = || group_pull("t", None, PullVerify::default());
            let err = pull_main_with(&dst, &src, pull()).await.unwrap_err();
            let Error::Signature(message) = &err else {
                panic!("{err}");
            };
            assert!(
                message.contains(
                    "no sign-api signature is from a trusted key: certificate \
                     \"CN=ostrya test leaf expired\" expired at 2001-01-01T00:00:00Z; \
                     system time "
                ),
                "{message}"
            );
            assert_nothing_pulled(&dst, &c2).await;

            src.write_commit_detached_metadata(&c2, None).await.unwrap();
            sign_with_chain(&src, &c2, "p256").await;
            pull_main_with(&dst, &src, pull()).await.unwrap();
            assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
        });
    }

    /// A local pull that names no remote and no trust group checks no spki
    /// signature, so it imports a commit with an expired leaf.
    #[test]
    fn a_local_pull_with_no_remote_checks_no_chain() {
        let tmp = TmpDir::new("pull-local-x509-no-remote");
        let base = tmp.path();
        block_on(async {
            let (_src_path, src, _c1, c2) = source_repo(base, RepoMode::Archive).await;
            sign_with_chain(&src, &c2, "expired").await;
            let dst = dest_with_remote(base, &trusting_root("expired")).await;
            pull_main_with(&dst, &src, PullOptions::default())
                .await
                .unwrap();
            assert_eq!(dst.resolve_rev("main", true).await.unwrap(), Some(c2));
        });
    }

    /// Returns the DER of each CRL of the fixture file `name`.
    fn fixture_crls(name: &str) -> Vec<Vec<u8>> {
        ostrya::spki::x509_crls(&fixture(name), name).unwrap()
    }

    /// Signs `commit` of `repo` with the leaf `leaf`, its chain, and the CRLs
    /// `crls`.
    async fn sign_with_crls(repo: &Repo, commit: &Checksum, leaf: &str, crls: Vec<Vec<u8>>) {
        let signer = spki_secret_keys(fixture(&format!("leaf-{leaf}.key.pem")), "k")
            .unwrap()
            .remove(0);
        let chain = X509Chain::from_pem(&fixture(&format!("chain-{leaf}.pem")), "c").unwrap();
        let signer = signer.with_x509(vec![chain], crls).unwrap();
        repo.sign_commit(commit, &signer).await.unwrap();
    }

    /// Returns the CRLs of the X.509 CRL cache of the repository at `root`,
    /// in the order of their paths.
    fn cached_crls(root: &Path) -> Vec<Vec<u8>> {
        common::file_inventory(root, "extensions/ostrya/x509-crl")
            .into_iter()
            .map(|(_, bytes)| bytes)
            .collect()
    }

    /// Creates a source repository in `base` as [`source_repo`] does, with
    /// one more commit on `main` whose tree holds `content`, and returns the
    /// repository and that commit.
    async fn source_with(base: &Path, content: &[u8]) -> (Repo, Checksum) {
        let (_path, repo, _c1, c2) = source_repo(base, RepoMode::Archive).await;
        build_tree(&base.join("v3"), content);
        let c3 = commit_tree(&repo, base, "v3", "main", Some(c2)).await;
        (repo, c3)
    }

    /// Returns the config of a remote that trusts the fixture root for each
    /// leaf, with no raw key.
    fn trusting_any() -> String {
        format!(
            "gpg-verify=false\nsign-verify=spki\nverification-spki-ca-file={}\n\
             verification-spki-identity=*\n",
            x509_path("root.pem").display()
        )
    }

    /// Returns the CRL `crl` with the last byte of its signature changed, so
    /// the signature does not verify.
    fn with_bad_signature(mut crl: Vec<u8>) -> Vec<u8> {
        let last = crl.len() - 1;
        crl[last] ^= 0x01;
        crl
    }

    /// A local pull caches the CRL that the check selects. A CRL with a
    /// higher number and a signature that does not verify takes no part and
    /// is not cached. A later pull of a commit whose payload holds an older
    /// CRL reads the cache, and its newer CRL revokes the leaf.
    #[test]
    fn a_cached_crl_wins_over_an_older_crl_of_a_later_payload() {
        let tmp = TmpDir::new("pull-local-x509-cache");
        let base = tmp.path();
        block_on(async {
            let newer = fixture_crls("intermediate-2.crl.pem");
            let forged = with_bad_signature(fixture_crls("intermediate-stale.crl.pem").remove(0));
            let (first, c3) = source_with(&base.join("one"), b"first\n").await;
            sign_with_crls(&first, &c3, "p256", [newer.clone(), vec![forged]].concat()).await;
            let dst = dest_with_remote(base, &trusting_any()).await;
            pull_main_with(&dst, &first, origin_pull(PullVerify::default()))
                .await
                .unwrap();
            assert_eq!(cached_crls(&base.join("dst")), newer);

            let (second, revoked) = source_with(&base.join("two"), b"second\n").await;
            sign_with_crls(
                &second,
                &revoked,
                "revoked",
                fixture_crls("intermediate.crl.pem"),
            )
            .await;
            let err = pull_main_with(&dst, &second, origin_pull(PullVerify::default()))
                .await
                .unwrap_err();
            let Error::Signature(message) = &err else {
                panic!("{err}");
            };
            assert!(
                message.ends_with(
                    "no sign-api signature is from a trusted key: certificate \
                     \"CN=ostrya test leaf revoked\" is revoked by the CRL of \
                     \"CN=ostrya test intermediate\""
                ),
                "{message}"
            );
            assert!(!dst.has_object(ObjectType::Commit, &revoked).await.unwrap());
            assert_eq!(cached_crls(&base.join("dst")), newer);
        });
    }

    /// `Repo::verify_commit` reads the CRL cache: a commit that passed its
    /// admission before the cache held a CRL fails the existing check after
    /// a later admission caches a CRL that revokes its leaf.
    #[test]
    fn verify_commit_reads_the_crls_that_a_later_admission_caches() {
        let tmp = TmpDir::new("pull-local-x509-deploy");
        let base = tmp.path();
        block_on(async {
            let (first, revoked) = source_with(&base.join("one"), b"first\n").await;
            sign_with_crls(&first, &revoked, "revoked", Vec::new()).await;
            let dst = dest_with_remote(base, &trusting_any()).await;
            pull_main_with(&dst, &first, origin_pull(PullVerify::default()))
                .await
                .unwrap();

            let anchors = x509_certificates(&fixture("root.pem"), "root").unwrap();
            let trust = X509Trust::new(anchors, ["*"]).unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, X509Check::Existing);
            let verifier: Arc<dyn Verifier> = Arc::new(verifier);
            let outcome = dst
                .verify_commit(&revoked, std::slice::from_ref(&verifier))
                .await
                .unwrap();
            assert!(outcome.valid);

            let (second, c3) = source_with(&base.join("two"), b"second\n").await;
            sign_with_crls(&second, &c3, "p256", fixture_crls("intermediate-2.crl.pem")).await;
            pull_main_with(&dst, &second, origin_pull(PullVerify::default()))
                .await
                .unwrap();
            let outcome = dst.verify_commit(&revoked, &[verifier]).await.unwrap();
            assert!(!outcome.valid);
            let info = &outcome.signatures[0];
            assert!(info.revoked && !info.key_missing, "{info:?}");
            assert_eq!(
                info.detail.as_deref(),
                Some(
                    "certificate \"CN=ostrya test leaf revoked\" is revoked by the CRL of \
                     \"CN=ostrya test intermediate\""
                )
            );
        });
    }
}
