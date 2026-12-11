//! Integration tests of the fs-verity seal on the write path of a repository
//! (`[ex-integrity] fsverity`).
//!
//! These tests commit through the write path with `[ex-integrity] fsverity`
//! set, and then examine the loose objects. They check these facts:
//!
//! - Each object that is stored as a regular file is sealed with fs-verity.
//! - A `bare-user-private` content object is sealed before it gets the mode
//!   0400.
//! - The write path skips real symlink objects.
//! - `maybe` is best effort.
//! - `yes` fails where the file system cannot provide verity.
//! - `Repo::seals_objects` follows the setting. Its probe for `maybe` matches
//!   the support of the file system and leaves no entry in `tmp/`.
//!
//! A test finds a sealed regular file by a rejected open for write. This needs
//! no privileged syscall. Each check that needs a working verity kernel runs
//! only if the file system supports verity, so the suite passes on file
//! systems without it.

mod common;

use std::fs::OpenOptions;
use std::path::{Path, PathBuf};
#[cfg(target_os = "linux")]
use std::process::Command;

use common::TmpDir;
#[cfg(target_os = "linux")]
use common::ostree_available;
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, Error,
    FsckOptions, MutableTree, Ref, Repo, RepoMode,
};
use ostrya_rt::block_on;
use std::os::fd::AsFd;

/// Builds a small source tree under `base/src`: two regular files (one nested)
/// and a symlink. A commit of the tree makes content, dirtree, dirmeta, and
/// commit objects, and one symlink object.
fn build_source(base: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let chmod = |p: PathBuf, m: u32| {
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(m)).unwrap();
    };
    let src = base.join("src");
    std::fs::create_dir_all(src.join("subdir")).unwrap();
    std::fs::write(src.join("hello.txt"), b"hello fs-verity\n").unwrap();
    std::fs::write(src.join("subdir/nested.txt"), b"nested payload\n").unwrap();
    std::os::unix::fs::symlink("hello.txt", src.join("link")).unwrap();
    chmod(src.join("hello.txt"), 0o644);
    chmod(src.join("subdir/nested.txt"), 0o644);
    chmod(src.join("subdir"), 0o755);
    chmod(src.clone(), 0o755);
}

/// Creates a repository at `root` in `mode`, sets `[ex-integrity] fsverity` to
/// `fsverity`, and opens the repository again, so it parses the setting.
async fn make_repo(root: &Path, mode: RepoMode, fsverity: &str) -> Repo {
    drop(Repo::create(root, CreateOptions::new(mode)).await.unwrap());
    let cfg = root.join("config");
    let mut text = std::fs::read_to_string(&cfg).unwrap();
    text.push_str(&format!("[ex-integrity]\nfsverity={fsverity}\n"));
    std::fs::write(&cfg, text).unwrap();
    Repo::open(root).await.unwrap()
}

/// Reads `base/src` with canonical permissions (owner 0:0, safe without
/// privileges), writes the tree and a commit, and points `test/main` at it.
async fn commit_source(repo: &Repo, base: &Path) -> Result<Checksum, Error> {
    let txn = repo.transaction().await?;
    let mut modifier = CommitModifier::new(
        CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS,
    );
    let mut mtree = MutableTree::new();
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(
        dfd.as_fd(),
        Path::new("src"),
        &mut mtree,
        Some(&mut modifier),
    )
    .await?;
    let root = txn.write_mtree(&mut mtree).await?;
    let commit = txn.write_commit(CommitOptions::default(), &root).await?;
    txn.set_ref(&Ref::local("test/main"), Some(&commit));
    txn.commit().await?;
    Ok(commit)
}

/// Returns `true` if a regular file is sealed with fs-verity.
///
/// A sealed file refuses an open for write. The examined objects are writable
/// by the owner (mode 0644), so if an open for write fails, the cause is
/// verity.
fn is_sealed(path: &Path) -> bool {
    OpenOptions::new().write(true).open(path).is_err()
}

/// Returns the paths of the regular-file objects under `root/objects` and the
/// count of the real symlink objects there.
fn loose_objects(root: &Path) -> (Vec<PathBuf>, usize) {
    let mut regulars = Vec::new();
    let mut symlinks = 0usize;
    let objects = root.join("objects");
    for fanout in std::fs::read_dir(&objects).unwrap() {
        let fanout = fanout.unwrap();
        if !fanout.file_type().unwrap().is_dir() {
            continue;
        }
        for entry in std::fs::read_dir(fanout.path()).unwrap() {
            let entry = entry.unwrap();
            let meta = std::fs::symlink_metadata(entry.path()).unwrap();
            if meta.file_type().is_symlink() {
                symlinks += 1;
            } else if meta.file_type().is_file() {
                regulars.push(entry.path());
            }
        }
    }
    (regulars, symlinks)
}

/// Returns `true` if the temporary file system of the test supports fs-verity.
///
/// The probe commits with `fsverity=maybe` and checks if an object is sealed.
async fn fs_supports_verity(tmp: &TmpDir) -> bool {
    let root = tmp.path().join("probe-repo");
    let base = tmp.path().join("probe");
    build_source(&base);
    let repo = make_repo(&root, RepoMode::BareUserShared, "maybe").await;
    commit_source(&repo, &base).await.unwrap();
    let (regulars, _) = loose_objects(&root);
    regulars.iter().any(|p| is_sealed(p))
}

#[cfg(target_os = "linux")]
#[test]
fn seals_every_regular_object_when_supported() {
    block_on(async {
        let tmp = TmpDir::new("fsverity-seals");
        if !fs_supports_verity(&tmp).await {
            eprintln!("skipping: filesystem does not support fs-verity");
            return;
        }
        // bare-user-shared stores objects at mode 0644 and symlinks as regular
        // files, so each object is a regular file and must be sealed.
        let base = tmp.path().join("shared");
        build_source(&base);
        let root = tmp.path().join("shared-repo");
        let repo = make_repo(&root, RepoMode::BareUserShared, "yes").await;
        commit_source(&repo, &base).await.unwrap();

        let (regulars, symlinks) = loose_objects(&root);
        assert!(
            regulars.len() >= 5,
            "content + dirtree + dirmeta + commit + symlink-as-file"
        );
        assert_eq!(
            symlinks, 0,
            "bare-user-shared stores symlinks as regular files"
        );
        for path in &regulars {
            assert!(is_sealed(path), "object not sealed: {}", path.display());
        }
    });
}

/// The environment variable that names the marker file of the umask child.
#[cfg(target_os = "linux")]
const UMASK_ENV: &str = "OSTRYA_FSVERITY_UMASK_CHILD";

/// A `bare-user-private` repository seals each content object before it sets
/// the mode 0400, under a umask of 0077. An unprivileged owner cannot seal a
/// 0400 file, so the commit fails if the mode goes on first. Root skips that
/// check. The umask is a property of the process, so the check runs in a
/// child process. The child is this test binary, which runs this test alone.
#[cfg(target_os = "linux")]
#[test]
fn bare_user_private_seals_before_mode_0400() {
    use std::os::unix::fs::PermissionsExt;
    if let Some(marker) = std::env::var_os(UMASK_ENV) {
        let marker = PathBuf::from(marker);
        rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
        if rustix::process::geteuid().is_root() {
            eprintln!("note: root skips the permission check, so the write order has no effect");
        }
        let tmp = TmpDir::new("fsverity-private-child");
        let sealed = block_on(async {
            if !fs_supports_verity(&tmp).await {
                return false;
            }
            let base = tmp.path().join("private");
            build_source(&base);
            let src = base.join("src");
            std::fs::write(src.join("exec"), b"#!/bin/sh\n").unwrap();
            std::fs::set_permissions(src.join("exec"), std::fs::Permissions::from_mode(0o755))
                .unwrap();
            std::fs::write(src.join("empty"), b"").unwrap();
            let root = tmp.path().join("private-repo");
            let repo = make_repo(&root, RepoMode::BareUserPrivate, "yes").await;
            commit_source(&repo, &base).await.unwrap();

            let (regulars, symlinks) = loose_objects(&root);
            assert_eq!(
                symlinks, 0,
                "bare-user-private stores symlinks as regular files"
            );
            let mut content = 0;
            for path in &regulars {
                let perm = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
                if path.extension().is_some_and(|e| e == "file") {
                    content += 1;
                    assert_eq!(perm, 0o400, "{}", path.display());
                    let file = std::fs::File::open(path).unwrap();
                    ostrya_sys::measure_verity(file.as_fd())
                        .unwrap_or_else(|e| panic!("not sealed: {}: {e}", path.display()));
                } else {
                    assert_eq!(perm, 0o644, "{}", path.display());
                    assert!(is_sealed(path), "object not sealed: {}", path.display());
                }
            }
            // hello.txt, nested.txt, link, exec, and empty.
            assert_eq!(content, 5);
            let report = repo.fsck(&FsckOptions::default()).await.unwrap();
            assert!(report.is_ok(), "fsck reported {:?}", report.errors);
            true
        });
        std::fs::write(marker, if sealed { "ran" } else { "skipped" }).unwrap();
        return;
    }
    let tmp = TmpDir::new("fsverity-private");
    let marker = tmp.path().join("ran");
    let status = Command::new(std::env::current_exe().unwrap())
        .args([
            "bare_user_private_seals_before_mode_0400",
            "--exact",
            "--nocapture",
        ])
        .env(UMASK_ENV, &marker)
        .status()
        .expect("re-execute this test binary");
    assert!(status.success(), "the child failed: {status}");
    // If the filter matches no test name, the child runs nothing and exits
    // 0. Only the marker proves that the check ran.
    match std::fs::read_to_string(&marker).as_deref() {
        Ok("ran") => {}
        Ok("skipped") => eprintln!("skipping: filesystem does not support fs-verity"),
        other => panic!("the child ran no check: {other:?}"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn skips_real_symlink_objects_under_yes() {
    block_on(async {
        let tmp = TmpDir::new("fsverity-symlink-skip");
        if !fs_supports_verity(&tmp).await {
            eprintln!("skipping: filesystem does not support fs-verity");
            return;
        }
        // bare-user-only stores real symlink objects. Under `yes`, the commit
        // must succeed. This proves that the write path skips the symlink
        // object, because an attempt to enable verity on a symlink fails, and
        // the commit then fails.
        let base = tmp.path().join("only");
        build_source(&base);
        let root = tmp.path().join("only-repo");
        let repo = make_repo(&root, RepoMode::BareUserOnly, "yes").await;
        commit_source(&repo, &base)
            .await
            .expect("yes commit succeeds: the real symlink object is skipped");

        let (regulars, symlinks) = loose_objects(&root);
        assert_eq!(
            symlinks, 1,
            "the one symlink is stored as a real symlink object"
        );
        for path in &regulars {
            assert!(
                is_sealed(path),
                "regular object not sealed: {}",
                path.display()
            );
        }
    });
}

#[test]
fn maybe_commits_regardless_of_support() {
    // `maybe` is best effort: the commit succeeds on a file system that can
    // seal objects and on a file system that cannot.
    block_on(async {
        let tmp = TmpDir::new("fsverity-maybe");
        let base = tmp.path().join("src-base");
        build_source(&base);
        let root = tmp.path().join("maybe-repo");
        let repo = make_repo(&root, RepoMode::BareUserShared, "maybe").await;
        commit_source(&repo, &base)
            .await
            .expect("maybe commit always succeeds");
    });
}

#[cfg(target_os = "linux")]
#[test]
fn yes_fails_without_filesystem_support() {
    // On a file system without fs-verity, `yes` fails the commit. tmpfs (at
    // /dev/shm on Linux) never supports verity. If /dev/shm is not available,
    // or if an unusual setup supports verity there, the test skips the check.
    let shm = PathBuf::from("/dev/shm");
    if !shm.is_dir() {
        eprintln!("skipping: no tmpfs at /dev/shm");
        return;
    }
    let dir = shm.join(format!("ostrya-fsverity-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let result = block_on(async {
        // If tmpfs seals an object of a `maybe` commit, it supports verity, so
        // the test skips.
        let probe_root = dir.join("probe-repo");
        let probe_base = dir.join("probe");
        build_source(&probe_base);
        let probe = make_repo(&probe_root, RepoMode::BareUserShared, "maybe").await;
        commit_source(&probe, &probe_base).await.unwrap();
        let (regulars, _) = loose_objects(&probe_root);
        if regulars.iter().any(|p| is_sealed(p)) {
            return None;
        }

        let base = dir.join("src-base");
        build_source(&base);
        let root = dir.join("yes-repo");
        let repo = make_repo(&root, RepoMode::BareUserShared, "yes").await;
        Some(commit_source(&repo, &base).await)
    });
    let _ = std::fs::remove_dir_all(&dir);

    match result {
        None => eprintln!("skipping: /dev/shm unexpectedly supports fs-verity"),
        Some(Ok(_)) => panic!("yes commit should fail on a filesystem without fs-verity"),
        Some(Err(err)) => {
            let msg = err.to_string();
            assert!(msg.contains("fsverity"), "unexpected error: {msg}");
        }
    }
}

/// macOS has no fs-verity, so a commit with `yes` fails with
/// `Error::Unsupported` that states the reason, and the transaction puts no
/// loose object in place.
#[cfg(target_os = "macos")]
#[test]
fn yes_is_refused_on_macos() {
    block_on(async {
        let tmp = TmpDir::new("fsverity-yes-macos");
        let base = tmp.path().join("src-base");
        build_source(&base);
        let root = tmp.path().join("yes-repo");
        let repo = make_repo(&root, RepoMode::BareUserShared, "yes").await;
        let err = commit_source(&repo, &base).await.unwrap_err();
        assert!(
            matches!(&err, Error::Unsupported(m) if m.contains("macOS has no fs-verity")),
            "{err:?}"
        );
        let (regulars, symlinks) = loose_objects(&root);
        assert_eq!((regulars.len(), symlinks), (0, 0), "{regulars:?}");
    });
}

/// On macOS, a `bare-user-private` repository with `maybe` commits and seals
/// no object. Each content object has the mode 0400, and fsck passes.
#[cfg(target_os = "macos")]
#[test]
fn maybe_and_bare_user_private_write_no_seal_on_macos() {
    use std::os::unix::fs::PermissionsExt;
    block_on(async {
        let tmp = TmpDir::new("fsverity-private-macos");
        let base = tmp.path().join("private");
        build_source(&base);
        let root = tmp.path().join("private-repo");
        let repo = make_repo(&root, RepoMode::BareUserPrivate, "maybe").await;
        assert!(!repo.seals_objects().await.unwrap());
        commit_source(&repo, &base).await.unwrap();

        let (regulars, _) = loose_objects(&root);
        let mut content = 0;
        for path in &regulars {
            let perm = std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
            if path.extension().is_some_and(|e| e == "file") {
                content += 1;
                assert_eq!(perm, 0o400, "{}", path.display());
            } else {
                assert!(!is_sealed(path), "object sealed: {}", path.display());
            }
        }
        // hello.txt, nested.txt, and link.
        assert_eq!(content, 3);
        let report = repo.fsck(&FsckOptions::default()).await.unwrap();
        assert!(report.is_ok(), "fsck reported {:?}", report.errors);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn tool_reads_a_port_written_verity_repo() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    block_on(async {
        let tmp = TmpDir::new("fsverity-tool-read");
        if !fs_supports_verity(&tmp).await {
            eprintln!("skipping: filesystem does not support fs-verity");
            return;
        }
        // The `ostree` command knows the archive mode. Its objects are regular
        // files, and the write path seals them. The `ostree` command reads
        // sealed objects the same way as other objects.
        let base = tmp.path().join("archive");
        build_source(&base);
        let root = tmp.path().join("archive-repo");
        let repo = make_repo(&root, RepoMode::Archive, "yes").await;
        commit_source(&repo, &base).await.unwrap();

        // Check that the objects are sealed.
        let (regulars, _) = loose_objects(&root);
        assert!(
            regulars.iter().all(|p| is_sealed(p)),
            "archive objects sealed"
        );

        let fsck = Command::new("ostree")
            .arg(format!("--repo={}", root.display()))
            .arg("fsck")
            .output()
            .unwrap();
        assert!(
            fsck.status.success(),
            "ostree fsck failed: {}",
            String::from_utf8_lossy(&fsck.stderr)
        );

        let ls = Command::new("ostree")
            .arg(format!("--repo={}", root.display()))
            .args(["ls", "-R", "test/main"])
            .output()
            .unwrap();
        assert!(
            ls.status.success(),
            "ostree ls failed: {}",
            String::from_utf8_lossy(&ls.stderr)
        );
    });
}

/// Returns the sorted names of the entries of `root/tmp`.
fn tmp_entries(root: &Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(root.join("tmp"))
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    names.sort();
    names
}

/// `seals_objects` gives `true` for `yes`, `false` for `no`, and for `maybe`
/// the result of a probe that matches the support of the file system. The
/// probe leaves no entry in `tmp/`.
#[test]
fn seals_objects_follows_the_setting() {
    block_on(async {
        let tmp = TmpDir::new("fsverity-seals");
        let supported = fs_supports_verity(&tmp).await;
        let yes = make_repo(&tmp.path().join("yes"), RepoMode::BareUser, "yes").await;
        assert!(yes.seals_objects().await.unwrap());
        let no = make_repo(&tmp.path().join("no"), RepoMode::BareUser, "no").await;
        assert!(!no.seals_objects().await.unwrap());

        let root = tmp.path().join("maybe");
        let maybe = make_repo(&root, RepoMode::BareUser, "maybe").await;
        let before = tmp_entries(&root);
        assert_eq!(maybe.seals_objects().await.unwrap(), supported);
        assert_eq!(tmp_entries(&root), before, "the probe leaves no entry");
    });
}

/// `seals_objects` gives `false` for `maybe` on tmpfs, which has no fs-verity.
/// The test skips if `/dev/shm` is absent or seals a file.
#[cfg(target_os = "linux")]
#[test]
fn seals_objects_is_false_for_maybe_without_support() {
    let shm = PathBuf::from("/dev/shm");
    if !shm.is_dir() {
        eprintln!("skipping: no tmpfs at /dev/shm");
        return;
    }
    let dir = shm.join(format!("ostrya-seals-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let result = block_on(async {
        if common::composefs::verity_supported(&dir) {
            return None;
        }
        let root = dir.join("repo");
        let repo = make_repo(&root, RepoMode::BareUser, "maybe").await;
        let before = tmp_entries(&root);
        let sealed = repo.seals_objects().await.unwrap();
        Some((sealed, before == tmp_entries(&root)))
    });
    let _ = std::fs::remove_dir_all(&dir);
    match result {
        None => eprintln!("skipping: /dev/shm unexpectedly supports fs-verity"),
        Some((sealed, clean)) => {
            assert!(!sealed);
            assert!(clean, "the probe leaves no entry");
        }
    }
}
