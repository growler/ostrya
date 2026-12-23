#![forbid(unsafe_code)]
#![cfg(feature = "oci")]

//! Tests of the OCI config commit.
//!
//! The tests check these facts:
//!
//! - The commit has the fixed shape: the subject, the timestamp 0, no parent,
//!   no metadata key, no related entry, and no detached metadata. Its root
//!   directory is `0:0 040755` with no xattrs and holds `oci.json` alone, a
//!   regular file `0:0 0100644` with no xattrs. The file holds the bytes that
//!   the caller gives.
//! - The same text gives the same objects in each repository mode, and with
//!   the size generation of an `archive` transaction. The `ostree` command
//!   writes the same commit. A whitespace change gives another commit.
//! - The size limit is inclusive.
//! - A refused text stages no object, and the transaction stays usable. An
//!   abort leaves the repository unchanged.
//! - A write of a commit that the repository holds stages no object. A write
//!   of a commit that the repository marks partial keeps the marker.

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use common::composefs::new_repo;
use common::modes::ALL_MODES;
use common::{
    TmpDir, file_inventory, mark_partial, ostree_available, regular_objects, running_as_root,
    tool_fsck,
};
use futures_lite::AsyncReadExt;
use ostrya::{
    Checksum, CommitState, Error, MAX_OCI_CONFIG_SIZE, ObjectType, Repo, RepoMode, Transaction,
    Value, loose_path,
};
use ostrya_rt::block_on;

/// A text with the required fields alone.
const MINIMAL: &str =
    r#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;

/// The file object of `oci.json` with the text [`MINIMAL`].
const MINIMAL_FILE: &str = "29a9e5b5c8306c613f0bf7936488e346e9277dfe619697a25fcc2f0b04240e04";
/// The root dirmeta of each config commit.
const ROOT_DIRMETA: &str = "446a0ef11b7cc167f3b603e585c7eeeeb675faa412d5ec73f62988eb0b6c5488";
/// The root dirtree of the config commit of [`MINIMAL`].
const MINIMAL_DIRTREE: &str = "f96c62c9a91bcb6997cabb695f3786795b5391ede7172ee6188cf0b6e05cec36";
/// The config commit of [`MINIMAL`].
const MINIMAL_COMMIT: &str = "46004cf52c0f0d2679ca661e72046511aec3b0610ddde0d1852d347e01c0d37c";
/// The config commit of [`MINIMAL`] and one newline.
const NEWLINE_COMMIT: &str = "5a118dd46c9b6e9dc17b178fcbd4c7affc93222ca7e7c8d7c148ed467738073d";

/// Writes the config commit of `text` in its own transaction.
async fn write_config(repo: &Repo, text: &[u8]) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let commit = txn.write_oci_config_commit(text).await.unwrap();
    txn.commit().await.unwrap();
    commit
}

/// Checks each field of the config commit `commit`, and returns the checksum
/// and the payload of its file object.
async fn check_config(repo: &Repo, commit: &Checksum) -> (Checksum, Vec<u8>) {
    let (parsed, state) = repo.load_commit(commit).await.unwrap();
    assert_eq!(state, CommitState::Normal);
    assert_eq!(parsed.subject, "oci config");
    assert_eq!(parsed.body, "");
    assert_eq!(parsed.timestamp, 0);
    assert_eq!(parsed.parent, None);
    assert_eq!(parsed.metadata, Value::Array(Vec::new()));
    assert!(parsed.related.is_empty());
    assert_eq!(
        repo.read_commit_detached_metadata(commit).await.unwrap(),
        None
    );

    let dirmeta = repo.load_dirmeta(&parsed.root_dirmeta).await.unwrap();
    assert_eq!((dirmeta.uid, dirmeta.gid, dirmeta.mode), (0, 0, 0o040755));
    assert!(dirmeta.xattrs.is_empty());
    assert_eq!(parsed.root_dirmeta.to_string(), ROOT_DIRMETA);

    let dirtree = repo.load_dirtree(&parsed.root_dirtree).await.unwrap();
    assert!(dirtree.dirs.is_empty());
    assert_eq!(dirtree.files.len(), 1);
    let (name, object) = &dirtree.files[0];
    assert_eq!(name, "oci.json");

    let file = repo.load_file(object).await.unwrap();
    assert_eq!((file.uid, file.gid, file.mode), (0, 0, 0o100644));
    assert!(file.xattrs.is_empty());
    let mut payload = Vec::new();
    file.reader()
        .await
        .unwrap()
        .read_to_end(&mut payload)
        .await
        .unwrap();
    (*object, payload)
}

/// Returns the staging directories of the repository at `root`.
fn staging_dirs(root: &Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(root.join("tmp"))
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .filter(|path| {
            let name = path.file_name().unwrap().to_string_lossy().into_owned();
            path.is_dir() && name.starts_with("staging-")
        })
        .collect()
}

/// Checks that the one open transaction of the repository at `root` has an
/// empty staging directory.
fn assert_nothing_staged(root: &Path) {
    let dirs = staging_dirs(root);
    assert_eq!(dirs.len(), 1, "{dirs:?}");
    assert_eq!(std::fs::read_dir(&dirs[0]).unwrap().count(), 0);
}

/// The commit has the fixed shape. The file keeps the whitespace, a field
/// that the parser ignores, and each value of a repeated map key.
#[test]
fn the_config_commit_has_the_fixed_shape() {
    let text = "\n{ \"os\":\"linux\",\t\"architecture\" : \"amd64\",\r\n \"x\": [1.50, \"\\u0041\"],\
                \"rootfs\":{\"diff_ids\":[],\"type\":\"layers\"},\
                \"config\":{\"Labels\":{\"a\":\"1\",\"a\":\"2\"}}} \n\n";
    let scratch = TmpDir::new("oci-commit-shape");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let commit = write_config(&repo, text.as_bytes()).await;
        let (_, payload) = check_config(&repo, &commit).await;
        assert_eq!(payload, text.as_bytes());
        // The file, the dirtree, the dirmeta, and the commit.
        assert_eq!(regular_objects(repo.path()).len(), 4);
    });
}

/// One text gives the same objects in each mode except `bare`.
#[test]
fn equal_bytes_give_one_commit_in_each_mode() {
    let scratch = TmpDir::new("oci-commit-modes");
    block_on(async {
        for mode in ALL_MODES {
            if mode == RepoMode::Bare {
                continue;
            }
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let commit = write_config(&repo, MINIMAL.as_bytes()).await;
            assert_eq!(commit.to_string(), MINIMAL_COMMIT, "{mode:?}");
            let (file, payload) = check_config(&repo, &commit).await;
            assert_eq!(file.to_string(), MINIMAL_FILE, "{mode:?}");
            assert_eq!(payload, MINIMAL.as_bytes(), "{mode:?}");
            let (parsed, _) = repo.load_commit(&commit).await.unwrap();
            assert_eq!(parsed.root_dirtree.to_string(), MINIMAL_DIRTREE);
        }
    });
}

/// In a `bare` repository, root writes the same commit, and the inode of the
/// file has the owner and the mode of the commit.
#[test]
fn the_config_commit_is_the_same_in_bare_mode_as_root() {
    if !running_as_root() {
        return;
    }
    let scratch = TmpDir::new("oci-commit-bare-root");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::Bare, "").await;
        let commit = write_config(&repo, MINIMAL.as_bytes()).await;
        assert_eq!(commit.to_string(), MINIMAL_COMMIT);
        let (file, payload) = check_config(&repo, &commit).await;
        assert_eq!(payload, MINIMAL.as_bytes());
        let object = format!(
            "objects/{}",
            loose_path(&file, ObjectType::File, RepoMode::Bare)
        );
        let meta = std::fs::symlink_metadata(repo.path().join(object)).unwrap();
        assert_eq!((meta.uid(), meta.gid(), meta.mode()), (0, 0, 0o100644));
    });
}

/// In a `bare` repository, a process that cannot give a file to root gets
/// `EPERM`, and the write stages no object.
#[test]
fn a_bare_write_without_root_gives_eperm() {
    if rustix::process::geteuid().is_root() {
        eprintln!("skipped: root can give a file any owner");
        return;
    }
    let scratch = TmpDir::new("oci-commit-bare-user");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::Bare, "").await;
        let txn = repo.transaction().await.unwrap();
        match txn.write_oci_config_commit(MINIMAL.as_bytes()).await {
            Err(Error::Io(e)) => assert_eq!(
                e.raw_os_error(),
                Some(rustix::io::Errno::PERM.raw_os_error()),
                "{e}"
            ),
            other => panic!("the write gives {other:?}"),
        }
        assert_nothing_staged(repo.path());
        txn.abort().await.unwrap();
        assert!(regular_objects(repo.path()).is_empty());
    });
}

/// An `archive` transaction that generates the sizes writes the same commit,
/// with no `ostree.sizes` key, also after the start of a tree source.
#[test]
fn size_generation_does_not_change_the_config_commit() {
    let scratch = TmpDir::new("oci-commit-sizes");
    block_on(async {
        for source in [false, true] {
            let root = scratch.path().join(format!("repo-{source}"));
            let repo = new_repo(&root, RepoMode::Archive, "").await;
            let mut txn = repo.transaction().await.unwrap();
            txn.set_generate_sizes(true);
            if source {
                txn.begin_tree_source();
            }
            let commit = txn
                .write_oci_config_commit(MINIMAL.as_bytes())
                .await
                .unwrap();
            txn.commit().await.unwrap();
            assert_eq!(commit.to_string(), MINIMAL_COMMIT);
            check_config(&repo, &commit).await;
        }
    });
}

/// A newline at the end and a space between two tokens each give another
/// file, another dirtree, and another commit.
#[test]
fn a_whitespace_change_gives_another_commit() {
    let scratch = TmpDir::new("oci-commit-space");
    let newline = format!("{MINIMAL}\n");
    let space = MINIMAL.replacen(':', ": ", 1);
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let mut seen = Vec::new();
        for text in [MINIMAL, &newline, &space] {
            let commit = write_config(&repo, text.as_bytes()).await;
            let (file, payload) = check_config(&repo, &commit).await;
            assert_eq!(payload, text.as_bytes());
            let (parsed, _) = repo.load_commit(&commit).await.unwrap();
            seen.extend([commit, parsed.root_dirtree, file]);
        }
        assert_eq!(seen[3].to_string(), NEWLINE_COMMIT);
        seen.sort();
        seen.dedup();
        assert_eq!(seen.len(), 9);
    });
}

/// A second transaction that writes the same text gives the same commit and
/// stages no object.
#[test]
fn a_second_write_stages_nothing() {
    let scratch = TmpDir::new("oci-commit-twice");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let first = write_config(&repo, MINIMAL.as_bytes()).await;
        let txn = repo.transaction().await.unwrap();
        let second = txn
            .write_oci_config_commit(MINIMAL.as_bytes())
            .await
            .unwrap();
        let stats = txn.commit().await.unwrap();
        assert_eq!(first, second);
        assert_eq!((stats.content_total, stats.metadata_total), (1, 3));
        assert_eq!((stats.content_written, stats.metadata_written), (0, 0));
    });
}

/// A text of the maximum size goes into the repository and comes back. A text
/// with one byte more is refused.
#[test]
fn the_size_limit_is_inclusive() {
    let scratch = TmpDir::new("oci-commit-limit");
    let mut text = MINIMAL.as_bytes().to_vec();
    text.resize(MAX_OCI_CONFIG_SIZE, b' ');
    block_on(async {
        let repo = new_repo(&scratch.path().join("user"), RepoMode::BareUser, "").await;
        let archive = new_repo(&scratch.path().join("archive"), RepoMode::Archive, "").await;
        let mut commits = Vec::new();
        for repo in [&repo, &archive] {
            let commit = write_config(repo, &text).await;
            let (_, payload) = check_config(repo, &commit).await;
            assert!(payload == text, "{:?}", repo.mode());
            commits.push(commit);
        }
        assert_eq!(commits[0], commits[1]);

        text.push(b' ');
        let txn = archive.transaction().await.unwrap();
        assert_refused(&txn, &text).await;
        assert_nothing_staged(archive.path());
        txn.abort().await.unwrap();
    });
}

/// Checks that the writer refuses `text` as an invalid configuration.
async fn assert_refused(txn: &Transaction, text: &[u8]) {
    match txn.write_oci_config_commit(text).await {
        Err(Error::InvalidOciConfig(_)) => {}
        other => panic!("the write gives {other:?}"),
    }
}

/// A refused text stages no object and counts no object. The same transaction
/// then writes a valid text.
#[test]
fn invalid_input_stages_nothing() {
    let scratch = TmpDir::new("oci-commit-invalid");
    let array = r#"{"architecture":"amd64","os":"linux","rootfs":["layers",[]]}"#;
    let mut not_utf8 = MINIMAL.as_bytes().to_vec();
    not_utf8[20] = 0xff;
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let txn = repo.transaction().await.unwrap();
        for text in [b"".as_slice(), b"{", b"{}", array.as_bytes(), &not_utf8] {
            assert_refused(&txn, text).await;
            assert_nothing_staged(repo.path());
        }
        let commit = txn
            .write_oci_config_commit(MINIMAL.as_bytes())
            .await
            .unwrap();
        let stats = txn.commit().await.unwrap();
        assert_eq!((stats.content_total, stats.metadata_total), (1, 3));
        assert_eq!(commit.to_string(), MINIMAL_COMMIT);
        assert_eq!(regular_objects(repo.path()).len(), 4);
    });
}

/// An abort after the write leaves the objects, the refs, and the state of
/// the repository unchanged, and removes the staging directory.
#[test]
fn an_abort_leaves_the_repository_unchanged() {
    let scratch = TmpDir::new("oci-commit-abort");
    let other = format!("{MINIMAL}\n");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        write_config(&repo, other.as_bytes()).await;
        let inventory = || ["objects", "refs", "state"].map(|sub| file_inventory(repo.path(), sub));
        let before = inventory();

        let txn = repo.transaction().await.unwrap();
        let commit = txn
            .write_oci_config_commit(MINIMAL.as_bytes())
            .await
            .unwrap();
        assert_eq!(commit.to_string(), MINIMAL_COMMIT);
        txn.abort().await.unwrap();

        assert!(inventory() == before);
        assert!(staging_dirs(repo.path()).is_empty());
    });
}

/// The write of a commit that the repository marks partial keeps the marker,
/// and puts a missing object back. The commit object itself can be missing.
#[test]
fn an_existing_partial_marker_stays() {
    let scratch = TmpDir::new("oci-commit-partial");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let commit = Checksum::from_hex(MINIMAL_COMMIT).unwrap();
        mark_partial(&repo, &commit);
        for missing in [None, Some(MINIMAL_FILE)] {
            if let Some(hex) = missing {
                let file = Checksum::from_hex(hex).unwrap();
                let path = loose_path(&file, ObjectType::File, RepoMode::BareUser);
                std::fs::remove_file(repo.path().join("objects").join(path)).unwrap();
            }
            assert_eq!(write_config(&repo, MINIMAL.as_bytes()).await, commit);
            assert_eq!(regular_objects(repo.path()).len(), 4);
            let (_, state) = repo.load_commit(&commit).await.unwrap();
            assert_eq!(state, CommitState::Partial);
        }
    });
}

/// The `ostree` command writes the same commit from a directory that holds
/// the text, and its fsck passes on the repository of the writer.
#[test]
fn the_tool_writes_the_same_commit() {
    if !ostree_available() {
        eprintln!("skipped: the `ostree` command is not installed");
        return;
    }
    let scratch = TmpDir::new("oci-commit-tool");
    let tree = scratch.path().join("tree");
    let file = tree.join("oci.json");
    std::fs::create_dir(&tree).unwrap();
    std::fs::write(&file, MINIMAL).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    std::fs::set_permissions(&tree, std::fs::Permissions::from_mode(0o755)).unwrap();
    block_on(async {
        for mode in [RepoMode::BareUser, RepoMode::Archive] {
            let ours = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let commit = write_config(&ours, MINIMAL.as_bytes()).await;
            tool_fsck(ours.path());

            let path = scratch.path().join(format!("tool-{}", mode.as_mode_str()));
            let theirs = new_repo(&path, mode, "").await;
            let out = Command::new("ostree")
                .arg("commit")
                .arg(format!("--repo={}", path.display()))
                .args(["--orphan", "--no-bindings", "--subject=oci config"])
                .args(["--timestamp=@0", "--owner-uid=0", "--owner-gid=0"])
                .arg("--no-xattrs")
                .arg(&tree)
                .output()
                .unwrap();
            assert!(out.status.success(), "{out:?}");
            let stdout = String::from_utf8(out.stdout).unwrap();
            assert_eq!(stdout.trim(), commit.to_string(), "{mode:?}");
            let (_, payload) = check_config(&theirs, &commit).await;
            assert_eq!(payload, MINIMAL.as_bytes());
        }
    });
}
