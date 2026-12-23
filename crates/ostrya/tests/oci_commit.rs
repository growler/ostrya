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
//! - The objects of the commit add nothing to the `ostree.sizes` of another
//!   commit of the transaction, and remove nothing from it, also if a committed
//!   tree source is read during the write.
//! - The size limit is inclusive.
//! - A refused text stages no object, and the transaction stays usable. An
//!   abort leaves the repository unchanged.
//! - A write of a commit that the repository holds stages no object. A write
//!   of a commit that the repository marks partial keeps the marker.
//! - The read gives the configuration that the attachment `oci/config` names,
//!   in each repository mode. It does not read the detached metadata.
//! - The read accepts other metadata of the config commit and of its file, and
//!   a partial commit that names the config commit.
//! - The read refuses a defective entry of field 2, two entries of the name,
//!   and each defect of the config commit. The error of a defect names both
//!   commits.
//! - The read stops one byte after the size limit, and gives the I/O error of
//!   a content that does not inflate.

mod common;

use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use std::process::Command;

use common::composefs::{dict, new_repo};
use common::modes::ALL_MODES;
use common::sizes::{
    assert_generated_commit_adds_no_size, assert_source_during_generated_commit_is_sized,
};
use common::{
    Field2Entry, TmpDir, attachment_error, file_inventory, mark_partial, mkfifo, ostree_available,
    regular_objects, running_as_root, store_with_undecodable_field2, tool_fsck, within,
};
use futures_lite::AsyncReadExt;
use ostrya::{
    Checksum, Commit, CommitOptions, CommitState, DirMeta, DirTree, Error, FileKind, FileMeta,
    MAX_OCI_CONFIG_SIZE, MutableTree, OCI_CONFIG_RELATION, ObjectType, OciConfig, OciConfigDefect,
    Repo, RepoMode, Transaction, Value, Xattrs, loose_path,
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
        let container = attach(&repo, &commit).await;
        assert_eq!(read(&repo, &container).await, minimal());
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

/// The objects of the config commit add nothing to the `ostree.sizes` of
/// another commit of the transaction.
#[test]
fn a_config_commit_adds_nothing_to_the_sizes_of_another_commit() {
    let scratch = TmpDir::new("oci-commit-other-sizes");
    block_on(assert_generated_commit_adds_no_size(
        scratch.path(),
        async |txn| {
            txn.write_oci_config_commit(MINIMAL.as_bytes())
                .await
                .unwrap()
        },
    ));
}

/// A committed tree source that is read during the write of the config commit
/// adds each of its objects to `ostree.sizes`.
#[test]
fn a_source_during_the_write_of_a_config_commit_is_sized() {
    let scratch = TmpDir::new("oci-commit-during-sizes");
    block_on(assert_source_during_generated_commit_is_sized(
        scratch.path(),
        async |txn| {
            txn.write_oci_config_commit(MINIMAL.as_bytes())
                .await
                .unwrap()
        },
    ));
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

/// A text with a command, which the read must give back.
const COMMAND: &str = r#"{"architecture":"arm64","os":"linux",
    "rootfs":{"type":"layers","diff_ids":[]},
    "config":{"User":"1000","Env":["PATH=/usr/bin"],"Entrypoint":["/usr/bin/busybox"],
    "Cmd":["echo","ready"],"Labels":{"a":"1"}}}"#;

/// The two modes that store the content of a file as is and compressed.
const RAW_AND_ARCHIVE: [RepoMode; 2] = [RepoMode::BareUser, RepoMode::Archive];

/// The fields of the text [`MINIMAL`].
fn minimal() -> OciConfig {
    OciConfig::parse(MINIMAL.as_bytes()).unwrap()
}

/// A directory of root with the mode `mode`.
fn dirmeta(mode: u32) -> DirMeta {
    DirMeta {
        uid: 0,
        gid: 0,
        mode: 0o040000 | mode,
        xattrs: Xattrs::empty(),
    }
}

/// Stages a commit with field 2 set to `related`, with no check of the
/// entries. Its root directory holds `files` and `dirs`, each sorted by name.
/// The other fields are the fields of a config commit.
async fn stage_commit(
    txn: &Transaction,
    related: &[Field2Entry<'_>],
    files: &[(&str, Checksum)],
    dirs: &[(&str, Checksum, Checksum)],
) -> Checksum {
    let root_dirmeta = txn.write_dirmeta(&dirmeta(0o755)).await.unwrap();
    let tree = DirTree {
        files: files.iter().map(|(n, c)| ((*n).to_owned(), *c)).collect(),
        dirs: dirs
            .iter()
            .map(|(n, tree, meta)| ((*n).to_owned(), *tree, *meta))
            .collect(),
    };
    let root_dirtree = txn
        .write_metadata(ObjectType::DirTree, None, &tree.serialize().unwrap())
        .await
        .unwrap();
    let commit = Commit {
        metadata: Value::Array(Vec::new()),
        parent: None,
        related: related
            .iter()
            .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
            .collect(),
        subject: "oci config".to_owned(),
        body: String::new(),
        timestamp: 0,
        root_dirtree,
        root_dirmeta,
    };
    txn.write_metadata(ObjectType::Commit, None, &commit.serialize().unwrap())
        .await
        .unwrap()
}

/// Stages a file with the content `text`, `0:0 0644`.
async fn stage_file(txn: &Transaction, text: &[u8]) -> Checksum {
    let meta = FileMeta::regular(0, 0, 0o644);
    txn.write_regfile_inline(None, &meta, text).await.unwrap()
}

/// Stores a config commit with the content `text`, with no check of the text.
async fn store_text(repo: &Repo, text: &[u8]) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let file = stage_file(&txn, text).await;
    let commit = stage_commit(&txn, &[], &[("oci.json", file)], &[]).await;
    txn.commit().await.unwrap();
    commit
}

/// Stores a commit of an empty tree with field 2 set to `entries`, with no
/// check of the entries.
async fn store_container(repo: &Repo, entries: &[Field2Entry<'_>]) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let commit = stage_commit(&txn, entries, &[], &[]).await;
    txn.commit().await.unwrap();
    commit
}

/// Stores a commit that names `config` as the attachment `oci/config`.
async fn attach(repo: &Repo, config: &Checksum) -> Checksum {
    store_container(repo, &[(OCI_CONFIG_RELATION, config.as_bytes())]).await
}

/// Reads the configuration that `commit` names.
async fn read(repo: &Repo, commit: &Checksum) -> OciConfig {
    repo.read_oci_config(commit).await.unwrap().unwrap()
}

/// Checks that the read of `commit`, which names `config`, gives the defect
/// `expected`, and checks the text of the error.
async fn assert_defect(
    repo: &Repo,
    commit: &Checksum,
    config: &Checksum,
    expected: &OciConfigDefect,
) {
    let mode = repo.mode();
    let err = repo.read_oci_config(commit).await.unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "OCI config of commit {commit}: attachment oci/config names commit {config}, \
             {expected}"
        ),
        "{mode:?}"
    );
    assert!(std::error::Error::source(&err).is_none());
    match err {
        Error::InvalidOciConfigCommit {
            commit: at,
            config: named,
            defect,
        } => assert_eq!((at, named, &*defect), (*commit, *config, expected)),
        other => panic!("{mode:?} {expected:?}: {other:?}"),
    }
}

/// Returns the root dirtree and the file object of `oci.json` of the config
/// commit `config`.
async fn objects_of(repo: &Repo, config: &Checksum) -> (Checksum, Checksum) {
    let (commit, _) = repo.load_commit(config).await.unwrap();
    let tree = repo.load_dirtree(&commit.root_dirtree).await.unwrap();
    (commit.root_dirtree, tree.files[0].1)
}

/// Returns the path of a loose object.
fn object_path(repo: &Repo, ty: ObjectType, checksum: &Checksum) -> std::path::PathBuf {
    let path = loose_path(checksum, ty, repo.mode());
    repo.path().join("objects").join(path)
}

/// Writes a `.commitmeta` of `commit` that does not parse.
fn write_bad_detached(repo: &Repo, commit: &Checksum) {
    let path = object_path(repo, ObjectType::CommitMeta, commit);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, b"\xff\xff\xff").unwrap();
}

/// A transaction writes the config commit and the commit that names it. The
/// read gives the fields of the text.
#[test]
fn the_read_gives_the_config_that_the_writer_stored() {
    let scratch = TmpDir::new("oci-read-round-trip");
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let txn = repo.transaction().await.unwrap();
            let config = txn
                .write_oci_config_commit(COMMAND.as_bytes())
                .await
                .unwrap();
            let mut mtree = MutableTree::new();
            mtree.set_metadata_checksum(txn.write_dirmeta(&dirmeta(0o755)).await.unwrap());
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let opts = CommitOptions {
                attachments: vec![(OCI_CONFIG_RELATION.to_owned(), config)],
                ..CommitOptions::default()
            };
            let commit = txn.write_commit(opts, &root).await.unwrap();
            txn.commit().await.unwrap();

            let parsed = read(&repo, &commit).await;
            assert_eq!(parsed, OciConfig::parse(COMMAND.as_bytes()).unwrap());
            assert_eq!(parsed.cmd, ["echo", "ready"]);
        }
    });
}

/// The read works in each mode. In `bare`, the file has the owner of the
/// process, so the test needs no root.
#[test]
fn the_read_works_in_each_mode() {
    let scratch = TmpDir::new("oci-read-modes");
    block_on(async {
        for mode in ALL_MODES {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let (uid, gid) = match mode {
                RepoMode::Bare => (
                    rustix::process::geteuid().as_raw(),
                    rustix::process::getegid().as_raw(),
                ),
                _ => (0, 0),
            };
            let txn = repo.transaction().await.unwrap();
            let meta = FileMeta::regular(uid, gid, 0o644);
            let file = txn
                .write_regfile_inline(None, &meta, COMMAND.as_bytes())
                .await
                .unwrap();
            let config = stage_commit(&txn, &[], &[("oci.json", file)], &[]).await;
            txn.commit().await.unwrap();
            let commit = attach(&repo, &config).await;
            assert_eq!(
                read(&repo, &commit).await,
                OciConfig::parse(COMMAND.as_bytes()).unwrap(),
                "{mode:?}"
            );
        }
    });
}

/// The read accepts a content of the maximum size and refuses one more byte.
#[test]
fn the_read_has_an_inclusive_size_limit() {
    let scratch = TmpDir::new("oci-read-limit");
    let mut text = MINIMAL.as_bytes().to_vec();
    text.resize(MAX_OCI_CONFIG_SIZE, b' ');
    let mut long = text.clone();
    long.push(b' ');
    let too_large = OciConfigDefect::InvalidConfig("the size is more than 1048576 bytes".into());
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let commit = attach(&repo, &store_text(&repo, &text).await).await;
            assert_eq!(read(&repo, &commit).await, minimal(), "{mode:?}");

            let config = store_text(&repo, &long).await;
            let commit = attach(&repo, &config).await;
            assert_defect(&repo, &commit, &config, &too_large).await;
        }
    });
}

/// The read accepts a config commit whose metadata is not the metadata that
/// the writer gives, and does not read its root dirmeta.
#[test]
fn the_read_accepts_other_metadata_of_the_config_commit() {
    let scratch = TmpDir::new("oci-read-metadata");
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let txn = repo.transaction().await.unwrap();
            let meta = FileMeta {
                uid: 1000,
                gid: 1001,
                mode: 0o100600,
                xattrs: Xattrs::new([(b"user.note\0".to_vec(), b"value".to_vec())]).unwrap(),
            };
            let file = txn
                .write_regfile_inline(None, &meta, COMMAND.as_bytes())
                .await
                .unwrap();
            let tree = DirTree {
                files: vec![("oci.json".to_owned(), file)],
                dirs: Vec::new(),
            };
            let absent = Checksum::from_bytes([0x5a; 32]);
            let root_dirmeta = txn.write_dirmeta(&dirmeta(0o700)).await.unwrap();
            let commit = Commit {
                metadata: dict("version", "s", Value::Str("1".to_owned())),
                parent: Some(absent),
                related: vec![(OCI_CONFIG_RELATION.to_owned(), absent.as_bytes().to_vec())],
                subject: "another subject".to_owned(),
                body: "a body".to_owned(),
                timestamp: 1_700_000_000,
                root_dirtree: txn
                    .write_metadata(ObjectType::DirTree, None, &tree.serialize().unwrap())
                    .await
                    .unwrap(),
                root_dirmeta,
            };
            let config = txn
                .write_metadata(ObjectType::Commit, None, &commit.serialize().unwrap())
                .await
                .unwrap();
            txn.commit().await.unwrap();

            let commit = attach(&repo, &config).await;
            let want = OciConfig::parse(COMMAND.as_bytes()).unwrap();
            assert_eq!(read(&repo, &commit).await, want, "{mode:?}");
            std::fs::remove_file(object_path(&repo, ObjectType::DirMeta, &root_dirmeta)).unwrap();
            assert_eq!(read(&repo, &commit).await, want, "{mode:?}");
        }
    });
}

/// A partial commit gives its configuration.
#[test]
fn a_partial_commit_gives_its_config() {
    let scratch = TmpDir::new("oci-read-partial-container");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let commit = attach(&repo, &write_config(&repo, MINIMAL.as_bytes()).await).await;
        mark_partial(&repo, &commit);
        assert_eq!(read(&repo, &commit).await, minimal());
    });
}

/// A commit with no attachment `oci/config` gives `None`. A supplement of the
/// name has no effect, and the read does not read the detached metadata.
#[test]
fn a_commit_with_no_attachment_of_the_name_gives_none() {
    let scratch = TmpDir::new("oci-read-none");
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let config = write_config(&repo, MINIMAL.as_bytes()).await;
            let other = [("OCI/config", config), ("oci/config/2", config)]
                .map(|(name, checksum)| (name, *checksum.as_bytes()));
            let other = other.each_ref().map(|(name, bytes)| (*name, &bytes[..]));
            for entries in [&[][..], &other] {
                let commit = store_container(&repo, entries).await;
                assert_eq!(repo.read_oci_config(&commit).await.unwrap(), None);
                repo.add_supplement(&commit, OCI_CONFIG_RELATION, &config)
                    .await
                    .unwrap();
                assert_eq!(repo.read_oci_config(&commit).await.unwrap(), None);
                write_bad_detached(&repo, &commit);
                assert_eq!(repo.read_oci_config(&commit).await.unwrap(), None);
            }
            let commit = attach(&repo, &config).await;
            write_bad_detached(&repo, &commit);
            assert_eq!(read(&repo, &commit).await, minimal());
        }
    });
}

/// Two entries of the name, an entry with an empty name, and an entry with a
/// short checksum fail the read, also if the entry has another name.
#[test]
fn a_defective_field_2_is_refused() {
    let scratch = TmpDir::new("oci-read-field2");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        let config = write_config(&repo, MINIMAL.as_bytes()).await;
        let config = config.as_bytes();
        let other = [0x5a; 32];
        let named = (OCI_CONFIG_RELATION, &config[..]);
        let duplicate = "two or more entries have the name oci/config";
        let cases = [
            (vec![named, named], duplicate),
            (vec![named, (OCI_CONFIG_RELATION, &other)], duplicate),
            (vec![named, ("z", &config[..]), named], duplicate),
            (vec![named, ("", &config[..])], "entry 1 has an empty name"),
            (
                vec![named, ("z", &config[..3])],
                "entry 1 (z) has a checksum of 3 bytes, not 32",
            ),
            (
                vec![(OCI_CONFIG_RELATION, &config[..3])],
                "entry 0 (oci/config) has a checksum of 3 bytes, not 32",
            ),
        ];
        for (entries, reason) in cases {
            let commit = store_container(&repo, &entries).await;
            let err = repo.read_oci_config(&commit).await.unwrap_err();
            assert_eq!(attachment_error(err), (Some(commit), reason.to_owned()));
        }

        let source = store_container(&repo, &[]).await;
        let commit = store_with_undecodable_field2(&repo, &source).await;
        match repo.read_oci_config(&commit).await {
            Err(Error::Core(_)) => {}
            other => panic!("the read gives {other:?}"),
        }
    });
}

/// The read of a commit that the repository does not hold names that commit.
#[test]
fn an_absent_commit_is_not_found() {
    let scratch = TmpDir::new("oci-read-absent");
    let absent = Checksum::from_bytes([0x5a; 32]);
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::BareUser, "").await;
        match repo.read_oci_config(&absent).await {
            Err(Error::ObjectNotFound { checksum, ty }) => {
                assert_eq!((checksum, ty), (absent, ObjectType::Commit));
            }
            other => panic!("the read gives {other:?}"),
        }
    });
}

/// The read refuses an absent and a partial config commit, and each other
/// shape of its tree, with both commits and the defect.
#[test]
fn each_defect_of_the_config_commit_is_refused() {
    let scratch = TmpDir::new("oci-read-defects");
    let long = "n".repeat(257);
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let txn = repo.transaction().await.unwrap();
            let file = stage_file(&txn, MINIMAL.as_bytes()).await;
            let link_meta = FileMeta::regular(0, 0, 0o777);
            let link = txn.write_symlink("target", &link_meta, None).await.unwrap();
            let empty = DirTree::default().serialize().unwrap();
            let empty = txn
                .write_metadata(ObjectType::DirTree, None, &empty)
                .await
                .unwrap();
            let meta = txn.write_dirmeta(&dirmeta(0o755)).await.unwrap();
            let config = ("oci.json", file);
            let extra = |name: &str| OciConfigDefect::ExtraEntry(name.to_owned());
            let shapes = [
                (vec![], vec![], OciConfigDefect::NoConfigFile),
                (
                    vec![("config.json", file)],
                    vec![],
                    OciConfigDefect::NoConfigFile,
                ),
                (
                    vec![("OCI.json", file)],
                    vec![],
                    OciConfigDefect::NoConfigFile,
                ),
                (
                    vec![],
                    vec![("oci.json", empty, meta)],
                    OciConfigDefect::NotRegular,
                ),
                (
                    vec![("oci.json", link)],
                    vec![],
                    OciConfigDefect::NotRegular,
                ),
                (
                    vec![("z", file)],
                    vec![("oci.json", empty, meta)],
                    OciConfigDefect::NotRegular,
                ),
                (vec![("oci.json", link), ("z", file)], vec![], extra("z")),
                (vec![config, ("z", file)], vec![], extra("z")),
                (vec![config], vec![("a", empty, meta)], extra("a")),
                (
                    vec![config, ("z", file)],
                    vec![("a", empty, meta)],
                    extra("z"),
                ),
                (
                    vec![("a\n\u{1b}[31m", file), config],
                    vec![],
                    extra("a\n\u{1b}[31m"),
                ),
                (vec![(&long, file), config], vec![], extra(&long)),
            ];
            let mut cases = Vec::new();
            for (files, dirs, defect) in shapes {
                cases.push((stage_commit(&txn, &[], &files, &dirs).await, defect));
            }
            txn.commit().await.unwrap();
            for (config, defect) in &cases {
                let commit = attach(&repo, config).await;
                assert_defect(&repo, &commit, config, defect).await;
            }

            let absent = Checksum::from_bytes([0x5a; 32]);
            let commit = attach(&repo, &absent).await;
            assert_defect(&repo, &commit, &absent, &OciConfigDefect::Absent).await;
            mark_partial(&repo, &absent);
            assert_defect(&repo, &commit, &absent, &OciConfigDefect::Absent).await;

            let partial = store_text(&repo, MINIMAL.as_bytes()).await;
            let commit = attach(&repo, &partial).await;
            assert_eq!(read(&repo, &commit).await, minimal());
            mark_partial(&repo, &partial);
            assert_defect(&repo, &commit, &partial, &OciConfigDefect::Partial).await;
        }
    });
}

/// A complete config commit whose file object or root dirtree is absent gives
/// the absent object with both commits. A partial one gives the partial state.
#[test]
fn a_missing_object_of_the_config_commit_is_refused() {
    let scratch = TmpDir::new("oci-read-missing");
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let config = write_config(&repo, MINIMAL.as_bytes()).await;
            let commit = attach(&repo, &config).await;
            let (tree, file) = objects_of(&repo, &config).await;
            for (checksum, ty) in [(file, ObjectType::File), (tree, ObjectType::DirTree)] {
                std::fs::remove_file(object_path(&repo, ty, &checksum)).unwrap();
                let defect = OciConfigDefect::MissingObject { checksum, ty };
                assert_defect(&repo, &commit, &config, &defect).await;
                mark_partial(&repo, &config);
                assert_defect(&repo, &commit, &config, &OciConfigDefect::Partial).await;
                let marker = format!("state/{config}.commitpartial");
                std::fs::remove_file(repo.path().join(marker)).unwrap();
            }
        }
    });
}

/// A content that the parser refuses gives the text of the parser.
#[test]
fn an_invalid_content_gives_the_text_of_the_parser() {
    let scratch = TmpDir::new("oci-read-invalid");
    let mut not_utf8 = MINIMAL.as_bytes().to_vec();
    not_utf8[20] = 0xff;
    let field = MINIMAL.replacen('{', r#"{"config":{"Env":["\n"]},"#, 1);
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            for text in [b"".as_slice(), b"{", &not_utf8, field.as_bytes()] {
                let config = store_text(&repo, text).await;
                let commit = attach(&repo, &config).await;
                let Err(Error::InvalidOciConfig(reason)) = OciConfig::parse(text) else {
                    panic!("the parser accepts {text:?}");
                };
                let defect = OciConfigDefect::InvalidConfig(reason);
                assert_defect(&repo, &commit, &config, &defect).await;
            }
        }
    });
}

/// The read of an `archive` object stops one byte after the limit: a content
/// of 8 MiB whose compressed bytes end at the half gives the size defect.
#[test]
fn the_read_stops_at_the_limit_of_the_inflated_bytes() {
    let scratch = TmpDir::new("oci-read-bound");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::Archive, "").await;
        let config = store_text(&repo, &vec![b' '; 8 << 20]).await;
        let commit = attach(&repo, &config).await;
        let (_, file) = objects_of(&repo, &config).await;
        cut(&object_path(&repo, ObjectType::File, &file), |len| len / 2);
        let defect = OciConfigDefect::InvalidConfig("the size is more than 1048576 bytes".into());
        assert_defect(&repo, &commit, &config, &defect).await;
    });
}

/// Cuts the file at `path` to the size that `size` gives for its size.
fn cut(path: &Path, size: impl Fn(u64) -> u64) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_len(size(file.metadata().unwrap().len())).unwrap();
}

/// An `archive` content that does not inflate gives the I/O error.
#[test]
fn a_content_that_does_not_inflate_gives_the_io_error() {
    let scratch = TmpDir::new("oci-read-inflate");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::Archive, "").await;
        let config = write_config(&repo, MINIMAL.as_bytes()).await;
        let commit = attach(&repo, &config).await;
        let (_, file) = objects_of(&repo, &config).await;
        let path = object_path(&repo, ObjectType::File, &file);
        let stored = std::fs::read(&path).unwrap();
        // The frame is the size of the header as a big-endian u32, four bytes
        // of padding, and the header.
        let header = u32::from_be_bytes(stored[..4].try_into().unwrap()) as usize;
        let mut corrupt = stored.clone();
        // A block of the reserved type 3.
        corrupt[8 + header] = 0xff;
        for bytes in [&stored[..stored.len() - 5], &stored[..8 + header], &corrupt] {
            std::fs::write(&path, bytes).unwrap();
            match repo.read_oci_config(&commit).await {
                Err(Error::Io(_)) => {}
                other => panic!("the read gives {other:?}"),
            }
        }
    });
}

/// The size in the header of an `archive` object is a declared value. A false
/// size does not change the result, also if no buffer can have that size.
#[test]
fn a_false_declared_size_does_not_change_the_read() {
    let scratch = TmpDir::new("oci-read-declared");
    block_on(async {
        let repo = new_repo(&scratch.path().join("repo"), RepoMode::Archive, "").await;
        let config = write_config(&repo, MINIMAL.as_bytes()).await;
        let commit = attach(&repo, &config).await;
        let (_, file) = objects_of(&repo, &config).await;
        let path = object_path(&repo, ObjectType::File, &file);
        let mut stored = std::fs::read(&path).unwrap();
        for size in [0, 5, u64::MAX] {
            // The size is the first field of the header, after the frame.
            stored[8..16].copy_from_slice(&size.to_be_bytes());
            std::fs::write(&path, &stored).unwrap();
            match repo.load_file(&file).await.unwrap().kind {
                FileKind::Regular { size: declared } => assert_eq!(declared, size),
                other => panic!("the object is {other:?}"),
            }
            assert_eq!(read(&repo, &commit).await, minimal(), "{size}");
        }
    });
}

/// A FIFO and a symlink at the path of the file object are refused, and the
/// open of the FIFO does not wait for a writer.
#[test]
fn a_fifo_or_a_symlink_at_the_object_path_is_refused() {
    let scratch = TmpDir::new("oci-read-node");
    let target = scratch.path().join("target");
    std::fs::write(&target, MINIMAL).unwrap();
    block_on(async {
        for mode in RAW_AND_ARCHIVE {
            let repo = new_repo(&scratch.path().join(mode.as_mode_str()), mode, "").await;
            let config = write_config(&repo, MINIMAL.as_bytes()).await;
            let commit = attach(&repo, &config).await;
            let (_, file) = objects_of(&repo, &config).await;
            let path = object_path(&repo, ObjectType::File, &file);
            for (fifo, want) in [
                (true, "is not a regular file"),
                (false, "passes through a symlink"),
            ] {
                std::fs::remove_file(&path).unwrap();
                if fifo {
                    mkfifo(&path);
                } else {
                    std::os::unix::fs::symlink(&target, &path).unwrap();
                }
                match within("the read", repo.read_oci_config(&commit)).await {
                    Err(Error::InvalidFormat(text)) => assert!(text.contains(want), "{text}"),
                    other => panic!("{mode:?} {want}: the read gives {other:?}"),
                }
            }
        }
    });
}

/// The text of each defect. The text of an entry name has no control
/// character.
#[test]
fn each_defect_has_its_text() {
    let checksum = Checksum::from_bytes([0x5a; 32]);
    let missing = |ty| OciConfigDefect::MissingObject { checksum, ty };
    let object = "5a".repeat(32);
    let cases = [
        (
            OciConfigDefect::Absent,
            "which the repository does not hold".to_owned(),
        ),
        (OciConfigDefect::Partial, "which is partial".to_owned()),
        (
            missing(ObjectType::DirTree),
            format!("whose DirTree object {object} the repository does not hold"),
        ),
        (
            missing(ObjectType::File),
            format!("whose File object {object} the repository does not hold"),
        ),
        (
            OciConfigDefect::NoConfigFile,
            "whose tree holds no /oci.json".to_owned(),
        ),
        (
            OciConfigDefect::NotRegular,
            "whose /oci.json is not a regular file".to_owned(),
        ),
        (
            OciConfigDefect::ExtraEntry("extra".to_owned()),
            "whose tree holds the entry extra next to /oci.json".to_owned(),
        ),
        (
            OciConfigDefect::ExtraEntry("a\n\u{1b}[31m".to_owned()),
            r"whose tree holds the entry a\n\u{1b}[31m next to /oci.json".to_owned(),
        ),
        (
            OciConfigDefect::InvalidConfig("the text".to_owned()),
            "whose /oci.json is not a valid OCI config: the text".to_owned(),
        ),
    ];
    for (defect, text) in cases {
        assert_eq!(defect.to_string(), text);
    }
}

/// The text gives at most the first 256 characters of an entry name, and marks
/// a cut name. The limit counts the characters of the name, not its bytes and
/// not the characters of an escape.
#[test]
fn the_text_of_a_long_entry_name_is_cut() {
    let shown = |name: String| {
        let text = OciConfigDefect::ExtraEntry(name).to_string();
        let text = text.strip_prefix("whose tree holds the entry ").unwrap();
        text.strip_suffix(" next to /oci.json").unwrap().to_owned()
    };
    for (char, escaped) in [("n", "n"), ("\u{e9}", "\u{e9}"), ("\n", r"\n")] {
        let whole = escaped.repeat(256);
        assert_eq!(shown(char.repeat(256)), whole);
        assert_eq!(shown(char.repeat(257)), format!("{whole}..."));
    }
}
