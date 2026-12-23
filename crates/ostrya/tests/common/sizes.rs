//! The `ostree.sizes` key of a commit whose transaction also stages a commit
//! with a generated tree of one file.

use std::collections::BTreeSet;
use std::future::poll_fn;
use std::path::Path;
use std::pin::{Pin, pin};
use std::task::Poll;

use futures_lite::AsyncReadExt;
use ostrya::{
    Checksum, CommitOptions, DirMeta, FileMeta, MutableTree, Repo, RepoMode, RepoTree, Transaction,
    Xattrs,
};

use super::composefs::new_repo;

/// The step before which a transaction stages the generated commit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The objects of the last tree source.
    Source,
    /// The commit whose key the test reads.
    Commit,
}

/// The tree of a generated commit, and the source of a copy of it.
struct GeneratedTree {
    /// The generated commit.
    commit: Checksum,
    /// The name, the metadata, and the payload of the one file.
    name: String,
    meta: FileMeta,
    payload: Vec<u8>,
    /// The file, the root dirtree, and the root dirmeta.
    objects: BTreeSet<Checksum>,
}

impl GeneratedTree {
    /// Reads the tree of the commit that `generate` stages.
    async fn read(scratch: &Path, generate: &impl AsyncFn(&Transaction) -> Checksum) -> Self {
        let repo = new_repo(&scratch.join("generated"), RepoMode::Archive, "").await;
        let txn = unsynced_transaction(&repo).await;
        let generated = generate(&txn).await;
        txn.commit().await.unwrap();
        let (commit, _) = repo.load_commit(&generated).await.unwrap();
        let mut tree = repo.load_dirtree(&commit.root_dirtree).await.unwrap();
        let (name, object) = tree.files.remove(0);
        let file = repo.load_file(&object).await.unwrap();
        let meta = FileMeta::regular(file.uid, file.gid, file.mode & 0o7777);
        let mut payload = Vec::new();
        let mut reader = file.reader().await.unwrap();
        reader.read_to_end(&mut payload).await.unwrap();
        GeneratedTree {
            commit: generated,
            name,
            meta,
            payload,
            objects: BTreeSet::from([object, commit.root_dirtree, commit.root_dirmeta]),
        }
    }

    /// Writes a copy of the tree into the directory `copy` of `mtree`.
    async fn write_copy(&self, txn: &Transaction, mtree: &mut MutableTree) {
        let file = txn.write_regfile_inline(None, &self.meta, &self.payload);
        let file = file.await.unwrap();
        let dir = mtree.ensure_dir("copy").await.unwrap();
        dir.set_metadata_checksum(txn.write_dirmeta(&dirmeta(0)).await.unwrap());
        dir.replace_file(&self.name, file).unwrap();
    }

    /// Publishes a tree that holds the directory `copy` alone.
    async fn publish_layer(&self, repo: &Repo) -> RepoTree {
        let txn = unsynced_transaction(repo).await;
        let mut layer = MutableTree::new();
        layer.set_metadata_checksum(txn.write_dirmeta(&dirmeta(1)).await.unwrap());
        self.write_copy(&txn, &mut layer).await;
        let layer = txn.write_mtree(&mut layer).await.unwrap();
        txn.commit().await.unwrap();
        layer
    }
}

/// Checks that the commit that `generate` stages adds nothing to the
/// `ostree.sizes` key of another commit of its transaction.
///
/// The other commit holds a copy of the tree of the generated commit as the
/// directory `copy`, and a file `own` of the last tree source. If the copy
/// comes from a `--base` layer, no object of it is in the key. If the last
/// tree source writes the copy, each object of it is in the key. The commit is
/// the same with no generated commit, and with one before or after the source.
pub async fn assert_generated_commit_adds_no_size(
    scratch: &Path,
    generate: impl AsyncFn(&Transaction) -> Checksum,
) {
    let generated = GeneratedTree::read(scratch, &generate).await;
    for from_base in [true, false] {
        let mut commits = Vec::new();
        for step in [None, Some(Step::Source), Some(Step::Commit)] {
            let root = scratch.join(format!("{from_base}-{step:?}"));
            let repo = new_repo(&root, RepoMode::Archive, "").await;
            let mut layer = None;
            if from_base {
                layer = Some(generated.publish_layer(&repo).await);
            }

            let mut txn = unsynced_transaction(&repo).await;
            txn.set_generate_sizes(true);
            let mut mtree = MutableTree::new();
            if let Some(base) = &layer {
                overlay(&txn, base, &mut mtree).await;
            }
            txn.begin_tree_source();
            if step == Some(Step::Source) {
                assert_eq!(generate(&txn).await, generated.commit);
            }
            let dirmeta = txn.write_dirmeta(&dirmeta(1)).await.unwrap();
            mtree.set_metadata_checksum(dirmeta);
            let own = FileMeta::regular(1, 1, 0o644);
            let own = txn
                .write_regfile_inline(None, &own, b"own\n")
                .await
                .unwrap();
            mtree.replace_file("own", own).unwrap();
            if !from_base {
                generated.write_copy(&txn, &mut mtree).await;
            }
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            if step == Some(Step::Commit) {
                assert_eq!(generate(&txn).await, generated.commit);
            }
            let commit = write_commit(&txn, &root).await;
            txn.commit().await.unwrap();

            let mut expected = BTreeSet::from([dirmeta, *root.dirtree_checksum(), own]);
            if !from_base {
                expected.extend(&generated.objects);
            }
            let sizes = sized_objects(&repo, &commit).await;
            assert_eq!(sizes, expected, "from base: {from_base}, {step:?}");
            commits.push(commit);
        }
        commits.dedup();
        assert_eq!(commits.len(), 1, "from base: {from_base}, {commits:?}");
    }
}

/// Checks that a committed tree source adds each of its objects to the
/// `ostree.sizes` key, also if the transaction reads the source during the
/// write of the generated commit.
///
/// The source holds a copy of the tree of the generated commit. The check
/// reads the source after 0 polls of the generated commit, then after 1 poll,
/// and so on, until the polls complete the generated commit. A poll can make
/// more than one step of the write, so a run can miss a state of the write.
pub async fn assert_source_during_generated_commit_is_sized(
    scratch: &Path,
    generate: impl AsyncFn(&Transaction) -> Checksum,
) {
    let generated = GeneratedTree::read(scratch, &generate).await;
    let repo = new_repo(&scratch.join("repo"), RepoMode::Archive, "").await;
    let layer = generated.publish_layer(&repo).await;
    let mut expected = generated.objects.clone();
    expected.extend([layer.dirtree_checksum(), layer.dirmeta_checksum()]);

    for polls in 0.. {
        let mut txn = unsynced_transaction(&repo).await;
        txn.set_generate_sizes(true);
        txn.begin_tree_source();
        let mut mtree = MutableTree::new();
        let completed = {
            let mut writer = pin!(generate(&txn));
            let written = poll_times(writer.as_mut(), polls).await;
            overlay(&txn, &layer, &mut mtree).await;
            let commit = match written {
                Some(commit) => commit,
                None => writer.await,
            };
            assert_eq!(commit, generated.commit);
            written.is_some()
        };
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let commit = write_commit(&txn, &root).await;
        txn.commit().await.unwrap();
        let sizes = sized_objects(&repo, &commit).await;
        assert_eq!(sizes, expected, "the source after {polls} polls");
        if completed {
            break;
        }
    }
}

/// Polls `future` at most `polls` times, one time for each wake of the task.
/// Returns `None` if the future is not complete then.
async fn poll_times<F: Future>(mut future: Pin<&mut F>, polls: usize) -> Option<F::Output> {
    let mut left = polls;
    poll_fn(|cx| {
        if left == 0 {
            return Poll::Ready(None);
        }
        left -= 1;
        future.as_mut().poll(cx).map(Some)
    })
    .await
}

/// Starts a transaction that syncs nothing.
async fn unsynced_transaction(repo: &Repo) -> Transaction {
    let mut txn = repo.transaction().await.unwrap();
    txn.set_fsync(false);
    txn
}

/// Merges the committed tree `source` into `mtree`.
async fn overlay(txn: &Transaction, source: &RepoTree, mtree: &mut MutableTree) {
    txn.overlay_tree_to_mtree(
        source.dirtree_checksum(),
        source.dirmeta_checksum(),
        mtree,
        None,
    )
    .await
    .unwrap();
}

/// Stages a commit of `root` with the time 0.
async fn write_commit(txn: &Transaction, root: &RepoTree) -> Checksum {
    let options = CommitOptions {
        timestamp: Some(0),
        ..CommitOptions::default()
    };
    txn.write_commit(options, root).await.unwrap()
}

/// A directory of the user and the group `owner` with the mode 0755.
fn dirmeta(owner: u32) -> DirMeta {
    DirMeta {
        uid: owner,
        gid: owner,
        mode: 0o040755,
        xattrs: Xattrs::empty(),
    }
}

/// Returns the objects in the `ostree.sizes` key of `commit`.
async fn sized_objects(repo: &Repo, commit: &Checksum) -> BTreeSet<Checksum> {
    let (commit, _) = repo.load_commit(commit).await.unwrap();
    let value = commit.metadata.dict_get("ostree.sizes").unwrap();
    let (_, entries) = value.as_variant().unwrap();
    let entries = entries.as_array().unwrap();
    entries
        .iter()
        .map(|entry| {
            let entry = ostrya_core::sizes::unpack_entry(entry.as_bytes().unwrap());
            entry.unwrap().checksum
        })
        .collect()
}
