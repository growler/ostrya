//! Static deltas whose modified-base64 fanout names differ in letter case
//! alone, on a file system that does not tell apart such names.
//!
//! The format names a delta directory and a delta index file by the modified
//! base64 of a checksum, which holds upper and lower case letters. APFS by
//! default finds the entry `Ab` for a lookup of `aB`, so two such fanout
//! names are one directory. On macOS Ostrya names these directories and
//! files by the lowercase hex of each checksum. The tests check that each
//! reader and each writer of the delta tree keeps two such deltas apart, and
//! that a client still finds each delta by its modified-base64 path.

#![cfg(target_os = "macos")]

mod common;

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use common::{TmpDir, anyone};
use futures_lite::AsyncReadExt;
use ostrya::{
    ArchiveAnswer, ArchiveView, Checksum, CommitModifier, CommitModifierFlags, CommitOptions,
    CreateOptions, DeltaOptions, MutableTree, PullOptions, Ref, Repo, RepoMode, SummaryOptions,
    static_delta_relative_dir,
};
use ostrya_rt::block_on;

/// The marker of the file of each of the two trees.
const TREES: [&[u8]; 2] = [b"first\n", b"second\n"];

/// The commit timestamps that give the two commits fanout names that differ
/// in letter case alone. A search over the timestamps from 1_700_000_000
/// found them.
const TIMESTAMPS: [u64; 2] = [1_700_000_001, 1_700_000_272];

/// The modified-base64 fanout names of the two commits.
const FANOUTS: [&str; 2] = ["4F", "4f"];

/// Fails the test unless the file system of `dir` does not tell apart names
/// that differ only in letter case, as APFS by default.
fn assert_case_insensitive(dir: &Path) {
    let probe = dir.join("case-probe");
    std::fs::write(&probe, b"").unwrap();
    let found = dir.join("CASE-PROBE").exists();
    std::fs::remove_file(&probe).unwrap();
    assert!(
        found,
        "the test needs a file system that does not tell apart names that differ only in \
         letter case, such as APFS by default, at {}",
        dir.display()
    );
}

/// Commits a tree that holds one file with `marker` on branch `branch`, at
/// `timestamp`. Canonical permissions and no xattrs make the checksum the
/// same in each run.
async fn commit(repo: &Repo, base: &Path, branch: &str, marker: &[u8], timestamp: u64) -> Checksum {
    let tree = base.join(format!("tree-{}", marker.len()));
    std::fs::create_dir_all(&tree).unwrap();
    std::fs::write(tree.join("file.txt"), marker).unwrap();
    let txn = repo.transaction().await.unwrap();
    let dfd = std::fs::File::open(&tree).unwrap();
    let mut modifier = Some(CommitModifier::new(
        CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS,
    ));
    let mut mtree = MutableTree::new();
    txn.write_dfd_to_mtree(dfd.as_fd(), Path::new("."), &mut mtree, modifier.as_mut())
        .await
        .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(
            CommitOptions {
                parent: None,
                subject: Some("fanout case".to_owned()),
                body: None,
                timestamp: Some(timestamp),
                metadata: None,
                attachments: Default::default(),
            },
            &root,
        )
        .await
        .unwrap();
    txn.set_ref(&Ref::local(branch), Some(&commit));
    txn.commit().await.unwrap();
    commit
}

/// The source repository: an `archive` repository with the two commits on
/// the branches `a` and `b`, and the four deltas between them.
struct Source {
    path: PathBuf,
    repo: Repo,
    a: Checksum,
    b: Checksum,
}

impl Source {
    async fn new(base: &Path) -> Source {
        let source = Source::commits(base).await;
        source.generate().await;
        source
    }

    /// Makes the repository with the two commits, and no delta.
    async fn commits(base: &Path) -> Source {
        assert_case_insensitive(base);
        let path = base.join("src");
        let repo = Repo::create(&path, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let a = commit(&repo, base, "a", TREES[0], TIMESTAMPS[0]).await;
        let b = commit(&repo, base, "b", TREES[1], TIMESTAMPS[1]).await;
        // A drift of the commit format changes the checksums. The test then
        // fails here, and does not pass with two fanouts that do not collide.
        let fanouts = [a, b].map(|c| c.to_base64_modified()[..2].to_owned());
        assert_eq!(fanouts, FANOUTS);
        assert_ne!(fanouts[0], fanouts[1]);
        assert!(fanouts[0].eq_ignore_ascii_case(&fanouts[1]));
        Source { path, repo, a, b }
    }

    /// Generates the four deltas.
    async fn generate(&self) {
        for (from, to) in self.deltas() {
            self.repo
                .generate_static_delta(from.as_ref(), &to, &DeltaOptions::default())
                .await
                .unwrap();
        }
    }

    /// The four deltas: from scratch to each commit, and from each commit to
    /// the other.
    fn deltas(&self) -> [(Option<Checksum>, Checksum); 4] {
        [
            (None, self.a),
            (None, self.b),
            (Some(self.a), self.b),
            (Some(self.b), self.a),
        ]
    }
}

/// Returns the name of a delta: the hex of the target, and the hex of the
/// source and a `-` before it for a delta from a source.
fn name(from: Option<&Checksum>, to: &Checksum) -> String {
    match from {
        Some(from) => format!("{}-{}", from.to_hex(), to.to_hex()),
        None => to.to_hex(),
    }
}

/// Returns the directory of a delta in the hex layout, relative to the
/// repository root.
fn hex_dir(from: Option<&Checksum>, to: &Checksum) -> String {
    match from {
        Some(from) => {
            let from = from.to_hex();
            format!("deltas/{}/{}-{}", &from[..2], &from[2..], to.to_hex())
        }
        None => {
            let to = to.to_hex();
            format!("deltas/{}/{}", &to[..2], &to[2..])
        }
    }
}

/// Returns the modified-base64 path by which a client requests the
/// superblock of a delta.
fn request_superblock(from: Option<&Checksum>, to: &Checksum) -> String {
    let to = to.to_base64_modified();
    match from {
        Some(from) => {
            let from = from.to_base64_modified();
            format!("deltas/{}/{}-{to}/superblock", &from[..2], &from[2..])
        }
        None => format!("deltas/{}/{}/superblock", &to[..2], &to[2..]),
    }
}

/// Returns the path of the index file of `to` in the hex layout, relative to
/// the repository root.
fn hex_index(to: &Checksum) -> String {
    let to = to.to_hex();
    format!("delta-indexes/{}/{}.index", &to[..2], &to[2..])
}

/// Returns the modified-base64 path by which a client requests the index
/// file of `to`.
fn request_index(to: &Checksum) -> String {
    let to = to.to_base64_modified();
    format!("delta-indexes/{}/{}.index", &to[..2], &to[2..])
}

/// Returns the names of the entries of `dir`, sorted.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// Asserts that each entry of `dir` is a fanout of two lowercase hex
/// characters, and that the entries are `expected`.
fn assert_hex_fanouts(dir: &Path, expected: &[&Checksum]) {
    let mut fanouts: Vec<String> = expected
        .iter()
        .map(|c| c.to_hex()[..2].to_owned())
        .collect();
    fanouts.sort();
    fanouts.dedup();
    assert_eq!(entries(dir), fanouts, "{}", dir.display());
}

/// Each reader and each writer of the delta tree keeps apart two deltas
/// whose base64 fanout names differ in case alone: the generation, the
/// listing, the check, the read, the index, the summary, the prune, and the
/// removal.
#[test]
fn deltas_with_fanouts_that_differ_in_case_stay_apart() {
    let tmp = TmpDir::new("delta-fanout-case");
    block_on(async {
        let src = Source::new(tmp.path()).await;
        let (a, b) = (src.a, src.b);

        for (from, to) in src.deltas() {
            let dir = hex_dir(from.as_ref(), &to);
            assert_eq!(static_delta_relative_dir(from.as_ref(), &to), dir);
            assert!(src.path.join(&dir).join("superblock").is_file(), "{dir}");
        }
        assert_hex_fanouts(&src.path.join("deltas"), &[&a, &b]);

        let mut names: Vec<String> = src
            .deltas()
            .iter()
            .map(|(from, to)| name(from.as_ref(), to))
            .collect();
        names.sort();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), names);

        for (from, to) in src.deltas() {
            assert!(src.repo.has_static_delta(from.as_ref(), &to).await.unwrap());
            let sb = src
                .repo
                .read_static_delta(from.as_ref(), &to)
                .await
                .unwrap();
            assert_eq!(sb.from_commit(), from.as_ref());
            assert_eq!(sb.to_commit(), &to);
        }

        src.repo.reindex_static_deltas().await.unwrap();
        let mut targets = vec![a, b];
        targets.sort();
        assert_eq!(src.repo.list_static_delta_indexes().await.unwrap(), targets);
        for to in [a, b] {
            assert!(src.path.join(hex_index(&to)).is_file());
        }
        assert_hex_fanouts(&src.path.join("delta-indexes"), &[&a, &b]);
        src.repo.reindex_static_deltas_to(&a).await.unwrap();
        assert_eq!(src.repo.list_static_delta_indexes().await.unwrap(), targets);

        src.repo
            .regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        let bytes = src.repo.read_summary().await.unwrap().unwrap();
        let mut advertised: Vec<String> = ostrya::Summary::parse(&bytes)
            .unwrap()
            .static_deltas()
            .unwrap()
            .iter()
            .map(|delta| name(delta.from.as_ref(), &delta.to))
            .collect();
        advertised.sort();
        assert_eq!(advertised, names);

        // A full prune keeps each delta whose target is present.
        src.repo
            .prune(&ostrya::PruneOptions::default())
            .await
            .unwrap();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), names);

        // The removal of one delta leaves the delta in the fanout of the
        // other case.
        src.repo.delete_static_delta(None, &a).await.unwrap();
        assert!(!src.repo.has_static_delta(None, &a).await.unwrap());
        assert!(src.repo.has_static_delta(None, &b).await.unwrap());
        let left: Vec<String> = names
            .iter()
            .filter(|n| **n != name(None, &a))
            .cloned()
            .collect();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), left);

        // The prune of the deltas of one target removes the deltas to that
        // target alone.
        src.repo
            .prune(&ostrya::PruneOptions {
                static_deltas_only: true,
                delete_commit: Some(b),
                ..ostrya::PruneOptions::default()
            })
            .await
            .unwrap();
        assert_eq!(
            src.repo.list_static_deltas().await.unwrap(),
            vec![name(Some(&b), &a)]
        );
        src.repo.reindex_static_deltas().await.unwrap();
        assert_eq!(src.repo.list_static_delta_indexes().await.unwrap(), vec![a]);
        assert!(!src.path.join(hex_index(&b)).exists());
    });
}

/// A fanout directory whose name is the hex fanout of a commit in upper
/// case, as the name of a modified-base64 fanout can be, takes the deltas
/// and the index files of that hex fanout. Each reader and each writer of
/// the delta tree reads the name as its lowercase form.
#[test]
fn an_uppercase_fanout_directory_takes_the_hex_entries() {
    let tmp = TmpDir::new("delta-fanout-case-upper");
    block_on(async {
        let src = Source::commits(tmp.path()).await;
        let (a, b) = (src.a, src.b);
        let mut upper: Vec<String> = [a, b]
            .iter()
            .map(|c| c.to_hex()[..2].to_ascii_uppercase())
            .collect();
        upper.sort();
        upper.dedup();
        assert!(
            upper
                .iter()
                .any(|f| f.bytes().any(|c| c.is_ascii_uppercase())),
            "{upper:?}"
        );
        for dir in ["deltas", "delta-indexes"] {
            for fanout in &upper {
                std::fs::create_dir_all(src.path.join(dir).join(fanout)).unwrap();
            }
        }

        src.generate().await;
        assert_eq!(entries(&src.path.join("deltas")), upper);
        let mut names: Vec<String> = src
            .deltas()
            .iter()
            .map(|(from, to)| name(from.as_ref(), to))
            .collect();
        names.sort();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), names);
        for (from, to) in src.deltas() {
            assert!(src.repo.has_static_delta(from.as_ref(), &to).await.unwrap());
        }

        src.repo.reindex_static_deltas().await.unwrap();
        let mut targets = vec![a, b];
        targets.sort();
        assert_eq!(src.repo.list_static_delta_indexes().await.unwrap(), targets);
        assert_eq!(entries(&src.path.join("delta-indexes")), upper);
        for to in [a, b] {
            assert!(src.path.join(hex_index(&to)).is_file());
        }

        src.repo
            .regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        let bytes = src.repo.read_summary().await.unwrap().unwrap();
        let mut advertised: Vec<String> = ostrya::Summary::parse(&bytes)
            .unwrap()
            .static_deltas()
            .unwrap()
            .iter()
            .map(|delta| name(delta.from.as_ref(), &delta.to))
            .collect();
        advertised.sort();
        assert_eq!(advertised, names);

        src.repo
            .prune(&ostrya::PruneOptions::default())
            .await
            .unwrap();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), names);
        src.repo
            .prune(&ostrya::PruneOptions {
                static_deltas_only: true,
                delete_commit: Some(b),
                ..ostrya::PruneOptions::default()
            })
            .await
            .unwrap();
        let mut left = vec![name(None, &a), name(Some(&b), &a)];
        left.sort();
        assert_eq!(src.repo.list_static_deltas().await.unwrap(), left);
        src.repo.reindex_static_deltas().await.unwrap();
        assert_eq!(src.repo.list_static_delta_indexes().await.unwrap(), vec![a]);
        assert!(src.path.join(hex_index(&a)).is_file());
        assert!(!src.path.join(hex_index(&b)).exists());
    });
}

/// The archive view serves each delta file at its modified-base64 request
/// path, from its hex path in the repository. A request by the hex path
/// is not found.
#[test]
fn the_archive_view_serves_a_delta_by_its_base64_path() {
    let tmp = TmpDir::new("delta-fanout-case-serve");
    block_on(async {
        let src = Source::new(tmp.path()).await;
        src.repo.reindex_static_deltas().await.unwrap();
        let view = ArchiveView::new(src.repo.clone());
        let mut served = Vec::new();
        for (from, to) in src.deltas() {
            served.push((
                request_superblock(from.as_ref(), &to),
                format!("{}/superblock", hex_dir(from.as_ref(), &to)),
            ));
        }
        for to in [src.a, src.b] {
            served.push((request_index(&to), hex_index(&to)));
        }
        for (request, stored) in &served {
            let expected = std::fs::read(src.path.join(stored)).unwrap();
            match view.get(request, &anyone()).await.unwrap() {
                ArchiveAnswer::Stream { len, mut body } => {
                    let mut bytes = Vec::new();
                    body.read_to_end(&mut bytes).await.unwrap();
                    assert_eq!(len, Some(expected.len() as u64), "{request}");
                    assert_eq!(bytes, expected, "{request}");
                }
                other => panic!("{request}: {other:?}"),
            }
            assert!(
                matches!(
                    view.get(stored, &anyone()).await.unwrap(),
                    ArchiveAnswer::NotFound
                ),
                "{stored}"
            );
        }
    });
}

/// A local pull that requires static deltas finds each delta of the source
/// by its name, and applies it.
#[test]
fn a_local_pull_takes_the_deltas_of_the_hex_layout() {
    let tmp = TmpDir::new("delta-fanout-case-pull");
    block_on(async {
        let src = Source::new(tmp.path()).await;
        src.repo.reindex_static_deltas().await.unwrap();
        src.repo
            .regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        let dst = Repo::create(
            &tmp.path().join("dst"),
            CreateOptions::new(RepoMode::BareUser),
        )
        .await
        .unwrap();
        dst.pull_local(
            &src.repo,
            PullOptions {
                refs: vec!["a".to_owned(), "b".to_owned()],
                require_static_deltas: true,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        for (branch, commit) in [("a", src.a), ("b", src.b)] {
            assert_eq!(dst.resolve_rev(branch, false).await.unwrap(), Some(commit));
            dst.load_commit(&commit).await.unwrap();
        }
    });
}
