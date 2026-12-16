//! Tests of the prune options that bound a walk:
//!
//! - the depth of each branch
//! - the timestamp cut
//! - the `parent` edge
//! - the deletion of one commit
//! - the commit-only sweep
//! - the static-delta sweep
//! - the tombstone markers
//!
//! Each test builds its repository with ostrya. Then it checks the objects
//! that the run left and the statistics that the run reported. The tests in
//! `crates/ostrya-cli/tests/cli.rs` compare these options with the `ostree`
//! command. The tests in this file hold the library rules that those
//! comparisons use.

mod common;

use std::path::Path;

use common::TmpDir;
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, DeltaOptions,
    Error, MutableTree, ObjectName, ObjectType, PruneOptions, PruneStats, Ref, Repo, RepoMode,
    WeakRefFilter, static_delta_relative_dir,
};
use ostrya_rt::block_on;

/// The number of seconds in one day. The fixtures write their commits one day
/// apart, so a timestamp cut can fall between two commits.
const DAY: u64 = 86_400;
/// The base timestamp. Commit `step` of a chain has the timestamp
/// `BASE_TS + DAY * step`, so each commit is reproducible.
const BASE_TS: u64 = 1_700_000_000;

/// Writes a tree of one file at `base/<name>`. The file holds the name.
fn write_tree(base: &Path, name: &str) {
    let dir = base.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("payload.txt"), format!("{name}\n")).unwrap();
}

/// Commits the tree `base/<name>` into `repo` at `timestamp`, with `parent`.
/// If `branch` is `Some`, it also sets that ref to the new commit.
async fn commit(
    repo: &Repo,
    base: &Path,
    name: &str,
    timestamp: u64,
    parent: Option<Checksum>,
    branch: Option<&str>,
) -> Checksum {
    use std::os::fd::AsFd;
    write_tree(base, name);
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let mut modifier = CommitModifier::new(CommitModifierFlags::SKIP_XATTRS);
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(
        dfd.as_fd(),
        Path::new(name),
        &mut mtree,
        Some(&mut modifier),
    )
    .await
    .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(
            CommitOptions {
                parent,
                subject: Some(name.to_owned()),
                timestamp: Some(timestamp),
                ..CommitOptions::default()
            },
            &root,
        )
        .await
        .unwrap();
    if let Some(branch) = branch {
        txn.set_ref(&Ref::local(branch), Some(&commit));
    }
    txn.commit().await.unwrap();
    commit
}

/// Creates a new `bare` repository at `base/repo`.
async fn repo_at(base: &Path) -> Repo {
    Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Bare))
        .await
        .unwrap()
}

/// Writes three commits, one day apart, named `<branch>1` to `<branch>3`, and
/// sets the ref `<branch>` to the last one. Returns the commits oldest first.
async fn chain(repo: &Repo, base: &Path, branch: &str) -> [Checksum; 3] {
    let mut parent = None;
    let mut out = Vec::new();
    for step in 1..=3u64 {
        let name = format!("{branch}{step}");
        let head = if step == 3 { Some(branch) } else { None };
        let c = commit(repo, base, &name, BASE_TS + DAY * step, parent, head).await;
        parent = Some(c);
        out.push(c);
    }
    [out[0], out[1], out[2]]
}

/// Writes five commits, one day apart, named `<branch>1` to `<branch>5`. Sets
/// the ref `<branch>` to the fifth commit and the ref `mid` to the third. The
/// two refs share their history, so the bound of one ref applies inside the
/// walk of the other. Returns the five commits oldest first.
async fn shared_chain(repo: &Repo, base: &Path, branch: &str, mid: &str) -> [Checksum; 5] {
    let mut parent = None;
    let mut out = Vec::new();
    for step in 1..=5u64 {
        let name = format!("{branch}{step}");
        let head = if step == 5 { Some(branch) } else { None };
        let c = commit(repo, base, &name, BASE_TS + DAY * step, parent, head).await;
        parent = Some(c);
        out.push(c);
    }
    let txn = repo.transaction().await.unwrap();
    txn.set_ref(&Ref::local(mid), Some(&out[2]));
    txn.commit().await.unwrap();
    [out[0], out[1], out[2], out[3], out[4]]
}

/// Returns `true` if the repository still holds `commit` as a commit object.
async fn holds(repo: &Repo, commit: &Checksum) -> bool {
    repo.has_object(ObjectType::Commit, commit).await.unwrap()
}

/// Returns the checksum of the root dirtree of a stored commit.
async fn commit_root(repo: &Repo, commit: &Checksum) -> Checksum {
    repo.load_commit(commit).await.unwrap().0.root_dirtree
}

/// Writes the commit `first` and its child `second`, one day apart, and sets
/// the ref `main` to `second`. Returns the two commits oldest first.
async fn two_commits(repo: &Repo, base: &Path) -> [Checksum; 2] {
    let first = commit(repo, base, "first", BASE_TS, None, None).await;
    let second = commit(
        repo,
        base,
        "second",
        BASE_TS + DAY,
        Some(first),
        Some("main"),
    )
    .await;
    [first, second]
}

/// Prunes `repo` with options that start from the refs-only default. The
/// `shape` closure changes the options before the run.
async fn prune(repo: &Repo, shape: impl FnOnce(&mut PruneOptions)) -> PruneStats {
    let mut opts = PruneOptions {
        refs_only: true,
        ..PruneOptions::default()
    };
    shape(&mut opts);
    repo.prune(&opts).await.unwrap()
}

#[test]
fn keep_younger_than_roots_on_refs_alone() {
    let tmp = TmpDir::new("prune-kyt-refs-alone");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        // An orphan commit that no ref names. It is younger than the cut.
        let orphan = commit(&repo, tmp.path(), "orphan", BASE_TS + DAY * 10, None, None).await;

        prune(&repo, |o| {
            o.refs_only = false;
            o.keep_younger_than = Some(BASE_TS);
        })
        .await;
        assert!(
            !holds(&repo, &orphan).await,
            "a timestamp cut roots the walk on the refs alone, so an unreferenced \
             commit goes whatever its own timestamp"
        );
        assert!(holds(&repo, &main[2]).await, "the ref's head stays");
    });
}

#[test]
fn keep_younger_than_keeps_every_ref_head() {
    let tmp = TmpDir::new("prune-kyt-heads");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        // A cut that is later than every commit in the repository.
        prune(&repo, |o| o.keep_younger_than = Some(BASE_TS + DAY * 100)).await;
        assert!(
            holds(&repo, &main[2]).await,
            "a ref's target is kept whatever its timestamp"
        );
        assert!(!holds(&repo, &main[1]).await, "its parents go");
        assert!(!holds(&repo, &main[0]).await);
    });
}

#[test]
fn keep_younger_than_replaces_depth() {
    let tmp = TmpDir::new("prune-kyt-depth");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        // Depth 0 without a cut keeps only the head. With a cut older than
        // every commit, the run does not read the depth, and the whole chain
        // stays.
        let stats = prune(&repo, |o| {
            o.depth = 0;
            o.keep_younger_than = Some(BASE_TS);
        })
        .await;
        assert_eq!(stats.pruned_objects, 0, "nothing is unreachable");
        assert!(holds(&repo, &main[0]).await);
        assert!(holds(&repo, &main[1]).await);
    });
}

#[test]
fn only_branch_retains_the_branches_it_does_not_name() {
    let tmp = TmpDir::new("prune-only-branch");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let other = chain(&repo, tmp.path(), "other").await;

        prune(&repo, |o| {
            o.depth = 0;
            o.only_branch = vec![Ref::local("main")];
        })
        .await;
        assert!(
            !holds(&repo, &main[0]).await,
            "the named branch takes the depth"
        );
        assert!(!holds(&repo, &main[1]).await);
        assert!(holds(&repo, &main[2]).await);
        assert!(
            holds(&repo, &other[0]).await,
            "a branch the option does not name keeps its whole ancestry"
        );
        assert!(holds(&repo, &other[1]).await);
    });
}

#[test]
fn only_branch_implies_refs_only() {
    let tmp = TmpDir::new("prune-only-branch-refs-only");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        chain(&repo, tmp.path(), "main").await;
        let orphan = commit(&repo, tmp.path(), "orphan", BASE_TS, None, None).await;

        prune(&repo, |o| {
            o.refs_only = false;
            o.only_branch = vec![Ref::local("main")];
        })
        .await;
        assert!(
            !holds(&repo, &orphan).await,
            "a branch selection roots the walk on the refs alone"
        );
    });
}

/// The run reads each value of `only_branch` as a ref. A value that names no
/// ref fails the prune before the run removes an object. A full checksum of a
/// commit names no ref, so it fails the prune too.
#[test]
fn only_branch_naming_no_ref_is_refused() {
    let tmp = TmpDir::new("prune-only-branch-unknown");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        // The value `main` selects a branch, so a run that did not refuse
        // `nosuch` would prune the history of `main`.
        let mut opts = PruneOptions {
            refs_only: true,
            depth: 0,
            only_branch: vec![Ref::local("main"), Ref::local("nosuch")],
            ..PruneOptions::default()
        };
        let err = repo.prune(&opts).await.unwrap_err();
        assert!(matches!(err, Error::RefNotFound(_)), "got {err:?}");
        assert!(
            holds(&repo, &main[0]).await,
            "the refusal stands ahead of every removal"
        );

        opts.only_branch = vec![Ref::local("main"), Ref::collection(COLLECTION, "nosuch")];
        let err = repo.prune(&opts).await.unwrap_err();
        assert!(matches!(err, Error::RefNotFound(_)), "got {err:?}");
        assert!(holds(&repo, &main[0]).await);

        // The checksum of a commit names no ref.
        let hex = main[2].to_hex();
        opts.only_branch = vec![Ref::local(hex.clone())];
        let err = repo.prune(&opts).await.unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if *name == hex),
            "got {err:?}"
        );
        assert!(holds(&repo, &main[0]).await);
    });
}

/// The run reads an abbreviated checksum as a ref name. A prefix of a commit
/// that no ref has as its name fails the prune before the run removes an
/// object.
#[test]
fn only_branch_abbreviated_checksum_is_refused() {
    let tmp = TmpDir::new("prune-only-branch-abbrev");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let prefix = main[2].to_hex()[..8].to_owned();

        let err = repo
            .prune(&PruneOptions {
                refs_only: true,
                depth: 0,
                only_branch: vec![Ref::local("main"), Ref::local(prefix.clone())],
                ..PruneOptions::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if *name == prefix),
            "got {err:?}"
        );
        assert!(
            holds(&repo, &main[0]).await,
            "the refusal stands ahead of every removal"
        );
    });
}

/// The run reads a value with a `^` suffix as a ref name, and the name fails
/// the ref-name rule. The run refuses the value before it removes an object.
#[test]
fn only_branch_parent_suffix_is_refused() {
    let tmp = TmpDir::new("prune-only-branch-caret");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        let err = repo
            .prune(&PruneOptions {
                refs_only: true,
                depth: 0,
                only_branch: vec![Ref::local("main"), Ref::local("main^")],
                ..PruneOptions::default()
            })
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRefspec(name) if name == "main^"),
            "got {err:?}"
        );
        assert!(
            holds(&repo, &main[0]).await,
            "the refusal stands ahead of every removal"
        );
    });
}

/// A hex ref name selects its ref when it is also an abbreviated checksum
/// that more than one commit starts with. The run reads the value from the
/// ref store alone.
#[test]
fn only_branch_hex_name_selects_its_ref_over_an_ambiguous_prefix() {
    let tmp = TmpDir::new("prune-only-branch-hex-name");
    block_on(async {
        let repo = repo_at(tmp.path()).await;

        // Of 17 commits, two start with the same hex character.
        let mut seen: Vec<Checksum> = Vec::new();
        let mut found = None;
        for n in 0..17u64 {
            let c = commit(
                &repo,
                tmp.path(),
                &format!("probe{n}"),
                BASE_TS + n,
                None,
                None,
            )
            .await;
            let head = c.to_hex()[..1].to_owned();
            if let Some(first) = seen.iter().find(|s| s.to_hex().starts_with(&head)) {
                found = Some((head, *first));
                break;
            }
            seen.push(c);
        }
        let (prefix, parent) = found.expect("two of 17 commits share a first character");

        // The ref takes the name of the prefix and names a child of one of
        // the two commits.
        let tip = commit(&repo, tmp.path(), "tip", BASE_TS + DAY, Some(parent), None).await;
        let txn = repo.transaction().await.unwrap();
        txn.set_ref(&Ref::local(prefix.clone()), Some(&tip));
        txn.commit().await.unwrap();
        assert!(
            matches!(
                repo.resolve_rev(&prefix, false).await,
                Err(Error::AmbiguousRefspec(_))
            ),
            "the name is an ambiguous abbreviated checksum"
        );

        let opts = PruneOptions {
            refs_only: true,
            depth: 0,
            only_branch: vec![Ref::local(prefix.clone())],
            ..PruneOptions::default()
        };
        let stats = repo.prune(&opts).await.unwrap();
        assert!(stats.pruned_objects > 0);
        assert!(holds(&repo, &tip).await);
        assert!(
            !holds(&repo, &parent).await,
            "the selected branch takes the depth"
        );
    });
}

/// Moves the ref `name` of `repo` to the collection ref `name` of
/// [`COLLECTION`], at the same commit.
async fn move_to_collection(repo: &Repo, name: &str) {
    let tip = repo.resolve_ref_tip(&Ref::local(name)).await.unwrap();
    let txn = repo.transaction().await.unwrap();
    txn.set_ref(&Ref::collection(COLLECTION, name), tip.as_ref());
    txn.set_ref(&Ref::local(name), None);
    txn.commit().await.unwrap();
}

/// The collection id of the collection-ref tests.
const COLLECTION: &str = "org.example.Os";

/// A value of `only_branch` selects a collection ref by the collection id and
/// the name. The local ref of the same name names nothing, so the prune fails.
#[test]
fn only_branch_selects_a_collection_ref() {
    let tmp = TmpDir::new("prune-only-branch-collection");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let coll = chain(&repo, tmp.path(), "coll").await;
        move_to_collection(&repo, "coll").await;

        // The value `main` selects a branch, so a run that did not refuse
        // the local name `coll` would prune the history of `main`.
        let opts = PruneOptions {
            refs_only: true,
            depth: 0,
            only_branch: vec![Ref::local("main"), Ref::local("coll")],
            ..PruneOptions::default()
        };
        let err = repo.prune(&opts).await.unwrap_err();
        assert!(
            matches!(err, Error::RefNotFound(_)),
            "the local name names nothing: {err:?}"
        );
        assert!(
            holds(&repo, &main[0]).await,
            "the refusal stands ahead of every removal"
        );
        assert!(holds(&repo, &coll[0]).await);

        prune(&repo, |o| {
            o.depth = 0;
            o.only_branch = vec![Ref::collection(COLLECTION, "coll")];
        })
        .await;
        assert!(
            holds(&repo, &coll[2]).await,
            "the collection ref's head stays"
        );
        assert!(
            !holds(&repo, &coll[1]).await,
            "the selection prunes its history"
        );
        assert!(!holds(&repo, &coll[0]).await);
        for commit in &main {
            assert!(holds(&repo, commit).await, "main stays in full");
        }
    });
}

/// An entry of `retain_branch_depth` selects a collection ref by the
/// collection id and the name.
#[test]
fn retain_branch_depth_selects_a_collection_ref() {
    let tmp = TmpDir::new("prune-rbd-collection");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let coll = chain(&repo, tmp.path(), "coll").await;
        move_to_collection(&repo, "coll").await;

        prune(&repo, |o| {
            o.depth = 0;
            o.retain_branch_depth = vec![(Ref::collection(COLLECTION, "coll"), -1)];
        })
        .await;
        for commit in &coll {
            assert!(
                holds(&repo, commit).await,
                "the entry keeps the whole chain"
            );
        }
        assert!(holds(&repo, &main[2]).await, "main keeps its head");
        assert!(
            !holds(&repo, &main[1]).await,
            "and the global depth prunes the rest"
        );
        assert!(!holds(&repo, &main[0]).await);
    });
}

#[test]
fn retain_branch_depth_replaces_the_global_depth() {
    let tmp = TmpDir::new("prune-rbd-replaces");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let other = chain(&repo, tmp.path(), "other").await;

        prune(&repo, |o| {
            o.depth = 0;
            o.retain_branch_depth = vec![(Ref::local("main"), -1)];
        })
        .await;
        assert!(holds(&repo, &main[0]).await, "the entry keeps main whole");
        assert!(holds(&repo, &main[1]).await);
        assert!(
            !holds(&repo, &other[0]).await,
            "a branch no entry names takes the global depth"
        );
    });
}

#[test]
fn retain_branch_depth_zero_leaves_the_global_depth() {
    let tmp = TmpDir::new("prune-rbd-zero");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        prune(&repo, |o| {
            o.depth = 1;
            o.retain_branch_depth = vec![(Ref::local("main"), 0)];
        })
        .await;
        assert!(
            holds(&repo, &main[1]).await,
            "depth 0 in an entry leaves the branch at the global depth 1"
        );
        assert!(!holds(&repo, &main[0]).await);
    });
}

#[test]
fn retain_branch_depth_suppresses_only_branch_retention() {
    let tmp = TmpDir::new("prune-rbd-only-branch");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        chain(&repo, tmp.path(), "main").await;
        let other = chain(&repo, tmp.path(), "other").await;

        prune(&repo, |o| {
            o.depth = 0;
            o.only_branch = vec![Ref::local("main")];
            o.retain_branch_depth = vec![(Ref::local("other"), 0)];
        })
        .await;
        assert!(
            !holds(&repo, &other[0]).await,
            "an entry of depth 0 names the branch, so the full retention \
             `only_branch` gives an unnamed branch does not reach it"
        );
        assert!(holds(&repo, &other[2]).await);
    });
}

#[test]
fn retain_branch_depth_takes_the_last_entry_for_a_branch() {
    let tmp = TmpDir::new("prune-rbd-last");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        prune(&repo, |o| {
            o.depth = 0;
            o.retain_branch_depth = vec![(Ref::local("main"), 1), (Ref::local("main"), -1)];
        })
        .await;
        assert!(holds(&repo, &main[0]).await, "the last entry decides");
    });
}

#[test]
fn retain_branch_depth_roots_on_refs_alone() {
    let tmp = TmpDir::new("prune-rbd-refs-alone");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        // An orphan commit that no ref names.
        let orphan = commit(&repo, tmp.path(), "orphan", BASE_TS + DAY * 10, None, None).await;

        prune(&repo, |o| {
            o.refs_only = false;
            o.retain_branch_depth = vec![(Ref::local("main"), -1)];
        })
        .await;
        assert!(
            !holds(&repo, &orphan).await,
            "a per-branch depth roots the walk on the refs alone, so an \
             unreferenced commit goes"
        );
        assert!(holds(&repo, &main[0]).await, "the entry keeps main whole");
    });
}

#[test]
fn a_ref_target_takes_its_own_bound_over_an_inherited_one() {
    let tmp = TmpDir::new("prune-reset-rbd");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let c = shared_chain(&repo, tmp.path(), "main", "mid").await;

        // `main` keeps its whole ancestry, and its walk reaches the target of
        // `mid`. The bound of `mid` applies at that commit. As a result, the
        // run keeps one parent of the target and removes the older history.
        prune(&repo, |o| {
            o.retain_branch_depth = vec![(Ref::local("mid"), 1)]
        })
        .await;
        assert!(holds(&repo, &c[4]).await);
        assert!(holds(&repo, &c[3]).await);
        assert!(holds(&repo, &c[2]).await, "mid's own target stays");
        assert!(holds(&repo, &c[1]).await, "mid's one parent stays");
        assert!(
            !holds(&repo, &c[0]).await,
            "the bound at mid replaces the unbounded one main's walk carried"
        );
    });
}

#[test]
fn a_ref_target_bound_replaces_and_does_not_narrow() {
    let tmp = TmpDir::new("prune-reset-widens");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let c = shared_chain(&repo, tmp.path(), "main", "mid").await;

        // The walk from `main` reaches the target of `mid` with one parent
        // step left of the global depth 3. The entry of depth 0 gives `mid`
        // the global depth, so the walk continues from that commit under
        // depth 3. As a result, the run keeps the whole chain.
        prune(&repo, |o| {
            o.depth = 3;
            o.retain_branch_depth = vec![(Ref::local("mid"), 0)];
        })
        .await;
        for commit in &c {
            assert!(
                holds(&repo, commit).await,
                "a ref target's bound replaces the inherited one, so the \
                 shorter of the two does not decide"
            );
        }
    });
}

#[test]
fn only_branch_bounds_the_history_running_through_the_branch_it_names() {
    let tmp = TmpDir::new("prune-reset-only-branch");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let c = shared_chain(&repo, tmp.path(), "main", "mid").await;

        // The run keeps all of `main` and cuts `mid` to its head. The cut
        // applies where the walk from `main` reaches the target of `mid`.
        prune(&repo, |o| {
            o.depth = 0;
            o.only_branch = vec![Ref::local("mid")];
        })
        .await;
        assert!(holds(&repo, &c[4]).await);
        assert!(holds(&repo, &c[3]).await);
        assert!(holds(&repo, &c[2]).await);
        assert!(!holds(&repo, &c[1]).await);
        assert!(!holds(&repo, &c[0]).await);
    });
}

#[test]
fn a_time_bound_at_a_ref_target_replaces_an_inherited_depth() {
    let tmp = TmpDir::new("prune-reset-since");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let c = shared_chain(&repo, tmp.path(), "main", "mid").await;

        // `main` keeps its whole ancestry. `mid` takes the timestamp cut. The
        // cut applies from the target of `mid` to the older commits.
        prune(&repo, |o| {
            o.keep_younger_than = Some(BASE_TS + DAY * 3);
            o.retain_branch_depth = vec![(Ref::local("main"), -1)];
        })
        .await;
        assert!(holds(&repo, &c[2]).await, "mid's own target stays");
        assert!(!holds(&repo, &c[1]).await, "its parents are below the cut");
        assert!(!holds(&repo, &c[0]).await);
    });
}

#[test]
fn two_refs_at_one_commit_keep_what_either_bound_reaches() {
    let tmp = TmpDir::new("prune-reset-two-refs");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let c = shared_chain(&repo, tmp.path(), "main", "alpha").await;
        let txn = repo.transaction().await.unwrap();
        txn.set_ref(&Ref::local("beta"), Some(&c[2]));
        txn.commit().await.unwrap();

        // `alpha` and `beta` name the same commit. The run cuts `alpha` to
        // its head. No `only_branch` value names `beta`, so the run keeps all
        // of `beta`. The run walks the commit under each of the two bounds
        // and keeps what either bound reaches.
        prune(&repo, |o| {
            o.depth = 0;
            o.only_branch = vec![Ref::local("alpha")];
        })
        .await;
        for commit in &c {
            assert!(holds(&repo, commit).await);
        }
    });
}

#[test]
fn depth_minus_two_keeps_the_head_alone() {
    let tmp = TmpDir::new("prune-depth-minus-two");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        prune(&repo, |o| o.depth = -2).await;
        assert!(holds(&repo, &main[2]).await);
        assert!(
            !holds(&repo, &main[1]).await,
            "-1 is the one negative depth that keeps the whole ancestry"
        );
        assert!(!holds(&repo, &main[0]).await);
    });
}

#[test]
fn the_parent_edge_is_not_followed_when_it_is_off() {
    let tmp = TmpDir::new("prune-parent-off");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let [first, second] = two_commits(&repo, tmp.path()).await;

        let opts = PruneOptions {
            refs_only: true,
            traverse_parent: false,
            ..PruneOptions::new()
        };
        repo.prune(&opts).await.unwrap();
        assert!(holds(&repo, &second).await, "the ref's commit survives");
        assert!(
            !holds(&repo, &first).await,
            "the parent is not reachable with the parent edge off"
        );
    });
}

#[test]
fn the_parent_edge_is_followed_by_default() {
    let tmp = TmpDir::new("prune-parent-on");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let [first, second] = two_commits(&repo, tmp.path()).await;

        let opts = PruneOptions {
            refs_only: true,
            ..PruneOptions::new()
        };
        repo.prune(&opts).await.unwrap();
        assert!(holds(&repo, &second).await, "the ref's commit survives");
        assert!(holds(&repo, &first).await, "its parent survives with it");
    });
}

#[test]
fn a_deleted_commit_takes_the_objects_only_it_reached() {
    let tmp = TmpDir::new("prune-delete-orphans");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let [first, _] = two_commits(&repo, tmp.path()).await;
        let orphaned = commit_root(&repo, &first).await;

        let opts = PruneOptions {
            delete_commit: Some(first),
            ..PruneOptions::new()
        };
        repo.prune(&opts).await.unwrap();

        assert!(!holds(&repo, &first).await, "the named commit is removed");
        assert!(
            !repo
                .has_object(ObjectType::DirTree, &orphaned)
                .await
                .unwrap(),
            "the tree only it reached is swept with it"
        );
    });
}

#[test]
fn a_dry_run_keeps_the_commit_it_was_told_to_delete() {
    let tmp = TmpDir::new("prune-dry-run-delete");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let [first, _] = two_commits(&repo, tmp.path()).await;
        let orphaned = commit_root(&repo, &first).await;

        let opts = PruneOptions {
            delete_commit: Some(first),
            no_prune: true,
            ..PruneOptions::new()
        };
        let stats = repo.prune(&opts).await.unwrap();

        assert!(
            stats.pruned_objects > 0,
            "the dry run reports the sweep the deletion would cause"
        );
        assert!(
            holds(&repo, &first).await,
            "the commit named for deletion stays"
        );
        assert!(
            repo.has_object(ObjectType::DirTree, &orphaned)
                .await
                .unwrap(),
            "and so does the tree only it reached"
        );
    });
}

#[test]
fn commit_only_deletes_commits_and_leaves_their_trees() {
    let tmp = TmpDir::new("prune-commit-only");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let before = repo.list_objects().await.unwrap();
        let trees: Vec<_> = before
            .iter()
            .filter(|o| o.ty != ObjectType::Commit)
            .copied()
            .collect();

        let stats = prune(&repo, |o| {
            o.depth = 0;
            o.commit_only = true;
        })
        .await;
        assert_eq!(
            stats.total_objects, 3,
            "the total counts commit objects alone"
        );
        assert_eq!(stats.pruned_objects, 2);
        assert!(!holds(&repo, &main[0]).await);
        assert!(!holds(&repo, &main[1]).await);
        let after = repo.list_objects().await.unwrap();
        for name in trees {
            assert!(
                after.contains(&name),
                "the objects a deleted commit reached stay where they stand"
            );
        }
    });
}

#[test]
fn commitmeta_is_outside_both_counts() {
    let tmp = TmpDir::new("prune-commitmeta-counts");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        for c in &main {
            repo.write_commit_detached_metadata(c, None).await.unwrap();
        }
        let before = repo.list_objects().await.unwrap();
        let counted = |set: &std::collections::HashSet<ObjectName>| {
            set.iter()
                .filter(|o| o.ty != ObjectType::CommitMeta)
                .count()
        };

        let stats = prune(&repo, |o| o.depth = 0).await;
        assert_eq!(
            stats.total_objects,
            counted(&before),
            "detached commit metadata is outside the total"
        );
        let after = repo.list_objects().await.unwrap();
        assert!(
            !after.contains(&ObjectName::new(main[0], ObjectType::CommitMeta)),
            "a pruned commit's detached metadata is removed with it"
        );
        assert!(
            after.contains(&ObjectName::new(main[2], ObjectType::CommitMeta)),
            "a kept commit keeps its detached metadata"
        );
        assert_eq!(
            stats.pruned_objects,
            counted(&before) - counted(&after),
            "the bytes a removed `.commitmeta` freed are outside the deletion count"
        );
    });
}

#[test]
fn static_delta_is_swept_with_its_target_commit() {
    let tmp = TmpDir::new("prune-delta-target");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        repo.generate_static_delta(Some(&main[0]), &main[1], &DeltaOptions::default())
            .await
            .unwrap();
        repo.generate_static_delta(Some(&main[1]), &main[2], &DeltaOptions::default())
            .await
            .unwrap();
        assert_eq!(repo.list_static_deltas().await.unwrap().len(), 2);

        prune(&repo, |o| o.depth = 0).await;
        let deltas = repo.list_static_deltas().await.unwrap();
        assert_eq!(
            deltas,
            vec![format!("{}-{}", main[1].to_hex(), main[2].to_hex())],
            "the delta whose target the run deleted goes, and the delta whose \
             source it deleted stays"
        );
    });
}

#[test]
fn static_deltas_only_requires_delete_commit() {
    let tmp = TmpDir::new("prune-deltas-only-refusal");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        let opts = PruneOptions {
            refs_only: true,
            depth: 0,
            static_deltas_only: true,
            ..PruneOptions::default()
        };
        let err = repo.prune(&opts).await.unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "got {err:?}");
        assert!(holds(&repo, &main[0]).await, "the refusal removes nothing");
    });
}

#[test]
fn static_deltas_only_deletes_the_delta_and_nothing_else() {
    let tmp = TmpDir::new("prune-deltas-only");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        repo.generate_static_delta(Some(&main[0]), &main[1], &DeltaOptions::default())
            .await
            .unwrap();
        repo.generate_static_delta(Some(&main[1]), &main[2], &DeltaOptions::default())
            .await
            .unwrap();
        let before = repo.list_objects().await.unwrap();

        // The option names the branch head. A `delete_commit` run without
        // `static_deltas_only` refuses the head. This run removes the deltas
        // that target that commit and changes no loose object.
        let stats = repo
            .prune(&PruneOptions {
                delete_commit: Some(main[2]),
                static_deltas_only: true,
                ..PruneOptions::default()
            })
            .await
            .unwrap();
        assert_eq!(stats.pruned_objects, 0);
        assert_eq!(stats.total_objects, before.len());
        assert_eq!(repo.list_objects().await.unwrap(), before);
        assert_eq!(
            repo.list_static_deltas().await.unwrap(),
            vec![format!("{}-{}", main[0].to_hex(), main[1].to_hex())],
            "the delta the named commit targets goes and the other stays"
        );
    });
}

/// A `static_deltas_only` run reads each value of `only_branch` as a ref too,
/// so a value that names no ref fails the run before it removes a delta.
#[test]
fn static_deltas_only_refuses_an_only_branch_value_that_names_nothing() {
    let tmp = TmpDir::new("prune-deltas-only-unknown-branch");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        repo.generate_static_delta(Some(&main[1]), &main[2], &DeltaOptions::default())
            .await
            .unwrap();

        let err = repo
            .prune(&PruneOptions {
                delete_commit: Some(main[2]),
                static_deltas_only: true,
                only_branch: vec![Ref::local("nosuch")],
                ..PruneOptions::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, Error::RefNotFound(_)), "got {err:?}");
        assert_eq!(
            repo.list_static_deltas().await.unwrap(),
            vec![format!("{}-{}", main[1].to_hex(), main[2].to_hex())],
            "the refusal removes no delta"
        );
    });
}

#[test]
fn static_deltas_only_removes_a_nested_delta_directory() {
    let tmp = TmpDir::new("prune-deltas-nested");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        repo.generate_static_delta(Some(&main[1]), &main[2], &DeltaOptions::default())
            .await
            .unwrap();
        let dir = tmp
            .path()
            .join("repo")
            .join(static_delta_relative_dir(Some(&main[1]), &main[2]));
        std::fs::create_dir_all(dir.join("n1/n2")).unwrap();
        std::fs::write(dir.join("n1/n2/f"), b"nested\n").unwrap();

        repo.prune(&PruneOptions {
            delete_commit: Some(main[2]),
            static_deltas_only: true,
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        assert!(
            std::fs::symlink_metadata(&dir).is_err(),
            "the delta directory goes whole, its subdirectories included"
        );
        assert!(dir.parent().unwrap().is_dir(), "the fanout stays");
    });
}

#[test]
fn static_delta_sweep_leaves_a_symlink_at_the_delta_path() {
    let tmp = TmpDir::new("prune-deltas-symlink");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        let victim = tmp.path().join("victim");
        std::fs::create_dir(&victim).unwrap();
        std::fs::write(victim.join("file"), b"keep\n").unwrap();
        let link = tmp
            .path()
            .join("repo")
            .join(static_delta_relative_dir(Some(&main[1]), &main[2]));
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        repo.prune(&PruneOptions {
            delete_commit: Some(main[2]),
            static_deltas_only: true,
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(
            std::fs::read(victim.join("file")).unwrap(),
            b"keep\n",
            "the sweep follows no symlink at the delta path"
        );
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink(),
            "an entry at the delta path that is not a directory stays"
        );
    });
}

#[test]
fn static_delta_sweep_leaves_a_directory_without_a_superblock() {
    let tmp = TmpDir::new("prune-deltas-no-superblock");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        let dir = tmp
            .path()
            .join("repo")
            .join(static_delta_relative_dir(Some(&main[1]), &main[2]));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("0"), b"part\n").unwrap();

        repo.prune(&PruneOptions {
            delete_commit: Some(main[2]),
            static_deltas_only: true,
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        assert!(
            dir.join("0").is_file(),
            "a delta directory with no superblock is not a delta, so it stays"
        );
    });
}

#[test]
fn static_delta_sweep_follows_no_symlink_at_the_fanout() {
    let tmp = TmpDir::new("prune-deltas-fanout-symlink");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        let rel = std::path::PathBuf::from(static_delta_relative_dir(Some(&main[1]), &main[2]));
        let fanout = tmp.path().join("repo").join(rel.parent().unwrap());
        let outside = tmp.path().join("outside");
        let kept = outside.join(rel.file_name().unwrap());
        std::fs::create_dir_all(&kept).unwrap();
        std::fs::write(kept.join("superblock"), b"superblock\n").unwrap();
        std::fs::create_dir_all(fanout.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(&outside, &fanout).unwrap();

        repo.prune(&PruneOptions {
            delete_commit: Some(main[2]),
            static_deltas_only: true,
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        assert!(
            kept.join("superblock").is_file(),
            "the sweep follows no symlink at the fanout"
        );
    });
}

#[test]
fn static_delta_sweep_refuses_a_symlink_at_deltas() {
    let tmp = TmpDir::new("prune-deltas-symlink");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        let rel = static_delta_relative_dir(Some(&main[1]), &main[2]);
        let rel = std::path::Path::new(&rel).strip_prefix("deltas").unwrap();
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(outside.join(rel)).unwrap();
        std::fs::write(outside.join(rel).join("superblock"), b"superblock\n").unwrap();
        let deltas = tmp.path().join("repo/deltas");
        let _ = std::fs::remove_dir_all(&deltas);
        std::os::unix::fs::symlink(&outside, &deltas).unwrap();

        let refused = |err: Error| {
            assert!(
                matches!(&err, Error::InvalidFormat(m)
                    if m == "deltas passes through a symlink; ostrya refuses a symlink in the \
                             repository"),
                "{err:?}"
            );
        };
        // A run of the deltas alone, then a full run. The full run fails after
        // its object sweep, at the sweep of the deltas.
        refused(
            repo.prune(&PruneOptions {
                delete_commit: Some(main[2]),
                static_deltas_only: true,
                ..PruneOptions::default()
            })
            .await
            .unwrap_err(),
        );
        refused(repo.prune(&PruneOptions::default()).await.unwrap_err());
        assert!(
            outside.join(rel).join("superblock").is_file(),
            "the sweep follows no symlink at `deltas`"
        );
        assert!(deltas.symlink_metadata().unwrap().is_symlink());
    });
}

#[test]
fn static_delta_sweep_skips_a_file_directly_under_deltas() {
    let tmp = TmpDir::new("prune-deltas-file");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        let main = chain(&repo, tmp.path(), "main").await;
        let deltas = tmp.path().join("repo/deltas");
        std::fs::create_dir_all(&deltas).unwrap();
        std::fs::write(deltas.join("file"), b"file\n").unwrap();

        repo.prune(&PruneOptions {
            delete_commit: Some(main[2]),
            static_deltas_only: true,
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        assert!(deltas.join("file").is_file(), "the file stays");
    });
}

#[test]
fn a_tombstone_is_written_for_every_commit_a_delete_commit_run_removes() {
    let tmp = TmpDir::new("prune-tombstone-delete-commit");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;

        repo.prune(&PruneOptions {
            refs_only: true,
            depth: 0,
            delete_commit: Some(main[0]),
            ..PruneOptions::default()
        })
        .await
        .unwrap();
        for c in [&main[0], &main[1]] {
            assert!(
                repo.has_object(ObjectType::TombstoneCommit, c)
                    .await
                    .unwrap(),
                "`delete_commit` turns tombstone writing on for the whole run"
            );
        }
        assert!(
            !repo
                .has_object(ObjectType::TombstoneCommit, &main[2])
                .await
                .unwrap(),
            "a commit the run kept gets none"
        );
    });
}

#[test]
fn a_tombstone_is_written_when_the_config_key_is_set() {
    let tmp = TmpDir::new("prune-tombstone-config");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let main = chain(&repo, tmp.path(), "main").await;
        let mut keyfile = repo.config().keyfile().clone();
        keyfile
            .set_string("core", "tombstone-commits", "true")
            .unwrap();
        repo.write_config(&keyfile).await.unwrap();
        // A handle keeps the configuration that it read at open, so a new
        // handle reads the key.
        let repo = Repo::open(&tmp.path().join("repo")).await.unwrap();

        // The run removes six objects. They are the two commits below the
        // head, and the dirtree and the file object that only each of them
        // reaches.
        let stats = prune(&repo, |o| o.depth = 0).await;
        assert_eq!(stats.pruned_objects, 6);
        for c in [&main[0], &main[1]] {
            assert!(
                repo.has_object(ObjectType::TombstoneCommit, c)
                    .await
                    .unwrap()
            );
        }
        // A second run reads the markers. It counts them in neither the total
        // nor the deletion count.
        let again = prune(&repo, |o| o.depth = 0).await;
        assert_eq!(again.pruned_objects, 0);
        assert_eq!(
            again.total_objects,
            repo.list_objects().await.unwrap().len() - 2,
            "tombstone markers are outside the total"
        );
    });
}

/// A run with `[core] tombstone-commits` and `[core] fsync` writes a
/// tombstone for each commit in more than one fanout directory, and removes
/// each commit and its detached metadata. Two of the commits share a fanout
/// directory, so the unlinks of one directory remove more than one commit.
#[test]
fn a_tombstone_run_removes_commits_across_fanout_directories() {
    let tmp = TmpDir::new("prune-tombstone-fanouts");
    block_on(async {
        let repo = repo_at(tmp.path()).await;
        let mut keyfile = repo.config().keyfile().clone();
        keyfile.set_string("core", "fsync", "false").unwrap();
        repo.write_config(&keyfile).await.unwrap();
        let repo = Repo::open(&tmp.path().join("repo")).await.unwrap();

        // Orphan commits, until two of them share a fanout directory and the
        // commits fill more than one directory.
        let mut fanouts = std::collections::HashMap::<u8, usize>::new();
        let mut commits = Vec::new();
        for step in 0u64.. {
            let name = format!("orphan{step}");
            let c = commit(&repo, tmp.path(), &name, BASE_TS + step, None, None).await;
            repo.write_commit_detached_metadata(&c, None).await.unwrap();
            *fanouts.entry(c.as_bytes()[0]).or_default() += 1;
            commits.push(c);
            if fanouts.len() > 1 && fanouts.values().any(|n| *n > 1) {
                break;
            }
        }

        // The default of `[core] fsync` is `true`. The commits above run with
        // it off, so only the prune pays the syncs.
        let mut keyfile = repo.config().keyfile().clone();
        keyfile
            .set_string("core", "tombstone-commits", "true")
            .unwrap();
        keyfile.set_string("core", "fsync", "true").unwrap();
        repo.write_config(&keyfile).await.unwrap();
        let repo = Repo::open(&tmp.path().join("repo")).await.unwrap();

        prune(&repo, |_| {}).await;
        for c in &commits {
            assert!(!holds(&repo, c).await, "the run removes {c}");
            assert!(
                !repo.has_object(ObjectType::CommitMeta, c).await.unwrap(),
                "the run removes the detached metadata of {c}"
            );
            assert!(
                repo.has_object(ObjectType::TombstoneCommit, c)
                    .await
                    .unwrap(),
                "the run writes the tombstone of {c}"
            );
        }
    });
}

/// Returns the default options with the change `shape`.
fn options_with(shape: impl FnOnce(&mut PruneOptions)) -> PruneOptions {
    let mut opts = PruneOptions::default();
    shape(&mut opts);
    opts
}

#[test]
fn roots_on_refs_alone_is_true_for_each_rooting_option_and_false_for_the_others() {
    assert!(
        !PruneOptions::default().roots_on_refs_alone(),
        "the default roots each commit in the store"
    );
    let rooting = [
        ("refs_only", options_with(|o| o.refs_only = true)),
        (
            "keep_younger_than",
            options_with(|o| o.keep_younger_than = Some(BASE_TS)),
        ),
        (
            "only_branch",
            options_with(|o| o.only_branch = vec![Ref::local("main")]),
        ),
        (
            "retain_branch_depth",
            options_with(|o| o.retain_branch_depth = vec![(Ref::local("main"), 1)]),
        ),
    ];
    for (field, opts) in rooting {
        assert!(
            opts.roots_on_refs_alone(),
            "{field} alone roots the walk on the refs alone"
        );
    }
    let other = [
        ("depth", options_with(|o| o.depth = 0)),
        ("no_prune", options_with(|o| o.no_prune = true)),
        (
            "delete_commit",
            options_with(|o| {
                o.delete_commit = Some(Checksum::from_hex(&"ab".repeat(32)).unwrap());
            }),
        ),
        ("commit_only", options_with(|o| o.commit_only = true)),
        (
            "static_deltas_only",
            options_with(|o| o.static_deltas_only = true),
        ),
        (
            "traverse_parent",
            options_with(|o| o.traverse_parent = false),
        ),
        (
            "weak_ref_filter",
            options_with(|o| o.weak_ref_filter = WeakRefFilter::new(|_, _| true)),
        ),
    ];
    for (field, opts) in other {
        assert!(
            !opts.roots_on_refs_alone(),
            "{field} alone leaves each commit in the store a root"
        );
    }
}

#[test]
fn prune_options_is_send_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PruneOptions>();
    assert_send_sync::<PruneStats>();
}
