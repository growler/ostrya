//! Pulls of revision chain operands from a remote.
//!
//! Each test serves a remote archive repository from an in-process static
//! file server, and reads the request log of the server. The remote holds
//! this graph of attachments, which `common::write_graph` writes:
//!
//! ```text
//! channels/stable -> product
//!   product  release/appliance -> release
//!   release  role/fe -> role_fe, role/mp -> role_mp, role/as -> role_as
//!   role_mp  boot/uki -> uki, container/media -> media
//!   media    oci/config -> oci
//! ```
//!
//! A discovery is a pull with `PullFlags::COMMIT_ONLY` and a revision chain
//! operand. It fetches the commit objects of the path product, release, role_mp
//! and their detached metadata, and no other object.

mod common;
#[path = "common/pull.rs"]
mod pull;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{
    GRAPH_AS, GRAPH_FE, GRAPH_MP, GRAPH_RELEASE, Graph, TmpDir, file_inventory, store_with_field2,
    write_graph,
};
use ostrya::fetch::{Fetcher, FetcherOptions, Proxy};
use ostrya::remote::PullSession;
use ostrya::rev_chain::{RevChain, RevChainBase};
use ostrya::verify::PullTrust;
use ostrya::{
    Checksum, CollectionPullOptions, CommitState, CreateOptions, Ed25519Signer, Error, FsckOptions,
    ObjectType, PullFlags, PullOptions, PullStep, Ref, Repo, RepoMode, SummaryOptions,
    TimestampCheck, Type, Value,
};
use ostrya_rt::block_on;
use pull::{FIXED_TS, RepoServer, build_dest, meta_path, ref_binding};

/// The ref of the remote that names product.
const BRANCH: &str = "channels/stable";

/// The `[core] collection-id` of the remote.
const ID: &str = "com.example.Telco";

/// The revision chain operand from product to role_mp.
const CHAIN: &str = "channels/stable#release/appliance#role/mp";

/// The revision chain operand from product to release.
const SHORT: &str = "channels/stable#release/appliance";

/// A fixed ed25519 keypair that the remote signs with.
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
/// A second keypair. It stands for a key that a destination does not trust.
const OTHER_SECRET_B64: &str =
    "5ILWxT+l9G/u3h0BptRpmSi35C9uog7YDdD+Fp1Xk+Hz52p0NlYh6xBA73kJEJKhKbbnjcE0rsWA5XA/K5Sq5Q==";

/// One call of the callback: the operand, the index of the step, the entry,
/// the commit, the bytes of the commit object, and `true` if the detached
/// metadata is present.
type Call = (String, usize, String, Checksum, Vec<u8>, bool);

/// Returns the commit metadata of product that binds it to `branch` and to the
/// collection `collection`.
fn bindings(branch: &str, collection: &str) -> Value {
    let Value::Array(mut metadata) = ref_binding(branch) else {
        unreachable!("the ref binding is an a{{sv}} array")
    };
    metadata.push(Value::Tuple(vec![
        Value::Str("ostree.collection-binding".to_owned()),
        Value::Variant(Box::new((
            Type::parse("s").unwrap(),
            Value::Str(collection.to_owned()),
        ))),
    ]));
    Value::Array(metadata)
}

/// Builds the remote archive repository under `dir/remote` with the collection
/// id [`ID`], the graph with the metadata `base_metadata` on product, and a
/// summary.
async fn graph_remote(dir: &Path, base_metadata: Value) -> (Repo, Graph) {
    let remote = Repo::create(
        &dir.join("remote"),
        CreateOptions::new(RepoMode::Archive).collection_id(ID),
    )
    .await
    .unwrap();
    let graph = write_graph(&remote, &dir.join("trees"), BRANCH, Some(base_metadata)).await;
    summarize(&remote).await;
    (remote, graph)
}

/// Writes the summary of `repo` again.
async fn summarize(repo: &Repo) {
    repo.regenerate_summary(&SummaryOptions {
        last_modified: Some(FIXED_TS),
        ..SummaryOptions::default()
    })
    .await
    .unwrap();
}

/// Returns the options of a discovery of the operands `refs`.
fn discovery(refs: &[&str]) -> PullOptions {
    PullOptions {
        refs: refs.iter().map(|name| (*name).to_owned()).collect(),
        flags: PullFlags::COMMIT_ONLY,
        ..PullOptions::default()
    }
}

/// Returns the options of a discovery of the operands `refs` with a
/// callback that records each call into `calls`, and refuses the step whose
/// index is `refuse`.
fn recording(refs: &[&str], calls: &Arc<Mutex<Vec<Call>>>, refuse: Option<usize>) -> PullOptions {
    let calls = Arc::clone(calls);
    PullOptions {
        on_step: Some(Box::new(move |step: &PullStep<'_>| {
            calls.lock().unwrap().push((
                step.chain.to_owned(),
                step.step,
                step.entry.to_owned(),
                step.commit,
                step.commit_bytes.to_vec(),
                step.detached.is_some(),
            ));
            if refuse == Some(step.step) {
                return Err("the step is not signed".into());
            }
            Ok(())
        })),
        ..discovery(refs)
    }
}

/// Returns the request paths of the commit object and the detached metadata
/// of `commit`, in the order of a pull.
fn commit_requests(commit: &Checksum) -> [String; 2] {
    [meta_path(commit, "commitmeta"), meta_path(commit, "commit")]
}

/// Returns the number of requests of `server` for the commit object and the
/// detached metadata of `commit`.
fn requests_of(server: &RepoServer, commit: &Checksum) -> usize {
    commit_requests(commit)
        .iter()
        .map(|path| server.requests_for(path))
        .sum()
}

/// Returns the bytes of the commit object `commit` of the repository at
/// `path`.
fn commit_bytes(path: &Path, commit: &Checksum) -> Vec<u8> {
    std::fs::read(path.join(meta_path(commit, "commit"))).unwrap()
}

/// Asserts that a failed pull left nothing in `dest`: no object, no local
/// ref, no remote ref, and no file under `state/`.
async fn assert_left_nothing(dest: &Repo) {
    assert!(dest.list_objects().await.unwrap().is_empty());
    assert!(dest.list_refs(None).await.unwrap().is_empty());
    assert!(dest.list_remote_refs().await.unwrap().is_empty());
    assert_eq!(file_inventory(dest.path(), "state"), Vec::new());
}

/// Asserts that `dest` holds the commits of `on_path` partial, and holds no
/// commit object of `off_path`.
async fn assert_path_held(dest: &Repo, on_path: &[Checksum], off_path: &[Checksum]) {
    for commit in on_path {
        assert_eq!(
            dest.commit_state(commit).await.unwrap(),
            CommitState::Partial,
            "{commit}"
        );
    }
    for commit in off_path {
        assert!(
            !dest.has_object(ObjectType::Commit, commit).await.unwrap(),
            "{commit}"
        );
    }
}

/// A discovery from an empty destination requests `summary.sig`, `summary`,
/// `config`, and then the detached metadata and the commit object of product,
/// release, and role_mp, in this order, and nothing else. It requests no
/// sibling commit, no tree, and no content object. The ref moves to product,
/// each commit of the path keeps its marker, and the report holds the path. The
/// resolver of the stored path gives the same steps. The case runs with the
/// plain ref and with the collection ref of the head.
#[test]
fn a_discovery_fetches_the_commit_objects_of_the_path_alone() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-discovery");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let collection_chain = format!("@{ID}:{CHAIN}");
        for (tag, operand, base, local) in [
            (
                "plain",
                CHAIN.to_owned(),
                Ref::remote("origin", BRANCH),
                format!("origin:{CHAIN}"),
            ),
            (
                "collection",
                collection_chain.clone(),
                Ref::collection(ID, BRANCH),
                collection_chain.clone(),
            ),
        ] {
            server.forget();
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            let report = dest
                .pull_with_report("origin", discovery(&[&operand]))
                .await
                .unwrap();

            let mut expected = vec![
                "summary.sig".to_owned(),
                "summary".to_owned(),
                "config".to_owned(),
            ];
            for commit in [graph.product, graph.release, graph.role_mp] {
                expected.extend(commit_requests(&commit));
            }
            assert_eq!(server.seen(), expected, "{tag}");
            assert_path_held(
                &dest,
                &[graph.product, graph.release, graph.role_mp],
                &graph.off_path(),
            )
            .await;
            assert_eq!(
                dest.resolve_ref_tip(&base).await.unwrap(),
                Some(graph.product)
            );
            assert_eq!(report.changed_refs.len(), 1, "{tag}");

            assert_eq!(report.chains.len(), 1, "{tag}");
            let (text, path) = &report.chains[0];
            assert_eq!(*text, operand);
            assert_eq!(path.base, RevChainBase::Ref(base.clone()));
            assert_eq!(path.base_commit, graph.product);
            assert_eq!(path.base_state, CommitState::Partial);
            assert_eq!(path.commit, graph.role_mp);
            let steps: Vec<(&str, Checksum, CommitState)> = path
                .steps
                .iter()
                .map(|step| (step.entry.as_str(), step.commit, step.state))
                .collect();
            assert_eq!(
                steps,
                [
                    (GRAPH_RELEASE, graph.release, CommitState::Partial),
                    (GRAPH_MP, graph.role_mp, CommitState::Partial),
                ]
            );

            let stored = dest
                .resolve_rev_chain(&local.parse::<RevChain>().unwrap())
                .await
                .unwrap();
            assert_eq!(stored.commit, graph.role_mp);
            assert_eq!(stored.steps, path.steps);
        }
    });
}

/// The callback gets one call for each entry of the operand, release and then
/// role_mp, and no call for the base product. Each call holds the operand as
/// given, the index and the name of the entry, and the bytes of the commit
/// object as the remote serves them.
#[test]
fn the_callback_gets_each_step_and_no_call_for_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-callback");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        dest.pull("origin", recording(&[CHAIN], &calls, None))
            .await
            .unwrap();

        let calls = calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                (
                    CHAIN.to_owned(),
                    0,
                    GRAPH_RELEASE.to_owned(),
                    graph.release,
                    commit_bytes(remote.path(), &graph.release),
                    false,
                ),
                (
                    CHAIN.to_owned(),
                    1,
                    GRAPH_MP.to_owned(),
                    graph.role_mp,
                    commit_bytes(remote.path(), &graph.role_mp),
                    false,
                ),
            ]
        );
    });
}

/// A callback that refuses the first step fails the pull with
/// `Error::RevChainStepRefused`, which names the step and keeps the error of
/// the callback as its source. The pull requests nothing of role_mp, and leaves
/// nothing: no object, no ref, and no marker.
#[test]
fn a_refused_step_fails_the_pull_and_leaves_nothing() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-refused");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull("origin", recording(&[CHAIN], &calls, Some(0)))
            .await
            .unwrap_err();

        match &err {
            Error::RevChainStepRefused {
                chain,
                step,
                commit,
                entry,
                ..
            } => {
                assert_eq!(chain, CHAIN);
                assert_eq!(*step, 0);
                assert_eq!(*commit, graph.release);
                assert_eq!(entry, GRAPH_RELEASE);
            }
            other => panic!("{other:?}"),
        }
        let source = std::error::Error::source(&err).unwrap();
        assert_eq!(source.to_string(), "the step is not signed");
        assert_eq!(calls.lock().unwrap().len(), 1);
        assert_eq!(requests_of(&server, &graph.role_mp), 0);
        assert_left_nothing(&dest).await;
    });
}

/// The destination holds release and role_mp complete. A discovery requests no
/// file of release and of role_mp, and the callback gets both steps with the
/// bytes from the store. The steps keep their state, and get no marker.
#[test]
fn the_callback_gets_a_step_that_the_repository_holds() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-held");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull(
            "origin",
            PullOptions {
                refs: vec![graph.release.to_hex()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        server.forget();
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = dest
            .pull_with_report("origin", recording(&[CHAIN], &calls, None))
            .await
            .unwrap();

        for commit in [graph.release, graph.role_mp] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
            assert_eq!(
                dest.commit_state(&commit).await.unwrap(),
                CommitState::Normal
            );
        }
        let calls = calls.lock().unwrap().clone();
        let got: Vec<(Checksum, Vec<u8>)> = calls
            .into_iter()
            .map(|(_, _, _, commit, bytes, _)| (commit, bytes))
            .collect();
        assert_eq!(
            got,
            [
                (graph.release, commit_bytes(remote.path(), &graph.release)),
                (graph.role_mp, commit_bytes(remote.path(), &graph.role_mp)),
            ]
        );
        let states: Vec<CommitState> = report.chains[0].1.steps.iter().map(|s| s.state).collect();
        assert_eq!(states, [CommitState::Normal, CommitState::Normal]);
    });
}

/// An entry that the commit of a step does not name fails the pull with
/// `Error::RevChainEntryNotFound`. The error holds the operand as given, the
/// step, the commit, and the names of its attachments. The pull leaves
/// nothing.
#[test]
fn a_missing_entry_fails_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-missing");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let operand = "channels/stable#release/appliance#role/db";

        let err = dest
            .pull("origin", discovery(&[operand]))
            .await
            .unwrap_err();

        match err {
            Error::RevChainEntryNotFound {
                chain,
                step,
                commit,
                entry,
                mut available,
            } => {
                assert_eq!(chain, operand);
                assert_eq!(step, 1);
                assert_eq!(commit, graph.release);
                assert_eq!(entry, "role/db");
                available.sort();
                assert_eq!(available, [GRAPH_AS, GRAPH_FE, GRAPH_MP]);
            }
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;
    });
}

/// An entry name that occurs two times in field 2 of the base fails the pull
/// with `Error::RevChainDuplicateEntry`, and the pull requests no step. The
/// ref of the remote names a copy of product whose field 2 holds the entry of
/// release two times.
#[test]
fn a_duplicate_entry_fails_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-duplicate");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let twice = store_with_field2(
            &remote,
            &graph.product,
            &[
                (GRAPH_RELEASE, graph.release.as_bytes()),
                (GRAPH_RELEASE, graph.release.as_bytes()),
            ],
        )
        .await;
        let txn = remote.transaction().await.unwrap();
        txn.set_ref(&Ref::local(BRANCH), Some(&twice));
        txn.commit().await.unwrap();
        summarize(&remote).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        let err = dest.pull("origin", discovery(&[SHORT])).await.unwrap_err();

        match err {
            Error::RevChainDuplicateEntry {
                chain,
                step,
                commit,
                entry,
            } => {
                assert_eq!(chain, SHORT);
                assert_eq!(step, 0);
                assert_eq!(commit, twice);
                assert_eq!(entry, GRAPH_RELEASE);
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(requests_of(&server, &graph.release), 0);
        assert_left_nothing(&dest).await;
    });
}

/// A base whose ref binding names another ref, and a base whose collection
/// binding names another collection, fail the pull with `Error::Pull` before
/// the pull requests a step.
#[test]
fn a_base_with_a_wrong_binding_fails_before_the_first_step() {
    block_on(async {
        let collection_chain = format!("@{ID}:{CHAIN}");
        for (tag, metadata, operand) in [
            ("ref", bindings("channels/beta", ID), CHAIN.to_owned()),
            (
                "collection",
                bindings(BRANCH, "com.example.Other"),
                collection_chain,
            ),
        ] {
            let dir = TmpDir::new(&format!("pull-rev-chain-binding-{tag}"));
            let (_remote, graph) = graph_remote(dir.path(), metadata).await;
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

            let err = dest
                .pull("origin", discovery(&[&operand]))
                .await
                .unwrap_err();

            assert!(matches!(err, Error::Pull(_)), "{tag}: {err:?}");
            assert_eq!(requests_of(&server, &graph.release), 0, "{tag}");
            assert_left_nothing(&dest).await;
        }
    });
}

/// Under a signature policy, a base signed with a key that the destination
/// does not trust fails the pull with `Error::Signature` before the pull
/// requests a step. A base signed with the trusted key passes, and the steps
/// need no signature.
#[test]
fn the_base_alone_gets_the_signature_check() {
    block_on(async {
        let policy = format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        for (tag, secret) in [("untrusted", OTHER_SECRET_B64), ("trusted", SECRET_B64)] {
            let dir = TmpDir::new(&format!("pull-rev-chain-signature-{tag}"));
            let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
            let signer = Ed25519Signer::from_base64(secret).unwrap();
            remote.sign_commit(&graph.product, &signer).await.unwrap();
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), &policy).await;

            let pulled = dest.pull("origin", discovery(&[CHAIN])).await;

            if tag == "untrusted" {
                let err = pulled.unwrap_err();
                assert!(matches!(err, Error::Signature(_)), "{err:?}");
                assert_eq!(requests_of(&server, &graph.release), 0);
                assert_left_nothing(&dest).await;
            } else {
                pulled.unwrap();
                assert_path_held(
                    &dest,
                    &[graph.product, graph.release, graph.role_mp],
                    &graph.off_path(),
                )
                .await;
            }
        }
    });
}

/// Bytes of a step that do not hash to the checksum in field 2 of the commit
/// before it fail the pull with `Error::ChecksumMismatch`, before the
/// callback and before the pull requests role_mp. The pull leaves nothing.
#[test]
fn corrupt_bytes_of_a_step_fail_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-corrupt");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        server.tamper(
            &meta_path(&graph.release, "commit"),
            commit_bytes(remote.path(), &graph.role_fe),
        );
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull("origin", recording(&[CHAIN], &calls, None))
            .await
            .unwrap_err();

        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == graph.release),
            "{err:?}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(requests_of(&server, &graph.role_mp), 0);
        assert_left_nothing(&dest).await;
    });
}

/// A step that the remote does not hold fails the pull with
/// `Error::ObjectNotFound` for that commit. The pull moves no ref, and
/// leaves nothing.
#[test]
fn a_step_that_the_remote_does_not_hold_fails_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-absent");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        server.hide(&meta_path(&graph.role_mp, "commit"));
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        let err = dest.pull("origin", discovery(&[CHAIN])).await.unwrap_err();

        assert!(
            matches!(
                err,
                Error::ObjectNotFound {
                    checksum,
                    ty: ObjectType::Commit,
                } if checksum == graph.role_mp
            ),
            "{err:?}"
        );
        assert_left_nothing(&dest).await;
    });
}

/// A second discovery requests the detached metadata of each commit of the
/// path again, and no commit object. A full pull of the ref then completes
/// the graph and leaves no marker. A discovery after it requests no file of
/// a step, writes no marker, and reports each step complete.
#[test]
fn a_warm_cache_costs_no_commit_request() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-warm");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
        server.forget();

        dest.pull("origin", discovery(&[CHAIN])).await.unwrap();

        let mut expected = vec![
            "summary.sig".to_owned(),
            "summary".to_owned(),
            "config".to_owned(),
        ];
        for commit in [graph.product, graph.release, graph.role_mp] {
            expected.push(meta_path(&commit, "commitmeta"));
        }
        assert_eq!(server.seen(), expected);
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;

        dest.pull(
            "origin",
            PullOptions {
                refs: vec![BRANCH.to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        let all = [
            graph.product,
            graph.release,
            graph.role_fe,
            graph.role_mp,
            graph.uki,
            graph.media,
            graph.oci,
            graph.role_as,
        ];
        for commit in all {
            assert_eq!(
                dest.commit_state(&commit).await.unwrap(),
                CommitState::Normal,
                "{commit}"
            );
        }
        assert!(dest.fsck(&FsckOptions::default()).await.unwrap().is_ok());
        server.forget();

        let report = dest
            .pull_with_report("origin", discovery(&[CHAIN]))
            .await
            .unwrap();

        for commit in [graph.release, graph.role_mp] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
        }
        let path = &report.chains[0].1;
        assert_eq!(path.base_state, CommitState::Normal);
        assert!(
            path.steps
                .iter()
                .all(|step| step.state == CommitState::Normal)
        );
        let markers: Vec<String> = file_inventory(dest.path(), "state")
            .into_iter()
            .map(|(name, _)| name)
            .filter(|name| name.ends_with(".commitpartial"))
            .collect();
        assert!(markers.is_empty(), "{markers:?}");
    });
}

/// Two operands with one head are one base. The pull fetches each commit
/// one time, writes the ref one time, and reports both paths in the order of
/// the operands. The callback gets one call for each step of each operand,
/// so the shared step release gets two calls.
#[test]
fn two_operands_with_one_head_share_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-shared");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = dest
            .pull_with_report("origin", recording(&[SHORT, CHAIN], &calls, None))
            .await
            .unwrap();

        for commit in [graph.product, graph.release, graph.role_mp] {
            for path in commit_requests(&commit) {
                assert_eq!(server.requests_for(&path), 1, "{path}");
            }
        }
        assert_eq!(report.changed_refs.len(), 1);
        let texts: Vec<&str> = report
            .chains
            .iter()
            .map(|(text, _)| text.as_str())
            .collect();
        assert_eq!(texts, [SHORT, CHAIN]);
        assert_eq!(report.chains[0].1.commit, graph.release);
        assert_eq!(report.chains[1].1.commit, graph.role_mp);
        let calls: Vec<(String, usize, Checksum)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(chain, step, _, commit, _, _)| (chain.clone(), *step, *commit))
            .collect();
        assert_eq!(
            calls,
            [
                (SHORT.to_owned(), 0, graph.release),
                (CHAIN.to_owned(), 0, graph.release),
                (CHAIN.to_owned(), 1, graph.role_mp),
            ]
        );
    });
}

/// Two operands with different heads that write one ref fail the pull with
/// `Error::Pull`, which names both operands as given. The pull requests no
/// object.
#[test]
fn two_heads_that_write_one_ref_are_refused() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-one-ref");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let pinned = format!("{BRANCH}@{}#{GRAPH_MP}", graph.product);

        let err = dest
            .pull("origin", discovery(&[SHORT, &pinned]))
            .await
            .unwrap_err();

        match &err {
            Error::Pull(message) => {
                assert!(message.contains(SHORT), "{message}");
                assert!(message.contains(&pinned), "{message}");
            }
            other => panic!("{other:?}"),
        }
        assert!(
            !server
                .seen()
                .iter()
                .any(|path| path.starts_with("objects/")),
            "{:?}",
            server.seen()
        );
        assert_left_nothing(&dest).await;
    });
}

/// A revision chain operand with a `CHECKSUM` head writes no ref, reads no
/// summary, and gives a path with a checksum base.
#[test]
fn a_checksum_head_writes_no_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-checksum");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let operand = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", graph.product);

        let report = dest
            .pull_with_report("origin", discovery(&[&operand]))
            .await
            .unwrap();

        assert!(!server.seen().iter().any(|path| path.starts_with("summary")));
        assert!(dest.list_refs(None).await.unwrap().is_empty());
        assert!(dest.list_remote_refs().await.unwrap().is_empty());
        assert!(report.changed_refs.is_empty());
        let (text, path) = &report.chains[0];
        assert_eq!(*text, operand);
        assert_eq!(path.base, RevChainBase::Checksum(graph.product));
        assert_eq!(path.commit, graph.role_mp);
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
    });
}

/// Opens an HTTP session to the cleartext `server`.
async fn http_session(server: &RepoServer) -> PullSession {
    let mut http = FetcherOptions::new(server.url());
    http.proxy = Proxy::None;
    PullSession::Http(Fetcher::new(http).await.unwrap())
}

/// A check of the error of a refused pull.
type Expected = fn(&Error) -> bool;

/// Each refusal of a revision chain operand comes before the first request,
/// for `Repo::pull` and for `Repo::pull_with_session`. The refusals of the
/// operand parse come before the refusals of the options, and the head comes
/// before the entries. The refusals of the depth and of the subpaths come
/// before the refusal of a pull without `COMMIT_ONLY`, which comes before the
/// checks of a commit operand.
#[test]
fn the_refusals_come_before_the_first_request() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-refusals");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let by_checksum = format!("{}#{GRAPH_MP}", graph.product);
        let cases: Vec<(&str, PullOptions, Expected)> = vec![
            (
                "depth",
                PullOptions {
                    depth: 1,
                    ..discovery(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "subpaths",
                PullOptions {
                    subpaths: vec!["/".to_owned()],
                    ..discovery(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full",
                PullOptions {
                    flags: PullFlags::NONE,
                    ..discovery(&[CHAIN])
                },
                |err| matches!(err, Error::Unsupported(_)),
            ),
            (
                "full-depth",
                PullOptions {
                    depth: 1,
                    flags: PullFlags::NONE,
                    ..discovery(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full-subpaths",
                PullOptions {
                    subpaths: vec!["/".to_owned()],
                    flags: PullFlags::NONE,
                    ..discovery(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full-checksum-current-ref",
                PullOptions {
                    flags: PullFlags::NONE,
                    timestamp_check: TimestampCheck::CurrentRef,
                    ..discovery(&[&by_checksum])
                },
                |err| matches!(err, Error::Unsupported(_)),
            ),
            (
                "empty",
                PullOptions {
                    depth: 1,
                    ..discovery(&["channels/stable#"])
                },
                |err| matches!(err, Error::InvalidRevChain { chain, .. } if chain == "channels/stable#"),
            ),
            ("doubled", discovery(&["channels/stable##role/mp"]), |err| {
                matches!(err, Error::InvalidRevChain { .. })
            }),
            (
                "ancestry",
                discovery(&["channels/stable#role/mp^"]),
                |err| matches!(err, Error::InvalidRevChain { .. }),
            ),
            (
                "remote",
                discovery(&["origin:channels/stable#role/mp"]),
                |err| matches!(err, Error::InvalidRefspec(text) if text == "origin:channels/stable#role/mp"),
            ),
            (
                "pin",
                discovery(&["channels/stable@abc#role/mp"]),
                |err| matches!(err, Error::InvalidRefspec(text) if text == "channels/stable@abc#role/mp"),
            ),
            (
                "no-head",
                discovery(&["#role/mp"]),
                |err| matches!(err, Error::InvalidRefspec(text) if text == "#role/mp"),
            ),
            (
                "head-and-entry",
                discovery(&["origin:channels/stable#role/mp^"]),
                |err| matches!(err, Error::InvalidRefspec(text) if text == "origin:channels/stable#role/mp^"),
            ),
        ];
        for (tag, opts, expected) in cases {
            let session_opts = PullOptions {
                refs: opts.refs.clone(),
                flags: opts.flags,
                depth: opts.depth,
                subpaths: opts.subpaths.clone(),
                timestamp_check: opts.timestamp_check.clone(),
                ..PullOptions::default()
            };
            let err = dest.pull("origin", opts).await.unwrap_err();
            assert!(expected(&err), "{tag}: {err:?}");
            let err = dest
                .pull_with_session(
                    http_session(&server).await,
                    PullTrust::unverified(),
                    session_opts,
                )
                .await
                .unwrap_err();
            assert!(expected(&err), "{tag} with a session: {err:?}");
            assert!(server.seen().is_empty(), "{tag}: {:?}", server.seen());
        }
        assert_left_nothing(&dest).await;
    });
}

/// A pull from a local repository, a collection pull, and a pull of a remote
/// at a `file://` address refuse a revision chain operand. The remote at the
/// `file://` address does not exist, so the refusal comes before the open of
/// the source.
#[test]
fn the_other_pulls_refuse_a_revision_chain_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-other-pulls");
        let (remote, _graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let absent = dir.path().join("absent");
        let dest = build_dest(
            dir.path(),
            RepoMode::Archive,
            &format!("file://{}", absent.display()),
            "",
        )
        .await;

        let err = dest
            .pull_local(&remote, discovery(&[CHAIN]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRefspec(text) if text == CHAIN),
            "{err:?}"
        );

        let mut collection = CollectionPullOptions::default();
        collection.pull = discovery(&[CHAIN]);
        let err = dest
            .pull_collection(ID, &["origin"], collection)
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRefspec(text) if text == CHAIN),
            "{err:?}"
        );

        let err = dest.pull("origin", discovery(&[CHAIN])).await.unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
        assert_left_nothing(&dest).await;
    });
}

/// A step that a localcache repository holds comes from there: the pull
/// requests no commit object of it from the remote.
#[test]
fn a_step_comes_from_a_localcache_repository() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-localcache");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let cache = Repo::create(
            &dir.path().join("cache"),
            CreateOptions::new(RepoMode::Archive),
        )
        .await
        .unwrap();
        cache
            .pull_local(
                &remote,
                PullOptions {
                    refs: vec![graph.release.to_hex()],
                    flags: PullFlags::COMMIT_ONLY,
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        dest.pull(
            "origin",
            PullOptions {
                localcache_repos: vec![cache],
                ..discovery(&[CHAIN])
            },
        )
        .await
        .unwrap();

        assert_eq!(server.requests_for(&meta_path(&graph.release, "commit")), 0);
        assert_eq!(server.requests_for(&meta_path(&graph.role_mp, "commit")), 1);
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
    });
}

/// A step whose commit the same pull fetched as a tip costs no second
/// request. The callback gets the bytes of the commit object and the
/// detached metadata that the pull staged, and the step is partial.
#[test]
fn a_step_that_the_pull_staged_costs_no_second_request() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-staged");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        remote.sign_commit(&graph.release, &signer).await.unwrap();
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let tip = graph.release.to_hex();

        let report = dest
            .pull_with_report("origin", recording(&[CHAIN, &tip], &calls, None))
            .await
            .unwrap();

        for path in commit_requests(&graph.release) {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls[0].3, graph.release);
        assert_eq!(calls[0].4, commit_bytes(remote.path(), &graph.release));
        assert!(calls[0].5, "the callback gets the staged detached metadata");
        assert_eq!(report.chains[0].1.steps[0].state, CommitState::Partial);
        assert_eq!(
            dest.commit_state(&graph.release).await.unwrap(),
            CommitState::Partial
        );
    });
}

/// Two heads with one target text each give the base of their own head.
/// Under `no_ref_writes`, the pull checks no place, so `main@P1#a` and
/// `main@P2#a` are two targets with the text `main`, and so are `main@P1#a`
/// and `main#a`. Each path walks from its own base: P1 gives A1, and P2
/// gives role_as.
#[test]
fn heads_with_one_target_text_walk_from_their_own_base() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-one-target");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        // P1 and P2 are copies of release, which carries no binding, with one
        // entry `a`: A1 is role_fe, and role_as is role_as.
        let p1 =
            store_with_field2(&remote, &graph.release, &[("a", graph.role_fe.as_bytes())]).await;
        let p2 =
            store_with_field2(&remote, &graph.release, &[("a", graph.role_as.as_bytes())]).await;
        let txn = remote.transaction().await.unwrap();
        txn.set_ref(&"main".parse::<Ref>().unwrap(), Some(&p2));
        txn.commit().await.unwrap();
        summarize(&remote).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let first = format!("main@{p1}#a");
        let second = format!("main@{p2}#a");
        for (tag, other) in [("pinned", second.as_str()), ("named", "main#a")] {
            server.forget();
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            let report = dest
                .pull_with_report(
                    "origin",
                    PullOptions {
                        no_ref_writes: true,
                        ..discovery(&[&first, other])
                    },
                )
                .await
                .unwrap();

            let paths: Vec<(&str, Checksum, Checksum)> = report
                .chains
                .iter()
                .map(|(text, path)| (text.as_str(), path.base_commit, path.commit))
                .collect();
            assert_eq!(
                paths,
                [
                    (first.as_str(), p1, graph.role_fe),
                    (other, p2, graph.role_as)
                ],
                "{tag}"
            );
            assert_eq!(
                server.requests_for(&meta_path(&graph.role_as, "commit")),
                1,
                "{tag}"
            );
            assert!(dest.list_remote_refs().await.unwrap().is_empty(), "{tag}");
        }
    });
}

/// A step that is also a requested tip, which the repository holds partial
/// from an earlier discovery, costs no request of its own. The run of the
/// tips requests its detached metadata one time, and the callback gets the
/// copy that the pull staged.
#[test]
fn a_step_that_is_a_held_partial_tip_costs_no_second_request() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-partial-tip");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        remote.sign_commit(&graph.release, &signer).await.unwrap();
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", discovery(&[SHORT])).await.unwrap();
        assert_eq!(
            dest.commit_state(&graph.release).await.unwrap(),
            CommitState::Partial
        );
        server.forget();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let tip = graph.release.to_hex();

        let report = dest
            .pull_with_report("origin", recording(&[SHORT, &tip], &calls, None))
            .await
            .unwrap();

        assert_eq!(
            server.requests_for(&meta_path(&graph.release, "commitmeta")),
            1
        );
        assert_eq!(server.requests_for(&meta_path(&graph.release, "commit")), 0);
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].3, graph.release);
        assert!(calls[0].5, "the callback gets the staged detached metadata");
        assert_eq!(report.chains[0].1.steps[0].state, CommitState::Partial);
        assert_eq!(
            dest.commit_state(&graph.release).await.unwrap(),
            CommitState::Partial
        );
    });
}

/// A step that is also a requested tip, which the repository holds complete,
/// costs no request of its own. The repository holds no detached metadata of
/// the commit, and the remote signed it after the first pull. The callback
/// gets the copy that this pull staged, and the commit stays complete.
#[test]
fn a_step_that_is_a_held_complete_tip_gets_the_staged_copy() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete-tip");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let tip = graph.release.to_hex();
        dest.pull(
            "origin",
            PullOptions {
                refs: vec![tip.clone()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        assert!(
            dest.read_commit_detached_metadata(&graph.release)
                .await
                .unwrap()
                .is_none()
        );
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        remote.sign_commit(&graph.release, &signer).await.unwrap();
        server.forget();
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = dest
            .pull_with_report("origin", recording(&[SHORT, &tip], &calls, None))
            .await
            .unwrap();

        assert_eq!(
            server.requests_for(&meta_path(&graph.release, "commitmeta")),
            1
        );
        assert_eq!(server.requests_for(&meta_path(&graph.release, "commit")), 0);
        let calls = calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].3, graph.release);
        assert!(calls[0].5, "the callback gets the staged detached metadata");
        assert_eq!(report.chains[0].1.steps[0].state, CommitState::Normal);
        assert_eq!(
            dest.commit_state(&graph.release).await.unwrap(),
            CommitState::Normal
        );
    });
}
