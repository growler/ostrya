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
#[path = "common/rev_chain.rs"]
mod rev_chain;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{
    DIAMOND_A, DIAMOND_B, GRAPH_AS, GRAPH_FE, GRAPH_MP, GRAPH_RELEASE, Graph, TmpDir,
    file_inventory, store_with_field2, store_with_undecodable_field2, write_diamond,
};
use ostrya::endpoint::EndpointOverrides;
use ostrya::fetch::{Fetcher, FetcherOptions, Proxy};
use ostrya::remote::PullSession;
use ostrya::rev_chain::{RevChain, RevChainBase};
use ostrya::sign::verify_all;
use ostrya::verify::PullTrust;
use ostrya::{
    Checksum, CommitState, CreateOptions, DeltaOptions, Ed25519Signer, Ed25519Verifier, Error,
    FsckBindingError, FsckBindingErrorKind, FsckFailure, FsckOptions, ObjectType, PruneOptions,
    PullFlags, PullOptions, PullStep, Ref, Repo, RepoMode, Summary, SummaryOptions, TimestampCheck,
};
use ostrya_rt::block_on;
use pull::{
    FIXED_TS, RepoServer, build_dest, build_tree, commit_tree, commit_tree_related,
    content_checksums, delta_index_request_path, delta_request_dir, filez_path, meta_path,
    reconfigure_dest,
};
use rev_chain::{
    BRANCH, CHAIN, HOLD, HOLD_ID, ID, OTHER_SECRET_B64, PUBLIC_B64, SECRET_B64, SHORT, add_deltas,
    assert_complete, assert_left_nothing, assert_partial, assert_path_held, bindings, commit_bytes,
    completion, discovery, graph_remote, held_chain, holding, markers, move_branch, path_states,
    pull_markers, recording, summarize,
};

/// Returns the request paths of the commit object and the detached metadata
/// of `commit`, in the order of a pull.
fn commit_requests(commit: &Checksum) -> [String; 2] {
    [meta_path(commit, "commitmeta"), meta_path(commit, "commit")]
}

/// Returns the request log `seen` with the two requests of each of `steps` in
/// the order of [`commit_requests`]. The pull sends the two requests of a step
/// together, so the server can get them in either order.
fn ordered_steps(mut seen: Vec<String>, steps: &[Checksum]) -> Vec<String> {
    for commit in steps {
        let [meta, object] = commit_requests(commit);
        for pair in 1..seen.len() {
            if seen[pair - 1] == object && seen[pair] == meta {
                seen.swap(pair - 1, pair);
            }
        }
    }
    seen
}

/// Returns the number of requests of `server` for the commit object and the
/// detached metadata of `commit`.
fn requests_of(server: &RepoServer, commit: &Checksum) -> usize {
    commit_requests(commit)
        .iter()
        .map(|path| server.requests_for(path))
        .sum()
}

/// A discovery from an empty destination requests `summary.sig`, `summary`,
/// `config`, and then the detached metadata and the commit object of product,
/// release, and role_mp, in this order, and nothing else. The two requests of
/// release, and the two requests of role_mp, can come in either order. It
/// requests no sibling commit, no tree, and no content object. The ref moves to
/// product,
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
            assert_eq!(
                ordered_steps(server.seen(), &[graph.release, graph.role_mp]),
                expected,
                "{tag}"
            );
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

/// The pull sends the two requests of a step together. The server holds the
/// detached metadata of each step until the request of its commit object
/// arrives, so a pull that waits for the first answer has one request in
/// flight at each time.
///
/// With a limit of one fetch in flight, the pull sends one request at a time,
/// and the detached metadata of each commit comes before its commit object.
/// The base commit comes one request at a time in both cases.
#[test]
fn the_two_requests_of_a_step_are_in_flight_together() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-together");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let mut expected = vec![
            "summary.sig".to_owned(),
            "summary".to_owned(),
            "config".to_owned(),
        ];
        for commit in [graph.product, graph.release, graph.role_mp] {
            expected.extend(commit_requests(&commit));
        }
        for limit in [None, Some(1)] {
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            if limit.is_none() {
                for commit in [graph.release, graph.role_mp] {
                    let [meta, object] = commit_requests(&commit);
                    server.hold_until(&meta, &object);
                }
            }
            let at = dir.path().join(format!("limit-{limit:?}"));
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            dest.pull(
                "origin",
                PullOptions {
                    max_outstanding_fetches: limit,
                    ..discovery(&[CHAIN])
                },
            )
            .await
            .unwrap();

            let seen = server.seen();
            if limit.is_none() {
                assert_eq!(server.peak_inflight(), 2, "{seen:?}");
                assert_eq!(
                    ordered_steps(seen, &[graph.release, graph.role_mp]),
                    expected
                );
            } else {
                assert_eq!(server.peak_inflight(), 1, "{seen:?}");
                assert_eq!(seen, expected);
            }
        }
    });
}

/// The callback gets the detached metadata of release at each call for it: in
/// a pull of one operand, and at both calls of a pull of two operands that
/// share the step. The stored copy is the copy of the remote.
#[test]
fn each_call_for_a_shared_step_gets_the_detached_metadata() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-shared-meta");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        remote.sign_commit(&graph.release, &signer).await.unwrap();
        let signed = remote
            .read_commit_detached_metadata(&graph.release)
            .await
            .unwrap();
        assert!(signed.is_some());
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        for (tag, refs) in [("one", vec![CHAIN]), ("two", vec![CHAIN, SHORT])] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            let got = Arc::new(Mutex::new(Vec::new()));
            let (log, release) = (Arc::clone(&got), graph.release);
            let opts = PullOptions {
                on_step: Some(Box::new(move |step: &PullStep<'_>| {
                    if step.commit == release {
                        log.lock().unwrap().push(step.detached.cloned());
                    }
                    Ok(())
                })),
                ..discovery(&refs)
            };

            dest.pull("origin", opts).await.unwrap();

            assert_eq!(
                *got.lock().unwrap(),
                vec![signed.clone(); refs.len()],
                "{tag}"
            );
            assert_eq!(
                dest.read_commit_detached_metadata(&graph.release)
                    .await
                    .unwrap(),
                signed,
                "{tag}"
            );
        }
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

/// Returns the options of a completion of `CHAIN` whose callback checks the
/// ed25519 signatures of each step with the key [`PUBLIC_B64`], and refuses a
/// step that has no valid signature. The callback records the index and the
/// commit of each step into `steps`.
fn checking_signatures(steps: &Arc<Mutex<Vec<(usize, Checksum)>>>) -> PullOptions {
    let public = ostrya::base64::decode(PUBLIC_B64).unwrap();
    let verifier = Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap();
    let steps = Arc::clone(steps);
    PullOptions {
        on_step: Some(Box::new(move |step: &PullStep<'_>| {
            steps.lock().unwrap().push((step.step, step.commit));
            let outcome = verify_all(&[&verifier], step.commit_bytes, step.detached, &[])?;
            if !outcome.valid {
                return Err("no valid signature".into());
            }
            Ok(())
        })),
        ..completion(&[CHAIN])
    }
}

/// The signature policy of the remote checks product, and the callback checks
/// the signatures of release and role_mp with `verify_all`. If each commit has
/// a signature of the trusted key, the completion passes, and the callback
/// gets release and role_mp. A release signed with another key, and a role_mp
/// with no signature, fail the pull with `Error::RevChainStepRefused` at that
/// step. The pull then requests no object below the refused step.
///
/// Each case runs with an empty destination, and with a destination that
/// holds the path from an earlier discovery with no callback. A refused pull
/// leaves nothing in the first destination, and changes no object, no ref, and
/// no marker of the second.
#[test]
fn a_callback_checks_the_signatures_of_each_step() {
    block_on(async {
        let policy = format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        for (tag, release_secret, role_secret, refused) in [
            ("signed", SECRET_B64, Some(SECRET_B64), None),
            ("other-key", OTHER_SECRET_B64, Some(SECRET_B64), Some(0)),
            ("unsigned", SECRET_B64, None, Some(1)),
        ] {
            let dir = TmpDir::new(&format!("pull-rev-chain-step-signature-{tag}"));
            let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
            for (commit, secret) in [
                (graph.product, Some(SECRET_B64)),
                (graph.release, Some(release_secret)),
                (graph.role_mp, role_secret),
            ] {
                if let Some(secret) = secret {
                    let signer = Ed25519Signer::from_base64(secret).unwrap();
                    remote.sign_commit(&commit, &signer).await.unwrap();
                }
            }
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            for held in [false, true] {
                let case = format!("{tag}, held {held}");
                let at = dir.path().join(format!("held-{held}"));
                std::fs::create_dir(&at).unwrap();
                let dest = build_dest(&at, RepoMode::Archive, &server.url(), &policy).await;
                if held {
                    dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
                }
                let stored =
                    || ["objects", "refs", "state"].map(|sub| file_inventory(dest.path(), sub));
                let before = stored();
                server.forget();
                let steps = Arc::new(Mutex::new(Vec::new()));

                let pulled = dest.pull("origin", checking_signatures(&steps)).await;

                let mut expected = vec![(0, graph.release), (1, graph.role_mp)];
                let Some(refused) = refused else {
                    pulled.unwrap();
                    assert_eq!(*steps.lock().unwrap(), expected, "{case}");
                    let completed = [graph.role_mp, graph.uki, graph.media, graph.oci];
                    assert_complete(&dest, &remote, &completed).await;
                    continue;
                };
                expected.truncate(refused + 1);
                assert_eq!(*steps.lock().unwrap(), expected, "{case}");
                match pulled.unwrap_err() {
                    Error::RevChainStepRefused {
                        step,
                        commit,
                        cause,
                        ..
                    } => {
                        assert_eq!((step, commit), expected[refused], "{case}");
                        assert_eq!(cause.to_string(), "no valid signature", "{case}");
                    }
                    other => panic!("{case}: {other:?}"),
                }
                if refused == 0 {
                    assert_eq!(requests_of(&server, &graph.role_mp), 0, "{case}");
                }
                assert_eq!(
                    tree_requests_of(&server, &remote, &graph.role_mp).await,
                    0,
                    "{case}"
                );
                for commit in [graph.uki, graph.media, graph.oci] {
                    assert_eq!(requests_of(&server, &commit), 0, "{case}");
                }
                if held {
                    assert_eq!(stored(), before, "{case}");
                    assert_eq!(
                        dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                            .await
                            .unwrap(),
                        Some(graph.product),
                        "{case}"
                    );
                } else {
                    assert_left_nothing(&dest).await;
                }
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
/// before the checks of a commit operand. Under `require_static_deltas`, the
/// timestamp check against the current ref refuses a `CHECKSUM` head, and
/// the delta rule of a commit operand does not refuse it.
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
                "deltas-depth",
                PullOptions {
                    depth: 1,
                    require_static_deltas: true,
                    ..completion(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "deltas-subpaths",
                PullOptions {
                    subpaths: vec!["/".to_owned()],
                    require_static_deltas: true,
                    ..completion(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full-depth",
                PullOptions {
                    depth: 1,
                    ..completion(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full-subpaths",
                PullOptions {
                    subpaths: vec!["/".to_owned()],
                    ..completion(&[CHAIN])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "deltas-checksum-current-ref",
                PullOptions {
                    require_static_deltas: true,
                    timestamp_check: TimestampCheck::CurrentRef,
                    ..completion(&[&by_checksum])
                },
                |err| matches!(err, Error::InvalidInput(_)),
            ),
            (
                "full-checksum-current-ref",
                PullOptions {
                    timestamp_check: TimestampCheck::CurrentRef,
                    ..completion(&[&by_checksum])
                },
                |err| matches!(err, Error::InvalidInput(_)),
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
                require_static_deltas: opts.require_static_deltas,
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

/// Returns the request paths of the root dirtree and of each content object of
/// `commit` in the repository `remote`. The commits of the graph share their
/// root dirmeta, so the list holds no dirmeta.
async fn tree_requests(remote: &Repo, commit: &Checksum) -> Vec<String> {
    let (parsed, _) = remote.load_commit(commit).await.unwrap();
    let mut out = vec![meta_path(&parsed.root_dirtree, "dirtree")];
    for content in content_checksums(remote, commit).await {
        out.push(filez_path(&content.to_hex()));
    }
    out
}

/// Returns the number of requests of `server` for the tree of `commit` in
/// `remote`, as [`tree_requests`] lists it.
async fn tree_requests_of(server: &RepoServer, remote: &Repo, commit: &Checksum) -> usize {
    tree_requests(remote, commit)
        .await
        .iter()
        .map(|path| server.requests_for(path))
        .sum()
}

/// A completion from an empty destination fetches the commit objects of the
/// path, and then the tree of role_mp and each recursive attachment of
/// role_mp: uki, media, and oci, each complete. Product and release stay
/// commit objects alone with the empty marker of a pull, and no other marker
/// stays. The pull requests no file of role_fe and role_as, and no tree of
/// product and release. It requests each file one time. The ref moves to
/// product. The case runs with the plain ref and with the collection ref of
/// the head.
#[test]
fn a_completion_fetches_the_final_commit_and_its_attachments() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let collection_chain = format!("@{ID}:{CHAIN}");
        for (tag, operand, base) in [
            ("plain", CHAIN.to_owned(), Ref::remote("origin", BRANCH)),
            ("collection", collection_chain, Ref::collection(ID, BRANCH)),
        ] {
            server.forget();
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            let report = dest
                .pull_with_report("origin", completion(&[&operand]))
                .await
                .unwrap();

            let completed = [graph.role_mp, graph.uki, graph.media, graph.oci];
            assert_complete(&dest, &remote, &completed).await;
            assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
            for commit in [graph.role_fe, graph.role_as] {
                assert!(
                    !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                    "{tag}"
                );
                assert_eq!(requests_of(&server, &commit), 0, "{tag}");
            }
            for commit in [graph.product, graph.release, graph.role_fe, graph.role_as] {
                assert_eq!(
                    tree_requests_of(&server, &remote, &commit).await,
                    0,
                    "{tag}"
                );
            }
            let seen = server.seen();
            assert_eq!(seen.len(), server.seen_set().len(), "{tag}: {seen:?}");
            assert_eq!(
                markers(&dest),
                pull_markers(&[graph.product, graph.release]),
                "{tag}"
            );
            assert_eq!(
                dest.resolve_ref_tip(&base).await.unwrap(),
                Some(graph.product)
            );
            assert_eq!(report.changed_refs.len(), 1, "{tag}");
            let path = &report.chains[0].1;
            assert_eq!(path.commit, graph.role_mp);
            assert_eq!(
                path_states(path),
                [
                    CommitState::Partial,
                    CommitState::Partial,
                    CommitState::Normal
                ],
                "{tag}"
            );
        }
    });
}

/// A completion after a discovery requests `summary.sig`, `summary`,
/// `config`, and the detached metadata of product, release, and role_mp, in
/// this order. It then requests the delta index and the tree of role_mp, and
/// the delta index, the commit object, the detached metadata, and the tree
/// of uki, media, and oci. The summary of the remote states indexed deltas,
/// so the pull looks for the delta of role_mp and of each attachment in its
/// delta index. The discovery moved the ref to product, so role_mp has no old
/// final commit, and the pull looks for a delta from a commit that it holds
/// complete. It requests no commit object of the path again.
#[test]
fn a_completion_after_a_discovery_requests_no_commit_object_of_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete-after");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
        server.forget();

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        let mut first = vec![
            "summary.sig".to_owned(),
            "summary".to_owned(),
            "config".to_owned(),
        ];
        for commit in [graph.product, graph.release, graph.role_mp] {
            first.push(meta_path(&commit, "commitmeta"));
        }
        let seen = server.seen();
        assert_eq!(seen[..first.len()], first, "{seen:?}");
        let (parsed, _) = remote.load_commit(&graph.role_mp).await.unwrap();
        let mut rest = vec![
            delta_index_request_path(&graph.role_mp),
            meta_path(&parsed.root_dirmeta, "dirmeta"),
        ];
        rest.extend(tree_requests(&remote, &graph.role_mp).await);
        for commit in [graph.uki, graph.media, graph.oci] {
            rest.push(delta_index_request_path(&commit));
            rest.extend(commit_requests(&commit));
            rest.extend(tree_requests(&remote, &commit).await);
        }
        let mut got = seen[first.len()..].to_vec();
        got.sort();
        rest.sort();
        assert_eq!(got, rest);
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
    });
}

/// A second completion of the same operand requests `summary.sig`,
/// `summary`, `config`, and the detached metadata of product and release
/// alone. The repository holds role_mp and its attachments complete.
#[test]
fn a_completion_with_a_warm_cache_requests_the_partial_commits_alone() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete-warm");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", completion(&[CHAIN])).await.unwrap();
        server.forget();

        let report = dest
            .pull_with_report("origin", completion(&[CHAIN]))
            .await
            .unwrap();

        assert_eq!(
            server.seen(),
            [
                "summary.sig".to_owned(),
                "summary".to_owned(),
                "config".to_owned(),
                meta_path(&graph.product, "commitmeta"),
                meta_path(&graph.release, "commitmeta"),
            ]
        );
        assert_eq!(
            path_states(&report.chains[0].1),
            [
                CommitState::Partial,
                CommitState::Partial,
                CommitState::Normal
            ]
        );
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
    });
}

/// Writes the diamond of `common::write_diamond` into `remote` under the ref
/// `diamond`, and writes the summary again.
async fn add_diamond(remote: &Repo, dir: &Path) -> common::Diamond {
    let diamond = write_diamond(remote, &dir.join("diamond"), "diamond").await;
    summarize(remote).await;
    diamond
}

/// Two operands whose final commits A and B share the attachment D fetch D
/// one time. A later pull of the second operand alone requests no file of D.
/// R stays a commit object alone.
#[test]
fn a_shared_descendant_is_fetched_one_time() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-shared-descendant");
        let (remote, _graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let diamond = add_diamond(&remote, dir.path()).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let to_a = format!("diamond#{DIAMOND_A}");
        let to_b = format!("diamond#{DIAMOND_B}");

        let at = dir.path().join("together");
        std::fs::create_dir(&at).unwrap();
        let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", completion(&[&to_a, &to_b]))
            .await
            .unwrap();
        for path in commit_requests(&diamond.d)
            .into_iter()
            .chain(tree_requests(&remote, &diamond.d).await)
        {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        assert_complete(&dest, &remote, &[diamond.a, diamond.b, diamond.d]).await;
        assert_partial(&dest, &remote, &[diamond.r]).await;

        let at = dir.path().join("apart");
        std::fs::create_dir(&at).unwrap();
        let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", completion(&[&to_a])).await.unwrap();
        server.forget();
        dest.pull("origin", completion(&[&to_b])).await.unwrap();
        assert_eq!(requests_of(&server, &diamond.d), 0);
        assert_eq!(tree_requests_of(&server, &remote, &diamond.d).await, 0);
        assert_complete(&dest, &remote, &[diamond.a, diamond.b, diamond.d]).await;
        assert_eq!(markers(&dest), pull_markers(&[diamond.r]));
    });
}

/// A full pull of the ref after a completion completes the graph. It requests
/// no file of role_mp and of its attachments, and leaves no marker.
#[test]
fn a_full_pull_after_a_completion_completes_the_graph() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete-then-full");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", completion(&[CHAIN])).await.unwrap();
        server.forget();

        dest.pull("origin", completion(&[BRANCH])).await.unwrap();

        for commit in [graph.role_mp, graph.uki, graph.media, graph.oci] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
            assert_eq!(tree_requests_of(&server, &remote, &commit).await, 0);
        }
        let mut all = vec![graph.product, graph.release];
        all.extend([graph.role_mp, graph.uki, graph.media, graph.oci]);
        all.extend([graph.role_fe, graph.role_as]);
        assert_complete(&dest, &remote, &all).await;
        assert_eq!(markers(&dest), Vec::new());
    });
}

/// The pinned forms `@ID:REF@CHECKSUM#ENTRY...` and `CHECKSUM#ENTRY...`
/// complete an earlier discovery. They read no summary and no ref of the
/// remote. The ref of the discovery stays at product, and `CHECKSUM#...`
/// writes no ref.
///
/// The destination has no collection id, so the form `REF@CHECKSUM` refuses
/// product, which states the collection binding of the remote. The case takes
/// the collection form.
#[test]
fn a_pinned_form_completes_a_discovery() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-pinned");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let entries = format!("#{GRAPH_RELEASE}#{GRAPH_MP}");
        let collection_chain = format!("@{ID}:{CHAIN}");
        for (tag, operand) in [
            (
                "named",
                format!("@{ID}:{BRANCH}@{}{entries}", graph.product),
            ),
            ("checksum", format!("{}{entries}", graph.product)),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            dest.pull("origin", discovery(&[&collection_chain]))
                .await
                .unwrap();
            server.forget();

            let report = dest
                .pull_with_report("origin", completion(&[&operand]))
                .await
                .unwrap();

            let seen = server.seen();
            assert!(
                !seen
                    .iter()
                    .any(|path| path.starts_with("summary") || path.starts_with("refs/")),
                "{tag}: {seen:?}"
            );
            assert!(report.changed_refs.is_empty(), "{tag}");
            assert_eq!(
                dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                    .await
                    .unwrap(),
                Some(graph.product),
                "{tag}"
            );
            assert!(dest.list_remote_refs().await.unwrap().is_empty(), "{tag}");
            assert_complete(
                &dest,
                &remote,
                &[graph.role_mp, graph.uki, graph.media, graph.oci],
            )
            .await;
            assert_eq!(
                markers(&dest),
                pull_markers(&[graph.product, graph.release]),
                "{tag}"
            );
        }
    });
}

/// After a discovery, a pull of the bare checksum of role_mp completes role_mp
/// and its attachments. The pull requests no summary, no ref, and no object of
/// role_fe and role_as. Product and release stay commit objects alone with the
/// empty marker of a pull. The pull writes no ref: the ref of the discovery
/// stays at product, and its revision chain resolves to role_mp.
#[test]
fn the_checksum_of_the_final_commit_completes_a_discovery() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-final-checksum");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
        server.forget();

        let report = dest
            .pull_with_report("origin", completion(&[&graph.role_mp.to_hex()]))
            .await
            .unwrap();

        let seen = server.seen();
        assert!(
            !seen
                .iter()
                .any(|path| path.starts_with("summary") || path.starts_with("refs/")),
            "{seen:?}"
        );
        for commit in [graph.role_fe, graph.role_as] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
            assert_eq!(
                tree_requests_of(&server, &remote, &commit).await,
                0,
                "{commit}"
            );
            assert!(
                !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                "{commit}"
            );
        }
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
        assert!(report.changed_refs.is_empty());
        assert_eq!(
            dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
        let stored = dest
            .resolve_rev_chain(&format!("origin:{CHAIN}").parse::<RevChain>().unwrap())
            .await
            .unwrap();
        assert_eq!(stored.commit, graph.role_mp);
    });
}

/// The base moves on the remote between a discovery and its completion. The
/// pinned form completes the path of the discovery, requests no object of
/// the new path, and keeps the ref. The plain operand takes the new path and
/// moves the ref.
#[test]
fn a_moved_base_keeps_the_pinned_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-moved");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let collection_chain = format!("@{ID}:{CHAIN}");
        dest.pull("origin", discovery(&[&collection_chain]))
            .await
            .unwrap();
        let next = move_branch(&remote, dir.path()).await;
        server.forget();
        let pinned = format!(
            "@{ID}:{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}",
            graph.product
        );

        dest.pull("origin", completion(&[&pinned])).await.unwrap();

        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        for commit in [next.product, next.release, next.role_mp] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
        }
        let base = Ref::collection(ID, BRANCH);
        assert_eq!(
            dest.resolve_ref_tip(&base).await.unwrap(),
            Some(graph.product)
        );

        dest.pull("origin", completion(&[&collection_chain]))
            .await
            .unwrap();

        assert_eq!(
            dest.resolve_ref_tip(&base).await.unwrap(),
            Some(next.product)
        );
        assert_complete(
            &dest,
            &remote,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
        let stored = dest
            .resolve_rev_chain(&collection_chain.parse::<RevChain>().unwrap())
            .await
            .unwrap();
        assert_eq!(stored.commit, next.role_mp);
    });
}

/// After a completion of the path of product, the base moves to the product of
/// a second graph, and the remote does not hold one object below the new
/// final commit: its commit object, the commit object of an attachment, or a
/// content object of its tree. A completion fails, moves no ref, and keeps no
/// object of the new path. The path of the old ref still resolves, complete.
/// The pinned form of the new path fails in the same way.
#[test]
fn a_missing_object_below_the_final_commit_fails_the_completion() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-missing-child");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let next = move_branch(&remote, dir.path()).await;
        let txn = remote.transaction().await.unwrap();
        txn.set_ref(&Ref::local(BRANCH), Some(&graph.product));
        txn.commit().await.unwrap();
        summarize(&remote).await;
        let next_content = content_checksums(&remote, &next.role_mp).await;
        let pinned = format!("@{ID}:{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);
        let cases: Vec<(&str, String, String, Expected)> = vec![
            (
                "final",
                meta_path(&next.role_mp, "commit"),
                CHAIN.to_owned(),
                |err| {
                    matches!(
                        err,
                        Error::ObjectNotFound {
                            ty: ObjectType::Commit,
                            ..
                        }
                    )
                },
            ),
            (
                "attachment",
                meta_path(&next.oci, "commit"),
                CHAIN.to_owned(),
                |err| matches!(err, Error::InvalidRelations { .. }),
            ),
            (
                "content",
                filez_path(&next_content[0].to_hex()),
                CHAIN.to_owned(),
                |err| {
                    matches!(
                        err,
                        Error::ObjectNotFound {
                            ty: ObjectType::File,
                            ..
                        }
                    )
                },
            ),
            (
                "pinned",
                meta_path(&next.role_mp, "commit"),
                pinned,
                |err| {
                    matches!(
                        err,
                        Error::ObjectNotFound {
                            ty: ObjectType::Commit,
                            ..
                        }
                    )
                },
            ),
        ];
        let base = Ref::remote("origin", BRANCH);
        for (tag, hidden, operand, expected) in cases {
            // A server of its own for each case: the server keeps a hidden
            // path hidden.
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            dest.pull("origin", completion(&[CHAIN])).await.unwrap();
            let txn = remote.transaction().await.unwrap();
            txn.set_ref(&Ref::local(BRANCH), Some(&next.product));
            txn.commit().await.unwrap();
            summarize(&remote).await;
            server.hide(&hidden);

            let err = dest
                .pull(
                    "origin",
                    PullOptions {
                        overrides: EndpointOverrides {
                            max_retries: Some(0),
                            ..EndpointOverrides::default()
                        },
                        ..completion(&[&operand])
                    },
                )
                .await
                .unwrap_err();

            assert!(expected(&err), "{tag}: {err:?}");
            assert_eq!(
                dest.resolve_ref_tip(&base).await.unwrap(),
                Some(graph.product),
                "{tag}"
            );
            for commit in [next.product, next.release, next.role_mp] {
                assert!(
                    !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                    "{tag}: {commit}"
                );
            }
            let stored = dest
                .resolve_rev_chain(&format!("origin:{CHAIN}").parse::<RevChain>().unwrap())
                .await
                .unwrap();
            assert_eq!(stored.commit, graph.role_mp, "{tag}");
            assert_complete(
                &dest,
                &remote,
                &[graph.role_mp, graph.uki, graph.media, graph.oci],
            )
            .await;
            assert_eq!(
                markers(&dest),
                pull_markers(&[graph.product, graph.release]),
                "{tag}"
            );
            let txn = remote.transaction().await.unwrap();
            txn.set_ref(&Ref::local(BRANCH), Some(&graph.product));
            txn.commit().await.unwrap();
            summarize(&remote).await;
        }
    });
}

/// A content object of role_mp whose body the connection cuts fails the
/// completion: the pull leaves nothing. A second completion completes the
/// path.
#[test]
fn an_interrupted_completion_can_be_run_again() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-interrupted");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let content = content_checksums(&remote, &graph.role_mp).await;
        server.truncate_times(&filez_path(&content[0].to_hex()), 1);

        let err = dest
            .pull(
                "origin",
                PullOptions {
                    overrides: EndpointOverrides {
                        max_retries: Some(0),
                        ..EndpointOverrides::default()
                    },
                    ..completion(&[CHAIN])
                },
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains(".filez"), "{err}");
        assert_left_nothing(&dest).await;

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
    });
}

/// A revision chain operand and an operand with no entry in one pull: the
/// operand with no entry completes its graph, and the revision chain operand
/// completes its final commit alone.
#[test]
fn a_revision_chain_operand_beside_a_plain_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-beside");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let diamond = add_diamond(&remote, dir.path()).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        let report = dest
            .pull_with_report("origin", completion(&[CHAIN, "diamond"]))
            .await
            .unwrap();

        assert_complete(
            &dest,
            &remote,
            &[diamond.r, diamond.a, diamond.b, diamond.d],
        )
        .await;
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.changed_refs.len(), 2);
    });
}

/// A ref beside a revision chain operand of the same ref is a full pull of
/// the ref, in each order of the operands: each commit of the graph is
/// complete, no marker stays, and the pull requests each file one time.
#[test]
fn a_ref_beside_its_own_revision_chain_is_a_full_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-ref-beside");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let mut all = vec![graph.product, graph.release];
        all.extend([graph.role_mp, graph.uki, graph.media, graph.oci]);
        all.extend([graph.role_fe, graph.role_as]);
        for (tag, operands) in [
            ("ref-first", [BRANCH, SHORT]),
            ("ref-last", [SHORT, BRANCH]),
        ] {
            server.forget();
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            let report = dest
                .pull_with_report("origin", completion(&operands))
                .await
                .unwrap();

            assert_complete(&dest, &remote, &all).await;
            assert_eq!(markers(&dest), Vec::new(), "{tag}");
            let seen = server.seen();
            assert_eq!(seen.len(), server.seen_set().len(), "{tag}: {seen:?}");
            assert_eq!(
                path_states(&report.chains[0].1),
                [CommitState::Normal, CommitState::Normal],
                "{tag}"
            );
        }
    });
}

/// A commit of a path that is a recursive attachment of the final commit of
/// another operand becomes complete. With `CHAIN` and `SHORT`, release is the
/// final commit of `SHORT` and a step of `CHAIN`, so the pull completes
/// release and its attachments role_fe, role_mp, and role_as. Product stays
/// partial. The pull requests the commit object of release one time.
#[test]
fn a_path_commit_that_another_operand_completes_becomes_complete() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-promoted");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        let report = dest
            .pull_with_report("origin", completion(&[CHAIN, SHORT]))
            .await
            .unwrap();

        let mut complete = vec![graph.release, graph.role_fe, graph.role_as];
        complete.extend([graph.role_mp, graph.uki, graph.media, graph.oci]);
        assert_complete(&dest, &remote, &complete).await;
        assert_partial(&dest, &remote, &[graph.product]).await;
        assert_eq!(markers(&dest), pull_markers(&[graph.product]));
        for path in commit_requests(&graph.release) {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        let seen = server.seen();
        assert_eq!(seen.len(), server.seen_set().len(), "{seen:?}");
        let states: Vec<Vec<CommitState>> = report
            .chains
            .iter()
            .map(|(_, path)| path_states(path))
            .collect();
        assert_eq!(
            states,
            [
                vec![
                    CommitState::Partial,
                    CommitState::Normal,
                    CommitState::Normal
                ],
                vec![CommitState::Partial, CommitState::Normal],
            ]
        );
    });
}

/// A step that is an attachment of a full target is complete after the
/// pull. The ref `wrapper` names a copy of role_fe whose one attachment is
/// release. The pull completes release from the commit object that the walk
/// took, with no second request.
#[test]
fn a_step_that_a_full_target_names_becomes_complete() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-promoted-target");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let wrapper = store_with_field2(
            &remote,
            &graph.role_fe,
            &[("wrapped", graph.release.as_bytes())],
        )
        .await;
        let txn = remote.transaction().await.unwrap();
        txn.set_ref(&"wrapper".parse::<Ref>().unwrap(), Some(&wrapper));
        txn.commit().await.unwrap();
        summarize(&remote).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        dest.pull("origin", completion(&[CHAIN, "wrapper"]))
            .await
            .unwrap();

        let mut complete = vec![wrapper, graph.release, graph.role_fe, graph.role_as];
        complete.extend([graph.role_mp, graph.uki, graph.media, graph.oci]);
        assert_complete(&dest, &remote, &complete).await;
        assert_partial(&dest, &remote, &[graph.product]).await;
        assert_eq!(markers(&dest), pull_markers(&[graph.product]));
        for path in commit_requests(&graph.release) {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
    });
}

/// Under `MIRROR`, a revision chain operand writes the mirrored ref at
/// product, and product stays partial, with and without `COMMIT_ONLY`.
/// Without the flag the pull completes role_mp and its attachments.
#[test]
fn a_mirror_pull_of_a_revision_chain_holds_the_base_partial() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-mirror");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        for (tag, flags) in [
            ("commit-only", PullFlags::MIRROR | PullFlags::COMMIT_ONLY),
            ("complete", PullFlags::MIRROR),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

            dest.pull(
                "origin",
                PullOptions {
                    flags,
                    ..completion(&[CHAIN])
                },
            )
            .await
            .unwrap();

            assert_eq!(
                dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                    .await
                    .unwrap(),
                Some(graph.product),
                "{tag}"
            );
            assert!(dest.list_remote_refs().await.unwrap().is_empty(), "{tag}");
            assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
            let final_state = dest.commit_state(&graph.role_mp).await.unwrap();
            if tag == "complete" {
                assert_complete(
                    &dest,
                    &remote,
                    &[graph.role_mp, graph.uki, graph.media, graph.oci],
                )
                .await;
            } else {
                assert_eq!(final_state, CommitState::Partial);
            }
        }
    });
}

/// A selective pull over HTTP from a repository that a `MIRROR` completion
/// filled: the source holds product and release partial, and role_mp and its
/// attachments complete. A completion of the same operand from it completes
/// role_mp and its attachments.
#[test]
fn a_completion_from_a_repository_that_a_mirror_completion_filled() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-mirror-source");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let middle_dir = dir.path().join("middle");
        std::fs::create_dir(&middle_dir).unwrap();
        let middle = build_dest(&middle_dir, RepoMode::Archive, &server.url(), "").await;
        middle
            .pull(
                "origin",
                PullOptions {
                    flags: PullFlags::MIRROR,
                    ..completion(&[CHAIN])
                },
            )
            .await
            .unwrap();
        summarize(&middle).await;
        let mirror = RepoServer::start(middle.path(), false).await;
        let collection_chain = format!("@{ID}:{CHAIN}");
        let dest = build_dest(dir.path(), RepoMode::Archive, &mirror.url(), "").await;

        dest.pull("origin", completion(&[&collection_chain]))
            .await
            .unwrap();

        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
    });
}

/// A content object of role_mp whose bytes do not hash to its name fails the
/// completion with `Error::ChecksumMismatch`. The pull moves no ref and leaves
/// nothing.
#[test]
fn a_corrupt_content_object_of_the_final_tree_fails_the_completion() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-corrupt-content");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let wanted = content_checksums(&remote, &graph.role_mp).await[0];
        let other = content_checksums(&remote, &graph.oci).await[0];
        let other_bytes = std::fs::read(remote.path().join(filez_path(&other.to_hex()))).unwrap();
        server.tamper(&filez_path(&wanted.to_hex()), other_bytes);
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        let err = dest.pull("origin", completion(&[CHAIN])).await.unwrap_err();

        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == wanted),
            "{err:?}"
        );
        assert_left_nothing(&dest).await;
    });
}

/// A callback that refuses the final step fails the completion before the
/// pull requests an object below role_mp. The pull leaves nothing.
#[test]
fn a_refused_final_step_fails_the_completion_before_its_tree() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-refused-final");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull(
                "origin",
                PullOptions {
                    flags: PullFlags::NONE,
                    ..recording(&[CHAIN], &calls, Some(1))
                },
            )
            .await
            .unwrap_err();

        assert!(
            matches!(&err, Error::RevChainStepRefused { step: 1, commit, .. } if *commit == graph.role_mp),
            "{err:?}"
        );
        assert_eq!(tree_requests_of(&server, &remote, &graph.role_mp).await, 0);
        for commit in [graph.uki, graph.media, graph.oci] {
            assert_eq!(requests_of(&server, &commit), 0, "{commit}");
        }
        assert_left_nothing(&dest).await;
    });
}

/// `require_static_deltas` takes a revision chain operand with `COMMIT_ONLY`,
/// and with `disable_static_deltas`.
#[test]
fn require_static_deltas_takes_a_revision_chain_with_no_delta_to_fetch() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-deltas");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        for (tag, opts) in [
            (
                "commit-only",
                PullOptions {
                    require_static_deltas: true,
                    ..discovery(&[CHAIN])
                },
            ),
            (
                "disabled",
                PullOptions {
                    require_static_deltas: true,
                    disable_static_deltas: true,
                    ..completion(&[CHAIN])
                },
            ),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            let report = dest.pull_with_report("origin", opts).await.unwrap();
            assert_eq!(report.chains[0].1.commit, graph.role_mp, "{tag}");
        }
    });
}

/// Under a signature policy, a completion checks the signature of the base
/// alone. Product is signed with the trusted key, and no other commit is
/// signed. A completion of `CHAIN` completes role_mp and its attachments, and
/// a completion of `CHAIN` with `SHORT` also completes release and its
/// attachments.
#[test]
fn a_completion_checks_the_signature_of_the_base_alone() {
    block_on(async {
        let policy = format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        for (tag, operands) in [("chain", vec![CHAIN]), ("chain-short", vec![CHAIN, SHORT])] {
            let dir = TmpDir::new(&format!("pull-rev-chain-signed-complete-{tag}"));
            let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
            remote.sign_commit(&graph.product, &signer).await.unwrap();
            let server = RepoServer::start(&dir.path().join("remote"), false).await;
            let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), &policy).await;

            dest.pull("origin", completion(&operands)).await.unwrap();

            let mut complete = vec![graph.role_mp, graph.uki, graph.media, graph.oci];
            let mut partial = vec![graph.product];
            if tag == "chain" {
                partial.push(graph.release);
            } else {
                complete.extend([graph.release, graph.role_fe, graph.role_as]);
            }
            assert_complete(&dest, &remote, &complete).await;
            assert_partial(&dest, &remote, &partial).await;
            assert_eq!(markers(&dest), pull_markers(&partial), "{tag}");
        }
    });
}

/// Writes a static delta from scratch to each of `commits` in `remote`, and
/// writes the summary again.
async fn add_scratch_deltas(remote: &Repo, commits: &[Checksum]) {
    for commit in commits {
        remote
            .generate_static_delta(
                None,
                commit,
                &DeltaOptions {
                    timestamp: Some(FIXED_TS),
                    ..DeltaOptions::default()
                },
            )
            .await
            .unwrap();
    }
    summarize(remote).await;
}

/// Returns the number of requests of `server` for the delta index of
/// `commit` and for a file of the delta from scratch to `commit`.
fn delta_requests_of(server: &RepoServer, commit: &Checksum) -> usize {
    let index = delta_index_request_path(commit);
    let dir = format!("{}/", delta_request_dir(None, commit));
    server
        .seen()
        .iter()
        .filter(|path| **path == index || path.starts_with(&dir))
        .count()
}

/// A completion requests no delta index and no delta of the base and of a
/// commit between the base and the final commit, also when the remote has a
/// delta from scratch to product. The final commit role_mp takes no delta
/// from scratch: the pull reads its delta index, and requests no file of the
/// delta from scratch to role_mp. The attachment uki of role_mp takes its
/// delta from scratch by the rules of an attachment: the pull requests its
/// superblock, and no commit object and no tree of uki.
#[test]
fn a_completion_takes_no_delta_of_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-complete-deltas");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        add_scratch_deltas(&remote, &[graph.product, graph.role_mp, graph.uki]).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        let seen = server.seen();
        for commit in [graph.product, graph.release] {
            assert_eq!(delta_requests_of(&server, &commit), 0, "{commit}: {seen:?}");
        }
        assert_eq!(delta_requests_of(&server, &graph.role_mp), 1, "{seen:?}");
        assert_eq!(
            server.requests_for(&delta_index_request_path(&graph.role_mp)),
            1,
            "{seen:?}"
        );
        let superblock = format!("{}/superblock", delta_request_dir(None, &graph.uki));
        assert_eq!(server.requests_for(&superblock), 1, "{seen:?}");
        assert_eq!(server.requests_for(&meta_path(&graph.uki, "commit")), 0);
        assert_eq!(tree_requests_of(&server, &remote, &graph.uki).await, 0);
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
    });
}

/// A final commit that is also an attachment of a full target takes the
/// delta of that attachment. The destination holds `test/main` complete at
/// T1, whose attachment `boot/uki` is D1. The remote moves `test/main` to T2,
/// whose attachment `boot/uki` is D2, and publishes the delta from D1 to D2.
/// A pull of `test/main` with `test/main#boot/uki` requests the superblock of
/// that delta one time, and no tree of D2, as a pull of `test/main` alone
/// does. It requests the commit object of D2 one time, for the step of the
/// path, and the run of the attachments requests it no second time. D2 is
/// complete, and no marker stays.
#[test]
fn a_final_commit_that_a_full_target_names_takes_the_delta_of_an_attachment() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-final-delta");
        let base = dir.path();
        for sub in ["uki1", "uki2", "main1", "main2"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let remote = Repo::create(&base.join("remote"), CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let d1 = commit_tree(&remote, base, "uki1", "dep/uki", None, FIXED_TS).await;
        let d2 = commit_tree(&remote, base, "uki2", "dep/uki", Some(d1), FIXED_TS + 1).await;
        let t1 = commit_tree_related(
            &remote,
            base,
            "main1",
            "test/main",
            None,
            &[("boot/uki", d1)],
        )
        .await;
        let t2 = commit_tree_related(
            &remote,
            base,
            "main2",
            "test/main",
            Some(t1),
            &[("boot/uki", d2)],
        )
        .await;
        let set_main = async |commit: &Checksum| {
            let txn = remote.transaction().await.unwrap();
            txn.set_ref(&Ref::local("test/main"), Some(commit));
            txn.commit().await.unwrap();
            summarize(&remote).await;
        };
        set_main(&t1).await;
        let server = RepoServer::start(remote.path(), false).await;
        let mut dests = Vec::new();
        for tag in ["ref", "ref-and-chain"] {
            let at = base.join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            dest.pull("origin", completion(&["test/main"]))
                .await
                .unwrap();
            dests.push((tag, dest));
        }
        remote
            .generate_static_delta(
                Some(&d1),
                &d2,
                &DeltaOptions {
                    timestamp: Some(FIXED_TS),
                    ..DeltaOptions::default()
                },
            )
            .await
            .unwrap();
        set_main(&t2).await;
        let superblock = format!("{}/superblock", delta_request_dir(Some(&d1), &d2));

        for (tag, dest) in &dests {
            server.forget();
            let operands: &[&str] = if *tag == "ref" {
                &["test/main"]
            } else {
                &["test/main", "test/main#boot/uki"]
            };

            dest.pull("origin", completion(operands)).await.unwrap();

            let seen = server.seen();
            assert_eq!(server.requests_for(&superblock), 1, "{tag}: {seen:?}");
            let step = usize::from(*tag == "ref-and-chain");
            assert_eq!(
                server.requests_for(&meta_path(&d2, "commit")),
                step,
                "{tag}: {seen:?}"
            );
            assert_eq!(
                tree_requests_of(&server, &remote, &d2).await,
                0,
                "{tag}: {seen:?}"
            );
            assert_complete(dest, &remote, &[t2, d2]).await;
            assert_eq!(markers(dest), Vec::new(), "{tag}");
        }
    });
}

/// Returns the request path of the superblock of the static delta from
/// `from`, or from scratch, to `to`.
fn superblock(from: Option<&Checksum>, to: &Checksum) -> String {
    format!("{}/superblock", delta_request_dir(from, to))
}

/// Returns each request of `server` for a delta index or a file of a static
/// delta.
fn delta_paths(server: &RepoServer) -> Vec<String> {
    server
        .seen()
        .into_iter()
        .filter(|path| path.starts_with("deltas/") || path.starts_with("delta-indexes/"))
        .collect()
}

/// Returns the number of requests of `server` for the delta index of
/// `commit` and for a file of a static delta to `commit`, from scratch or
/// from a commit.
fn delta_requests_to(server: &RepoServer, commit: &Checksum) -> usize {
    let to = commit.to_base64_modified();
    delta_paths(server)
        .iter()
        .filter(|path| path.contains(&to[2..]))
        .count()
}

/// Returns the static deltas from the final commit of [`CHAIN`] in `graph`
/// and from each of its attachments to the same commit in `next`.
fn path_deltas(graph: &Graph, next: &Graph) -> Vec<(Option<Checksum>, Checksum)> {
    vec![
        (Some(graph.role_mp), next.role_mp),
        (Some(graph.uki), next.uki),
        (Some(graph.media), next.media),
        (Some(graph.oci), next.oci),
    ]
}

/// The remote of the tests of the static deltas of a path, after [`BRANCH`]
/// moved to a second graph.
struct Moved {
    remote: Repo,
    server: RepoServer,
    /// The first graph.
    graph: Graph,
    /// The second graph, whose product [`BRANCH`] names.
    next: Graph,
}

/// Builds the remote under `dir` and its server. For each tag of `complete`,
/// a destination under `dir/<tag>` completes [`CHAIN`] on the first graph.
/// For each tag of `fresh`, an empty destination comes under `dir/<tag>`.
/// The call then moves [`BRANCH`] to a second graph and forgets the requests
/// of the server. The destinations come in the order of `complete`, then of
/// `fresh`.
async fn moved(dir: &Path, complete: &[&str], fresh: &[&str]) -> (Moved, Vec<Repo>) {
    let (remote, graph) = graph_remote(dir, bindings(BRANCH, ID)).await;
    let server = RepoServer::start(&dir.join("remote"), false).await;
    let mut dests = Vec::new();
    for tag in complete.iter().chain(fresh) {
        let at = dir.join(tag);
        std::fs::create_dir(&at).unwrap();
        let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
        if complete.contains(tag) {
            dest.pull("origin", completion(&[CHAIN])).await.unwrap();
        }
        dests.push(dest);
    }
    let next = move_branch(&remote, dir).await;
    server.forget();
    (
        Moved {
            remote,
            server,
            graph,
            next,
        },
        dests,
    )
}

/// The base moves on the remote, and the remote publishes the static delta
/// from the final commit role_mp of the old path, and from each of its
/// attachments, to the same commit of the new path. A completion of
/// [`CHAIN`] in a destination that holds the old path complete takes each
/// delta: it requests each superblock one time and no tree of the four new
/// commits. It requests the commit object of the new role_mp one time, for
/// the step of the path, and no commit object of a commit that a delta
/// carries. The new role_mp and its attachments are complete, the new
/// product and release are partial, and the markers of the old and the new
/// path stay.
#[test]
fn an_update_of_the_base_takes_the_delta_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-update-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        let deltas = path_deltas(graph, next);
        add_deltas(remote, &deltas).await;
        server.forget();

        let report = dest
            .pull_with_report("origin", completion(&[CHAIN]))
            .await
            .unwrap();

        let seen = server.seen();
        for (from, to) in &deltas {
            assert_eq!(
                server.requests_for(&superblock(from.as_ref(), to)),
                1,
                "{to}: {seen:?}"
            );
            assert_eq!(tree_requests_of(server, remote, to).await, 0, "{to}");
        }
        assert_eq!(server.requests_for(&meta_path(&next.role_mp, "commit")), 1);
        for commit in [next.uki, next.media, next.oci] {
            assert_eq!(server.requests_for(&meta_path(&commit, "commit")), 0);
        }
        assert_complete(
            dest,
            remote,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
        assert_partial(dest, remote, &[next.product, next.release]).await;
        assert_eq!(
            markers(dest),
            pull_markers(&[graph.product, graph.release, next.product, next.release])
        );
        assert_eq!(report.chains[0].1.commit, next.role_mp);
        assert_eq!(
            dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(next.product)
        );
    });
}

/// The remote publishes static deltas to the new product and release, from
/// the old commits and from scratch, with the deltas of the final commit and
/// its attachments. A completion of [`CHAIN`] requests no delta index and no
/// file of a delta to the new product and release, and takes the delta of
/// the new role_mp.
#[test]
fn the_pull_requests_no_delta_for_the_base_and_an_intermediate_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-no-base-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        let mut deltas = path_deltas(graph, next);
        deltas.extend([
            (Some(graph.product), next.product),
            (Some(graph.release), next.release),
            (None, next.product),
            (None, next.release),
        ]);
        add_deltas(remote, &deltas).await;
        server.forget();

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        let seen = server.seen();
        for commit in [next.product, next.release] {
            assert_eq!(delta_requests_to(server, &commit), 0, "{commit}: {seen:?}");
        }
        assert_eq!(
            server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
            1,
            "{seen:?}"
        );
        assert_partial(dest, remote, &[next.product, next.release]).await;
        assert_complete(dest, remote, &[next.role_mp]).await;
    });
}

/// An empty destination has no old path. The remote publishes the delta
/// from the old role_mp to the new role_mp, and the destination does not
/// hold the old role_mp, so a completion of [`CHAIN`] takes the new role_mp
/// as loose objects: it requests no superblock of a delta to it, and
/// requests each object of its tree one time.
#[test]
fn no_local_old_path_gives_loose_objects() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-no-old-path");
        let (moved, dests) = moved(dir.path(), &[], &["dest"]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        add_deltas(remote, &[(Some(graph.role_mp), next.role_mp)]).await;
        server.forget();

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        let seen = server.seen();
        assert_eq!(
            server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
            0,
            "{seen:?}"
        );
        assert_eq!(
            server.requests_for(&delta_index_request_path(&next.role_mp)),
            1,
            "{seen:?}"
        );
        for path in tree_requests(remote, &next.role_mp).await {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        assert_complete(dest, remote, &[next.role_mp]).await;
    });
}

/// Writes the delta index of each commit with a static delta in `remote`, and
/// sets `indexed-deltas=true` in its `config`. A pull of a `CHECKSUM` head
/// reads no summary, and then reads the delta indexes.
async fn index_deltas(remote: &Repo) {
    let config = remote.path().join("config");
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text.replacen("[core]\n", "[core]\nindexed-deltas=true\n", 1);
    std::fs::write(&config, text).unwrap();
    remote.reindex_static_deltas().await.unwrap();
}

/// Writes into `dest` a copy of the old product whose release names role_mp
/// under the entries `role` instead of [`GRAPH_MP`], and moves the ref of
/// [`BRANCH`] to the copy.
async fn rewrite_old_path(dest: &Repo, graph: &Graph, role: &[(&str, &Checksum)]) {
    let entries: Vec<(&str, &[u8])> = role
        .iter()
        .map(|(name, commit)| (*name, commit.as_bytes().as_slice()))
        .collect();
    let release = store_with_field2(dest, &graph.release, &entries).await;
    let product =
        store_with_field2(dest, &graph.product, &[(GRAPH_RELEASE, release.as_bytes())]).await;
    let txn = dest.transaction().await.unwrap();
    txn.set_ref(&Ref::remote("origin", BRANCH), Some(&product));
    txn.commit().await.unwrap();
}

/// An operand with no old path takes the delta of its final commit from a
/// commit that the destination holds complete, and gives the attachments of
/// the final commit no pair. Each destination holds the old path of
/// [`CHAIN`] complete. The remote publishes the delta from the old role_mp
/// to the new role_mp, and the delta from scratch to the new uki.
///
/// - With the old path, the final commit takes the delta from the old
///   role_mp. The new uki pairs with the old uki, which the destination
///   holds complete, so it takes no delta from scratch and comes as loose
///   objects.
/// - An old release with no entry `role/mp`, an old release with two such
///   entries, and a `CHECKSUM` head give no old path. The final commit takes
///   the delta from the old role_mp, which the destination holds complete.
///   The new uki has no pair, so it takes the delta from scratch. A
///   `CHECKSUM` head reads no summary, so for that case the remote writes
///   its delta indexes and its `config` states `indexed-deltas=true`. The
///   pull then reads the delta index of each commit.
#[test]
fn an_operand_with_no_old_path_takes_a_delta_from_a_held_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-no-old-path-held");
        let tags = ["old-path", "missing", "duplicate", "checksum"];
        let (moved, dests) = moved(dir.path(), &tags, &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(
            remote,
            &[(Some(graph.role_mp), next.role_mp), (None, next.uki)],
        )
        .await;
        rewrite_old_path(&dests[1], graph, &[(GRAPH_FE, &graph.role_fe)]).await;
        rewrite_old_path(
            &dests[2],
            graph,
            &[(GRAPH_MP, &graph.role_mp), (GRAPH_MP, &graph.role_fe)],
        )
        .await;
        let pinned = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);
        for (tag, dest) in tags.iter().zip(&dests) {
            let operand = if *tag == "checksum" {
                index_deltas(remote).await;
                &pinned
            } else {
                CHAIN
            };
            server.forget();

            dest.pull("origin", completion(&[operand])).await.unwrap();

            let seen = server.seen();
            assert_eq!(
                server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
                1,
                "{tag}: {seen:?}"
            );
            assert_eq!(
                tree_requests_of(server, remote, &next.role_mp).await,
                0,
                "{tag}"
            );
            let scratch = usize::from(*tag != "old-path");
            assert_eq!(
                server.requests_for(&superblock(None, &next.uki)),
                scratch,
                "{tag}: {seen:?}"
            );
            assert_eq!(
                tree_requests_of(server, remote, &next.uki).await,
                tree_requests(remote, &next.uki).await.len() * (1 - scratch),
                "{tag}"
            );
            assert_complete(
                dest,
                remote,
                &[next.role_mp, next.uki, next.media, next.oci],
            )
            .await;
        }
    });
}

/// A discovery leaves the old final role_mp partial. A completion of
/// [`CHAIN`] after the base moves has no old final commit held complete, and
/// the destination holds no commit complete that a delta to the new role_mp
/// starts from. So the new role_mp comes as loose objects: the pull
/// requests no superblock of the delta from the old role_mp, and requests
/// each object of its tree one time. The attachments of the new role_mp
/// still pair below the partial old role_mp: the destination holds the old
/// uki complete, so the new uki takes no delta from scratch and comes as
/// loose objects.
#[test]
fn an_old_final_commit_held_partial_gives_loose_objects() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-old-final-partial");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
        dest.pull("origin", completion(&[&graph.uki.to_hex()]))
            .await
            .unwrap();
        let next = move_branch(&remote, dir.path()).await;
        add_deltas(
            &remote,
            &[(Some(graph.role_mp), next.role_mp), (None, next.uki)],
        )
        .await;
        server.forget();

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        let seen = server.seen();
        for (from, to) in [(Some(&graph.role_mp), &next.role_mp), (None, &next.uki)] {
            assert_eq!(
                server.requests_for(&superblock(from, to)),
                0,
                "{to}: {seen:?}"
            );
            for path in tree_requests(&remote, to).await {
                assert_eq!(server.requests_for(&path), 1, "{path}");
            }
        }
        assert_complete(
            &dest,
            &remote,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.role_mp]).await;
    });
}

/// Under `require_static_deltas`, a completion of [`CHAIN`] in a destination
/// that holds the old path complete takes the delta of the new role_mp and
/// of each attachment, and passes. A second completion passes with no
/// request of a delta: the destination holds the final commit complete.
#[test]
fn require_static_deltas_takes_the_delta_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-final-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        let deltas = path_deltas(graph, next);
        add_deltas(remote, &deltas).await;
        server.forget();
        let require = || PullOptions {
            require_static_deltas: true,
            ..completion(&[CHAIN])
        };

        dest.pull("origin", require()).await.unwrap();

        for (from, to) in &deltas {
            assert_eq!(server.requests_for(&superblock(from.as_ref(), to)), 1);
        }
        assert_complete(
            dest,
            remote,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;

        server.forget();
        dest.pull("origin", require()).await.unwrap();
        assert_eq!(delta_paths(server), Vec::<String>::new());
    });
}

/// Under `require_static_deltas`, a completion fails with [`Error::Pull`]
/// that names the operand and the new role_mp when the final commit has no
/// delta:
///
/// - The destination holds the old path complete, and the remote publishes
///   the deltas of the attachments alone.
/// - The destination is empty, so it holds no commit that a delta of the
///   path starts from.
/// - A `CHECKSUM` head reads no summary, and the remote states no delta
///   index, so nothing advertises a delta.
/// - The remote publishes the delta from scratch to the new role_mp alone. A
///   final commit takes no delta from scratch, so that delta counts as none.
///
/// The pull moves no ref, keeps no commit object of the new path, and keeps
/// the markers of before the pull.
#[test]
fn require_static_deltas_fails_with_no_delta_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-no-final-delta");
        let (moved, dests) = moved(dir.path(), &["held"], &["fresh", "checksum", "scratch"]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let mut deltas = path_deltas(graph, next);
        deltas.remove(0);
        deltas.push((None, next.role_mp));
        let pinned = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);
        for (tag, dest) in ["held", "fresh", "checksum", "scratch"].iter().zip(&dests) {
            let published = match *tag {
                "held" => &deltas[..3],
                "fresh" => &path_deltas(graph, next)[..],
                "checksum" => &[][..],
                _ => &deltas[3..],
            };
            std::fs::remove_dir_all(remote.path().join("deltas")).ok();
            std::fs::remove_dir_all(remote.path().join("delta-indexes")).ok();
            add_deltas(remote, published).await;
            server.forget();
            let operand = if *tag == "checksum" { &pinned } else { CHAIN };

            let err = dest
                .pull(
                    "origin",
                    PullOptions {
                        require_static_deltas: true,
                        ..completion(&[operand])
                    },
                )
                .await
                .unwrap_err();

            let expected = format!(
                "Static deltas required, but none found for {operand} to {}",
                next.role_mp
            );
            assert!(
                matches!(&err, Error::Pull(text) if *text == expected),
                "{tag}: {err:?}"
            );
            let held = *tag == "held";
            assert_eq!(
                dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                    .await
                    .unwrap(),
                held.then_some(graph.product),
                "{tag}"
            );
            for commit in [next.product, next.release, next.role_mp] {
                assert!(
                    !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                    "{tag}: {commit}"
                );
            }
            let kept = if held {
                pull_markers(&[graph.product, graph.release])
            } else {
                Vec::new()
            };
            assert_eq!(markers(dest), kept, "{tag}");
        }
    });
}

/// A discovery of [`CHAIN`] requests no delta index and no file of a delta,
/// also under `require_static_deltas`, also when the remote publishes a
/// delta to each commit of the new path, from the old commit and from
/// scratch.
#[test]
fn a_discovery_requests_no_delta() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-discovery-no-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let mut deltas = path_deltas(graph, next);
        for commit in [next.product, next.release, next.role_mp] {
            deltas.push((None, commit));
        }
        deltas.extend([
            (Some(graph.product), next.product),
            (Some(graph.release), next.release),
        ]);
        add_deltas(remote, &deltas).await;
        for require in [false, true] {
            server.forget();
            dests[0]
                .pull(
                    "origin",
                    PullOptions {
                        require_static_deltas: require,
                        ..discovery(&[CHAIN])
                    },
                )
                .await
                .unwrap();
            assert_eq!(delta_paths(server), Vec::<String>::new(), "{require}");
        }
    });
}

/// The remote publishes deltas to the new role_fe and role_as, the siblings
/// of role_mp, from the old commits and from scratch. A completion of
/// [`CHAIN`] requests no delta index and no file of a delta to a sibling,
/// requests no commit object of a sibling, and stores no content object of
/// a sibling.
#[test]
fn the_pull_requests_no_delta_and_no_object_of_a_sibling() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-no-sibling-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        let mut deltas = path_deltas(graph, next);
        deltas.extend([
            (Some(graph.role_fe), next.role_fe),
            (Some(graph.role_as), next.role_as),
            (None, next.role_fe),
            (None, next.role_as),
        ]);
        add_deltas(remote, &deltas).await;
        server.forget();

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();

        for commit in [next.role_fe, next.role_as] {
            assert_eq!(delta_requests_to(server, &commit), 0, "{commit}");
            assert_eq!(requests_of(server, &commit), 0, "{commit}");
            assert!(!dest.has_object(ObjectType::Commit, &commit).await.unwrap());
            for content in content_checksums(remote, &commit).await {
                assert!(!dest.has_object(ObjectType::File, &content).await.unwrap());
            }
        }
        assert_complete(dest, remote, &[next.role_mp]).await;
    });
}

/// A destination completes [`CHAIN`] on the first graph, and discovers it
/// again after the base moves, so its ref names the new product. A
/// completion of [`CHAIN`], and of the pinned form `CHECKSUM#...` of the new
/// path, has no old final commit held complete. It takes the delta from the
/// old role_mp, which the destination holds complete, through the step
/// `<c>-<to>` of the search. The pinned form reads no summary, so the remote
/// writes its delta indexes, as [`index_deltas`] states.
#[test]
fn a_completion_after_a_discovery_takes_a_delta_from_a_held_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-discovered-delta");
        let (moved, dests) = moved(dir.path(), &["plain", "pinned"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(remote, &[(Some(graph.role_mp), next.role_mp)]).await;
        index_deltas(remote).await;
        let pinned = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);
        for (operand, dest) in [CHAIN, &pinned].iter().zip(&dests) {
            dest.pull("origin", discovery(&[CHAIN])).await.unwrap();
            server.forget();

            dest.pull("origin", completion(&[operand])).await.unwrap();

            let seen = server.seen();
            assert_eq!(
                server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
                1,
                "{operand}: {seen:?}"
            );
            assert_eq!(
                tree_requests_of(server, remote, &next.role_mp).await,
                0,
                "{operand}"
            );
            assert_complete(dest, remote, &[next.role_mp]).await;
        }
    });
}

/// With no summary, no delta index, and no list, nothing advertises a
/// delta. The remote publishes the delta from the old role_mp and the delta
/// from scratch to the new role_mp, and each destination holds the old path
/// complete.
///
/// - A `CHECKSUM` head reads no summary and has no old path. The pull makes
///   no search for the new role_mp, so it requests no file of a delta to it
///   and fetches it as loose objects.
/// - A plain operand from a remote with no summary has the old final commit
///   held complete. The pull requests the delta from it by name, as for an
///   attachment, and takes it.
#[test]
fn a_pull_with_no_advertised_delta_requests_no_delta_from_scratch_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-unlisted-delta");
        let (moved, dests) = moved(dir.path(), &["checksum", "plain"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(
            remote,
            &[(Some(graph.role_mp), next.role_mp), (None, next.role_mp)],
        )
        .await;
        let pinned = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);

        server.forget();
        dests[0]
            .pull("origin", completion(&[&pinned]))
            .await
            .unwrap();
        let seen = server.seen();
        assert!(
            !seen.iter().any(|path| path.starts_with("summary")),
            "{seen:?}"
        );
        assert_eq!(delta_requests_to(server, &next.role_mp), 0, "{seen:?}");
        for path in tree_requests(remote, &next.role_mp).await {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        assert_complete(&dests[0], remote, &[next.role_mp]).await;

        for name in ["summary", "summary.sig"] {
            std::fs::remove_file(remote.path().join(name)).ok();
        }
        server.forget();
        dests[1].pull("origin", completion(&[CHAIN])).await.unwrap();
        let seen = server.seen();
        assert_eq!(
            server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
            1,
            "{seen:?}"
        );
        assert_eq!(
            server.requests_for(&superblock(None, &next.role_mp)),
            0,
            "{seen:?}"
        );
        assert_eq!(tree_requests_of(server, remote, &next.role_mp).await, 0);
        assert_complete(&dests[1], remote, &[next.role_mp]).await;
    });
}

/// Under `require_static_deltas`, a destination that holds the old path of
/// [`CHAIN`] complete pulls the new path from a remote that publishes the
/// delta from scratch to the new role_mp alone, with the deltas of the
/// attachments. The old final commit is held complete, so the delta from
/// scratch counts as found: the pull passes, requests no file of that delta,
/// and fetches the tree of the new role_mp as loose objects.
#[test]
fn require_static_deltas_passes_with_a_held_old_final_commit_and_a_delta_from_scratch() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-scratch-held");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        let mut deltas = path_deltas(graph, next);
        deltas[0] = (None, next.role_mp);
        add_deltas(remote, &deltas).await;
        server.forget();

        dest.pull(
            "origin",
            PullOptions {
                require_static_deltas: true,
                ..completion(&[CHAIN])
            },
        )
        .await
        .unwrap();

        let seen = server.seen();
        assert_eq!(
            server.requests_for(&superblock(None, &next.role_mp)),
            0,
            "{seen:?}"
        );
        assert!(
            tree_requests_of(server, remote, &next.role_mp).await > 0,
            "{seen:?}"
        );
        for (from, to) in &deltas[1..] {
            assert_eq!(
                server.requests_for(&superblock(from.as_ref(), to)),
                1,
                "{to}: {seen:?}"
            );
        }
        assert_complete(
            dest,
            remote,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
    });
}

/// Returns the operand `channels/beta@<release>#role/mp`: a second operand
/// whose final commit is the role_mp of `release`, with the target
/// `channels/beta`.
fn beta_operand(release: &Checksum) -> String {
    format!("channels/beta@{release}#{GRAPH_MP}")
}

/// Writes into `dest` a copy of the old release whose entry [`GRAPH_MP`]
/// names `role_mp`, and sets the remote ref `origin:channels/beta` of `dest`
/// to the copy. The old path of [`beta_operand`] then ends at `role_mp`.
async fn beta_old_path(dest: &Repo, graph: &Graph, role_mp: &Checksum) {
    let release = store_with_field2(dest, &graph.release, &[(GRAPH_MP, role_mp.as_bytes())]).await;
    let txn = dest.transaction().await.unwrap();
    txn.set_ref(&Ref::remote("origin", "channels/beta"), Some(&release));
    txn.commit().await.unwrap();
}

/// Two operands have the new role_mp as their final commit, and their old
/// final commits differ: the old role_mp for [`CHAIN`], and the old uki for
/// [`beta_operand`]. The destination holds both complete. The remote
/// publishes the delta from each of them to the new role_mp. The first
/// operand, in the order of the operands, gives the `from`: the pull
/// requests the superblock of its delta alone.
#[test]
fn the_first_operand_with_an_old_final_commit_held_complete_gives_the_from() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-two-old-finals");
        let (moved, dests) = moved(dir.path(), &["chain-first", "beta-first"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(
            remote,
            &[
                (Some(graph.role_mp), next.role_mp),
                (Some(graph.uki), next.role_mp),
            ],
        )
        .await;
        let beta = beta_operand(&next.release);
        for dest in &dests {
            beta_old_path(dest, graph, &graph.uki).await;
        }
        for (first, dest) in [graph.role_mp, graph.uki].iter().zip(&dests) {
            let operands: [&str; 2] = if *first == graph.role_mp {
                [CHAIN, &beta]
            } else {
                [&beta, CHAIN]
            };
            server.forget();

            dest.pull("origin", completion(&operands)).await.unwrap();

            let seen = server.seen();
            for from in [graph.role_mp, graph.uki] {
                assert_eq!(
                    server.requests_for(&superblock(Some(&from), &next.role_mp)),
                    usize::from(from == *first),
                    "{operands:?}: {seen:?}"
                );
            }
            assert_eq!(
                tree_requests_of(server, remote, &next.role_mp).await,
                0,
                "{operands:?}"
            );
            assert_complete(dest, remote, &[next.role_mp]).await;
        }
    });
}

/// Under `require_static_deltas`, two operands have the new role_mp as
/// their final commit, an empty destination holds no old final commit, and
/// the remote publishes no delta to the new role_mp. The error names the
/// first of the two operands, in the order of the operands.
#[test]
fn the_error_of_a_final_commit_with_no_delta_names_its_first_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-first-operand");
        let (moved, dests) = moved(dir.path(), &[], &["chain-first", "beta-first"]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(remote, &path_deltas(graph, next)[1..]).await;
        let beta = beta_operand(&next.release);
        for (first, dest) in [CHAIN, &beta].iter().zip(&dests) {
            let operands: [&str; 2] = if *first == CHAIN {
                [CHAIN, &beta]
            } else {
                [&beta, CHAIN]
            };
            server.forget();

            let err = dest
                .pull(
                    "origin",
                    PullOptions {
                        require_static_deltas: true,
                        ..completion(&operands)
                    },
                )
                .await
                .unwrap_err();

            let expected = format!(
                "Static deltas required, but none found for {first} to {}",
                next.role_mp
            );
            assert!(
                matches!(&err, Error::Pull(text) if *text == expected),
                "{operands:?}: {err:?}"
            );
        }
    });
}

/// An old path through a commit that the destination does not hold, and an
/// old path through a commit whose field 2 does not decode, give no old
/// path, and the pull passes. Each destination holds the old path of
/// [`CHAIN`] complete, and its ref names a copy of the old product: one
/// whose entry `release/appliance` names an absent commit, and one whose
/// field 2 does not decode. The remote publishes the delta from the old
/// role_mp to the new role_mp, and the delta from scratch to the new uki.
/// The final commit takes the delta from the old role_mp, which the
/// destination holds complete. The new uki has no pair, so it takes the
/// delta from scratch.
#[test]
fn an_absent_commit_and_an_undecodable_field_2_give_no_old_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-old-path-defects");
        let tags = ["absent", "undecodable"];
        let (moved, dests) = moved(dir.path(), &tags, &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        add_deltas(
            remote,
            &[(Some(graph.role_mp), next.role_mp), (None, next.uki)],
        )
        .await;
        let absent = Checksum::from_bytes([0xab; 32]);
        let products = [
            store_with_field2(
                &dests[0],
                &graph.product,
                &[(GRAPH_RELEASE, absent.as_bytes())],
            )
            .await,
            store_with_undecodable_field2(&dests[1], &graph.product).await,
        ];
        for ((tag, dest), product) in tags.iter().zip(&dests).zip(&products) {
            assert!(!dest.has_object(ObjectType::Commit, &absent).await.unwrap());
            let txn = dest.transaction().await.unwrap();
            txn.set_ref(&Ref::remote("origin", BRANCH), Some(product));
            txn.commit().await.unwrap();
            server.forget();

            dest.pull("origin", completion(&[CHAIN])).await.unwrap();

            let seen = server.seen();
            assert_eq!(
                server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
                1,
                "{tag}: {seen:?}"
            );
            assert_eq!(
                server.requests_for(&superblock(None, &next.uki)),
                1,
                "{tag}: {seen:?}"
            );
            assert_complete(
                dest,
                remote,
                &[next.role_mp, next.uki, next.media, next.oci],
            )
            .await;
        }
    });
}

/// A pull with `no_ref_writes` walks the old path from the ref that it does
/// not write. The destination holds the old path of [`CHAIN`] complete. The
/// remote publishes the delta from the old role_mp to the new role_mp, and
/// the delta from scratch to the new uki. The new role_mp takes the delta
/// from the old role_mp. The new uki pairs with the old uki below the old
/// final commit, which the destination holds complete, so it takes no delta
/// from scratch. The ref stays at the old product.
#[test]
fn a_pull_with_no_ref_writes_walks_the_old_path_of_its_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-no-ref-writes-delta");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        add_deltas(
            remote,
            &[(Some(graph.role_mp), next.role_mp), (None, next.uki)],
        )
        .await;
        server.forget();

        dest.pull(
            "origin",
            PullOptions {
                no_ref_writes: true,
                ..completion(&[CHAIN])
            },
        )
        .await
        .unwrap();

        let seen = server.seen();
        assert_eq!(
            server.requests_for(&superblock(Some(&graph.role_mp), &next.role_mp)),
            1,
            "{seen:?}"
        );
        assert_eq!(
            server.requests_for(&superblock(None, &next.uki)),
            0,
            "{seen:?}"
        );
        for path in tree_requests(remote, &next.uki).await {
            assert_eq!(server.requests_for(&path), 1, "{path}");
        }
        assert_eq!(
            dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
        assert_complete(dest, remote, &[next.role_mp, next.uki]).await;
    });
}

/// Under `require_static_deltas`, the check of a final commit comes after
/// the runs of the attachments. An empty destination pulls `test/main` and
/// `test/main#boot/uki`. The final commit D of the revision chain is the
/// attachment `boot/uki` of the target, and the remote publishes the delta
/// from scratch to the target and to D alone. The run of the first level of
/// attachments reaches D, and D takes the delta from scratch by the rules of
/// an attachment, so the pull passes. A check of the final commits before
/// that run finds no delta that a final commit takes, and fails the pull.
#[test]
fn require_static_deltas_checks_a_final_commit_after_the_runs_of_the_attachments() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-after-levels");
        let base = dir.path();
        for sub in ["uki", "main"] {
            build_tree(&base.join(sub), format!("{sub}\n").as_bytes());
        }
        let remote = Repo::create(&base.join("remote"), CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let d = commit_tree(&remote, base, "uki", "dep/uki", None, FIXED_TS).await;
        let t =
            commit_tree_related(&remote, base, "main", "test/main", None, &[("boot/uki", d)]).await;
        add_deltas(&remote, &[(None, t), (None, d)]).await;
        let server = RepoServer::start(remote.path(), false).await;
        let dest = build_dest(base, RepoMode::Archive, &server.url(), "").await;

        dest.pull(
            "origin",
            PullOptions {
                require_static_deltas: true,
                ..completion(&["test/main", "test/main#boot/uki"])
            },
        )
        .await
        .unwrap();

        let seen = server.seen();
        assert_eq!(server.requests_for(&superblock(None, &d)), 1, "{seen:?}");
        assert_eq!(tree_requests_of(&server, &remote, &d).await, 0, "{seen:?}");
        assert_complete(&dest, &remote, &[t, d]).await;
    });
}

/// Under `require_static_deltas`, with no summary, no delta index, and no
/// list, a final commit with no old final commit held complete fails the
/// pull before the search for the delta of another final commit. The
/// destination holds the old path of [`CHAIN`] complete, and its collection
/// ref `(ID, channels/stable)` names the old product. The operand
/// `@ID:channels/stable@<product>#release/appliance#role/mp` has the old
/// role_mp as its old final commit, and the remote publishes the delta from
/// it. The operand `<product>#release/appliance` has no ref, so its final
/// commit, the new release, has no `from`. Each operand names its commit, so
/// the pull reads no summary. It fails with the error that names the second
/// operand, and requests no delta index and no file of a delta.
#[test]
fn a_final_commit_with_no_advertised_delta_fails_before_a_superblock_request() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-require-unlisted");
        let (moved, dests) = moved(dir.path(), &["dest"], &[]).await;
        let Moved {
            remote,
            server,
            graph,
            next,
        } = &moved;
        let dest = &dests[0];
        add_deltas(remote, &[(Some(graph.role_mp), next.role_mp)]).await;
        let txn = dest.transaction().await.unwrap();
        txn.set_ref(&Ref::collection(ID, BRANCH), Some(&graph.product));
        txn.commit().await.unwrap();
        let pinned = format!("@{ID}:{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}", next.product);
        let bare = format!("{}#{GRAPH_RELEASE}", next.product);
        server.forget();

        let err = dest
            .pull(
                "origin",
                PullOptions {
                    require_static_deltas: true,
                    ..completion(&[&pinned, &bare])
                },
            )
            .await
            .unwrap_err();

        let expected = format!(
            "Static deltas required, but none found for {bare} to {}",
            next.release
        );
        assert!(
            matches!(&err, Error::Pull(text) if *text == expected),
            "{err:?}"
        );
        let seen = server.seen();
        assert!(
            !seen.iter().any(|path| path.starts_with("summary")),
            "{seen:?}"
        );
        assert_eq!(delta_paths(server), Vec::<String>::new(), "{seen:?}");
    });
}

/// Returns the options of a prune with `refs_only`.
fn refs_only() -> PruneOptions {
    PruneOptions {
        refs_only: true,
        ..PruneOptions::new()
    }
}

/// A completion with a local, a remote, and a collection hold ref writes the
/// hold ref at product with `no_ref_writes`, and the local hold ref also
/// without `no_ref_writes`. The ref file is at the path of its kind. The
/// tracking ref is written without `no_ref_writes` alone. The report lists the
/// hold ref as a changed ref, and the resolver gives the path of the report
/// from the hold ref. Product and release keep the marker of the pull. A
/// completion with `Repo::pull_with_session` writes the hold ref at product
/// too, and no other ref.
#[test]
fn a_hold_ref_of_each_kind_names_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-kinds");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let tracking = Ref::remote("origin", BRANCH);
        for (tag, hold, file) in [
            ("local", Ref::local(HOLD), format!("refs/heads/{HOLD}")),
            (
                "remote",
                Ref::remote("staged", BRANCH),
                format!("refs/remotes/staged/{BRANCH}"),
            ),
            (
                "collection",
                Ref::collection(HOLD_ID, HOLD),
                format!("refs/mirrors/{HOLD_ID}/{HOLD}"),
            ),
        ] {
            let runs: &[bool] = if tag == "local" {
                &[true, false]
            } else {
                &[true]
            };
            for &no_ref_writes in runs {
                let tag = format!("{tag}-{no_ref_writes}");
                let at = dir.path().join(&tag);
                std::fs::create_dir(&at).unwrap();
                let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;

                let report = dest
                    .pull_with_report(
                        "origin",
                        holding(&hold, no_ref_writes, completion(&[CHAIN])),
                    )
                    .await
                    .unwrap();

                assert_eq!(
                    dest.resolve_ref_tip(&hold).await.unwrap(),
                    Some(graph.product),
                    "{tag}"
                );
                assert_eq!(
                    std::fs::read_to_string(dest.path().join(&file)).unwrap(),
                    format!("{}\n", graph.product),
                    "{tag}"
                );
                assert_eq!(
                    dest.resolve_ref_tip(&tracking).await.unwrap(),
                    (!no_ref_writes).then_some(graph.product),
                    "{tag}"
                );
                let changed: Vec<&Ref> = report.changed_refs.iter().map(|c| &c.name).collect();
                if no_ref_writes {
                    assert_eq!(changed, [&hold], "{tag}");
                } else {
                    assert_eq!(changed, [&tracking, &hold], "{tag}");
                }
                let (_, path) = &report.chains[0];
                assert_eq!(path.base, RevChainBase::Ref(tracking.clone()), "{tag}");
                let held = dest.resolve_rev_chain(&held_chain(&hold)).await.unwrap();
                assert_eq!(held.base_commit, graph.product, "{tag}");
                assert_eq!(held.commit, graph.role_mp, "{tag}");
                assert_eq!(held.steps, path.steps, "{tag}");
                assert_eq!(
                    markers(&dest),
                    pull_markers(&[graph.product, graph.release]),
                    "{tag}"
                );
            }
        }

        let at = dir.path().join("session");
        std::fs::create_dir(&at).unwrap();
        let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::local(HOLD);
        dest.pull_with_session(
            http_session(&server).await,
            PullTrust::unverified(),
            holding(&hold, true, completion(&[CHAIN])),
        )
        .await
        .unwrap();
        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert_eq!(
            dest.list_refs(None).await.unwrap(),
            [(HOLD.to_owned(), graph.product)]
        );
        assert!(dest.list_remote_refs().await.unwrap().is_empty());
    });
}

/// A hold ref names the commit of an operand with no entry, a `CHECKSUM`
/// operand, and a `CHECKSUM` head, and the base commit of a revision chain
/// operand under `MIRROR`. These pulls write no other ref under
/// `no_ref_writes`.
#[test]
fn a_hold_ref_names_the_commit_of_each_form_of_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-forms");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let hold = Ref::local(HOLD);
        let checksum = graph.product.to_hex();
        let checksum_head = format!("{checksum}#{GRAPH_RELEASE}#{GRAPH_MP}");
        for (tag, operand, flags) in [
            ("ref", BRANCH, PullFlags::empty()),
            ("checksum", checksum.as_str(), PullFlags::empty()),
            ("checksum-head", checksum_head.as_str(), PullFlags::empty()),
            ("mirror", CHAIN, PullFlags::MIRROR),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            let opts = PullOptions {
                flags,
                ..holding(&hold, true, completion(&[operand]))
            };

            let report = dest.pull_with_report("origin", opts).await.unwrap();

            assert_eq!(
                dest.list_refs(None).await.unwrap(),
                [(HOLD.to_owned(), graph.product)],
                "{tag}"
            );
            assert!(dest.list_remote_refs().await.unwrap().is_empty(), "{tag}");
            let changed: Vec<&Ref> = report.changed_refs.iter().map(|c| &c.name).collect();
            assert_eq!(changed, [&hold], "{tag}");
            if tag == "checksum-head" || tag == "mirror" {
                assert_complete(&dest, &remote, &[graph.role_mp]).await;
                assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
            } else {
                assert_complete(&dest, &remote, &[graph.product]).await;
            }
        }
    });
}

/// A hold ref that is the tracking ref of the operand is written one time,
/// and the report lists it one time.
#[test]
fn a_hold_ref_equal_to_the_tracking_ref_is_one_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-tracking");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let tracking = Ref::remote("origin", BRANCH);

        let report = dest
            .pull_with_report("origin", holding(&tracking, false, completion(&[CHAIN])))
            .await
            .unwrap();

        let changed: Vec<&Ref> = report.changed_refs.iter().map(|c| &c.name).collect();
        assert_eq!(changed, [&tracking]);
        assert_eq!(
            dest.list_remote_refs().await.unwrap(),
            [(format!("origin:{BRANCH}"), graph.product)]
        );
        assert!(dest.list_refs(None).await.unwrap().is_empty());
    });
}

/// A pull with a hold ref that fails writes no hold ref: a refused step
/// leaves nothing in the repository.
#[test]
fn a_failed_pull_writes_no_hold_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-refused");
        let (_remote, _graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::local(HOLD);
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull(
                "origin",
                holding(&hold, true, recording(&[CHAIN], &calls, Some(1))),
            )
            .await
            .unwrap_err();

        assert!(matches!(err, Error::RevChainStepRefused { .. }), "{err:?}");
        assert_eq!(dest.resolve_ref_tip(&hold).await.unwrap(), None);
        assert_left_nothing(&dest).await;
    });
}

/// A hold ref whose path conflicts with the path of the tracking ref fails
/// the commit of the transaction with `Error::RefNotWritable`. The pull has
/// published its objects, and writes no ref.
#[test]
fn a_hold_ref_that_conflicts_with_the_tracking_ref_fails_the_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-conflict");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::remote("origin", format!("{BRANCH}/held"));

        let err = dest
            .pull("origin", holding(&hold, false, completion(&[CHAIN])))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::RefNotWritable { .. }), "{err:?}");
        assert!(dest.list_refs(None).await.unwrap().is_empty());
        assert!(dest.list_remote_refs().await.unwrap().is_empty());
        for commit in [graph.product, graph.release, graph.role_mp] {
            assert!(
                dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                "{commit}"
            );
        }
    });
}

/// A pull with a hold ref and a number of operands other than one is
/// refused with `Error::InvalidInput` before the first request, for
/// `Repo::pull` and for `Repo::pull_with_session`. A name that occurs two
/// times counts two times. The refusal of a hold ref that fails its rule
/// comes first, and the refusals of a revision chain operand come before
/// both. The checks of a commit operand come after them. With an empty list,
/// `Repo::pull` refuses the count before it reads the `branches` of the
/// remote, and `Repo::pull_with_session` refuses the empty list first.
#[test]
fn a_hold_ref_with_other_than_one_operand_is_refused() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-count");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(
            dir.path(),
            RepoMode::Archive,
            &server.url(),
            &format!("branches={BRANCH};\n"),
        )
        .await;
        let hold = Ref::local(HOLD);
        let bad = Ref::local("bad^");
        let by_checksum = format!("{}#{GRAPH_MP}", graph.product);
        let count = |n: usize| {
            format!("a pull with the hold ref {HOLD} takes one operand, and the pull has {n}")
        };
        let session_empty = "a pull with a session needs at least one ref name".to_owned();
        let cases: Vec<(&str, PullOptions, Error, Error)> = vec![
            (
                "two-chains",
                holding(&hold, true, discovery(&[CHAIN, SHORT])),
                Error::InvalidInput(count(2)),
                Error::InvalidInput(count(2)),
            ),
            (
                "ref-and-chain",
                holding(&hold, true, completion(&[BRANCH, CHAIN])),
                Error::InvalidInput(count(2)),
                Error::InvalidInput(count(2)),
            ),
            (
                "one-name-two-times",
                holding(&hold, false, completion(&[CHAIN, CHAIN])),
                Error::InvalidInput(count(2)),
                Error::InvalidInput(count(2)),
            ),
            (
                "empty",
                holding(&hold, false, completion(&[])),
                Error::InvalidInput(count(0)),
                Error::InvalidInput(session_empty.clone()),
            ),
            (
                "bad-ref",
                holding(&bad, true, completion(&[CHAIN])),
                Error::InvalidRefspec("bad^".to_owned()),
                Error::InvalidRefspec("bad^".to_owned()),
            ),
            (
                "bad-ref-two-chains",
                holding(&bad, true, completion(&[CHAIN, SHORT])),
                Error::InvalidRefspec("bad^".to_owned()),
                Error::InvalidRefspec("bad^".to_owned()),
            ),
            (
                "chain-refusal-first",
                PullOptions {
                    depth: 1,
                    ..holding(&bad, true, completion(&[CHAIN, SHORT]))
                },
                Error::InvalidInput(format!(
                    "a pull of the revision chain {CHAIN} takes the depth 0 alone, and the \
                     depth is 1"
                )),
                Error::InvalidInput(format!(
                    "a pull of the revision chain {CHAIN} takes the depth 0 alone, and the \
                     depth is 1"
                )),
            ),
            (
                "commit-operand-after",
                PullOptions {
                    timestamp_check: TimestampCheck::CurrentRef,
                    ..holding(&hold, true, completion(&[&by_checksum, SHORT]))
                },
                Error::InvalidInput(count(2)),
                Error::InvalidInput(count(2)),
            ),
        ];
        for (tag, opts, expected, with_session) in cases {
            let session_opts = PullOptions {
                refs: opts.refs.clone(),
                flags: opts.flags,
                depth: opts.depth,
                no_ref_writes: opts.no_ref_writes,
                hold_ref: opts.hold_ref.clone(),
                timestamp_check: opts.timestamp_check.clone(),
                ..PullOptions::default()
            };
            let err = dest.pull("origin", opts).await.unwrap_err();
            assert_eq!(format!("{err:?}"), format!("{expected:?}"), "{tag}");
            let err = dest
                .pull_with_session(
                    http_session(&server).await,
                    PullTrust::unverified(),
                    session_opts,
                )
                .await
                .unwrap_err();
            assert_eq!(
                format!("{err:?}"),
                format!("{with_session:?}"),
                "{tag} with a session"
            );
            assert!(server.seen().is_empty(), "{tag}: {:?}", server.seen());
        }
        assert_left_nothing(&dest).await;
    });
}

/// Writes a commit with no ref into `dest`, and returns it.
async fn write_orphan(dest: &Repo, dir: &Path) -> Checksum {
    build_tree(&dir.join("orphan"), b"orphan\n");
    let orphan = commit_tree(dest, dir, "orphan", "scratch/orphan", None, FIXED_TS).await;
    dest.set_ref_immediate(&Ref::local("scratch/orphan"), None)
        .await
        .unwrap();
    orphan
}

/// A prune with `refs_only` keeps each object of the path that the ref of a
/// pull reaches: the tracking ref after a completion, and the hold ref alone
/// after a completion and after a discovery with `no_ref_writes`. The prune
/// removes a commit that no ref names, keeps each marker, and the resolver
/// gives the same path after the prune.
#[test]
fn a_prune_with_refs_only_keeps_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-prune");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let hold = Ref::local(HOLD);
        let tracking = Ref::remote("origin", BRANCH);
        for (tag, opts, kept) in [
            ("tracking", completion(&[CHAIN]), &tracking),
            ("hold", holding(&hold, true, completion(&[CHAIN])), &hold),
            (
                "hold-discovery",
                holding(&hold, true, discovery(&[CHAIN])),
                &hold,
            ),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            let orphan = write_orphan(&dest, &at).await;
            let report = dest.pull_with_report("origin", opts).await.unwrap();
            let before = markers(&dest);

            dest.prune(&refs_only()).await.unwrap();

            assert!(
                !dest.has_object(ObjectType::Commit, &orphan).await.unwrap(),
                "{tag}"
            );
            if tag == "hold-discovery" {
                assert_path_held(
                    &dest,
                    &[graph.product, graph.release, graph.role_mp],
                    &graph.off_path(),
                )
                .await;
            } else {
                assert_complete(
                    &dest,
                    &remote,
                    &[graph.role_mp, graph.uki, graph.media, graph.oci],
                )
                .await;
                assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
            }
            assert_eq!(markers(&dest), before, "{tag}");
            let held = dest.resolve_rev_chain(&held_chain(kept)).await.unwrap();
            assert_eq!(held.commit, graph.role_mp, "{tag}");
            assert_eq!(held.steps, report.chains[0].1.steps, "{tag}");
        }
    });
}

/// A prune in a second handle waits for a pull with a hold ref. The callback
/// of the final step starts a thread that opens a second handle and runs a
/// prune with `refs_only`, waits until the thread is ready, and waits 500 ms
/// more. The prune ends after the callback, deletes no object, and counts
/// the objects that a dry run counts after the pull.
#[test]
fn a_prune_in_a_second_handle_waits_for_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-prune-wait");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::local(HOLD);
        let events = Arc::new(Mutex::new(Vec::new()));
        type Pruning = std::thread::JoinHandle<ostrya::Result<ostrya::PruneStats>>;
        let pruning: Arc<Mutex<Option<Pruning>>> = Arc::new(Mutex::new(None));
        let path = dest.path().to_owned();
        let (log, slot) = (Arc::clone(&events), Arc::clone(&pruning));
        let opts = PullOptions {
            on_step: Some(Box::new(move |step: &PullStep<'_>| {
                if step.entry != GRAPH_MP {
                    return Ok(());
                }
                let (ready, wait) = std::sync::mpsc::channel();
                let (log_of_thread, path) = (Arc::clone(&log), path.clone());
                let thread = std::thread::spawn(move || {
                    block_on(async {
                        let second = Repo::open(&path).await.unwrap();
                        log_of_thread.lock().unwrap().push("ready");
                        ready.send(()).unwrap();
                        let stats = second.prune(&refs_only()).await;
                        log_of_thread.lock().unwrap().push("pruned");
                        stats
                    })
                });
                wait.recv().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(500));
                log.lock().unwrap().push("callback returned");
                *slot.lock().unwrap() = Some(thread);
                Ok(())
            })),
            ..holding(&hold, true, completion(&[CHAIN]))
        };

        dest.pull("origin", opts).await.unwrap();

        let thread = pruning.lock().unwrap().take().unwrap();
        let stats = thread.join().unwrap().unwrap();
        assert_eq!(
            *events.lock().unwrap(),
            ["ready", "callback returned", "pruned"]
        );
        assert_eq!(stats.pruned_objects, 0);
        let dry = dest
            .prune(&PruneOptions {
                no_prune: true,
                ..refs_only()
            })
            .await
            .unwrap();
        assert_eq!(stats.total_objects, dry.total_objects);
        assert_eq!(dry.pruned_objects, 0);
        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert_complete(
            &dest,
            &remote,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &remote, &[graph.product, graph.release]).await;
    });
}

/// Serves the repository at `root` from a thread of its own until the test
/// process ends, and returns the URL. The server then answers while a callback
/// blocks the task of a pull.
fn serve_in_thread(root: &Path) -> String {
    let root = root.to_owned();
    let (url, started) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        block_on(async {
            let server = RepoServer::start(&root, false).await;
            url.send(server.url()).unwrap();
            std::future::pending::<()>().await;
        });
    });
    started.recv().unwrap()
}

/// Runs `pull` in a thread of its own, with a second handle to the repository
/// at `path`, and returns its result. A callback of a pull calls it, so the
/// second pull starts and ends while the first pull is in flight.
fn pull_in_second_handle(
    path: &Path,
    pull: impl AsyncFnOnce(&Repo) -> ostrya::Result<ostrya::PullStats> + Send + 'static,
) -> ostrya::Result<ostrya::PullStats> {
    let path = path.to_owned();
    std::thread::spawn(move || {
        block_on(async move {
            let second = Repo::open(&path).await.unwrap();
            pull(&second).await
        })
    })
    .join()
    .unwrap()
}

/// Asserts that a pull of [`CHAIN`] into `dest` with `opts` keeps the marker
/// of the base commit when a second pull of the same base fails while the
/// first pull is in flight. `second` is the second pull. The callback of the
/// final step of the first pull runs it, when the marker of the base is
/// written and its commit object is not published.
///
/// The first pull ends with the base partial. The strict resolution of the
/// path refuses the base, the fsck counts the partial commits and finds no
/// error, and a later full pull of the base completes the graph.
async fn assert_marker_outlives_a_failed_pull(
    dest: &Repo,
    remote: &Repo,
    graph: &Graph,
    opts: PullOptions,
    second: impl AsyncFnOnce(&Repo) -> ostrya::Result<ostrya::PullStats> + Send + Sync + 'static,
) {
    let path = dest.path().to_owned();
    let failed = Arc::new(Mutex::new(None));
    let slot = Arc::clone(&failed);
    let mut second = Some(second);
    let opts = PullOptions {
        on_step: Some(Box::new(move |step: &PullStep<'_>| {
            if step.entry == GRAPH_MP {
                let second = second.take().expect("one call for the final step");
                *slot.lock().unwrap() = Some(pull_in_second_handle(&path, second));
            }
            Ok(())
        })),
        ..opts
    };
    dest.pull("origin", opts).await.unwrap();

    let failed = failed.lock().unwrap().take().unwrap();
    assert!(failed.is_err(), "the second pull did not fail");
    assert_partial(dest, remote, &[graph.product, graph.release]).await;
    let strict = dest
        .resolve_rev_chain_strict(&format!("origin:{CHAIN}").parse::<RevChain>().unwrap())
        .await;
    assert!(
        matches!(&strict, Err(Error::PartialCommit { commit, .. }) if *commit == graph.product),
        "{strict:?}"
    );
    let report = dest.fsck(&FsckOptions::default()).await.unwrap();
    assert!(report.is_ok(), "{report:?}");
    assert!(report.commits_partial >= 2, "{report:?}");

    dest.pull("origin", completion(&[BRANCH])).await.unwrap();
    let mut all = vec![graph.product, graph.release, graph.role_mp];
    all.extend(graph.off_path());
    assert_complete(dest, remote, &all).await;
    assert_eq!(markers(dest), Vec::new());
}

/// A pull that a missing entry fails keeps the marker of the base commit that
/// a second pull in flight needs. The second pull is a completion and a
/// discovery.
#[test]
fn a_failed_pull_keeps_the_marker_of_a_pull_in_flight() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-shared-marker");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let url = serve_in_thread(&dir.path().join("remote"));
        for (tag, opts) in [
            ("completion", completion(&[CHAIN])),
            ("discovery", discovery(&[CHAIN])),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &url, "").await;
            assert_marker_outlives_a_failed_pull(
                &dest,
                &remote,
                &graph,
                opts,
                async |second: &Repo| {
                    let result = second
                        .pull("origin", completion(&[&format!("{BRANCH}#no/such")]))
                        .await;
                    assert!(
                        matches!(result, Err(Error::RevChainEntryNotFound { .. })),
                        "{result:?}"
                    );
                    result
                },
            )
            .await;
        }
    });
}

/// A local pull that a missing content object of the source fails keeps the
/// marker of the base commit that a pull from a remote in flight needs.
#[test]
fn a_failed_local_pull_keeps_the_marker_of_a_pull_in_flight() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-shared-marker-local");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let url = serve_in_thread(&dir.path().join("remote"));
        let damaged_dir = dir.path().join("damaged");
        std::fs::create_dir(&damaged_dir).unwrap();
        let (damaged, copy) = graph_remote(&damaged_dir, bindings(BRANCH, ID)).await;
        assert_eq!(copy.product, graph.product);
        for content in content_checksums(&damaged, &graph.product).await {
            std::fs::remove_file(damaged.path().join(filez_path(&content.to_hex()))).unwrap();
        }
        let dest = build_dest(dir.path(), RepoMode::Archive, &url, "").await;
        assert_marker_outlives_a_failed_pull(
            &dest,
            &remote,
            &graph,
            completion(&[CHAIN]),
            async move |second: &Repo| second.pull_local(&damaged, completion(&[BRANCH])).await,
        )
        .await;
    });
}

/// A pull that fails while a transaction is open leaves the marker of the
/// absent base commit, and does not wait for the lock. The next prune removes
/// the marker. With `[core] locking=false`, the pull removes the marker
/// itself. A pull that fails with no open transaction leaves no marker.
#[test]
fn a_failed_pull_leaves_its_markers_while_a_transaction_is_open() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-marker-stays");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let missing = format!("{BRANCH}#no/such");
        for (tag, locking, open, stays) in [
            ("open", true, true, true),
            ("alone", true, false, false),
            ("unlocked", false, true, false),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let mut dest = build_dest(&at, RepoMode::Archive, &server.url(), "").await;
            if !locking {
                let config = dest.path().join("config");
                let text = std::fs::read_to_string(&config).unwrap();
                let text = text.replacen("[core]\n", "[core]\nlocking=false\n", 1);
                std::fs::write(&config, text).unwrap();
                dest = Repo::open(dest.path()).await.unwrap();
            }
            let txn = match open {
                true => Some(dest.transaction().await.unwrap()),
                false => None,
            };

            let err = dest
                .pull("origin", completion(&[&missing]))
                .await
                .unwrap_err();

            assert!(
                matches!(err, Error::RevChainEntryNotFound { .. }),
                "{tag}: {err:?}"
            );
            let left = if stays {
                pull_markers(&[graph.product])
            } else {
                Vec::new()
            };
            assert_eq!(markers(&dest), left, "{tag}");
            drop(txn);
            dest.prune(&refs_only()).await.unwrap();
            assert_eq!(markers(&dest), Vec::new(), "{tag}");
        }
    });
}

/// A full pull completes each commit of the path while the callback of the
/// first step of a second pull runs. The second pull found no commit of the
/// path in the repository before. It writes no marker for a commit that is
/// complete when it marks the commit, so each commit stays complete, the
/// report gives each commit as complete, and the fsck finds no error.
#[test]
fn a_commit_that_another_pull_completes_stays_complete() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-completed-between");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let url = serve_in_thread(&dir.path().join("remote"));
        for (tag, opts) in [
            ("completion", completion(&[CHAIN])),
            ("discovery", discovery(&[CHAIN])),
        ] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = build_dest(&at, RepoMode::Archive, &url, "").await;
            let path = dest.path().to_owned();
            let opts = PullOptions {
                on_step: Some(Box::new(move |step: &PullStep<'_>| {
                    if step.step == 0 {
                        pull_in_second_handle(&path, async |second: &Repo| {
                            second.pull("origin", completion(&[BRANCH])).await
                        })
                        .unwrap();
                    }
                    Ok(())
                })),
                ..opts
            };

            let report = dest.pull_with_report("origin", opts).await.unwrap();

            let mut all = vec![graph.product, graph.release, graph.role_mp];
            all.extend(graph.off_path());
            assert_complete(&dest, &remote, &all).await;
            assert_eq!(markers(&dest), Vec::new(), "{tag}");
            assert_eq!(
                path_states(&report.chains[0].1),
                [CommitState::Normal; 3],
                "{tag}"
            );
            let report = dest.fsck(&FsckOptions::default()).await.unwrap();
            assert!(report.is_ok(), "{tag}: {report:?}");
            assert_eq!(report.commits_partial, 0, "{tag}");
        }
    });
}

/// Stages the path of [`CHAIN`] with the hold ref `hold`: a discovery and
/// then a completion of the `CHECKSUM` form of the path, both with
/// `no_ref_writes`. Asserts that the hold ref names the base commit, and
/// returns it.
async fn stage(dest: &Repo, hold: &Ref) -> Checksum {
    let report = dest
        .pull_with_report("origin", holding(hold, true, discovery(&[CHAIN])))
        .await
        .unwrap();
    let base = report.chains[0].1.base_commit;
    let pinned = format!("{base}#{GRAPH_RELEASE}#{GRAPH_MP}");
    dest.pull("origin", holding(hold, true, completion(&[&pinned])))
        .await
        .unwrap();
    assert_eq!(dest.resolve_ref_tip(hold).await.unwrap(), Some(base));
    base
}

/// Writes the ref `accepted` at `commit` and deletes the hold ref `hold`, in
/// one update.
async fn hand_off(dest: &Repo, accepted: &Ref, commit: &Checksum, hold: &Ref) {
    let guard = dest.begin_update().await.unwrap();
    guard.set_ref(accepted, Some(commit)).await.unwrap();
    guard.set_ref(hold, None).await.unwrap();
    guard.finish().await.unwrap();
}

/// The caller stages a path with the hold ref, writes its accepted ref at
/// the final commit, and deletes the hold ref. The next prune with
/// `refs_only` removes product and release, and their markers, and keeps
/// role_mp and its attachments. After the base moves on the remote, a second
/// round removes the commits of the first round and the content objects that
/// the second round does not share.
#[test]
fn the_handoff_releases_the_old_path() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-handoff");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::local(HOLD);
        let accepted = Ref::local("accepted/mp");

        assert_eq!(stage(&dest, &hold).await, graph.product);
        hand_off(&dest, &accepted, &graph.role_mp, &hold).await;
        dest.prune(&refs_only()).await.unwrap();

        for commit in [graph.product, graph.release] {
            assert!(
                !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
                "{commit}"
            );
        }
        assert_eq!(markers(&dest), Vec::new());
        let first = [graph.role_mp, graph.uki, graph.media, graph.oci];
        assert_complete(&dest, &remote, &first).await;

        let next = move_branch(&remote, dir.path()).await;
        assert_eq!(stage(&dest, &hold).await, next.product);
        hand_off(&dest, &accepted, &next.role_mp, &hold).await;
        dest.prune(&refs_only()).await.unwrap();

        let second = [next.role_mp, next.uki, next.media, next.oci];
        assert_complete(&dest, &remote, &second).await;
        let mut kept = Vec::new();
        for commit in &second {
            kept.extend(content_checksums(&remote, commit).await);
        }
        for commit in first.iter().chain([&next.product, &next.release]) {
            assert!(
                !dest.has_object(ObjectType::Commit, commit).await.unwrap(),
                "{commit}"
            );
        }
        for commit in &first {
            for content in content_checksums(&remote, commit).await {
                assert_eq!(
                    dest.has_object(ObjectType::File, &content).await.unwrap(),
                    kept.contains(&content),
                    "{commit}: {content}"
                );
            }
        }
        assert_eq!(markers(&dest), Vec::new());
        assert_eq!(
            dest.list_refs(None).await.unwrap(),
            [("accepted/mp".to_owned(), next.role_mp)]
        );
    });
}

/// A new handle at an address with no server resolves the path from the hold
/// ref with no request, with `Repo::resolve_rev_chain` and with
/// `Repo::resolve_rev`. A later full pull of the ref completes the graph and
/// keeps the hold ref.
#[test]
fn a_new_handle_resolves_the_held_path_with_no_network() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-reopen");
        let (remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let hold = Ref::local(HOLD);
        let report = dest
            .pull_with_report("origin", holding(&hold, true, completion(&[CHAIN])))
            .await
            .unwrap();
        drop(dest);
        server.forget();

        let dest = reconfigure_dest(dir.path(), "http://127.0.0.1:1/", "").await;
        let held = dest.resolve_rev_chain(&held_chain(&hold)).await.unwrap();
        assert_eq!(held.commit, graph.role_mp);
        assert_eq!(held.steps, report.chains[0].1.steps);
        assert_eq!(
            dest.resolve_rev(&format!("{HOLD}#{GRAPH_RELEASE}#{GRAPH_MP}"), false)
                .await
                .unwrap(),
            Some(graph.role_mp)
        );
        assert!(server.seen().is_empty(), "{:?}", server.seen());
        drop(dest);

        let dest = reconfigure_dest(dir.path(), &server.url(), "").await;
        dest.pull("origin", completion(&[BRANCH])).await.unwrap();

        let mut all = vec![graph.product, graph.release];
        all.extend([graph.role_mp, graph.uki, graph.media, graph.oci]);
        all.extend([graph.role_fe, graph.role_as]);
        assert_complete(&dest, &remote, &all).await;
        assert_eq!(markers(&dest), Vec::new());
        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
    });
}

/// A hold ref is a ref of the repository. `Repo::fsck` with
/// `verify_bindings` fails for a local hold ref whose name is not in the ref
/// binding of product, and for a collection hold ref of a collection other
/// than the collection binding of product. The summary lists a local and a
/// collection hold ref at the partial product.
#[test]
fn a_hold_ref_has_the_effects_of_a_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-rev-chain-hold-effects");
        let (_remote, graph) = graph_remote(dir.path(), bindings(BRANCH, ID)).await;
        let server = RepoServer::start(&dir.path().join("remote"), false).await;
        let dest = build_dest(dir.path(), RepoMode::Archive, &server.url(), "").await;
        let local = Ref::local(HOLD);
        let collection = Ref::collection(HOLD_ID, HOLD);
        for hold in [&local, &collection] {
            dest.pull("origin", holding(hold, true, completion(&[CHAIN])))
                .await
                .unwrap();
        }
        assert_eq!(
            dest.commit_state(&graph.product).await.unwrap(),
            CommitState::Partial
        );
        let verify = FsckOptions {
            verify_bindings: true,
            ..FsckOptions::default()
        };

        let report = dest.fsck(&verify).await.unwrap();

        match report.failure {
            Some(FsckFailure::Binding(FsckBindingError {
                commit,
                kind: FsckBindingErrorKind::RefNotBound { ref_name, bindings },
            })) => {
                assert_eq!(commit, graph.product);
                assert_eq!(ref_name, HOLD);
                assert_eq!(bindings, [BRANCH]);
            }
            other => panic!("{other:?}"),
        }

        dest.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_TS),
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        let summary = Summary::parse(&std::fs::read(dest.path().join("summary")).unwrap()).unwrap();
        assert_eq!(summary.lookup(HOLD), Some(graph.product));
        let mirrored: Vec<(String, Vec<(String, Checksum)>)> = summary
            .collection_map()
            .unwrap()
            .into_iter()
            .map(|(id, refs)| {
                let refs = refs.into_iter().map(|r| (r.name, r.commit)).collect();
                (id, refs)
            })
            .collect();
        assert_eq!(
            mirrored,
            [(HOLD_ID.to_owned(), vec![(HOLD.to_owned(), graph.product)])]
        );

        dest.set_ref_immediate(&local, None).await.unwrap();
        let report = dest.fsck(&verify).await.unwrap();
        match report.failure {
            Some(FsckFailure::Binding(FsckBindingError {
                commit,
                kind: FsckBindingErrorKind::CollectionMismatch { bound, found_under },
            })) => {
                assert_eq!(commit, graph.product);
                assert_eq!(bound, ID);
                assert_eq!(found_under, HOLD_ID);
            }
            other => panic!("{other:?}"),
        }
    });
}
