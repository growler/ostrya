//! Pulls of revision chain operands of a collection from the remotes that
//! serve it.
//!
//! A mirror is an archive repository with the collection id
//! `com.example.Telco` that holds the graph of attachments of
//! `common::write_graph` under the ref `channels/stable`. A test serves a
//! mirror from an in-process static file server, and reads the request log
//! of the server, or names a mirror by its `file://` address. A mirror with a
//! newer graph writes each commit of the graph with a later timestamp, so
//! each commit of its graph differs from the commits of an older mirror.

mod common;
#[path = "common/pull.rs"]
mod pull;
#[path = "common/rev_chain.rs"]
mod rev_chain;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{GRAPH_FE, GRAPH_MP, GRAPH_RELEASE, Graph, TmpDir, write_graph_at};
use ostrya::endpoint::EndpointOverrides;
use ostrya::rev_chain::{RevChain, RevChainBase};
use ostrya::{
    Checksum, CollectionPullOptions, CommitState, CreateOptions, Error, ObjectType, PullFlags,
    PullOptions, Ref, Repo, RepoMode, Value,
};
use ostrya_rt::block_on;
use pull::{FIXED_TS, RepoServer, delta_request_dir, meta_path};
use rev_chain::{
    BRANCH, CHAIN, HOLD, ID, add_deltas, assert_complete, assert_left_nothing, assert_partial,
    assert_path_held, bindings, collection_dest, commit_bytes, completion, discovery, holding,
    markers, move_branch, path_states, pull_markers, recording, summarize,
};

/// The name of the ref that a mirror lists for release in
/// [`two_candidates_give_their_paths_in_the_order_of_the_operands`].
const EXTRA: &str = "extra";

/// Builds the mirror `dir/name` with the graph, each commit at the timestamp
/// `timestamp`, and returns it.
async fn mirror_at(dir: &Path, name: &str, timestamp: u64) -> (Repo, Graph) {
    mirror_bound(dir, name, timestamp, bindings(BRANCH, ID)).await
}

/// Builds the mirror `dir/name` as [`mirror_at`] does, with the commit
/// metadata `base_metadata` on product.
async fn mirror_bound(
    dir: &Path,
    name: &str,
    timestamp: u64,
    base_metadata: Value,
) -> (Repo, Graph) {
    let repo = Repo::create(
        &dir.join(name),
        CreateOptions::new(RepoMode::Archive).collection_id(ID),
    )
    .await
    .unwrap();
    let trees = dir.join(format!("{name}-trees"));
    let graph = write_graph_at(&repo, &trees, BRANCH, Some(base_metadata), timestamp).await;
    summarize(&repo).await;
    (repo, graph)
}

/// Returns the options of a collection pull with the pull options `pull` and
/// no retry.
fn collection(pull: PullOptions) -> CollectionPullOptions {
    let mut opts = CollectionPullOptions::default();
    opts.pull = PullOptions {
        overrides: EndpointOverrides {
            max_retries: Some(0),
            ..EndpointOverrides::default()
        },
        ..pull
    };
    opts
}

/// Returns the `file://` address of `repo`.
fn file_url(repo: &Repo) -> String {
    format!("file://{}", repo.path().display())
}

/// Returns each request of `server` for an object.
fn object_requests(server: &RepoServer) -> Vec<String> {
    server
        .seen()
        .into_iter()
        .filter(|path| path.starts_with("objects/"))
        .collect()
}

/// Returns the request paths of the commit object and the detached metadata
/// of `commit`.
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

/// Returns the entry and the commit of each step of `path`.
fn steps(path: &ostrya::rev_chain::ResolvedRevChain) -> Vec<(&str, Checksum)> {
    path.steps
        .iter()
        .map(|step| (step.entry.as_str(), step.commit))
        .collect()
}

/// Returns the revision chain `@ID:CHAIN`.
fn collection_chain() -> RevChain {
    format!("@{ID}:{CHAIN}").parse().unwrap()
}

/// A discovery of [`CHAIN`] from the one mirror requests the detached
/// metadata and the commit object of product, release, and role_mp, and no
/// other object. The collection ref of the head moves to product, each
/// commit of the path keeps its marker, and the report gives the path with
/// the remote. The resolver of the stored path gives the same steps. The
/// operands `CHAIN` and `@ID:CHAIN` give the same result.
#[test]
fn a_collection_discovery_fetches_the_path_from_the_selected_mirror() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-discovery");
        let (_mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let path = [graph.product, graph.release, graph.role_mp];
        let collection_text = format!("@{ID}:{CHAIN}");
        for (tag, operand) in [("plain", CHAIN), ("collection", collection_text.as_str())] {
            server.forget();
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = collection_dest(&at, &[("m", &server.url())]).await;

            let pulled = dest
                .pull_collection(ID, &["m"], collection(discovery(&[operand])))
                .await
                .unwrap();

            let mut expected: Vec<String> = path.iter().flat_map(commit_requests).collect();
            expected.sort();
            let mut seen = object_requests(&server);
            seen.sort();
            assert_eq!(seen, expected, "{tag}");
            assert_path_held(&dest, &path, &graph.off_path()).await;
            assert_eq!(markers(&dest), pull_markers(&path), "{tag}");
            let base = Ref::collection(ID, BRANCH);
            assert_eq!(
                dest.resolve_ref_tip(&base).await.unwrap(),
                Some(graph.product)
            );
            assert_eq!(pulled.refs.len(), 1, "{tag}");
            assert_eq!(pulled.refs[0].name, BRANCH);
            assert_eq!(pulled.refs[0].commit, graph.product);

            assert_eq!(pulled.chains.len(), 1, "{tag}");
            let chain = &pulled.chains[0];
            assert_eq!(chain.operand, operand);
            assert_eq!(chain.remote, "m");
            assert_eq!(chain.path.base, RevChainBase::Ref(base));
            assert_eq!(chain.path.base_commit, graph.product);
            assert_eq!(chain.path.commit, graph.role_mp);
            assert_eq!(
                steps(&chain.path),
                [(GRAPH_RELEASE, graph.release), (GRAPH_MP, graph.role_mp)]
            );
            assert_eq!(path_states(&chain.path), [CommitState::Partial; 3]);

            let stored = dest.resolve_rev_chain(&collection_chain()).await.unwrap();
            assert_eq!(stored.commit, graph.role_mp);
            assert_eq!(stored.steps, chain.path.steps);
        }
    });
}

/// A completion of [`CHAIN`] from the one mirror fetches role_mp and its
/// attachments complete. Product and release stay commit objects alone, and
/// the pull requests no commit object of role_fe and role_as. The report
/// gives role_mp complete.
#[test]
fn a_collection_completion_fetches_the_final_commit_and_its_attachments() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-completion");
        let (mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;

        let pulled = dest
            .pull_collection(ID, &["m"], collection(completion(&[CHAIN])))
            .await
            .unwrap();

        assert_complete(
            &dest,
            &mirror,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &mirror, &[graph.product, graph.release]).await;
        for commit in [graph.role_fe, graph.role_as] {
            assert_eq!(requests_of(&server, &commit), 0);
            assert!(!dest.has_object(ObjectType::Commit, &commit).await.unwrap());
        }
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release])
        );
        assert_eq!(
            path_states(&pulled.chains[0].path),
            [
                CommitState::Partial,
                CommitState::Partial,
                CommitState::Normal
            ]
        );
    });
}

/// The second mirror lists the newer base, and the pull selects it. That
/// mirror does not hold role_mp, so the pull fails with
/// `Error::ObjectNotFound` for that commit, moves no ref, and leaves
/// nothing. The first mirror holds a path, and gets no object request, and
/// the pull sends no event.
#[test]
fn a_selected_mirror_that_lacks_a_child_fails_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-lacks-child");
        let (_old, _) = mirror_at(dir.path(), "old", FIXED_TS).await;
        let (_new, newer) = mirror_at(dir.path(), "new", FIXED_TS + 100).await;
        let old_server = RepoServer::start(&dir.path().join("old"), false).await;
        let new_server = RepoServer::start(&dir.path().join("new"), false).await;
        new_server.hide(&meta_path(&newer.role_mp, "commit"));
        let dest = collection_dest(
            dir.path(),
            &[("old", &old_server.url()), ("new", &new_server.url())],
        )
        .await;

        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&events);
        let mut opts = collection(discovery(&[CHAIN]));
        opts.on_event = Some(Box::new(move |event| sink.lock().unwrap().push(event)));

        let err = dest
            .pull_collection(ID, &["old", "new"], opts)
            .await
            .unwrap_err();

        assert!(
            matches!(
                err,
                Error::ObjectNotFound {
                    checksum,
                    ty: ObjectType::Commit,
                } if checksum == newer.role_mp
            ),
            "{err:?}"
        );
        assert_eq!(object_requests(&old_server), Vec::<String>::new());
        assert_eq!(requests_of(&old_server, &newer.role_mp), 0);
        assert!(events.lock().unwrap().is_empty(), "{events:?}");
        assert_left_nothing(&dest).await;
    });
}

/// The second mirror lists the newer base. A completion of [`CHAIN`] takes
/// each object of the path from it: the first mirror gets no object
/// request, and the destination holds no commit of the older graph.
#[test]
fn a_newer_base_on_a_second_mirror_gives_each_object_of_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-newer");
        let (_old, older) = mirror_at(dir.path(), "old", FIXED_TS).await;
        let (new, newer) = mirror_at(dir.path(), "new", FIXED_TS + 100).await;
        let old_server = RepoServer::start(&dir.path().join("old"), false).await;
        let new_server = RepoServer::start(&dir.path().join("new"), false).await;
        let dest = collection_dest(
            dir.path(),
            &[("old", &old_server.url()), ("new", &new_server.url())],
        )
        .await;

        let pulled = dest
            .pull_collection(ID, &["old", "new"], collection(completion(&[CHAIN])))
            .await
            .unwrap();

        assert_eq!(object_requests(&old_server), Vec::<String>::new());
        assert_eq!(pulled.chains[0].remote, "new");
        assert_eq!(pulled.chains[0].path.commit, newer.role_mp);
        assert_complete(
            &dest,
            &new,
            &[newer.role_mp, newer.uki, newer.media, newer.oci],
        )
        .await;
        assert_partial(&dest, &new, &[newer.product, newer.release]).await;
        for commit in [older.product, older.release, older.role_mp] {
            assert!(!dest.has_object(ObjectType::Commit, &commit).await.unwrap());
        }
        assert_eq!(
            dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                .await
                .unwrap(),
            Some(newer.product)
        );
    });
}

/// The newer mirror does not hold role_mp. The operand `@ID:REF@C#...`, with
/// the product of the older mirror as `C`, takes the path from the first
/// mirror that serves `C`. The newer mirror gets the request of the probe
/// for `C` alone.
#[test]
fn a_pinned_head_takes_the_path_from_the_first_mirror_that_serves_it() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-pinned");
        let (_old, older) = mirror_at(dir.path(), "old", FIXED_TS).await;
        let (_new, newer) = mirror_at(dir.path(), "new", FIXED_TS + 100).await;
        let old_server = RepoServer::start(&dir.path().join("old"), false).await;
        let new_server = RepoServer::start(&dir.path().join("new"), false).await;
        new_server.hide(&meta_path(&newer.role_mp, "commit"));
        let dest = collection_dest(
            dir.path(),
            &[("new", &new_server.url()), ("old", &old_server.url())],
        )
        .await;
        let operand = format!(
            "@{ID}:{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}",
            older.product
        );

        let pulled = dest
            .pull_collection(ID, &["new", "old"], collection(discovery(&[&operand])))
            .await
            .unwrap();

        // The probe asks the newer mirror for the commit object of the head,
        // which that mirror does not hold.
        assert_eq!(
            object_requests(&new_server),
            [meta_path(&older.product, "commit")]
        );
        assert_eq!(pulled.chains.len(), 1);
        assert_eq!(pulled.chains[0].operand, operand);
        assert_eq!(pulled.chains[0].remote, "old");
        assert_eq!(pulled.chains[0].path.commit, older.role_mp);
        assert_path_held(
            &dest,
            &[older.product, older.release, older.role_mp],
            &older.off_path(),
        )
        .await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                .await
                .unwrap(),
            Some(older.product)
        );
    });
}

/// A discovery of the operand `C#...`, with product as `C`, takes the path
/// from the mirror. The base of the path is the commit, the report gives no
/// ref entry, and the pull writes no ref.
#[test]
fn a_checksum_head_gives_the_path_and_writes_no_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-checksum");
        let (_mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        let operand = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", graph.product);

        let pulled = dest
            .pull_collection(ID, &["m"], collection(discovery(&[&operand])))
            .await
            .unwrap();

        assert!(pulled.refs.is_empty(), "{:?}", pulled.refs);
        assert_eq!(pulled.chains.len(), 1);
        assert_eq!(pulled.chains[0].operand, operand);
        assert_eq!(pulled.chains[0].remote, "m");
        assert_eq!(
            pulled.chains[0].path.base,
            RevChainBase::Checksum(graph.product)
        );
        assert_eq!(
            steps(&pulled.chains[0].path),
            [(GRAPH_RELEASE, graph.release), (GRAPH_MP, graph.role_mp)]
        );
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
        assert!(dest.list_mirror_refs().await.unwrap().is_empty());
        assert!(pulled.changed_refs.is_empty(), "{:?}", pulled.changed_refs);
    });
}

/// A discovery of the operand `REF@C#...`, with product as `C`, takes the
/// path from the mirror and writes the collection ref of `REF` at product.
/// The report gives the ref entry and the path, whose base is that ref.
#[test]
fn a_pinned_ref_head_gives_the_path_and_writes_its_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-ref-at");
        let (_mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        let operand = format!("{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}", graph.product);

        let pulled = dest
            .pull_collection(ID, &["m"], collection(discovery(&[&operand])))
            .await
            .unwrap();

        let refs: Vec<(&str, Checksum)> = pulled
            .refs
            .iter()
            .map(|r| (r.name.as_str(), r.commit))
            .collect();
        assert_eq!(refs, [(BRANCH, graph.product)]);
        assert_eq!(pulled.chains.len(), 1);
        assert_eq!(pulled.chains[0].operand, operand);
        assert_eq!(pulled.chains[0].remote, "m");
        assert_eq!(
            pulled.chains[0].path.base,
            RevChainBase::Ref(Ref::collection(ID, BRANCH))
        );
        assert_eq!(pulled.chains[0].path.commit, graph.role_mp);
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
    });
}

/// The callback gets release and then role_mp, with the bytes of the commit
/// objects as the mirror serves them, and no call for the base. A callback
/// that refuses role_mp fails the pull, and the pull leaves nothing.
#[test]
fn the_callback_gets_each_step_of_a_collection_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-callback");
        let (mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        for (tag, refuse) in [("pass", None), ("refuse", Some(1))] {
            let at = dir.path().join(tag);
            std::fs::create_dir(&at).unwrap();
            let dest = collection_dest(&at, &[("m", &server.url())]).await;
            let calls = Arc::new(Mutex::new(Vec::new()));

            let pulled = dest
                .pull_collection(ID, &["m"], collection(recording(&[CHAIN], &calls, refuse)))
                .await;

            let calls: Vec<(usize, String, Checksum, Vec<u8>)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|(chain, step, entry, commit, bytes, _)| {
                    assert_eq!(chain, CHAIN);
                    (*step, entry.clone(), *commit, bytes.clone())
                })
                .collect();
            assert_eq!(
                calls,
                [
                    (
                        0,
                        GRAPH_RELEASE.to_owned(),
                        graph.release,
                        commit_bytes(mirror.path(), &graph.release)
                    ),
                    (
                        1,
                        GRAPH_MP.to_owned(),
                        graph.role_mp,
                        commit_bytes(mirror.path(), &graph.role_mp)
                    ),
                ],
                "{tag}"
            );
            match refuse {
                None => assert_eq!(pulled.unwrap().chains.len(), 1),
                Some(_) => {
                    let err = pulled.unwrap_err();
                    assert!(
                        matches!(&err, Error::RevChainStepRefused { commit, .. }
                            if *commit == graph.role_mp),
                        "{err:?}"
                    );
                    assert_left_nothing(&dest).await;
                }
            }
        }
    });
}

/// `CHAIN` and `@ID:CHAIN` are one operand: the pull gives one path, under
/// `CHAIN`, and the callback gets each step one time. `CHAIN` beside
/// `REF@C#...` writes one ref with two commits, and the pull refuses it
/// before its first request with `Error::Pull`.
#[test]
fn two_forms_of_one_operand_give_one_path() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-forms");
        let (_mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let collection_text = format!("@{ID}:{CHAIN}");

        let pulled = dest
            .pull_collection(
                ID,
                &["m"],
                collection(recording(&[CHAIN, &collection_text], &calls, None)),
            )
            .await
            .unwrap();

        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_eq!(pulled.chains.len(), 1);
        assert_eq!(pulled.chains[0].operand, CHAIN);
        assert_eq!(pulled.refs.len(), 1);

        let pinned = format!("{BRANCH}@{}#{GRAPH_RELEASE}", graph.release);
        server.forget();
        let err = dest
            .pull_collection(ID, &["m"], collection(discovery(&[CHAIN, &pinned])))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::Pull(text) if text.contains(CHAIN) && text.contains(&pinned)),
            "{err:?}"
        );
        assert!(server.seen().is_empty(), "{:?}", server.seen());
    });
}

/// The refusals of a revision chain operand come before the first request:
/// an entry that fails the ref-name rule, then a depth other than 0, then a
/// subpath, then a hold ref with more than one operand. The refusal of the
/// entry, the depth, and the subpath names the operand, and the refusal of
/// the hold ref names the hold ref. The pull leaves nothing.
#[test]
fn the_refusals_of_a_revision_chain_come_before_the_first_request() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-refusals");
        let (_mirror, _graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        let bad_entry = format!("{BRANCH}#a:b");
        let hold = Ref::local(HOLD);
        let deep = |refs: &[&str]| PullOptions {
            depth: 1,
            ..completion(refs)
        };
        let cases: Vec<(&str, PullOptions)> = vec![
            ("entry", deep(&[&bad_entry])),
            ("depth", holding(&hold, false, deep(&[CHAIN, BRANCH]))),
            (
                "subpath",
                holding(
                    &hold,
                    false,
                    PullOptions {
                        subpaths: vec!["/a".to_owned()],
                        ..completion(&[CHAIN, BRANCH])
                    },
                ),
            ),
            ("hold", holding(&hold, false, completion(&[CHAIN, BRANCH]))),
        ];
        for (tag, opts) in cases {
            let err = dest
                .pull_collection(ID, &["m"], collection(opts))
                .await
                .unwrap_err();
            let expected = match tag {
                "entry" => {
                    matches!(&err, Error::InvalidRevChain { chain, .. } if *chain == bad_entry)
                }
                "depth" => {
                    matches!(&err, Error::InvalidInput(text) if text.contains(CHAIN) && text.contains("depth"))
                }
                "subpath" => {
                    matches!(&err, Error::InvalidInput(text) if text.contains(CHAIN) && text.contains("subpath"))
                }
                _ => matches!(&err, Error::InvalidInput(text) if text.contains(HOLD)),
            };
            assert!(expected, "{tag}: {err:?}");
        }
        assert!(server.seen().is_empty(), "{:?}", server.seen());
        assert_left_nothing(&dest).await;
    });
}

/// A completion of [`CHAIN`] with a hold ref and `no_ref_writes` writes the
/// hold ref at product, and no collection ref. The report lists the hold
/// ref as changed, and the hold ref resolves the path. `BRANCH` beside
/// `@ID:BRANCH` is two operands, and the pull refuses a hold ref with them.
#[test]
fn a_collection_pull_writes_the_hold_ref() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-hold");
        let (_mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        let hold = Ref::local(HOLD);

        let pulled = dest
            .pull_collection(
                ID,
                &["m"],
                collection(holding(&hold, true, completion(&[CHAIN]))),
            )
            .await
            .unwrap();

        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert!(dest.list_mirror_refs().await.unwrap().is_empty());
        let changed: Vec<&Ref> = pulled.changed_refs.iter().map(|c| &c.name).collect();
        assert_eq!(changed, [&hold]);
        let held = format!("{HOLD}#{GRAPH_RELEASE}#{GRAPH_MP}")
            .parse::<RevChain>()
            .unwrap();
        assert_eq!(
            dest.resolve_rev_chain(&held).await.unwrap().commit,
            graph.role_mp
        );

        let both = format!("@{ID}:{BRANCH}");
        let err = dest
            .pull_collection(
                ID,
                &["m"],
                collection(holding(&hold, true, completion(&[BRANCH, &both]))),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidInput(text) if text.contains("takes one operand")),
            "{err:?}"
        );
    });
}

/// A completion of [`CHAIN`] from a local candidate with a hold ref and no
/// `no_ref_writes` writes the hold ref and the collection ref of the head at
/// product. The report lists both refs as changed.
#[test]
fn a_local_candidate_writes_the_hold_ref_and_the_ref_of_the_head() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-local-hold");
        let (source, graph) = mirror_at(dir.path(), "source", FIXED_TS).await;
        let dest = collection_dest(dir.path(), &[("local", &file_url(&source))]).await;
        let hold = Ref::local(HOLD);
        let head = Ref::collection(ID, BRANCH);

        let pulled = dest
            .pull_collection(
                ID,
                &["local"],
                collection(holding(&hold, false, completion(&[CHAIN]))),
            )
            .await
            .unwrap();

        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert_eq!(
            dest.resolve_ref_tip(&head).await.unwrap(),
            Some(graph.product)
        );
        let mut changed: Vec<&Ref> = pulled.changed_refs.iter().map(|c| &c.name).collect();
        changed.sort_by_key(|r| r.to_string());
        let mut expected = vec![&hold, &head];
        expected.sort_by_key(|r| r.to_string());
        assert_eq!(changed, expected);
        assert_complete(
            &dest,
            &source,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
    });
}

/// Under `require_static_deltas`, a destination that completed [`CHAIN`]
/// pulls the new path after the base moves on the mirror. The final commit
/// takes the static delta from the old final commit, which the old path
/// below the collection ref of the head gives.
#[test]
fn the_final_commit_takes_the_delta_from_the_old_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-delta");
        let (mirror, graph) = mirror_at(dir.path(), "mirror", FIXED_TS).await;
        let server = RepoServer::start(&dir.path().join("mirror"), false).await;
        let dest = collection_dest(dir.path(), &[("m", &server.url())]).await;
        dest.pull_collection(ID, &["m"], collection(completion(&[CHAIN])))
            .await
            .unwrap();
        let next = move_branch(&mirror, dir.path()).await;
        let deltas = [
            (Some(graph.role_mp), next.role_mp),
            (Some(graph.uki), next.uki),
            (Some(graph.media), next.media),
            (Some(graph.oci), next.oci),
        ];
        add_deltas(&mirror, &deltas).await;
        server.forget();

        dest.pull_collection(
            ID,
            &["m"],
            collection(PullOptions {
                require_static_deltas: true,
                ..completion(&[CHAIN])
            }),
        )
        .await
        .unwrap();

        let superblock = format!(
            "{}/superblock",
            delta_request_dir(Some(&graph.role_mp), &next.role_mp)
        );
        assert_eq!(server.requests_for(&superblock), 1, "{:?}", server.seen());
        assert_complete(
            &dest,
            &mirror,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
    });
}

/// A discovery of [`CHAIN`] from a local candidate takes the commit objects
/// of the path, and no other commit, and the report gives the path with the
/// remote. A completion then fetches role_mp and its attachments complete.
#[test]
fn a_local_candidate_gives_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-local");
        let (source, graph) = mirror_at(dir.path(), "source", FIXED_TS).await;
        let dest = collection_dest(dir.path(), &[("local", &file_url(&source))]).await;
        let path = [graph.product, graph.release, graph.role_mp];

        let pulled = dest
            .pull_collection(ID, &["local"], collection(discovery(&[CHAIN])))
            .await
            .unwrap();

        assert_path_held(&dest, &path, &graph.off_path()).await;
        assert_eq!(markers(&dest), pull_markers(&path));
        assert_eq!(pulled.chains.len(), 1);
        assert_eq!(pulled.chains[0].remote, "local");
        assert_eq!(
            steps(&pulled.chains[0].path),
            [(GRAPH_RELEASE, graph.release), (GRAPH_MP, graph.role_mp)]
        );
        assert_eq!(
            pulled.chains[0].path.base,
            RevChainBase::Ref(Ref::collection(ID, BRANCH))
        );

        let pulled = dest
            .pull_collection(ID, &["local"], collection(completion(&[CHAIN])))
            .await
            .unwrap();

        assert_complete(
            &dest,
            &source,
            &[graph.role_mp, graph.uki, graph.media, graph.oci],
        )
        .await;
        assert_partial(&dest, &source, &[graph.product, graph.release]).await;
        for commit in [graph.role_fe, graph.role_as] {
            assert!(!dest.has_object(ObjectType::Commit, &commit).await.unwrap());
        }
        assert_eq!(
            path_states(&pulled.chains[0].path),
            [
                CommitState::Partial,
                CommitState::Partial,
                CommitState::Normal
            ]
        );
    });
}

/// A local candidate that does not hold role_mp fails the pull with
/// `Error::ObjectNotFound` for that commit, and the pull leaves nothing.
#[test]
fn a_local_candidate_that_lacks_a_child_fails_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-local-lacks");
        let (source, graph) = mirror_at(dir.path(), "source", FIXED_TS).await;
        std::fs::remove_file(source.path().join(meta_path(&graph.role_mp, "commit"))).unwrap();
        let dest = collection_dest(dir.path(), &[("local", &file_url(&source))]).await;

        let err = dest
            .pull_collection(ID, &["local"], collection(discovery(&[CHAIN])))
            .await
            .unwrap_err();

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

/// A base whose collection binding names another collection fails the pull
/// from a local candidate with `Error::Pull`, and the callback gets no
/// step.
#[test]
fn a_local_candidate_checks_the_base_before_the_callback() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-local-binding");
        let (source, _graph) = mirror_bound(
            dir.path(),
            "source",
            FIXED_TS,
            bindings(BRANCH, "org.example.Other"),
        )
        .await;
        let dest = collection_dest(dir.path(), &[("local", &file_url(&source))]).await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull_collection(
                ID,
                &["local"],
                collection(recording(&[CHAIN], &calls, None)),
            )
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Pull(_)), "{err:?}");
        assert!(calls.lock().unwrap().is_empty());
        assert_left_nothing(&dest).await;
    });
}

/// A local candidate and an HTTP mirror hold the same graph, and the HTTP
/// mirror also lists the ref [`EXTRA`] at release. The operands give
/// `EXTRA#role/fe` before [`CHAIN`]. The tie of [`BRANCH`] selects the local
/// candidate, which comes first, and [`EXTRA`] comes from the HTTP mirror.
/// The callback follows the order of the candidates: it gets the steps of
/// [`CHAIN`] from the local candidate, then the step of `EXTRA#role/fe`
/// from the HTTP mirror. The report gives the paths in the order of the
/// operands, each with its remote. The pull from the HTTP mirror completes release, so the report
/// gives release complete in the path of [`CHAIN`].
#[test]
fn two_candidates_give_their_paths_in_the_order_of_the_operands() {
    block_on(async {
        let dir = TmpDir::new("pull-collection-chain-two");
        let (source, graph) = mirror_at(dir.path(), "source", FIXED_TS).await;
        let (web, _) = mirror_at(dir.path(), "web", FIXED_TS).await;
        let txn = web.transaction().await.unwrap();
        txn.set_ref(&Ref::local(EXTRA), Some(&graph.release));
        txn.commit().await.unwrap();
        summarize(&web).await;
        let server = RepoServer::start(&dir.path().join("web"), false).await;
        let dest = collection_dest(
            dir.path(),
            &[("local", &file_url(&source)), ("web", &server.url())],
        )
        .await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let extra_chain = format!("{EXTRA}#{GRAPH_FE}");
        let mut opts = collection(PullOptions {
            flags: PullFlags::default(),
            ..recording(&[EXTRA, &extra_chain, CHAIN], &calls, None)
        });
        // Release has no collection binding.
        opts.allow_unbound = true;

        let pulled = dest
            .pull_collection(ID, &["local", "web"], opts)
            .await
            .unwrap();

        let calls: Vec<(String, Checksum)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|(chain, _, _, commit, _, _)| (chain.clone(), *commit))
            .collect();
        assert_eq!(
            calls,
            [
                (CHAIN.to_owned(), graph.release),
                (CHAIN.to_owned(), graph.role_mp),
                (extra_chain.clone(), graph.role_fe),
            ]
        );
        let chains: Vec<(&str, &str)> = pulled
            .chains
            .iter()
            .map(|chain| (chain.operand.as_str(), chain.remote.as_str()))
            .collect();
        assert_eq!(chains, [(extra_chain.as_str(), "web"), (CHAIN, "local")]);
        assert_eq!(
            path_states(&pulled.chains[0].path),
            [CommitState::Normal, CommitState::Normal]
        );
        assert_eq!(
            path_states(&pulled.chains[1].path),
            [
                CommitState::Partial,
                CommitState::Normal,
                CommitState::Normal
            ]
        );
        assert_complete(&dest, &source, &[graph.release, graph.role_fe]).await;
    });
}
