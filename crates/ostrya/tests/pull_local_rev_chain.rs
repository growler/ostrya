//! Pulls of revision chain operands from a local repository, and from a
//! remote at a `file://` address.
//!
//! The source is an archive repository that holds the graph of attachments
//! of `common::write_graph` under the ref `channels/stable`. A local pull
//! has no request log, so the tests read the objects, the refs, and the
//! markers of the destination.

mod common;
#[path = "common/pull.rs"]
mod pull;
#[path = "common/rev_chain.rs"]
mod rev_chain;

use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{
    GRAPH_MEDIA, GRAPH_MP, GRAPH_RELEASE, Graph, TmpDir, mark_partial, store_with_field2,
    write_graph,
};
use ostrya::rev_chain::{RevChain, RevChainBase};
use ostrya::{
    Checksum, CommitState, CreateOptions, Ed25519Signer, Error, FsckOptions, ObjectType, PullFlags,
    PullOptions, PullStep, Ref, Repo, RepoMode, Value,
};
use ostrya_rt::block_on;
use pull::{build_dest, content_checksums, meta_path};
use rev_chain::{
    BRANCH, CHAIN, HOLD, ID, OTHER_SECRET_B64, PUBLIC_B64, SECRET_B64, SHORT, add_deltas,
    assert_complete, assert_left_nothing, assert_partial, assert_path_held, bindings, commit_bytes,
    completion, discovery, graph_remote, holding, markers, move_branch, path_states, pull_markers,
    recording,
};

/// Builds the source under `dir/remote` with the graph, and returns it.
async fn graph_source(dir: &Path) -> (Repo, Graph) {
    graph_remote(dir, bindings(BRANCH, ID)).await
}

/// Creates an empty archive repository at `dir/name`.
async fn repo_at(dir: &Path, name: &str) -> Repo {
    Repo::create(&dir.join(name), CreateOptions::new(RepoMode::Archive))
        .await
        .unwrap()
}

/// Creates a destination under `dir/tag` with the remote `origin` at the
/// `file://` address of `source`.
async fn file_dest(dir: &Path, tag: &str, source: &Repo) -> Repo {
    let at = dir.join(tag);
    std::fs::create_dir(&at).unwrap();
    build_dest(
        &at,
        RepoMode::Archive,
        &format!("file://{}", source.path().display()),
        "",
    )
    .await
}

/// Removes the loose content object of each file of the tree of `commit` from
/// the archive repository `repo`.
async fn remove_content(repo: &Repo, commit: &Checksum) {
    for content in content_checksums(repo, commit).await {
        std::fs::remove_file(repo.path().join(meta_path(&content, "filez"))).unwrap();
    }
}

/// Makes the file `file` writable.
fn writable(file: &Path) {
    let mut perms = std::fs::metadata(file).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    perms.set_readonly(false);
    std::fs::set_permissions(file, perms).unwrap();
}

/// Signs `commit` in `source` with the key of the source, and then with a
/// second key. Puts the `.commitmeta` of the first sign back in place, and
/// returns the `.commitmeta` of the second sign.
async fn two_copies(source: &Repo, commit: &Checksum) -> Vec<u8> {
    let file = source.path().join(meta_path(commit, "commitmeta"));
    let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
    source.sign_commit(commit, &signer).await.unwrap();
    let first = std::fs::read(&file).unwrap();
    let signer = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
    source.sign_commit(commit, &signer).await.unwrap();
    let second = std::fs::read(&file).unwrap();
    assert_ne!(first, second);
    writable(&file);
    std::fs::write(&file, &first).unwrap();
    second
}

/// Asserts that `dest` holds commit objects alone: no dirtree, no dirmeta,
/// and no content object.
async fn assert_commit_objects_alone(dest: &Repo) {
    for name in dest.list_objects().await.unwrap() {
        assert!(
            matches!(name.ty, ObjectType::Commit | ObjectType::CommitMeta),
            "{name:?}"
        );
    }
}

/// Asserts the result of a completion of [`CHAIN`] in `dest`: role_mp and
/// its attachments are complete with no marker, product and release are
/// partial with the marker of a pull, and role_fe and role_as are absent.
async fn assert_completed(dest: &Repo, source: &Repo, graph: &Graph) {
    assert_complete(
        dest,
        source,
        &[graph.role_mp, graph.uki, graph.media, graph.oci],
    )
    .await;
    assert_partial(dest, source, &[graph.product, graph.release]).await;
    for commit in [graph.role_fe, graph.role_as] {
        assert!(
            !dest.has_object(ObjectType::Commit, &commit).await.unwrap(),
            "{commit}"
        );
    }
    assert_eq!(markers(dest), pull_markers(&[graph.product, graph.release]));
}

/// A discovery of [`CHAIN`] takes the commit objects of product, release,
/// and role_mp, each with its marker, and no other object. The ref names
/// product, the report holds the path with each commit partial, and the
/// resolver of the stored path gives the same steps. The case runs with the
/// plain ref and with the collection ref of the head.
#[test]
fn a_local_discovery_takes_the_commit_objects_of_the_path_alone() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-discovery");
        let (source, graph) = graph_source(dir.path()).await;
        let collection_chain = format!("@{ID}:{CHAIN}");
        for (tag, operand, base) in [
            ("plain", CHAIN.to_owned(), Ref::local(BRANCH)),
            (
                "collection",
                collection_chain.clone(),
                Ref::collection(ID, BRANCH),
            ),
        ] {
            let dest = repo_at(dir.path(), tag).await;

            let report = dest
                .pull_local_with_report(&source, discovery(&[&operand]))
                .await
                .unwrap();

            let path = [graph.product, graph.release, graph.role_mp];
            assert_path_held(&dest, &path, &graph.off_path()).await;
            assert_commit_objects_alone(&dest).await;
            assert_eq!(markers(&dest), pull_markers(&path), "{tag}");
            assert_eq!(
                dest.resolve_ref_tip(&base).await.unwrap(),
                Some(graph.product)
            );
            assert_eq!(report.changed_refs.len(), 1, "{tag}");
            assert_eq!(report.chains.len(), 1, "{tag}");
            let (text, resolved) = &report.chains[0];
            assert_eq!(*text, operand);
            assert_eq!(resolved.base, RevChainBase::Ref(base.clone()));
            assert_eq!(resolved.base_commit, graph.product);
            assert_eq!(resolved.commit, graph.role_mp);
            assert_eq!(path_states(resolved), [CommitState::Partial; 3]);
            let stored = dest
                .resolve_rev_chain(&operand.parse::<RevChain>().unwrap())
                .await
                .unwrap();
            assert_eq!(stored.steps, resolved.steps);
        }
    });
}

/// A completion of [`CHAIN`] completes role_mp and each recursive
/// attachment of it. Product and release stay commit objects alone with the
/// marker of the pull, and the pull takes no commit of role_fe and role_as.
#[test]
fn a_local_completion_takes_the_final_commit_and_its_attachments() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-complete");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;

        let report = dest
            .pull_local_with_report(&source, completion(&[CHAIN]))
            .await
            .unwrap();

        assert_completed(&dest, &source, &graph).await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::local(BRANCH)).await.unwrap(),
            Some(graph.product)
        );
        let path = &report.chains[0].1;
        assert_eq!(
            path_states(path),
            [
                CommitState::Partial,
                CommitState::Partial,
                CommitState::Normal
            ]
        );
    });
}

/// A completion after a discovery completes the path of the discovery, with
/// the pinned form `@ID:NAME@CHECKSUM#...` and with a `CHECKSUM` head. The
/// pinned head writes its ref, and the report names the base by that ref.
/// The `CHECKSUM` head writes no ref, and the report names the base by its
/// checksum.
#[test]
fn a_local_completion_after_a_discovery_completes_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-after");
        let (source, graph) = graph_source(dir.path()).await;
        let entries = format!("#{GRAPH_RELEASE}#{GRAPH_MP}");
        for (tag, operand, base) in [
            (
                "collection",
                format!("@{ID}:{BRANCH}@{}{entries}", graph.product),
                Some(Ref::collection(ID, BRANCH)),
            ),
            ("checksum", format!("{}{entries}", graph.product), None),
        ] {
            let dest = repo_at(dir.path(), tag).await;
            dest.pull_local(&source, discovery(&[CHAIN])).await.unwrap();

            let report = dest
                .pull_local_with_report(&source, completion(&[&operand]))
                .await
                .unwrap();

            assert_completed(&dest, &source, &graph).await;
            let path = &report.chains[0].1;
            let changed: Vec<&Ref> = report.changed_refs.iter().map(|c| &c.name).collect();
            match base {
                Some(base) => {
                    assert_eq!(changed, [&base], "{tag}");
                    assert_eq!(
                        dest.resolve_ref_tip(&base).await.unwrap(),
                        Some(graph.product)
                    );
                    assert_eq!(path.base, RevChainBase::Ref(base), "{tag}");
                }
                None => {
                    assert!(changed.is_empty(), "{tag}");
                    assert_eq!(path.base, RevChainBase::Checksum(graph.product));
                }
            }
        }
    });
}

/// A `REMOTE:NAME@CHECKSUM` head takes entries. The pull writes the ref of
/// the remote at product, and the report names the base by that ref. The
/// product of this source has no ref binding, because the check of the ref
/// binding of a `REMOTE:NAME@CHECKSUM` operand reads the name with the
/// remote.
#[test]
fn a_remote_ref_head_with_a_checksum_takes_entries() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-remote-head");
        let source = repo_at(dir.path(), "source").await;
        let graph = write_graph(&source, &dir.path().join("trees"), BRANCH, None).await;
        let dest = repo_at(dir.path(), "dest").await;
        let operand = format!(
            "origin:{BRANCH}@{}#{GRAPH_RELEASE}#{GRAPH_MP}",
            graph.product
        );
        let base = Ref::remote("origin", BRANCH);

        let report = dest
            .pull_local_with_report(&source, completion(&[&operand]))
            .await
            .unwrap();

        assert_completed(&dest, &source, &graph).await;
        assert_eq!(
            dest.resolve_ref_tip(&base).await.unwrap(),
            Some(graph.product)
        );
        assert_eq!(report.chains[0].0, operand);
        assert_eq!(report.chains[0].1.base, RevChainBase::Ref(base));
        let stored = dest
            .resolve_rev_chain(
                &format!("origin:{BRANCH}#{GRAPH_RELEASE}#{GRAPH_MP}")
                    .parse()
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(stored.commit, graph.role_mp);
    });
}

/// The destination holds release partial after a discovery of [`SHORT`]. A
/// completion of [`CHAIN`] keeps the marker of release, and completes
/// role_mp.
#[test]
fn a_local_completion_over_a_partial_intermediate_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-partial-mid");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, discovery(&[SHORT])).await.unwrap();

        dest.pull_local(&source, completion(&[CHAIN]))
            .await
            .unwrap();

        assert_completed(&dest, &source, &graph).await;
    });
}

/// A source that holds product and release partial, and role_mp complete
/// with its attachments, serves the path. A discovery and a completion from
/// it, through `Repo::pull_local` and through a remote at a `file://`
/// address, give the result of a pull from the full source.
#[test]
fn a_source_with_a_partial_path_serves_the_path() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-mid-source");
        let (source, graph) = graph_source(dir.path()).await;
        let mid = repo_at(dir.path(), "mid").await;
        mid.pull_local(&source, completion(&[CHAIN])).await.unwrap();

        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&mid, discovery(&[CHAIN])).await.unwrap();
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
        dest.pull_local(&mid, completion(&[CHAIN])).await.unwrap();
        assert_completed(&dest, &source, &graph).await;

        let remote = file_dest(dir.path(), "file", &mid).await;
        remote.pull("origin", completion(&[CHAIN])).await.unwrap();
        assert_completed(&remote, &source, &graph).await;
        assert_eq!(
            remote
                .resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
    });
}

/// Asserts that `err` is the refusal of the attachment `entry` of `commit`,
/// which names `attachment`, because the source holds it partial.
fn assert_partial_refusal(err: &Error, commit: &Checksum, entry: &str, attachment: &Checksum) {
    match err {
        Error::InvalidRelations {
            commit: Some(named),
            reason,
            ..
        } => {
            assert_eq!(named, commit);
            assert_eq!(
                reason,
                &format!("attachment {entry} names commit {attachment}, which is partial")
            );
        }
        other => panic!("{other:?}"),
    }
}

/// A source that holds the final commit partial fails a completion with
/// `Error::InvalidRelations`, which names release and the entry of role_mp.
/// The pull leaves nothing, through `Repo::pull_local` and through a remote
/// at a `file://` address. A discovery from the same source passes.
#[test]
fn a_source_with_a_partial_final_commit_fails_the_completion() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-partial-final");
        let (source, graph) = graph_source(dir.path()).await;
        let mid = repo_at(dir.path(), "mid").await;
        mid.pull_local(&source, discovery(&[CHAIN])).await.unwrap();
        let dest = repo_at(dir.path(), "dest").await;
        let remote = file_dest(dir.path(), "file", &mid).await;

        let err = dest
            .pull_local(&mid, completion(&[CHAIN]))
            .await
            .unwrap_err();
        assert_partial_refusal(&err, &graph.release, GRAPH_MP, &graph.role_mp);
        assert_left_nothing(&dest).await;
        let err = remote
            .pull("origin", completion(&[CHAIN]))
            .await
            .unwrap_err();
        assert_partial_refusal(&err, &graph.release, GRAPH_MP, &graph.role_mp);
        assert_left_nothing(&remote).await;

        dest.pull_local(&mid, discovery(&[CHAIN])).await.unwrap();
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;
    });
}

/// A source that holds an attachment of the final commit partial fails a
/// completion with `Error::InvalidRelations`, which names role_mp and the
/// entry of media. The pull leaves nothing.
#[test]
fn a_source_with_a_partial_attachment_of_the_final_commit_fails_the_completion() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-partial-attachment");
        let (source, graph) = graph_source(dir.path()).await;
        let mid = repo_at(dir.path(), "mid").await;
        mid.pull_local(&source, completion(&[CHAIN])).await.unwrap();
        mark_partial(&mid, &graph.media);
        let dest = repo_at(dir.path(), "dest").await;

        let err = dest
            .pull_local(&mid, completion(&[CHAIN]))
            .await
            .unwrap_err();

        assert_partial_refusal(&err, &graph.role_mp, GRAPH_MEDIA, &graph.media);
        assert_left_nothing(&dest).await;
    });
}

/// A step that no source holds fails the pull with `Error::ObjectNotFound`
/// for its commit, and the pull leaves nothing.
#[test]
fn a_missing_step_fails_the_local_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-missing-step");
        let (source, graph) = graph_source(dir.path()).await;
        let mid = repo_at(dir.path(), "mid").await;
        mid.pull_local(&source, discovery(&[SHORT])).await.unwrap();
        let dest = repo_at(dir.path(), "dest").await;

        let err = dest
            .pull_local(&mid, discovery(&[CHAIN]))
            .await
            .unwrap_err();

        assert!(
            matches!(
                err,
                Error::ObjectNotFound { checksum, ty: ObjectType::Commit } if checksum == graph.role_mp
            ),
            "{err:?}"
        );
        assert_left_nothing(&dest).await;
    });
}

/// An entry that its commit does not name fails the pull with
/// `Error::RevChainEntryNotFound`, and an entry that its commit names two
/// times with `Error::RevChainDuplicateEntry`. Each error holds the operand
/// as given, and the pull leaves nothing.
#[test]
fn a_missing_or_a_duplicate_entry_fails_the_local_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-entries");
        let (source, graph) = graph_source(dir.path()).await;
        let twice = store_with_field2(
            &source,
            &graph.product,
            &[
                (GRAPH_RELEASE, graph.release.as_bytes()),
                (GRAPH_RELEASE, graph.release.as_bytes()),
            ],
        )
        .await;
        let dest = repo_at(dir.path(), "dest").await;

        let missing = format!("{BRANCH}#{GRAPH_RELEASE}#role/db");
        match dest
            .pull_local(&source, discovery(&[&missing]))
            .await
            .unwrap_err()
        {
            Error::RevChainEntryNotFound {
                chain,
                step,
                commit,
                entry,
                ..
            } => {
                assert_eq!(chain, missing);
                assert_eq!(step, 1);
                assert_eq!(commit, graph.release);
                assert_eq!(entry, "role/db");
            }
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;

        let duplicate = format!("{twice}#{GRAPH_RELEASE}");
        match dest
            .pull_local(&source, discovery(&[&duplicate]))
            .await
            .unwrap_err()
        {
            Error::RevChainDuplicateEntry {
                chain,
                step,
                commit,
                entry,
            } => {
                assert_eq!(chain, duplicate);
                assert_eq!(step, 0);
                assert_eq!(commit, twice);
                assert_eq!(entry, GRAPH_RELEASE);
            }
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;
    });
}

/// A full pull of the ref after a completion completes the graph: no marker
/// stays, and the strict resolver reads the path.
#[test]
fn a_later_full_local_pull_completes_the_graph() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-full-after");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, completion(&[CHAIN]))
            .await
            .unwrap();

        dest.pull_local(&source, completion(&[BRANCH]))
            .await
            .unwrap();

        assert_eq!(markers(&dest), Vec::new());
        let mut all = vec![graph.product, graph.release];
        all.extend(graph.off_path());
        all.push(graph.role_mp);
        assert_complete(&dest, &source, &all).await;
        dest.resolve_rev_chain_strict(&CHAIN.parse::<RevChain>().unwrap())
            .await
            .unwrap();
    });
}

/// The callback gets one call for each entry, release and then role_mp, and
/// no call for the base product. Each call holds the operand, the index and
/// the name of the entry, and the commit object as the source holds it.
#[test]
fn the_local_callback_gets_each_step_and_no_call_for_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-callback");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        dest.pull_local(&source, recording(&[CHAIN], &calls, None))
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
                    commit_bytes(source.path(), &graph.release),
                    false,
                ),
                (
                    CHAIN.to_owned(),
                    1,
                    GRAPH_MP.to_owned(),
                    graph.role_mp,
                    commit_bytes(source.path(), &graph.role_mp),
                    false,
                ),
            ]
        );
    });
}

/// A callback that refuses a step fails the pull with
/// `Error::RevChainStepRefused`, which names the step and keeps the error of
/// the callback as its source. The pull leaves nothing, for a discovery and
/// for a completion that refuses the final step.
#[test]
fn a_refused_local_step_fails_the_pull_and_leaves_nothing() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-refused");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        for flags in [PullFlags::COMMIT_ONLY, PullFlags::NONE] {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let opts = PullOptions {
                flags,
                ..recording(&[CHAIN], &calls, Some(1))
            };

            let err = dest.pull_local(&source, opts).await.unwrap_err();

            match &err {
                Error::RevChainStepRefused {
                    chain,
                    step,
                    commit,
                    entry,
                    ..
                } => {
                    assert_eq!(chain, CHAIN);
                    assert_eq!(*step, 1);
                    assert_eq!(*commit, graph.role_mp);
                    assert_eq!(entry, GRAPH_MP);
                }
                other => panic!("{other:?}"),
            }
            let cause = std::error::Error::source(&err).unwrap();
            assert_eq!(cause.to_string(), "the step is not signed");
            assert_eq!(calls.lock().unwrap().len(), 2);
            assert_left_nothing(&dest).await;
        }
    });
}

/// The destination holds release and role_mp complete. A discovery gives
/// both steps to the callback with the bytes of the destination, and writes
/// no marker for them.
#[test]
fn the_local_callback_gets_a_step_that_the_repository_holds() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-held");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, completion(&[&graph.release.to_hex()]))
            .await
            .unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));

        dest.pull_local(&source, recording(&[CHAIN], &calls, None))
            .await
            .unwrap();

        let got: Vec<(Checksum, Vec<u8>)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| (call.3, call.4.clone()))
            .collect();
        assert_eq!(
            got,
            [
                (graph.release, commit_bytes(dest.path(), &graph.release)),
                (graph.role_mp, commit_bytes(dest.path(), &graph.role_mp)),
            ]
        );
        for commit in [graph.release, graph.role_mp] {
            assert_eq!(
                dest.commit_state(&commit).await.unwrap(),
                CommitState::Normal
            );
        }
        assert_eq!(markers(&dest), pull_markers(&[graph.product]));
    });
}

/// Under a signature policy, a pull of a remote at a `file://` address
/// checks the signature of the base before it walks the path. A base signed
/// with a key that the destination does not trust fails the pull with
/// `Error::Signature`, the callback gets no call, and the pull leaves
/// nothing. A base signed with the trusted key passes, and the steps need no
/// signature.
#[test]
fn the_local_base_gets_the_signature_check_before_the_walk() {
    block_on(async {
        let policy = format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        for (tag, secret) in [("untrusted", OTHER_SECRET_B64), ("trusted", SECRET_B64)] {
            let dir = TmpDir::new(&format!("pull-local-rev-chain-signature-{tag}"));
            let (source, graph) = graph_source(dir.path()).await;
            let signer = Ed25519Signer::from_base64(secret).unwrap();
            source.sign_commit(&graph.product, &signer).await.unwrap();
            let dest = build_dest(
                dir.path(),
                RepoMode::Archive,
                &format!("file://{}", source.path().display()),
                &policy,
            )
            .await;
            let calls = Arc::new(Mutex::new(Vec::new()));

            let pulled = dest.pull("origin", recording(&[CHAIN], &calls, None)).await;

            if tag == "untrusted" {
                let err = pulled.unwrap_err();
                assert!(matches!(err, Error::Signature(_)), "{err:?}");
                assert!(calls.lock().unwrap().is_empty());
                assert_left_nothing(&dest).await;
            } else {
                pulled.unwrap();
                assert_eq!(calls.lock().unwrap().len(), 2);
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

/// A commit object of a step that does not hash to its name fails the pull
/// with `Error::ChecksumMismatch`, also without `UNTRUSTED`. The callback
/// gets no call, and the pull leaves nothing.
#[test]
fn corrupt_bytes_of_a_local_step_fail_the_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-corrupt");
        let (source, graph) = graph_source(dir.path()).await;
        let file = source.path().join(meta_path(&graph.release, "commit"));
        let mut perms = std::fs::metadata(&file).unwrap().permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        perms.set_readonly(false);
        std::fs::set_permissions(&file, perms).unwrap();
        std::fs::write(&file, commit_bytes(source.path(), &graph.role_fe)).unwrap();
        let dest = repo_at(dir.path(), "dest").await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let err = dest
            .pull_local(&source, recording(&[CHAIN], &calls, None))
            .await
            .unwrap_err();

        assert!(
            matches!(err, Error::ChecksumMismatch { expected, .. } if expected == graph.release),
            "{err:?}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_left_nothing(&dest).await;
    });
}

/// A local pull with a hold ref writes the hold ref at product, with and
/// without `no_ref_writes`, and the report lists it. A local pull under
/// `MIRROR` and the pull of a remote at a `file://` address write it too. A hold ref with two operands, and a
/// hold ref that fails its rule, are refused before the pull reads the
/// source.
#[test]
fn a_local_hold_ref_names_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-hold");
        let (source, graph) = graph_source(dir.path()).await;
        let hold = Ref::local(HOLD);
        for no_ref_writes in [false, true] {
            let dest = repo_at(dir.path(), &format!("dest-{no_ref_writes}")).await;

            let report = dest
                .pull_local_with_report(
                    &source,
                    holding(&hold, no_ref_writes, completion(&[CHAIN])),
                )
                .await
                .unwrap();

            assert_eq!(
                dest.resolve_ref_tip(&hold).await.unwrap(),
                Some(graph.product)
            );
            assert!(
                report.changed_refs.iter().any(|change| change.name == hold),
                "{no_ref_writes}"
            );
            assert_eq!(
                dest.resolve_ref_tip(&Ref::local(BRANCH)).await.unwrap(),
                (!no_ref_writes).then_some(graph.product)
            );
            assert_eq!(
                markers(&dest),
                pull_markers(&[graph.product, graph.release])
            );
        }

        let dest = repo_at(dir.path(), "mirror").await;
        dest.pull_local(
            &source,
            holding(
                &hold,
                false,
                PullOptions {
                    flags: PullFlags::MIRROR,
                    ..completion(&[CHAIN])
                },
            ),
        )
        .await
        .unwrap();
        assert_eq!(
            dest.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert_completed(&dest, &source, &graph).await;

        let remote = file_dest(dir.path(), "file", &source).await;
        remote
            .pull("origin", holding(&hold, true, discovery(&[CHAIN])))
            .await
            .unwrap();
        assert_eq!(
            remote.resolve_ref_tip(&hold).await.unwrap(),
            Some(graph.product)
        );
        assert!(remote.list_remote_refs().await.unwrap().is_empty());

        let dest = repo_at(dir.path(), "refused").await;
        match dest
            .pull_local(&source, holding(&hold, false, completion(&[CHAIN, CHAIN])))
            .await
            .unwrap_err()
        {
            Error::InvalidInput(text) => assert_eq!(
                text,
                format!("a pull with the hold ref {HOLD} takes one operand, and the pull has 2")
            ),
            other => panic!("{other:?}"),
        }
        let bad = Ref::local("bad^");
        match dest
            .pull_local(&source, holding(&bad, false, completion(&[CHAIN])))
            .await
            .unwrap_err()
        {
            Error::InvalidRefspec(text) => assert_eq!(text, "bad^"),
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;
    });
}

/// Two operands with one head share the base: the pull writes the ref one
/// time, and the report holds both paths. A ref beside its own revision
/// chain is a full pull of the ref. Two heads that write one ref are
/// refused, and the error names the first operand of each head.
#[test]
fn local_operands_with_one_head_share_the_base() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-heads");
        let (source, graph) = graph_source(dir.path()).await;

        let dest = repo_at(dir.path(), "shared").await;
        let report = dest
            .pull_local_with_report(&source, discovery(&[CHAIN, SHORT, CHAIN]))
            .await
            .unwrap();
        assert_eq!(report.changed_refs.len(), 1);
        let texts: Vec<&str> = report
            .chains
            .iter()
            .map(|(text, _)| text.as_str())
            .collect();
        assert_eq!(texts, [CHAIN, SHORT]);
        assert_eq!(report.chains[1].1.commit, graph.release);

        let dest = repo_at(dir.path(), "full").await;
        let report = dest
            .pull_local_with_report(&source, completion(&[BRANCH, CHAIN]))
            .await
            .unwrap();
        assert_eq!(markers(&dest), Vec::new());
        assert_eq!(path_states(&report.chains[0].1), [CommitState::Normal; 3]);

        let dest = repo_at(dir.path(), "two-heads").await;
        let pinned = format!("{BRANCH}@{}#{GRAPH_RELEASE}", graph.product);
        match dest
            .pull_local(&source, discovery(&[CHAIN, &pinned]))
            .await
            .unwrap_err()
        {
            Error::Pull(text) => assert_eq!(
                text,
                format!("the refs {CHAIN} and {pinned} write one ref refs/heads/{BRANCH}")
            ),
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;
    });
}

/// The refusals of a local pull come before the read of the source, in this
/// order: the subpaths, the parse of the head, the parse of the entries,
/// and the depth. The directory of the source is removed after the open, so
/// a pull that reads the source fails with another error.
#[test]
fn the_local_refusals_come_before_the_source_is_read() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-refusals");
        let (source, _graph) = graph_source(dir.path()).await;
        std::fs::remove_dir_all(source.path()).unwrap();
        let dest = repo_at(dir.path(), "dest").await;
        let depth = |refs: &[&str]| PullOptions {
            depth: 1,
            ..discovery(refs)
        };
        let err = dest
            .pull_local(&source, discovery(&[CHAIN]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if name == BRANCH),
            "{err:?}"
        );

        let err = dest
            .pull_local(
                &source,
                PullOptions {
                    subpaths: vec!["/".to_owned()],
                    ..depth(&["origin:x#a"])
                },
            )
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
        let err = dest
            .pull_local(&source, depth(&[CHAIN, "origin:x#a"]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRefspec(text) if text == "origin:x#a"),
            "{err:?}"
        );
        let err = dest
            .pull_local(&source, depth(&[CHAIN, "x#a^"]))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, Error::InvalidRevChain { chain, .. } if chain == "x#a^"),
            "{err:?}"
        );
        match dest.pull_local(&source, depth(&[CHAIN])).await.unwrap_err() {
            Error::InvalidInput(text) => assert_eq!(
                text,
                format!(
                    "a pull of the revision chain {CHAIN} takes the depth 0 alone, and the depth \
                     is 1"
                )
            ),
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&dest).await;
    });
}

/// The base moves in the source, and the source holds the static delta from
/// role_mp of the old path to role_mp of the new path, and the deltas of its
/// attachments, with deltas to the new product and release. The source holds
/// no loose content object of the new role_mp. A completion under
/// `require_static_deltas` takes the delta of the new role_mp, and takes
/// product and release as commit objects alone.
#[test]
fn a_local_completion_takes_the_delta_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-delta");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, completion(&[CHAIN]))
            .await
            .unwrap();
        let next = move_branch(&source, dir.path()).await;
        add_deltas(
            &source,
            &[
                (Some(graph.role_mp), next.role_mp),
                (Some(graph.uki), next.uki),
                (Some(graph.media), next.media),
                (Some(graph.oci), next.oci),
                (None, next.oci),
                (Some(graph.product), next.product),
                (None, next.product),
                (Some(graph.release), next.release),
                (None, next.release),
            ],
        )
        .await;
        // The delta of the new role_mp is the one source of its content.
        remove_content(&source, &next.role_mp).await;

        let report = dest
            .pull_local_with_report(
                &source,
                PullOptions {
                    require_static_deltas: true,
                    ..completion(&[CHAIN])
                },
            )
            .await
            .unwrap();

        assert!(report.stats.delta_parts > 0, "{:?}", report.stats);
        assert_complete(
            &dest,
            &source,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
        assert_partial(&dest, &source, &[next.product, next.release]).await;
        assert_eq!(
            markers(&dest),
            pull_markers(&[graph.product, graph.release, next.product, next.release])
        );
    });
}

/// Under `require_static_deltas`, a final commit with no delta fails the
/// completion with the error that names the operand and the final commit,
/// also with a `CHECKSUM` head. The pull leaves nothing. A discovery takes
/// no delta and passes.
#[test]
fn require_static_deltas_fails_with_no_delta_of_the_final_commit() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-no-delta");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        let by_checksum = format!("{}#{GRAPH_RELEASE}#{GRAPH_MP}", graph.product);
        for operand in [CHAIN, by_checksum.as_str()] {
            let err = dest
                .pull_local(
                    &source,
                    PullOptions {
                        require_static_deltas: true,
                        ..completion(&[operand])
                    },
                )
                .await
                .unwrap_err();
            match err {
                Error::Pull(text) => assert_eq!(
                    text,
                    format!(
                        "Static deltas required, but none found for {operand} to {}",
                        graph.role_mp
                    )
                ),
                other => panic!("{operand}: {other:?}"),
            }
            assert_left_nothing(&dest).await;
        }

        let report = dest
            .pull_local_with_report(
                &source,
                PullOptions {
                    require_static_deltas: true,
                    ..discovery(&[CHAIN])
                },
            )
            .await
            .unwrap();
        assert_eq!(report.stats.delta_parts, 0);
        assert_commit_objects_alone(&dest).await;
    });
}

/// Under `MIRROR`, a pull of a remote at a `file://` address writes the
/// mirrored ref at product, and product stays partial. The pull completes
/// role_mp and its attachments.
#[test]
fn a_mirror_file_pull_of_a_revision_chain_holds_the_base_partial() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-mirror");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = file_dest(dir.path(), "dest", &source).await;

        let report = dest
            .pull_with_report(
                "origin",
                PullOptions {
                    flags: PullFlags::MIRROR,
                    ..completion(&[CHAIN])
                },
            )
            .await
            .unwrap();

        assert_eq!(
            dest.resolve_ref_tip(&Ref::collection(ID, BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
        assert_completed(&dest, &source, &graph).await;
        assert_eq!(
            report.chains[0].1.base,
            RevChainBase::Ref(Ref::collection(ID, BRANCH))
        );
    });
}

/// A remote at a `file://` address takes a revision chain operand: a
/// discovery with a callback, then a completion. The ref of the remote names
/// product, and the report names the base by the ref of the remote.
#[test]
fn a_file_remote_takes_a_revision_chain_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-file");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = file_dest(dir.path(), "dest", &source).await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = dest
            .pull_with_report("origin", recording(&[CHAIN], &calls, None))
            .await
            .unwrap();
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_eq!(
            report.chains[0].1.base,
            RevChainBase::Ref(Ref::remote("origin", BRANCH))
        );
        assert_path_held(
            &dest,
            &[graph.product, graph.release, graph.role_mp],
            &graph.off_path(),
        )
        .await;

        dest.pull("origin", completion(&[CHAIN])).await.unwrap();
        assert_completed(&dest, &source, &graph).await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(graph.product)
        );
    });
}

/// Returns the options of a completion of `refs` with a callback that records
/// the detached metadata of `commit` at each call for it. At the first call
/// for `commit`, the callback writes `rewrite` over the `.commitmeta` file
/// `file` of the source, if `rewrite` is set.
fn watching(
    refs: &[&str],
    commit: Checksum,
    file: std::path::PathBuf,
    rewrite: Option<Vec<u8>>,
    got: &Arc<Mutex<Vec<Option<Value>>>>,
) -> PullOptions {
    let got = Arc::clone(got);
    let mut rewrite = rewrite;
    PullOptions {
        on_step: Some(Box::new(move |step: &PullStep<'_>| {
            if step.commit == commit {
                got.lock().unwrap().push(step.detached.cloned());
                if let Some(bytes) = rewrite.take() {
                    writable(&file);
                    std::fs::write(&file, bytes).unwrap();
                }
            }
            Ok(())
        })),
        ..completion(refs)
    }
}

/// The callback gets the detached metadata of release at each call for it: in
/// a pull of one operand, and at both calls of a pull of two operands that
/// share the step.
#[test]
fn each_call_for_a_shared_local_step_gets_the_detached_metadata() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-shared-meta");
        let (source, graph) = graph_source(dir.path()).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        source.sign_commit(&graph.release, &signer).await.unwrap();
        let signed = source
            .read_commit_detached_metadata(&graph.release)
            .await
            .unwrap();
        assert!(signed.is_some());
        let file = source.path().join(meta_path(&graph.release, "commitmeta"));
        for (tag, refs) in [("one", vec![CHAIN]), ("two", vec![CHAIN, SHORT])] {
            let dest = repo_at(dir.path(), tag).await;
            let got = Arc::new(Mutex::new(Vec::new()));

            dest.pull_local(
                &source,
                watching(&refs, graph.release, file.clone(), None, &got),
            )
            .await
            .unwrap();

            assert_eq!(
                *got.lock().unwrap(),
                vec![signed.clone(); refs.len()],
                "{tag}"
            );
        }
    });
}

/// The callback writes another `.commitmeta` of release into the source at
/// its call for release. The pull then fails with `Error::Pull`, which names
/// release, and leaves nothing. This applies to a plain step, to a step that
/// is also the target of an operand with no entry, and to a step that is
/// also the base of another operand.
#[test]
fn a_changed_commitmeta_of_a_local_step_fails_the_pull() {
    block_on(async {
        for tag in ["step", "whole", "base"] {
            let dir = TmpDir::new(&format!("pull-local-rev-chain-guard-{tag}"));
            let (source, graph) = graph_source(dir.path()).await;
            let second = two_copies(&source, &graph.release).await;
            let file = source.path().join(meta_path(&graph.release, "commitmeta"));
            let dest = repo_at(dir.path(), "dest").await;
            let hex = graph.release.to_hex();
            let base = format!("{hex}#{GRAPH_MP}");
            let refs: Vec<&str> = match tag {
                "step" => vec![CHAIN],
                "whole" => vec![CHAIN, &hex],
                _ => vec![SHORT, &base],
            };
            let got = Arc::new(Mutex::new(Vec::new()));

            let err = dest
                .pull_local(
                    &source,
                    watching(&refs, graph.release, file, Some(second), &got),
                )
                .await
                .unwrap_err();

            match err {
                Error::Pull(text) => assert_eq!(
                    text,
                    format!(
                        "the .commitmeta of commit {} changed after the pull read it",
                        graph.release
                    ),
                    "{tag}"
                ),
                other => panic!("{tag}: {other:?}"),
            }
            assert_eq!(got.lock().unwrap().len(), 1, "{tag}");
            assert_left_nothing(&dest).await;
        }
    });
}

/// This repository holds release complete with one `.commitmeta`, and the
/// source holds another. For a step release that is also the target of an
/// operand with no entry, or the base of another operand, the callback gets
/// the copy of the source, and the pull stores it. For a plain step, the
/// callback gets the copy of this repository, and the pull keeps it.
#[test]
fn a_local_step_that_is_also_a_tip_gets_the_stored_commitmeta() {
    block_on(async {
        for tag in ["whole", "base", "step"] {
            let dir = TmpDir::new(&format!("pull-local-rev-chain-tip-meta-{tag}"));
            let (source, graph) = graph_source(dir.path()).await;
            let second = two_copies(&source, &graph.release).await;
            let file = source.path().join(meta_path(&graph.release, "commitmeta"));
            let dest = repo_at(dir.path(), "dest").await;
            let hex = graph.release.to_hex();
            dest.pull_local(&source, completion(&[&hex])).await.unwrap();
            let held = dest
                .read_commit_detached_metadata(&graph.release)
                .await
                .unwrap();
            std::fs::write(&file, &second).unwrap();
            let served = source
                .read_commit_detached_metadata(&graph.release)
                .await
                .unwrap();
            assert_ne!(held, served);
            let base = format!("{hex}#{GRAPH_MP}");
            let refs: Vec<&str> = match tag {
                "whole" => vec![CHAIN, &hex],
                "base" => vec![CHAIN, &base],
                _ => vec![CHAIN],
            };
            let got = Arc::new(Mutex::new(Vec::new()));

            dest.pull_local(&source, watching(&refs, graph.release, file, None, &got))
                .await
                .unwrap();

            let stored = dest
                .read_commit_detached_metadata(&graph.release)
                .await
                .unwrap();
            let expected = if tag == "step" { held } else { served };
            assert_eq!(stored, expected, "{tag}");
            assert_eq!(*got.lock().unwrap(), [expected], "{tag}");
        }
    });
}

/// A step that two operands share gets one call for each operand step, in a
/// discovery and in a completion. A source that holds release partial and
/// role_mp complete serves the path of [`CHAIN`]. A completion of [`CHAIN`]
/// and [`SHORT`] from it fails at the step release of [`SHORT`], where
/// release becomes a final commit, with `Error::InvalidRelations`, which
/// names product and the entry of release. The pull leaves nothing.
#[test]
fn a_shared_local_step_gets_one_call_for_each_operand() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-shared");
        let (source, graph) = graph_source(dir.path()).await;
        for flags in [PullFlags::COMMIT_ONLY, PullFlags::NONE] {
            let dest = repo_at(dir.path(), &format!("dest-{}", flags.bits())).await;
            let calls = Arc::new(Mutex::new(Vec::new()));

            dest.pull_local(
                &source,
                PullOptions {
                    flags,
                    ..recording(&[CHAIN, SHORT], &calls, None)
                },
            )
            .await
            .unwrap();

            let got: Vec<(String, usize, Checksum)> = calls
                .lock()
                .unwrap()
                .iter()
                .map(|call| (call.0.clone(), call.1, call.3))
                .collect();
            assert_eq!(
                got,
                [
                    (CHAIN.to_owned(), 0, graph.release),
                    (CHAIN.to_owned(), 1, graph.role_mp),
                    (SHORT.to_owned(), 0, graph.release),
                ]
            );
        }

        let mid = repo_at(dir.path(), "mid").await;
        mid.pull_local(&source, completion(&[CHAIN])).await.unwrap();
        let dest = repo_at(dir.path(), "partial").await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let err = dest
            .pull_local(
                &mid,
                PullOptions {
                    flags: PullFlags::NONE,
                    ..recording(&[CHAIN, SHORT], &calls, None)
                },
            )
            .await
            .unwrap_err();
        assert_partial_refusal(&err, &graph.product, GRAPH_RELEASE, &graph.release);
        assert_eq!(calls.lock().unwrap().len(), 2);
        assert_left_nothing(&dest).await;
    });
}

/// A `REMOTE:NAME@CHECKSUM` head walks the old path from the ref of the
/// remote. After a completion of the path of product, the source gets a
/// second graph and the static delta from role_mp of the first graph to
/// role_mp of the second, with the deltas of its attachments, and holds no
/// loose content object of the new role_mp. A completion of the path of the
/// new product under `require_static_deltas` takes the delta of the new
/// role_mp, and moves the ref of the remote.
#[test]
fn a_remote_ref_head_walks_the_old_path_from_the_ref_of_the_remote() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-remote-old");
        let source = repo_at(dir.path(), "source").await;
        let graph = write_graph(&source, &dir.path().join("trees"), BRANCH, None).await;
        let dest = repo_at(dir.path(), "dest").await;
        let operand =
            |product: Checksum| format!("origin:{BRANCH}@{product}#{GRAPH_RELEASE}#{GRAPH_MP}");
        dest.pull_local(&source, completion(&[&operand(graph.product)]))
            .await
            .unwrap();
        let next = write_graph(&source, &dir.path().join("next"), "channels/next", None).await;
        add_deltas(
            &source,
            &[
                (Some(graph.role_mp), next.role_mp),
                (Some(graph.uki), next.uki),
                (Some(graph.media), next.media),
                (Some(graph.oci), next.oci),
                (None, next.oci),
            ],
        )
        .await;
        remove_content(&source, &next.role_mp).await;

        let report = dest
            .pull_local_with_report(
                &source,
                PullOptions {
                    require_static_deltas: true,
                    ..completion(&[&operand(next.product)])
                },
            )
            .await
            .unwrap();

        assert!(report.stats.delta_parts > 0, "{:?}", report.stats);
        assert_complete(
            &dest,
            &source,
            &[next.role_mp, next.uki, next.media, next.oci],
        )
        .await;
        assert_partial(&dest, &source, &[next.product, next.release]).await;
        assert_eq!(
            dest.resolve_ref_tip(&Ref::remote("origin", BRANCH))
                .await
                .unwrap(),
            Some(next.product)
        );
    });
}

/// A completion of [`CHAIN`] keeps product and release partial with the marker
/// of a pull. fsck counts the two commits, and passes.
#[test]
fn fsck_passes_the_partial_commits_of_a_completion() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-fsck");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, completion(&[CHAIN]))
            .await
            .unwrap();
        assert_completed(&dest, &source, &graph).await;

        let report = dest.fsck(&FsckOptions::new()).await.unwrap();
        assert_eq!(report.commits_partial, 2);
        assert_eq!(report.commits_partial_fsck, 0);
        assert_eq!(report.commits_checked, 4);
        assert!(report.is_ok(), "{report:?}");
    });
}

/// fsck marks product, whose tree misses its content. A completion of
/// [`CHAIN`] over it keeps the byte of the marker, and fsck still fails. A
/// pull of the ref with no entry completes product and removes the marker, and
/// fsck passes.
#[test]
fn a_completion_keeps_the_fsck_marker_and_a_full_pull_removes_it() {
    block_on(async {
        let dir = TmpDir::new("pull-local-rev-chain-fsck-marker");
        let (source, graph) = graph_source(dir.path()).await;
        let dest = repo_at(dir.path(), "dest").await;
        dest.pull_local(&source, completion(&[BRANCH]))
            .await
            .unwrap();
        remove_content(&dest, &graph.product).await;
        let marked = [(
            format!("state/{}.commitpartial", graph.product),
            b"f".to_vec(),
        )];

        let report = dest.fsck(&FsckOptions::new()).await.unwrap();
        assert!(!report.is_ok());
        assert_eq!(report.commits_partial, 0);
        assert_eq!(report.commits_partial_fsck, 0);
        assert_eq!(markers(&dest), marked);

        dest.pull_local(&source, completion(&[CHAIN]))
            .await
            .unwrap();
        assert_eq!(markers(&dest), marked);
        let report = dest.fsck(&FsckOptions::new()).await.unwrap();
        assert_eq!(report.commits_partial, 1);
        assert_eq!(report.commits_partial_fsck, 1);
        assert!(!report.is_ok());

        dest.pull_local(&source, completion(&[BRANCH]))
            .await
            .unwrap();
        assert_eq!(markers(&dest), []);
        let report = dest.fsck(&FsckOptions::new()).await.unwrap();
        assert_eq!(report.commits_partial, 0);
        assert!(report.is_ok(), "{report:?}");
    });
}
