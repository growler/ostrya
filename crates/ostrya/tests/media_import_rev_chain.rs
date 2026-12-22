//! The import of revision chains from removable media.
//!
//! The source is an archive repository with the collection id
//! `com.example.Telco` that holds the graph of attachments of
//! `common::write_graph` under the ref `channels/stable`. Product is signed
//! with an ed25519 key, and no other commit of the graph is signed. Each
//! test exports the ref onto a mount directory of a scratch directory, and
//! imports revision chains into a client repository with `mount` set to that
//! directory. The remote of the client turns the GPG check off and trusts
//! the ed25519 key, so the tests also run in a build with no GPG engine.

mod common;
#[path = "common/pull.rs"]
mod pull;
#[path = "common/rev_chain.rs"]
mod rev_chain;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use common::{
    GRAPH_FE, GRAPH_MP, GRAPH_RELEASE, Graph, TmpDir, file_inventory, mark_partial, write_graph,
    write_graph_at,
};
use ostrya::rev_chain::{RevChain, RevChainBase};
use ostrya::{
    Checksum, CommitState, CreateOptions, Ed25519Signer, Error, MediaExportOptions,
    MediaImportOptions, MediaImportReport, ObjectType, PullStep, Ref, Repo, RepoMode,
    SummaryOptions,
};
use ostrya_rt::block_on;
use pull::{FIXED_TS, content_checksums, meta_path};
use rev_chain::{
    BRANCH, CHAIN, Call, ID, PUBLIC_B64, SECRET_B64, assert_complete, assert_left_nothing,
    assert_partial, bindings, commit_bytes, graph_remote, markers, path_states, pull_markers,
};

/// A second ref of the source, with its own graph.
const OTHER: &str = "channels/other";

/// A collection that no commit of the source binds.
const Y: &str = "org.example.Y";

/// The callback type of [`MediaImportOptions::on_step`].
type OnStep = Box<
    dyn FnMut(&PullStep<'_>) -> Result<(), Box<dyn std::error::Error + Send + Sync>> + Send + Sync,
>;

/// Signs `commit` in `repo` with the key of [`SECRET_B64`].
async fn sign(repo: &Repo, commit: &Checksum) {
    let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
    repo.sign_commit(commit, &signer).await.unwrap();
}

/// Builds the source under `dir/remote` with the graph, and signs product
/// alone.
async fn signed_source(dir: &Path) -> (Repo, Graph) {
    let (src, graph) = graph_remote(dir, bindings(BRANCH, ID)).await;
    sign(&src, &graph.product).await;
    (src, graph)
}

/// Exports the local refs `names` of `src` onto the new mount directory
/// `dir/mnt`, and returns its path.
async fn export(src: &Repo, dir: &Path, names: &[&str]) -> PathBuf {
    let mount = dir.join("mnt");
    std::fs::create_dir(&mount).unwrap();
    let refs: Vec<Ref> = names.iter().map(|name| Ref::local(*name)).collect();
    src.export_media(&mount, &refs, MediaExportOptions::default())
        .await
        .unwrap();
    mount
}

/// Returns the path of the media repository under `mount`.
fn media_path(mount: &Path) -> PathBuf {
    mount.join(".ostree/repo")
}

/// Creates the client repository `dir/name` with the collection id `own`.
/// Its remote `origin` has `collection-id=ID`, turns the GPG check off, and
/// trusts the ed25519 key of [`SECRET_B64`].
async fn client(dir: &Path, name: &str, own: Option<&str>) -> Repo {
    let path = dir.join(name);
    let mut opts = CreateOptions::new(RepoMode::Archive);
    if let Some(id) = own {
        opts = opts.collection_id(id);
    }
    drop(Repo::create(&path, opts).await.unwrap());
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "\n[remote \"origin\"]\nurl=file:///dev/null\ncollection-id={ID}\ngpg-verify=false\n\
         sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
    ));
    std::fs::write(&config, text).unwrap();
    Repo::open(&path).await.unwrap()
}

/// Imports the revision chains `refs` and the collections `collections` from
/// the media under `mount` into `client`, with the callback `on_step`.
async fn import(
    client: &Repo,
    mount: &Path,
    refs: Vec<RevChain>,
    collections: &[&str],
    on_step: Option<OnStep>,
) -> ostrya::Result<MediaImportReport> {
    client
        .import_media(MediaImportOptions {
            mount: Some(mount.to_owned()),
            refs,
            collections: collections.iter().map(|id| (*id).to_owned()).collect(),
            on_step,
        })
        .await
}

/// Returns a callback that records each call into `calls`, and refuses the
/// step whose index is `refuse`.
fn recording(calls: &Arc<Mutex<Vec<Call>>>, refuse: Option<usize>) -> Option<OnStep> {
    let calls = Arc::clone(calls);
    Some(Box::new(move |step: &PullStep<'_>| {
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
    }))
}

/// Returns the ref `@ID:name`.
fn target(name: &str) -> Ref {
    Ref::collection(ID, name)
}

/// Returns the revision chain from the ref `base` through `entries`.
fn chain_of(base: &Ref, entries: &[&str]) -> RevChain {
    let mut chain = RevChain::from_ref(base.clone()).unwrap();
    for entry in entries {
        chain = chain.with_entry(*entry).unwrap();
    }
    chain
}

/// Returns the revision chain from `@ID:channels/stable` to role_mp.
fn to_mp() -> RevChain {
    chain_of(&target(BRANCH), &[GRAPH_RELEASE, GRAPH_MP])
}

/// Returns the revision chain from `@ID:channels/stable` to role_fe.
fn to_fe() -> RevChain {
    chain_of(&target(BRANCH), &[GRAPH_RELEASE, GRAPH_FE])
}

/// Returns the path of each ref file of the repository `repo`.
fn ref_files(repo: &Repo) -> Vec<String> {
    file_inventory(repo.path(), "refs")
        .into_iter()
        .map(|(path, _)| path)
        .collect()
}

/// Returns the name of each entry of the directory `dir`, sorted.
fn dir_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// Asserts that `repo` holds no commit object of `commits`.
async fn assert_absent(repo: &Repo, commits: &[Checksum]) {
    for commit in commits {
        assert!(
            !repo.has_object(ObjectType::Commit, commit).await.unwrap(),
            "{commit}"
        );
    }
}

/// Asserts the result of an import of the revision chain to role_mp alone
/// in `c`: role_mp and its attachments are complete, product and release
/// are partial with the empty marker of a pull, and role_fe and role_as are
/// absent.
async fn assert_path_alone(c: &Repo, src: &Repo, graph: &Graph) {
    assert_complete(c, src, &[graph.role_mp, graph.uki, graph.media, graph.oci]).await;
    assert_partial(c, src, &[graph.product, graph.release]).await;
    assert_absent(c, &[graph.role_fe, graph.role_as]).await;
    assert_eq!(markers(c), pull_markers(&[graph.product, graph.release]));
}

/// Returns each commit of `graph`.
fn all(graph: &Graph) -> [Checksum; 8] {
    [
        graph.product,
        graph.release,
        graph.role_fe,
        graph.role_mp,
        graph.uki,
        graph.media,
        graph.oci,
        graph.role_as,
    ]
}

/// An import of a revision chain from media that hold the full graph takes
/// the path alone. Product and release are commit objects with the empty
/// marker of a pull, role_mp and its attachments are complete, and the
/// import takes no object of role_fe and role_as. The ref names product,
/// the report holds the ref one time and the path, and the resolver gives
/// the same steps from the stored ref. The base of the path in the report is
/// the collection ref, also for the collection id of the client. Only
/// product is signed, and the import passes under the signature policy of
/// the remote.
#[test]
fn a_chain_import_takes_the_path_alone() {
    let tmp = TmpDir::new("media-import-rev-chain-path");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        for commit in [graph.release, graph.role_mp] {
            assert!(
                !src.has_object(ObjectType::CommitMeta, &commit)
                    .await
                    .unwrap()
            );
        }
        let mount = export(&src, dir, &[BRANCH]).await;
        for (name, own, text, file) in [
            (
                "mirror",
                None,
                format!("@{ID}:{CHAIN}"),
                format!("refs/mirrors/{ID}/{BRANCH}"),
            ),
            (
                "own",
                Some(ID),
                CHAIN.to_owned(),
                format!("refs/heads/{BRANCH}"),
            ),
        ] {
            let c = client(dir, name, own).await;
            let chain: RevChain = text.parse().unwrap();

            let report = import(&c, &mount, vec![chain.clone()], &[], None)
                .await
                .unwrap();

            assert_path_alone(&c, &src, &graph).await;
            assert_eq!(ref_files(&c), [file], "{name}");
            assert_eq!(
                c.resolve_ref_tip(&target(BRANCH)).await.unwrap(),
                Some(graph.product)
            );
            assert_eq!(report.repo, media_path(&mount));
            assert_eq!(report.written, [(target(BRANCH), graph.product)]);
            assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
            assert!(report.refused.is_empty(), "{:?}", report.refused);
            assert_eq!(report.chains.len(), 1, "{name}");
            assert_eq!(report.chains[0].chain, chain);
            let path = &report.chains[0].path;
            assert_eq!(path.base, RevChainBase::Ref(target(BRANCH)));
            assert_eq!(path.base_commit, graph.product);
            assert_eq!(path.commit, graph.role_mp);
            assert_eq!(
                path_states(path),
                [
                    CommitState::Partial,
                    CommitState::Partial,
                    CommitState::Normal
                ]
            );
            let stored = c.resolve_rev_chain(&chain).await.unwrap();
            assert_eq!(stored.steps, path.steps);
            assert_eq!(stored.base_commit, path.base_commit);
        }
    });
}

/// After an import of a revision chain, an import of the ref with no entry
/// completes the graph: the import pulls the ref and reports it as written,
/// and no marker stays. A third import reports the ref as unchanged.
#[test]
fn a_later_import_of_the_ref_completes_the_graph() {
    let tmp = TmpDir::new("media-import-rev-chain-later");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();
        let whole = || vec![chain_of(&target(BRANCH), &[])];

        let report = import(&c, &mount, whole(), &[], None).await.unwrap();

        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert!(report.refused.is_empty(), "{:?}", report.refused);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_complete(&c, &src, &all(&graph)).await;
        assert_eq!(markers(&c), Vec::new());

        let report = import(&c, &mount, whole(), &[], None).await.unwrap();
        assert!(report.written.is_empty(), "{:?}", report.written);
        assert_eq!(report.unchanged, [(target(BRANCH), graph.product)]);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
    });
}

/// A second import of a revision chain from the same base takes the second
/// path, and the first path stays. The ref already names product, and the
/// import reports the ref as written.
#[test]
fn a_second_chain_import_takes_the_second_path() {
    let tmp = TmpDir::new("media-import-rev-chain-second");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();

        let report = import(&c, &mount, vec![to_fe()], &[], None).await.unwrap();

        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.chains[0].chain, to_fe());
        assert_eq!(report.chains[0].path.commit, graph.role_fe);
        assert_complete(
            &c,
            &src,
            &[
                graph.role_fe,
                graph.role_mp,
                graph.uki,
                graph.media,
                graph.oci,
            ],
        )
        .await;
        assert_partial(&c, &src, &[graph.product, graph.release]).await;
        assert_absent(&c, &[graph.role_as]).await;
        assert_eq!(markers(&c), pull_markers(&[graph.product, graph.release]));
    });
}

/// The same revision chain a second time gives an unchanged ref: the import
/// makes no pull, the callback gets no call, and the report holds the path
/// from the local resolution. The import reads no trust, so a trust of the
/// remote that cannot be read does not stop it.
#[test]
fn the_same_chain_a_second_time_is_unchanged() {
    let tmp = TmpDir::new("media-import-rev-chain-unchanged");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();
        let before = c.list_objects().await.unwrap().len();

        let config = c.path().join("config");
        let mut text = std::fs::read_to_string(&config).unwrap();
        let absent = dir.join("absent.key");
        text.push_str(&format!("verification-ed25519-file={}\n", absent.display()));
        std::fs::write(&config, text).unwrap();
        let c = Repo::open(c.path()).await.unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert_eq!(report.unchanged, [(target(BRANCH), graph.product)]);
        assert!(report.refused.is_empty(), "{:?}", report.refused);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.chains[0].chain, to_mp());
        let path = &report.chains[0].path;
        assert_eq!(path.base, RevChainBase::Ref(target(BRANCH)));
        assert_eq!(path.base_commit, graph.product);
        assert_eq!(path.commit, graph.role_mp);
        assert_eq!(
            path_states(path),
            [
                CommitState::Partial,
                CommitState::Partial,
                CommitState::Normal
            ]
        );
        assert_eq!(c.list_objects().await.unwrap().len(), before);
        assert_path_alone(&c, &src, &graph).await;

        // A revision chain whose final commit this repository does not hold
        // needs a pull, and the pull reads the trust.
        let err = import(&c, &mount, vec![to_fe()], &[], None)
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Signature(_)), "{err:?}");
    });
}

/// Media that do not hold a commit of the path refuse the ref with
/// `Error::ObjectNotFound`, and the client holds no object, no ref, and no
/// marker. Media that hold the final commit partial refuse the ref with
/// `Error::InvalidRelations`, which names release and the entry of role_mp.
#[test]
fn media_without_a_child_of_the_path_refuse_the_ref() {
    let tmp = TmpDir::new("media-import-rev-chain-missing");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let media = Repo::open(&media_path(&mount)).await.unwrap();
        mark_partial(&media, &graph.role_mp);
        let c = client(dir, "client", None).await;

        let report = import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        match &report.refused[0].1 {
            Error::InvalidRelations {
                commit: Some(named),
                reason,
                ..
            } => {
                assert_eq!(*named, graph.release);
                assert_eq!(
                    reason,
                    &format!(
                        "attachment {GRAPH_MP} names commit {}, which is partial",
                        graph.role_mp
                    )
                );
            }
            other => panic!("{other:?}"),
        }
        assert_left_nothing(&c).await;
        assert!(ref_files(&c).is_empty());

        std::fs::remove_file(media.path().join(meta_path(&graph.role_mp, "commit"))).unwrap();

        let report = import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        let err = &report.refused[0].1;
        assert!(
            matches!(
                err,
                Error::ObjectNotFound { checksum, ty: ObjectType::Commit }
                    if *checksum == graph.role_mp
            ),
            "{err:?}"
        );
        assert_left_nothing(&c).await;
        assert!(ref_files(&c).is_empty());
    });
}

/// A revision chain whose base is a checksum, an abbreviated checksum, a
/// base with `^`, or a remote ref is refused with `Error::InvalidRefspec`
/// and the text of the revision chain, with and with no entry. The refusal
/// comes before a read of the media: the mount directory does not exist, so
/// an import that reaches the media finder fails with `Error::Io`. A ref
/// with a hex-shaped name that `RevChain::from_ref` makes reaches the
/// finder.
#[test]
fn a_base_that_is_no_ref_is_refused_before_a_read_of_the_media() {
    let tmp = TmpDir::new("media-import-rev-chain-base");
    let dir = tmp.path();
    block_on(async {
        let c = client(dir, "client", Some(ID)).await;
        let mount = dir.join("absent");
        let hex = "ab".repeat(32);
        let checksum = Checksum::from_hex_lower(&hex).unwrap();
        let parsed = |text: &str| text.parse::<RevChain>().unwrap();
        let refused = [
            parsed(&format!("{hex}#x")),
            parsed("0123abc#x"),
            parsed("main^#x"),
            parsed(&hex),
            parsed("0123abc"),
            parsed("main^"),
            RevChain::from(checksum),
            RevChain::from(checksum).with_entry("x").unwrap(),
            parsed("origin:main#x"),
            parsed("origin:main"),
            chain_of(&Ref::remote("origin", "main"), &["x"]),
        ];
        for chain in refused {
            let text = chain.to_string();
            // The refused revision chain comes after a valid one, and a
            // collection of the options is not valid: the base check comes
            // first.
            let refs = vec![parsed("main#x"), chain];
            let err = import(&c, &mount, refs, &["not an id"], None)
                .await
                .unwrap_err();
            assert!(
                matches!(&err, Error::InvalidRefspec(got) if *got == text),
                "{text}: {err:?}"
            );
        }

        for chain in [
            chain_of(&target("0123abc"), &[]),
            chain_of(&target("0123abc"), &["x"]),
            chain_of(&Ref::local(hex.as_str()), &["x"]),
            parsed("main#x"),
        ] {
            let err = import(&c, &mount, vec![chain.clone()], &[], None)
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Io(_)), "{chain}: {err:?}");
        }
        assert_left_nothing(&c).await;
    });
}

/// The callback gets one call for each entry of the revision chain, release
/// and then role_mp, and no call for the base product. Each call holds the
/// text of the revision chain, the index and the name of the entry, the
/// commit, and the commit object as the media hold it.
#[test]
fn the_callback_gets_each_step_and_no_call_for_the_base() {
    let tmp = TmpDir::new("media-import-rev-chain-callback");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let media = media_path(&mount);
        let c = client(dir, "client", None).await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();

        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        let text = format!("@{ID}:{CHAIN}");
        assert_eq!(to_mp().to_string(), text);
        let calls = calls.lock().unwrap().clone();
        assert_eq!(
            calls,
            [
                (
                    text.clone(),
                    0,
                    GRAPH_RELEASE.to_owned(),
                    graph.release,
                    commit_bytes(&media, &graph.release),
                    false,
                ),
                (
                    text,
                    1,
                    GRAPH_MP.to_owned(),
                    graph.role_mp,
                    commit_bytes(&media, &graph.role_mp),
                    false,
                ),
            ]
        );
    });
}

/// A callback that refuses a step refuses the ref with
/// `Error::RevChainStepRefused`, which names the step and keeps the error of
/// the callback as its source. The import takes no object, no ref, and no
/// marker for that ref, and imports the next ref.
#[test]
fn a_refused_step_refuses_the_ref_and_the_import_continues() {
    let tmp = TmpDir::new("media-import-rev-chain-refused");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let other = write_graph(&src, &dir.join("other"), OTHER, Some(bindings(OTHER, ID))).await;
        sign(&src, &other.product).await;
        let mount = export(&src, dir, &[BRANCH, OTHER]).await;
        let c = client(dir, "client", None).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let refs = vec![to_mp(), chain_of(&target(OTHER), &[])];

        let report = import(&c, &mount, refs, &[], recording(&calls, Some(1)))
            .await
            .unwrap();

        assert_eq!(report.written, [(target(OTHER), other.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        let err = &report.refused[0].1;
        match err {
            Error::RevChainStepRefused {
                chain,
                step,
                commit,
                entry,
                ..
            } => {
                assert_eq!(*chain, to_mp().to_string());
                assert_eq!(*step, 1);
                assert_eq!(*commit, graph.role_mp);
                assert_eq!(entry, GRAPH_MP);
            }
            other => panic!("{other:?}"),
        }
        let cause = std::error::Error::source(err).unwrap();
        assert_eq!(cause.to_string(), "the step is not signed");
        assert_eq!(calls.lock().unwrap().len(), 2);

        assert_absent(&c, &all(&graph)).await;
        assert_eq!(ref_files(&c), [format!("refs/mirrors/{ID}/{OTHER}")]);
        assert_eq!(markers(&c), Vec::new());
        assert_complete(&c, &src, &all(&other)).await;
    });
}

/// The revision chains of one ref are one ref of the import. Two revision
/// chains from one base give one written ref and two paths, in the order of
/// the options, and a revision chain that occurs two times gives one path.
/// A revision chain beside the ref with no entry, or beside a collection of
/// the options that holds the ref, is a full import of the ref with the
/// path in the report.
#[test]
fn the_chains_of_one_ref_share_one_pull() {
    let tmp = TmpDir::new("media-import-rev-chain-shared");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;

        let c = client(dir, "two-paths", None).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let refs = vec![to_mp(), to_fe(), to_mp()];
        let report = import(&c, &mount, refs, &[], recording(&calls, None))
            .await
            .unwrap();
        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.refused.is_empty(), "{:?}", report.refused);
        let chains: Vec<&RevChain> = report.chains.iter().map(|path| &path.chain).collect();
        assert_eq!(chains, [&to_mp(), &to_fe()]);
        let finals: Vec<Checksum> = report.chains.iter().map(|path| path.path.commit).collect();
        assert_eq!(finals, [graph.role_mp, graph.role_fe]);
        let steps: Vec<(String, usize)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| (call.0.clone(), call.1))
            .collect();
        assert_eq!(
            steps,
            [
                (to_mp().to_string(), 0),
                (to_mp().to_string(), 1),
                (to_fe().to_string(), 0),
                (to_fe().to_string(), 1),
            ]
        );
        assert_complete(&c, &src, &[graph.role_mp, graph.role_fe]).await;
        assert_partial(&c, &src, &[graph.product, graph.release]).await;
        assert_absent(&c, &[graph.role_as]).await;
        assert_eq!(markers(&c), pull_markers(&[graph.product, graph.release]));

        // One of the two revision chains is satisfied, and the other is not:
        // one pull takes both.
        let c = client(dir, "one-held", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();
        let calls = Arc::new(Mutex::new(Vec::new()));
        let refs = vec![to_mp(), to_fe()];
        let report = import(&c, &mount, refs, &[], recording(&calls, None))
            .await
            .unwrap();
        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert_eq!(report.chains.len(), 2);
        // The pull walks the path of the satisfied revision chain too.
        let steps: Vec<(String, usize)> = calls
            .lock()
            .unwrap()
            .iter()
            .map(|call| (call.0.clone(), call.1))
            .collect();
        assert_eq!(
            steps,
            [
                (to_mp().to_string(), 0),
                (to_mp().to_string(), 1),
                (to_fe().to_string(), 0),
                (to_fe().to_string(), 1),
            ]
        );

        for (name, refs, collections) in [
            (
                "with-ref",
                vec![chain_of(&target(BRANCH), &[]), to_mp()],
                vec![],
            ),
            ("with-collection", vec![to_mp()], vec![ID]),
        ] {
            let c = client(dir, name, None).await;
            let report = import(&c, &mount, refs, &collections, None).await.unwrap();
            assert_eq!(report.written, [(target(BRANCH), graph.product)], "{name}");
            assert_eq!(report.chains.len(), 1, "{name}");
            assert_eq!(report.chains[0].chain, to_mp());
            assert_eq!(
                path_states(&report.chains[0].path),
                [CommitState::Normal; 3],
                "{name}"
            );
            assert_complete(&c, &src, &all(&graph)).await;
            assert_eq!(markers(&c), Vec::new(), "{name}");

            // The ref is complete, so a second import is unchanged, with the
            // path.
            let report = import(&c, &mount, vec![to_mp()], &collections, None)
                .await
                .unwrap();
            assert!(report.written.is_empty(), "{name}: {:?}", report.written);
            assert_eq!(report.unchanged, [(target(BRANCH), graph.product)]);
            assert_eq!(report.chains.len(), 1, "{name}");
        }
    });
}

/// After an import of a revision chain, the ref names the commit of the
/// media, and the commit is partial. An import of the ref with no entry, or
/// of the collection, then pulls the ref.
#[test]
fn a_partial_base_is_not_unchanged_for_a_full_import() {
    let tmp = TmpDir::new("media-import-rev-chain-partial-base");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();

        let report = import(&c, &mount, vec![], &[ID], None).await.unwrap();

        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert_complete(&c, &src, &all(&graph)).await;
        assert_eq!(markers(&c), Vec::new());
    });
}

/// The ref of the client names the commit of the media, and the client does
/// not store the commit. An import of the ref with no entry checks the
/// marker alone and reports the ref as unchanged. An import of a revision
/// chain cannot resolve the path, so it pulls the ref, and the pull refuses
/// the ref with `Error::ObjectNotFound` for the commit of the ref.
#[test]
fn a_dangling_ref_is_unchanged_for_a_full_import_alone() {
    let tmp = TmpDir::new("media-import-rev-chain-dangling");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        c.set_ref_immediate(&target(BRANCH), Some(&graph.product))
            .await
            .unwrap();

        let whole = vec![chain_of(&target(BRANCH), &[])];
        let report = import(&c, &mount, whole, &[], None).await.unwrap();
        assert!(report.written.is_empty(), "{:?}", report.written);
        assert_eq!(report.unchanged, [(target(BRANCH), graph.product)]);
        assert!(c.list_objects().await.unwrap().is_empty());

        let calls = Arc::new(Mutex::new(Vec::new()));
        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();
        assert!(report.written.is_empty(), "{:?}", report.written);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert_eq!(report.refused.len(), 1);
        let err = &report.refused[0].1;
        assert!(
            matches!(
                err,
                Error::ObjectNotFound { checksum, ty: ObjectType::Commit }
                    if *checksum == graph.product
            ),
            "{err:?}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert!(c.list_objects().await.unwrap().is_empty());
    });
}

/// `NAME#x` beside `@OWN:NAME#y` names one ref in two forms, and the import
/// refuses it with `Error::InvalidInput` before it reads the media.
#[test]
fn one_ref_in_two_forms_is_refused_whatever_the_entries() {
    let tmp = TmpDir::new("media-import-rev-chain-two-forms");
    let dir = tmp.path();
    block_on(async {
        let c = client(dir, "client", Some(ID)).await;
        let mount = dir.join("absent");
        let refs = vec![
            chain_of(&Ref::local(BRANCH), &["x"]),
            chain_of(&target(BRANCH), &["y"]),
        ];

        let err = import(&c, &mount, refs, &[], None).await.unwrap_err();

        match err {
            Error::InvalidInput(text) => assert_eq!(
                text,
                format!("the refs {BRANCH} and @{ID}:{BRANCH} name one ref @{ID}:{BRANCH}")
            ),
            other => panic!("{other:?}"),
        }
        // The parsed form and the ref form of one name are one form.
        let refs = vec![
            format!("{BRANCH}#x").parse().unwrap(),
            chain_of(&Ref::local(BRANCH), &["y"]),
        ];
        let err = import(&c, &mount, refs, &[], None).await.unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
    });
}

/// A base with no signature is refused under the signature policy of the
/// remote, before the first call of the callback. The client holds no
/// object, no ref, and no marker.
#[test]
fn an_unsigned_base_is_refused_before_the_first_call() {
    let tmp = TmpDir::new("media-import-rev-chain-unsigned");
    let dir = tmp.path();
    block_on(async {
        let (src, _graph) = graph_remote(dir, bindings(BRANCH, ID)).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        let err = &report.refused[0].1;
        assert!(matches!(err, Error::Signature(_)), "{err:?}");
        assert!(calls.lock().unwrap().is_empty());
        assert_left_nothing(&c).await;
        assert!(ref_files(&c).is_empty());
    });
}

/// A base on the media that is bound to another collection, or to another
/// ref name, is refused, also for a revision chain. The callback gets no
/// call, and the client holds no object, no ref, and no marker.
#[test]
fn a_base_with_a_wrong_binding_is_refused() {
    let tmp = TmpDir::new("media-import-rev-chain-binding");
    let dir = tmp.path();
    block_on(async {
        let (src, _graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let media = Repo::open(&media_path(&mount)).await.unwrap();
        for (name, metadata) in [
            ("bound", bindings("bound", Y)),
            ("renamed", bindings("elsewhere", ID)),
        ] {
            let graph = write_graph(
                &media,
                &dir.join(name),
                &format!("@{ID}:{name}"),
                Some(metadata),
            )
            .await;
            sign(&media, &graph.product).await;
        }
        media
            .regenerate_summary(&SummaryOptions {
                root_summary_only: true,
                ..SummaryOptions::default()
            })
            .await
            .unwrap();
        drop(media);
        let c = client(dir, "client", None).await;
        let calls = Arc::new(Mutex::new(Vec::new()));
        let refs = vec![
            chain_of(&target("bound"), &[GRAPH_RELEASE]),
            chain_of(&target("renamed"), &[GRAPH_RELEASE]),
        ];

        let report = import(&c, &mount, refs, &[], recording(&calls, None))
            .await
            .unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 2);
        for ((name, err), (want, text)) in report.refused.iter().zip([
            ("bound", "collection binding"),
            (
                "renamed",
                "no requested ref 'renamed' in ref binding metadata",
            ),
        ]) {
            assert_eq!(*name, target(want));
            assert!(
                matches!(err, Error::Pull(m) if m.contains(text)),
                "{want}: {err:?}"
            );
        }
        assert!(calls.lock().unwrap().is_empty());
        assert_left_nothing(&c).await;
        assert!(ref_files(&c).is_empty());
    });
}

/// With no mirror ref, the remote ref of the matched remote is the current
/// ref, also for a revision chain. A remote ref at the commit of the media
/// with a complete path gives an unchanged ref: the report holds the path
/// with the collection ref as its base, the import writes no mirror ref, and
/// the callback gets no call. The client then reads the path from the remote
/// ref, and has no collection ref. The commit of the remote ref is partial,
/// so an import of the ref with no entry pulls the ref and writes the mirror
/// ref.
#[test]
fn a_remote_ref_is_the_current_ref_of_a_chain() {
    let tmp = TmpDir::new("media-import-rev-chain-remote-ref");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();
        let tracked = Ref::remote("origin", BRANCH);
        c.set_ref_immediate(&tracked, Some(&graph.product))
            .await
            .unwrap();
        c.set_ref_immediate(&target(BRANCH), None).await.unwrap();
        let remote_file = format!("refs/remotes/origin/{BRANCH}");
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert_eq!(report.unchanged, [(target(BRANCH), graph.product)]);
        assert!(report.refused.is_empty(), "{:?}", report.refused);
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.chains[0].chain, to_mp());
        let path = &report.chains[0].path;
        assert_eq!(path.base, RevChainBase::Ref(target(BRANCH)));
        assert_eq!(path.base_commit, graph.product);
        assert_eq!(path.commit, graph.role_mp);
        assert_eq!(ref_files(&c), [remote_file.as_str()]);
        let stored = c
            .resolve_rev_chain(&chain_of(&tracked, &[GRAPH_RELEASE, GRAPH_MP]))
            .await
            .unwrap();
        assert_eq!(stored.steps, path.steps);
        let err = c.resolve_rev_chain(&to_mp()).await.unwrap_err();
        assert!(matches!(err, Error::RefNotFound(_)), "{err:?}");

        let whole = vec![chain_of(&target(BRANCH), &[])];
        let report = import(&c, &mount, whole, &[], None).await.unwrap();

        assert_eq!(report.written, [(target(BRANCH), graph.product)]);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert_eq!(
            ref_files(&c),
            [format!("refs/mirrors/{ID}/{BRANCH}"), remote_file]
        );
        assert_complete(&c, &src, &all(&graph)).await;
        assert_eq!(markers(&c), Vec::new());
    });
}

/// Media whose commit of the ref is older than the commit of the current
/// ref are refused, also for a revision chain: the base commit gets the
/// timestamp check of a ref. The callback gets no call, and the ref, the
/// markers, and the objects of the client do not change.
#[test]
fn a_base_older_than_the_current_ref_is_refused() {
    let tmp = TmpDir::new("media-import-rev-chain-older");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let next = write_graph_at(
            &src,
            &dir.join("next"),
            "channels/next",
            Some(bindings(BRANCH, ID)),
            FIXED_TS + 1000,
        )
        .await;
        sign(&src, &next.product).await;
        src.set_ref_immediate(&Ref::local(BRANCH), Some(&next.product))
            .await
            .unwrap();
        let mount = export(&src, dir, &[BRANCH]).await;
        let c = client(dir, "client", None).await;
        let report = import(&c, &mount, vec![to_mp()], &[], None).await.unwrap();
        assert_eq!(report.written, [(target(BRANCH), next.product)]);
        src.export_media(
            &mount,
            &[Ref::local(BRANCH)],
            MediaExportOptions {
                commit: Some(graph.product),
            },
        )
        .await
        .unwrap();
        let objects = c.list_objects().await.unwrap().len();
        let calls = Arc::new(Mutex::new(Vec::new()));

        let report = import(&c, &mount, vec![to_mp()], &[], recording(&calls, None))
            .await
            .unwrap();

        assert!(report.written.is_empty(), "{:?}", report.written);
        assert!(report.unchanged.is_empty(), "{:?}", report.unchanged);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        let err = &report.refused[0].1;
        assert!(
            matches!(err, Error::Pull(m) if m.contains("chronologically older")),
            "{err:?}"
        );
        assert!(calls.lock().unwrap().is_empty());
        assert_eq!(
            c.resolve_ref_tip(&target(BRANCH)).await.unwrap(),
            Some(next.product)
        );
        assert_eq!(markers(&c), pull_markers(&[next.product, next.release]));
        assert_eq!(c.list_objects().await.unwrap().len(), objects);
    });
}

/// Media that lack a content object of the final commit fail the pull of the
/// ref in its transaction, with `Error::ObjectNotFound` for the object. The
/// client holds no commit of the path, no ref, and no marker for that ref,
/// and its `tmp` directory holds no new entry and no file. The import takes
/// the next ref.
#[test]
fn a_pull_that_fails_in_its_transaction_leaves_nothing() {
    let tmp = TmpDir::new("media-import-rev-chain-content");
    let dir = tmp.path();
    block_on(async {
        let (src, graph) = signed_source(dir).await;
        let other = write_graph(&src, &dir.join("other"), OTHER, Some(bindings(OTHER, ID))).await;
        sign(&src, &other.product).await;
        let mount = export(&src, dir, &[BRANCH, OTHER]).await;
        let content = content_checksums(&src, &graph.role_mp).await[0];
        std::fs::remove_file(media_path(&mount).join(meta_path(&content, "filez"))).unwrap();
        let c = client(dir, "client", None).await;
        let tmp_before = dir_names(&c.path().join("tmp"));
        let refs = vec![to_mp(), chain_of(&target(OTHER), &[])];

        let report = import(&c, &mount, refs, &[], None).await.unwrap();

        assert_eq!(report.written, [(target(OTHER), other.product)]);
        assert!(report.chains.is_empty(), "{:?}", report.chains);
        assert_eq!(report.refused.len(), 1);
        assert_eq!(report.refused[0].0, target(BRANCH));
        let err = &report.refused[0].1;
        assert!(
            matches!(
                err,
                Error::ObjectNotFound { checksum, ty: ObjectType::File }
                    if *checksum == content
            ),
            "{err:?}"
        );
        assert_absent(&c, &all(&graph)).await;
        assert_eq!(ref_files(&c), [format!("refs/mirrors/{ID}/{OTHER}")]);
        assert_eq!(markers(&c), Vec::new());
        assert_eq!(dir_names(&c.path().join("tmp")), tmp_before);
        assert_eq!(file_inventory(c.path(), "tmp"), Vec::new());
        assert_complete(&c, &src, &all(&other)).await;
    });
}
