//! Helpers that the tests of the pulls of revision chain operands share.
//!
//! The tests use the graph of attachments of `common::write_graph` under the
//! ref [`BRANCH`]:
//!
//! ```text
//! channels/stable -> product
//!   product  release/appliance -> release
//!   release  role/fe -> role_fe, role/mp -> role_mp, role/as -> role_as
//!   role_mp  boot/uki -> uki, container/media -> media
//!   media    oci/config -> oci
//! ```
//!
//! The tests of a pull declare this module with a `path` attribute, beside
//! `common` and `common/pull.rs`.

#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use ostrya::rev_chain::RevChain;
use ostrya::{
    Checksum, CommitState, CreateOptions, DeltaOptions, ObjectType, PullFlags, PullOptions,
    PullStep, Ref, Repo, RepoMode, SummaryOptions, Type, Value,
};

use crate::common::{GRAPH_MP, GRAPH_RELEASE, Graph, file_inventory, write_graph};
use crate::pull::{FIXED_TS, content_checksums, meta_path, ref_binding};

/// A fixed ed25519 keypair that the remote signs with.
pub const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
pub const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
/// A second keypair. It stands for a key that a destination does not trust.
pub const OTHER_SECRET_B64: &str =
    "5ILWxT+l9G/u3h0BptRpmSi35C9uog7YDdD+Fp1Xk+Hz52p0NlYh6xBA73kJEJKhKbbnjcE0rsWA5XA/K5Sq5Q==";

/// The ref of the remote that names product.
pub const BRANCH: &str = "channels/stable";

/// The `[core] collection-id` of the remote.
pub const ID: &str = "com.example.Telco";

/// The revision chain operand from product to role_mp.
pub const CHAIN: &str = "channels/stable#release/appliance#role/mp";

/// The revision chain operand from product to release.
pub const SHORT: &str = "channels/stable#release/appliance";

/// One call of the callback: the operand, the index of the step, the entry,
/// the commit, the bytes of the commit object, and `true` if the detached
/// metadata is present.
pub type Call = (String, usize, String, Checksum, Vec<u8>, bool);

/// Returns the commit metadata of product that binds it to `branch` and to the
/// collection `collection`.
pub fn bindings(branch: &str, collection: &str) -> Value {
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
pub async fn graph_remote(dir: &Path, base_metadata: Value) -> (Repo, Graph) {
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
pub async fn summarize(repo: &Repo) {
    repo.regenerate_summary(&SummaryOptions {
        last_modified: Some(FIXED_TS),
        ..SummaryOptions::default()
    })
    .await
    .unwrap();
}

/// Creates the destination archive repository at `dir/dest`, with no
/// collection id and the remotes `remotes`, each a name and a URL. Each
/// remote serves the collection [`ID`].
pub async fn collection_dest(dir: &Path, remotes: &[(&str, &str)]) -> Repo {
    let path = dir.join("dest");
    drop(
        Repo::create(&path, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap(),
    );
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    for (name, url) in remotes {
        text.push_str(&format!(
            "\n[remote \"{name}\"]\nurl={url}\ngpg-verify=false\ncollection-id={ID}\n"
        ));
    }
    std::fs::write(&config, text).unwrap();
    Repo::open(&path).await.unwrap()
}

/// Returns the options of a discovery of the operands `refs`.
pub fn discovery(refs: &[&str]) -> PullOptions {
    PullOptions {
        flags: PullFlags::COMMIT_ONLY,
        ..completion(refs)
    }
}

/// Returns the options of a completion of the operands `refs`: a pull with
/// no flag.
pub fn completion(refs: &[&str]) -> PullOptions {
    PullOptions {
        refs: refs.iter().map(|name| (*name).to_owned()).collect(),
        ..PullOptions::default()
    }
}

/// Returns the options of a discovery of the operands `refs` with a
/// callback that records each call into `calls`, and refuses the step whose
/// index is `refuse`.
pub fn recording(
    refs: &[&str],
    calls: &Arc<Mutex<Vec<Call>>>,
    refuse: Option<usize>,
) -> PullOptions {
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

/// Returns the bytes of the commit object `commit` of the repository at
/// `path`.
pub fn commit_bytes(path: &Path, commit: &Checksum) -> Vec<u8> {
    std::fs::read(path.join(meta_path(commit, "commit"))).unwrap()
}

/// Asserts that a failed pull left nothing in `dest`: no object, no local
/// ref, no remote ref, and no file under `state/`.
pub async fn assert_left_nothing(dest: &Repo) {
    assert!(dest.list_objects().await.unwrap().is_empty());
    assert!(dest.list_refs(None).await.unwrap().is_empty());
    assert!(dest.list_remote_refs().await.unwrap().is_empty());
    assert_eq!(file_inventory(dest.path(), "state"), Vec::new());
}

/// Asserts that `dest` holds the commits of `on_path` partial, and holds no
/// commit object of `off_path`.
pub async fn assert_path_held(dest: &Repo, on_path: &[Checksum], off_path: &[Checksum]) {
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

/// Returns the entries under `state/` of `dest`.
pub fn markers(dest: &Repo) -> Vec<(String, Vec<u8>)> {
    file_inventory(dest.path(), "state")
}

/// Returns the empty marker of a pull for each of `commits`, in the order of
/// [`markers`].
pub fn pull_markers(commits: &[Checksum]) -> Vec<(String, Vec<u8>)> {
    let mut out: Vec<(String, Vec<u8>)> = commits
        .iter()
        .map(|commit| (format!("state/{commit}.commitpartial"), Vec::new()))
        .collect();
    out.sort();
    out
}

/// Asserts that `dest` holds each of `commits` complete, with each content
/// object of its tree in `remote`.
pub async fn assert_complete(dest: &Repo, remote: &Repo, commits: &[Checksum]) {
    for commit in commits {
        assert_eq!(
            dest.commit_state(commit).await.unwrap(),
            CommitState::Normal,
            "{commit}"
        );
        for content in content_checksums(remote, commit).await {
            assert!(
                dest.has_object(ObjectType::File, &content).await.unwrap(),
                "{commit}: {content}"
            );
        }
    }
}

/// Asserts that `dest` holds each of `commits` partial, with no content object
/// of its tree in `remote`.
pub async fn assert_partial(dest: &Repo, remote: &Repo, commits: &[Checksum]) {
    for commit in commits {
        assert_eq!(
            dest.commit_state(commit).await.unwrap(),
            CommitState::Partial,
            "{commit}"
        );
        for content in content_checksums(remote, commit).await {
            assert!(
                !dest.has_object(ObjectType::File, &content).await.unwrap(),
                "{commit}: {content}"
            );
        }
    }
}

/// Returns the state of the base and of each step of `path`.
pub fn path_states(path: &ostrya::rev_chain::ResolvedRevChain) -> Vec<CommitState> {
    std::iter::once(path.base_state)
        .chain(path.steps.iter().map(|step| step.state))
        .collect()
}

/// The local hold ref of the tests.
pub const HOLD: &str = "staged/stable";

/// The collection of the collection hold ref of the tests. It is not the
/// collection of the remote.
pub const HOLD_ID: &str = "org.example.Hold";

/// Returns `opts` with the hold ref `hold`, and with
/// [`PullOptions::no_ref_writes`] set to `no_ref_writes`.
pub fn holding(hold: &Ref, no_ref_writes: bool, opts: PullOptions) -> PullOptions {
    PullOptions {
        hold_ref: Some(hold.clone()),
        no_ref_writes,
        ..opts
    }
}

/// Returns the revision chain from the ref `base` to role_mp.
pub fn held_chain(base: &Ref) -> RevChain {
    RevChain::from_ref(base.clone())
        .unwrap()
        .with_entry(GRAPH_RELEASE)
        .unwrap()
        .with_entry(GRAPH_MP)
        .unwrap()
}

/// Writes a second graph into `remote` under the prefix `channels/next`, moves
/// [`BRANCH`] to its product, and writes the summary again. Product of the
/// second graph binds to [`BRANCH`] and to [`ID`].
pub async fn move_branch(remote: &Repo, dir: &Path) -> Graph {
    let next = write_graph(
        remote,
        &dir.join("next"),
        "channels/next",
        Some(bindings(BRANCH, ID)),
    )
    .await;
    let txn = remote.transaction().await.unwrap();
    txn.set_ref(&Ref::local(BRANCH), Some(&next.product));
    txn.commit().await.unwrap();
    summarize(remote).await;
    next
}

/// Writes the static delta from `from`, or from scratch if `from` is `None`,
/// to `to` for each pair of `deltas` in `remote`, and writes the summary
/// again.
pub async fn add_deltas(remote: &Repo, deltas: &[(Option<Checksum>, Checksum)]) {
    for (from, to) in deltas {
        remote
            .generate_static_delta(
                from.as_ref(),
                to,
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
