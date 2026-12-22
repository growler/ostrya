//! `Repo::receive` at a `Commit` with a server commit: the checks, the commit
//! that the server builds, its refs, its signatures, and the races of two
//! sessions.
//!
//! A test client drives the session over two in-process pipes with the frame
//! codec of `ostrya::remote::proto`. The tree of each server commit is the
//! tree of the golden fixture commit.
//!
//! The module `tool` compares the commit of the server with the commit of
//! `ostree commit` over equal inputs. It runs only if the `ostree` command is
//! installed, and `OSTRYA_REQUIRE_OSTREE` turns the skip into a failure.

#![cfg(feature = "receive")]

mod common;

use std::sync::Arc;

#[cfg(target_os = "linux")]
use common::receive::commit_objects;
use common::receive::{
    Obj, build_commit, collections_policy, connect, fixture_objects, new_repo, outcomes,
    policy_allowing, returned_code, session, staging_entries,
};
#[cfg(target_os = "linux")]
use common::tool_fsck;
use common::{
    ROOT_DIRMETA, ROOT_DIRTREE, TmpDir, file_inventory, writer_child_main, writer_child_with,
};
use ostrya::remote::proto::{CommitRequest, ErrorMessage, Message, ServerCommit};
use ostrya::remote::{Encoding, ErrorCode, Expected, RefOutcome, RefUpdate};
use ostrya::{
    Checksum, Commit, Ed25519Signer, Ed25519Verifier, ObjectType, ReceivePolicies, ReceivePolicy,
    ReceiveReport, ReceiveVerify, Ref, Repo, RepoMode, Signer, SigningKey, Summary, TrustedKeys,
    Type, Value, Verifier,
};
use ostrya_rt::block_on;

/// The base64 of the 64-byte ed25519 secret key of a server signer.
const SERVER_SECRET_B64: &str =
    "Rdkqts/v6AXV6N+XOTlBGoGiItwTHGWaip72oFWzQDDMGsL2Sdl/Bcj+xg4EA2iJqHUuBsmdnNCFKNZMBqTiFw==";
/// The ed25519 secret key of a second server signer.
const SECOND_SERVER_SECRET_B64: &str =
    "l/anh/DXkHapldUSa0GdgaH5ISN03SHhYNSK+Ru3aAtpU8w6rtwuSrlO1kD+T1+eddwLhqHxd9ui+B+v52iDOw==";
/// An ed25519 secret key that no server signer holds.
const OTHER_SECRET_B64: &str =
    "5ILWxT+l9G/u3h0BptRpmSi35C9uog7YDdD+Fp1Xk+Hz52p0NlYh6xBA73kJEJKhKbbnjcE0rsWA5XA/K5Sq5Q==";

const ED25519_KEY: &str = "ostree.sign.ed25519";

/// The timestamp of each server commit that states one.
const TIMESTAMP: u64 = 1_700_000_000;

#[test]
#[ignore = "helper process for the timestamp test"]
fn writer_child_subprocess() {
    writer_child_main(|path, branch| {
        let repo = block_on(Repo::open(path)).unwrap();
        let sc = ServerCommit {
            timestamp: None,
            ..server_commit(branch)
        };
        committed(server_push(
            &repo,
            &policy_allowing(&["c:**"]),
            &[branch],
            &tree_objects(),
            sc,
        ));
    });
}

// ---------------------------------------------------------------------------
// Helpers.
// ---------------------------------------------------------------------------

fn checksum(hex: &str) -> Checksum {
    Checksum::from_hex(hex).unwrap()
}

/// The objects of the fixture tree, without the fixture commit.
fn tree_objects() -> Vec<Obj> {
    fixture_objects(Encoding::Raw)
        .into_iter()
        .filter(|o| o.ty != ObjectType::Commit)
        .collect()
}

/// The bytes of the `v` `value`, the form of a metadata entry of a server
/// commit.
fn v(value: &Value) -> Vec<u8> {
    ostrya_core::to_bytes(&Type::Variant, value).unwrap()
}

/// The bytes of a `v` that holds the string `value`.
fn text(value: &str) -> Vec<u8> {
    v(&Value::variant(Type::Str, Value::Str(value.into())))
}

/// A server commit on `branch` over the fixture tree, with no tag, no bound
/// name, the subject `subject`, the body `body`, one metadata entry, and
/// [`TIMESTAMP`].
fn server_commit(branch: &str) -> ServerCommit {
    ServerCommit {
        branch: branch.into(),
        tags: Vec::new(),
        bind_refs: Vec::new(),
        root_dirtree: checksum(ROOT_DIRTREE),
        root_dirmeta: checksum(ROOT_DIRMETA),
        subject: "subject".into(),
        body: "body".into(),
        metadata: vec![("version".into(), text("1"))],
        related: Vec::new(),
        timestamp: Some(TIMESTAMP),
        orphan: false,
    }
}

/// The output of one push session: the result that the server returned, and
/// the reply that the client read.
type Pushed = (
    ostrya::Result<ReceiveReport>,
    Result<Vec<RefOutcome>, ErrorMessage>,
);

/// One session: `Hello` with `names`, one object stream with `objects` and
/// the detached metadata `meta`, and the `Commit` `request`.
fn push_request(
    repo: &Repo,
    policy: &ReceivePolicy,
    names: &[&str],
    objects: &[Obj],
    meta: &[(Checksum, Vec<u8>)],
    request: CommitRequest,
) -> Pushed {
    let names: Vec<String> = names.iter().map(|&n| n.into()).collect();
    session(repo, policy, |c| script(c, names, objects, meta, request))
}

async fn script(
    mut c: common::receive::Client,
    names: Vec<String>,
    objects: &[Obj],
    meta: &[(Checksum, Vec<u8>)],
    request: CommitRequest,
) -> Result<Vec<RefOutcome>, ErrorMessage> {
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    c.hello_reply(&names).await;
    if !objects.is_empty() || !meta.is_empty() {
        for o in objects {
            c.object(o.ty, o.checksum, o.encoding, &o.bytes)
                .await
                .unwrap();
        }
        for (commit, dict) in meta {
            c.object(ObjectType::CommitMeta, *commit, Encoding::Raw, dict)
                .await
                .unwrap();
        }
        c.objects_end().await;
    }
    c.send(&Message::Commit(request)).await.unwrap();
    c.commit_reply().await
}

/// The `Commit` request of the server commit `sc` alone.
fn request(sc: ServerCommit) -> CommitRequest {
    CommitRequest {
        updates: Vec::new(),
        force: false,
        server_commit: Some(Box::new(sc)),
    }
}

/// One session that sends `objects` and the server commit `sc`, with `names`
/// in `Hello`.
fn server_push(
    repo: &Repo,
    policy: &ReceivePolicy,
    names: &[&str],
    objects: &[Obj],
    sc: ServerCommit,
) -> Pushed {
    push_request(repo, policy, names, objects, &[], request(sc))
}

/// [`server_push`] with the branch and the tags of `sc` in `Hello`.
fn push_sc(repo: &Repo, policy: &ReceivePolicy, objects: &[Obj], sc: ServerCommit) -> Pushed {
    let names = hello_names(&sc);
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    server_push(repo, policy, &names, objects, sc)
}

/// The branch and the tags of `sc`.
fn hello_names(sc: &ServerCommit) -> Vec<String> {
    std::iter::once(sc.branch.clone())
        .chain(sc.tags.iter().cloned())
        .collect()
}

/// Asserts that a push succeeded and returns its report.
///
/// The `CommitReply` holds the outcomes of the report, each with the name
/// that the client sent. The report holds the canonical ref of each name.
fn committed(pushed: Pushed) -> ReceiveReport {
    let (result, reply) = pushed;
    let report = result.unwrap_or_else(|e| panic!("the push failed: {e}"));
    let reply = reply.unwrap_or_else(|e| panic!("the push failed: {e:?}"));
    assert_eq!(reply.len(), report.refs.len(), "CommitReply is the report");
    for (sent, held) in reply.iter().zip(&report.refs) {
        let name: Ref = sent.name.parse().unwrap();
        assert_eq!(name.name(), held.name.name(), "{sent:?} {held:?}");
        assert_eq!((sent.old, sent.new), (held.old, held.new), "{sent:?}");
    }
    report
}

/// Asserts that a push failed with `code`, on the wire and to the caller, and
/// returns the `Error` message.
fn refused(pushed: Pushed, code: ErrorCode) -> ErrorMessage {
    let (result, reply) = pushed;
    let error = reply.expect_err("the push is refused");
    assert_eq!(error.code, code, "{error:?}");
    if code != ErrorCode::Internal {
        assert_eq!(returned_code(&result), Some(code));
    } else {
        assert!(result.is_err(), "{result:?}");
    }
    error
}

/// The new commit of a server commit: the `new` of the first entry.
fn new_commit(report: &ReceiveReport) -> Checksum {
    report.refs[0].new.unwrap()
}

/// The objects and refs of a repository, for [`assert_unchanged`].
type Snapshot = (Vec<(String, Vec<u8>)>, Vec<(String, Vec<u8>)>);

fn snapshot(repo: &Repo) -> Snapshot {
    (
        file_inventory(repo.path(), "objects"),
        file_inventory(repo.path(), "refs"),
    )
}

/// Asserts that a failed session published nothing, wrote no ref, and left no
/// staging entry.
fn assert_unchanged(repo: &Repo, before: &Snapshot) {
    let after = snapshot(repo);
    assert_eq!(after.0, before.0, "no object published");
    assert_eq!(after.1, before.1, "no ref written");
    assert!(
        staging_entries(repo.path()).is_empty(),
        "no staging entry left"
    );
}

/// The commit of the ref file at `relpath` under the repository, if any.
fn ref_at(repo: &Repo, relpath: &str) -> Option<Checksum> {
    std::fs::read_to_string(repo.path().join(relpath))
        .ok()
        .map(|text| checksum(text.trim()))
}

fn load(repo: &Repo, commit: &Checksum) -> (Vec<u8>, Commit) {
    let bytes = block_on(repo.load_object_bytes(ObjectType::Commit, commit)).unwrap();
    let parsed = Commit::parse(&bytes).unwrap();
    (bytes, parsed)
}

/// The bytes of the commit that a server commit of `sc` writes with `parent`,
/// the refs `refs` in its ref binding, and the collection binding
/// `collection`. The metadata of `sc` holds no binding key. Field 2 holds
/// the attachments of `sc`, sorted by name.
fn expected_bytes(
    sc: &ServerCommit,
    parent: Option<Checksum>,
    refs: &[&str],
    collection: Option<&str>,
) -> Vec<u8> {
    let mut related: Vec<(String, Vec<u8>)> = sc
        .related
        .iter()
        .map(|(name, commit)| (name.clone(), commit.as_bytes().to_vec()))
        .collect();
    related.sort();
    let metadata = sc.metadata.iter().map(|(key, value)| {
        let value = ostrya_core::from_bytes(&Type::Variant, value).unwrap();
        (key.clone(), value)
    });
    Commit {
        metadata: ostrya::commit::commit_metadata(metadata, Some(refs), collection),
        parent,
        related,
        subject: sc.subject.clone(),
        body: sc.body.clone(),
        timestamp: sc.timestamp.unwrap(),
        root_dirtree: sc.root_dirtree,
        root_dirmeta: sc.root_dirmeta,
    }
    .serialize()
    .unwrap()
}

fn sha(bytes: &[u8]) -> Checksum {
    common::receive::sha(bytes)
}

fn secret(b64: &str) -> Vec<u8> {
    ostrya::base64::decode(b64).unwrap()
}

fn server_signer(secret_b64: &str) -> Arc<SigningKey> {
    Arc::new(SigningKey::ed25519(&secret(secret_b64)).unwrap())
}

fn ed25519_signature(secret_b64: &str, payload: &[u8]) -> Vec<u8> {
    let signer = Ed25519Signer::from_secret_key(&secret(secret_b64)).unwrap();
    block_on(signer.sign(payload)).unwrap()
}

/// The blobs under `key` in the detached metadata of `commit`.
fn stored_signatures(repo: &Repo, commit: &Checksum, key: &str) -> Vec<Vec<u8>> {
    let Some(dict) = block_on(repo.read_commit_detached_metadata(commit)).unwrap() else {
        return Vec::new();
    };
    let Some(value) = dict.dict_get(key) else {
        return Vec::new();
    };
    let (_, list) = value.as_variant().unwrap();
    list.as_array()
        .unwrap()
        .iter()
        .map(|blob| blob.as_bytes().unwrap().to_vec())
        .collect()
}

/// A repository whose branch `main` holds a server commit, and that commit.
fn repo_with_main(tmp: &TmpDir, core: &str) -> (Repo, Checksum) {
    let repo = new_repo(tmp, RepoMode::Archive, core);
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &tree_objects(),
        server_commit("main"),
    ));
    let tip = new_commit(&report);
    (repo, tip)
}

// ---------------------------------------------------------------------------
// The commit and its parent.
// ---------------------------------------------------------------------------

/// A server commit on an absent branch has no parent. The reply has one
/// entry for the branch, and the branch names the new commit. The commit is
/// the commit of the fields of the client, with the ref binding of the branch
/// and no collection binding in a repository with no collection id.
#[test]
fn a_server_commit_on_an_absent_branch_has_no_parent() {
    let tmp = TmpDir::new("sc-absent");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let sc = server_commit("main");
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &tree_objects(),
        sc.clone(),
    ));
    let expected = expected_bytes(&sc, None, &["main"], None);
    let commit = sha(&expected);
    assert_eq!(
        outcomes(&report),
        vec![RefOutcome {
            name: "main".into(),
            old: None,
            new: Some(commit),
        }]
    );
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(commit));
    let (bytes, parsed) = load(&repo, &commit);
    assert_eq!(bytes, expected);
    assert_eq!(parsed.parent, None);
    assert_eq!(parsed.root_dirtree, checksum(ROOT_DIRTREE));
    assert_eq!(parsed.root_dirmeta, checksum(ROOT_DIRMETA));
    assert_eq!(parsed.timestamp, TIMESTAMP);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(staging_entries(repo.path()).is_empty());
}

/// A second server commit on a branch takes the tip as its parent. The reply
/// gives the tip as the old commit of the branch.
#[test]
fn a_server_commit_takes_the_tip_as_parent() {
    let tmp = TmpDir::new("sc-parent");
    let (repo, first) = repo_with_main(&tmp, "");
    let sc = ServerCommit {
        subject: "second".into(),
        ..server_commit("main")
    };
    let report = committed(push_sc(&repo, &policy_allowing(&["c:**"]), &[], sc.clone()));
    let second = new_commit(&report);
    assert_eq!(report.refs[0].old, Some(first));
    assert_eq!(load(&repo, &second).1.parent, Some(first));
    assert_eq!(
        load(&repo, &second).0,
        expected_bytes(&sc, Some(first), &["main"], None)
    );
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(second));
}

/// `orphan` on a branch that exists needs `d`. With `c` alone it is
/// `non-fast-forward`, and nothing changes. With `cd`, the commit has no
/// parent and the branch moves. `orphan` on an absent branch needs `c` alone.
#[test]
fn orphan_on_a_present_branch_needs_d() {
    let tmp = TmpDir::new("sc-orphan");
    let (repo, first) = repo_with_main(&tmp, "");
    let orphan = ServerCommit {
        subject: "orphan".into(),
        orphan: true,
        ..server_commit("main")
    };
    let before = snapshot(&repo);
    let error = refused(
        push_sc(&repo, &policy_allowing(&["c:**"]), &[], orphan.clone()),
        ErrorCode::NonFastForward,
    );
    assert!(error.message.contains("'main'"), "{error:?}");
    assert_unchanged(&repo, &before);

    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["cd:main"]),
        &[],
        orphan.clone(),
    ));
    let commit = new_commit(&report);
    assert_eq!(report.refs[0].old, Some(first));
    assert_eq!(load(&repo, &commit).1.parent, None);
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(commit));

    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &[],
        ServerCommit {
            branch: "other".into(),
            ..orphan
        },
    ));
    assert_eq!(report.refs[0].old, None);
    assert_eq!(load(&repo, &new_commit(&report)).1.parent, None);
}

/// The branch needs `c`: `w`, `t`, and `d` do not take its place.
#[test]
fn the_branch_needs_c() {
    let tmp = TmpDir::new("sc-needs-c");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    for allow in [&["wtd:**"][..], &["c:other", "w:main"][..]] {
        let error = refused(
            push_sc(
                &repo,
                &policy_allowing(allow),
                &tree_objects(),
                server_commit("main"),
            ),
            ErrorCode::RefDenied,
        );
        assert!(error.message.contains("no c on ref 'main'"), "{error:?}");
        assert_unchanged(&repo, &before);
    }
    let denying = ReceivePolicy {
        rules: ostrya::access::AccessRules {
            allow: vec![ostrya::access::AllowItem::parse("c:**").unwrap()],
            deny: vec![ostrya_core::RefPattern::parse("main").unwrap()],
        }
        .into(),
        ..ReceivePolicy::default()
    };
    let error = refused(
        server_push(
            &repo,
            &policy_allowing(&["r:main", "c:other"]),
            &["main"],
            &tree_objects(),
            server_commit("main"),
        ),
        ErrorCode::RefDenied,
    );
    assert!(error.message.contains("no c"), "{error:?}");
    // A deny item takes the `r` of `Hello` too, so `Hello` refuses the ref.
    let (result, error) = session(&repo, &denying, |mut c| async move {
        c.hello(&["main"]).await.unwrap();
        c.error().await
    });
    assert_eq!(error.code, ErrorCode::RefDenied);
    assert_eq!(returned_code(&result), Some(ErrorCode::RefDenied));
    assert_unchanged(&repo, &before);
}

/// Each tag needs `t` or `w`. A tag with `c` or `d` alone is `ref-denied`,
/// and nothing changes.
#[test]
fn a_tag_needs_t_or_w() {
    let tmp = TmpDir::new("sc-tag-rights");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let sc = ServerCommit {
        tags: vec!["v1".into()],
        ..server_commit("main")
    };
    for allow in [&["c:main", "cd:v1"][..], &["c:main", "r:v1"][..]] {
        let error = refused(
            push_sc(&repo, &policy_allowing(allow), &tree_objects(), sc.clone()),
            ErrorCode::RefDenied,
        );
        assert!(error.message.contains("no t or w on ref 'v1'"), "{error:?}");
        assert_unchanged(&repo, &before);
    }
    for allow in [&["c:main", "t:v1"][..], &["c:main", "w:v1"][..]] {
        let tmp = TmpDir::new("sc-tag-rights-ok");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let report = committed(push_sc(
            &repo,
            &policy_allowing(allow),
            &tree_objects(),
            sc.clone(),
        ));
        assert_eq!(ref_at(&repo, "refs/heads/v1"), report.refs[1].new);
    }
}

/// A tag that exists is `ref-mismatch` with the ref and its commit, also
/// with `w` on the tag. The branch does not change.
#[test]
fn an_existing_tag_is_ref_mismatch() {
    let tmp = TmpDir::new("sc-tag-exists");
    let (repo, first) = repo_with_main(&tmp, "");
    let tagged = ServerCommit {
        tags: vec!["v1".into()],
        ..server_commit("other")
    };
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**", "t:v1"]),
        &[],
        tagged,
    ));
    let tag = report.refs[1].new.unwrap();
    for allow in [&["c:**", "t:v1"][..], &["c:**", "w:v1"][..]] {
        let before = snapshot(&repo);
        let sc = ServerCommit {
            subject: "again".into(),
            tags: vec!["v1".into()],
            ..server_commit("main")
        };
        let error = refused(
            push_sc(&repo, &policy_allowing(allow), &[], sc),
            ErrorCode::RefMismatch,
        );
        let current = error.current.unwrap();
        assert_eq!(current.name, "v1");
        assert_eq!(current.commit, Some(tag));
        assert_unchanged(&repo, &before);
        assert_eq!(ref_at(&repo, "refs/heads/main"), Some(first));
    }
}

/// Each tag gets a ref at the new commit, and a bound name gets none. The
/// reply holds the branch, then each tag in order. The ref binding holds the
/// branch, the tags, and the bound names, sorted, with duplicates kept.
#[test]
fn tags_get_refs_and_bound_names_do_not() {
    let tmp = TmpDir::new("sc-tags");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let sc = ServerCommit {
        tags: vec!["v2".into(), "v1".into()],
        bind_refs: vec!["alias".into(), "main".into(), "alias".into()],
        ..server_commit("main")
    };
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:main", "t:v1", "t:v2"]),
        &tree_objects(),
        sc.clone(),
    ));
    let commit = sha(&expected_bytes(
        &sc,
        None,
        &["main", "v2", "v1", "alias", "main", "alias"],
        None,
    ));
    let entry = |name: &str| RefOutcome {
        name: name.into(),
        old: None,
        new: Some(commit),
    };
    assert_eq!(
        outcomes(&report),
        vec![entry("main"), entry("v2"), entry("v1")]
    );
    for name in ["main", "v1", "v2"] {
        assert_eq!(ref_at(&repo, &format!("refs/heads/{name}")), Some(commit));
    }
    assert_eq!(ref_at(&repo, "refs/heads/alias"), None);
    assert_eq!(
        load(&repo, &commit).1.ref_bindings(),
        ["alias", "alias", "main", "main", "v1", "v2"]
    );
}

/// The metadata of the commit holds the entries of the client in order, with
/// a duplicate key, without the binding keys of the client, and then the
/// binding keys of the server. The collection binding is the own collection
/// id in the local refs, absent in a repository with no collection id, and
/// the collection of a collection namespace.
#[test]
fn the_metadata_and_the_bindings() {
    let client = vec![
        ("b".to_owned(), text("1")),
        (
            "ostree.ref-binding".to_owned(),
            v(&Value::variant(
                Type::parse("as").unwrap(),
                Value::Array(vec![Value::Str("x".into())]),
            )),
        ),
        ("a".to_owned(), v(&Value::variant(Type::U32, Value::U32(7)))),
        ("ostree.collection-binding".to_owned(), text("org.x")),
        ("b".to_owned(), text("2")),
    ];
    let kept = vec![
        ("b".to_owned(), text("1")),
        ("a".to_owned(), v(&Value::variant(Type::U32, Value::U32(7)))),
        ("b".to_owned(), text("2")),
    ];
    let sc = ServerCommit {
        metadata: client,
        ..server_commit("main")
    };
    let expected = ServerCommit {
        metadata: kept,
        ..server_commit("main")
    };
    let cases: [(&str, Option<&str>, Option<&str>, &str); 4] = [
        ("", None, None, "refs/heads/main"),
        (
            "collection-id=org.example.Own\n",
            None,
            Some("org.example.Own"),
            "refs/heads/main",
        ),
        (
            "",
            Some("org.example.Os"),
            Some("org.example.Os"),
            "refs/mirrors/org.example.Os/main",
        ),
        (
            "collection-id=org.example.Own\n",
            Some("org.example.Os"),
            Some("org.example.Os"),
            "refs/mirrors/org.example.Os/main",
        ),
    ];
    for (core, hello, binding, relpath) in cases {
        let tmp = TmpDir::new("sc-metadata");
        let repo = new_repo(&tmp, RepoMode::Archive, core);
        let (policy, branch) = match hello {
            Some(id) => (collections_policy(&[id], &["c:**"]), format!("@{id}:main")),
            None => (policy_allowing(&["c:**"]), "main".to_owned()),
        };
        let report = committed(push_request(
            &repo,
            &policy,
            &[&branch],
            &tree_objects(),
            &[],
            request(ServerCommit {
                branch: branch.clone(),
                ..sc.clone()
            }),
        ));
        let commit = new_commit(&report);
        assert_eq!(
            load(&repo, &commit).0,
            expected_bytes(&expected, None, &["main"], binding),
            "{core} {hello:?}"
        );
        assert_eq!(load(&repo, &commit).1.collection_binding(), binding);
        assert_eq!(ref_at(&repo, relpath), Some(commit));
        let canonical = match hello {
            Some(id) => Ref::collection(id, "main"),
            None => Ref::local("main"),
        };
        assert_eq!(report.refs[0].name, canonical);
    }
}

/// The branch and each tag of a server commit take `NAME` or `@ID:NAME`.
/// `@X:a` with the tag `@X:t` writes `refs/mirrors/X/a` and
/// `refs/mirrors/X/t`, and the commit has the collection binding `X` and the
/// ref binding `[a, t, b]` with the bound name `b`. `@OWN:a` with the tag `t`
/// writes the local refs, with the collection binding `OWN`.
#[test]
fn a_server_commit_writes_the_namespace_of_its_branch() {
    let tmp = TmpDir::new("sc-namespace");
    let repo = new_repo(&tmp, RepoMode::Archive, "collection-id=org.example.Own\n");
    let mut policy = collections_policy(&["org.example.X"], &["c:a", "t:t"]);
    policy.rules.local = policy_allowing(&["c:a", "t:t"]).rules.local;
    let sc = ServerCommit {
        tags: vec!["@org.example.X:t".into()],
        bind_refs: vec!["b".into()],
        ..server_commit("@org.example.X:a")
    };
    let report = committed(push_sc(&repo, &policy, &tree_objects(), sc.clone()));
    let commit = new_commit(&report);
    let expected = ServerCommit {
        branch: "a".into(),
        tags: vec!["t".into()],
        ..sc
    };
    assert_eq!(
        load(&repo, &commit).0,
        expected_bytes(&expected, None, &["a", "t", "b"], Some("org.example.X"))
    );
    assert_eq!(ref_at(&repo, "refs/mirrors/org.example.X/a"), Some(commit));
    assert_eq!(ref_at(&repo, "refs/mirrors/org.example.X/t"), Some(commit));
    assert_eq!(ref_at(&repo, "refs/heads/a"), None);
    let names: Vec<Ref> = report.refs.iter().map(|r| r.name.clone()).collect();
    assert_eq!(
        names,
        [
            Ref::collection("org.example.X", "a"),
            Ref::collection("org.example.X", "t"),
        ]
    );

    let sc = ServerCommit {
        tags: vec!["t".into()],
        ..server_commit("@org.example.Own:a")
    };
    let report = committed(push_sc(&repo, &policy, &tree_objects(), sc));
    let commit = new_commit(&report);
    let (_, parsed) = load(&repo, &commit);
    assert_eq!(parsed.collection_binding(), Some("org.example.Own"));
    assert_eq!(parsed.ref_bindings(), ["a", "t"]);
    assert_eq!(ref_at(&repo, "refs/heads/a"), Some(commit));
    assert_eq!(ref_at(&repo, "refs/heads/t"), Some(commit));
    assert_eq!(report.refs[0].name, Ref::local("a"));
}

/// The branch and the tags of a server commit are in one namespace, after
/// the map of `@OWN:` to the local refs. `main` with the tag `@X:t`, and
/// `@X:a` with the tag `@Y:t`, are `protocol`. `main` with the tag `@OWN:t`
/// passes. The rights of each ref come from its own namespace: a tag with
/// no `t` or `w` in its namespace is `ref-denied`.
#[test]
fn the_refs_of_a_server_commit_are_in_one_namespace() {
    let tmp = TmpDir::new("sc-one-namespace");
    let repo = new_repo(&tmp, RepoMode::Archive, "collection-id=org.example.Own\n");
    let mut policy = collections_policy(&["org.example.X", "org.example.Y"], &["c:**", "t:**"]);
    policy.rules.local = policy_allowing(&["c:**", "t:**"]).rules.local;
    let before = snapshot(&repo);
    for (branch, tag) in [
        ("main", "@org.example.X:t"),
        ("@org.example.X:a", "@org.example.Y:t"),
        ("@org.example.X:a", "t"),
    ] {
        let sc = ServerCommit {
            tags: vec![tag.into()],
            ..server_commit(branch)
        };
        let error = refused(
            push_sc(&repo, &policy, &tree_objects(), sc),
            ErrorCode::Protocol,
        );
        assert!(error.message.contains("namespace"), "{error:?}");
        assert_unchanged(&repo, &before);
    }

    let mut tags_elsewhere = collections_policy(&["org.example.X"], &["t:**"]);
    tags_elsewhere.rules.local = policy_allowing(&["c:**"]).rules.local;
    let sc = ServerCommit {
        tags: vec!["@org.example.Own:t".into()],
        ..server_commit("main")
    };
    let error = refused(
        push_sc(&repo, &tags_elsewhere, &tree_objects(), sc.clone()),
        ErrorCode::RefDenied,
    );
    assert!(error.message.contains("no t or w on ref 't'"), "{error:?}");
    assert_unchanged(&repo, &before);

    let report = committed(push_sc(&repo, &policy, &tree_objects(), sc));
    let commit = new_commit(&report);
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(commit));
    assert_eq!(ref_at(&repo, "refs/heads/t"), Some(commit));
}

/// The entries of the client under `ostree.composefs.digest.v0` and
/// `ostree.sizes` come after the binding keys, the digest first, as in a
/// commit of `ostree commit`.
#[test]
fn the_digest_and_the_sizes_come_after_the_bindings() {
    let tmp = TmpDir::new("sc-digest");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let digest = Value::variant(Type::parse("ay").unwrap(), Value::Bytes(vec![7; 32]));
    let sizes = Value::variant(
        Type::parse("aay").unwrap(),
        Value::Array(vec![Value::Bytes(vec![1, 2])]),
    );
    let sc = ServerCommit {
        metadata: vec![
            ("ostree.sizes".into(), v(&sizes)),
            ("ostree.composefs.digest.v0".into(), v(&digest)),
            ("k".into(), text("v")),
        ],
        ..server_commit("main")
    };
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &tree_objects(),
        sc,
    ));
    let commit = load(&repo, &new_commit(&report)).1;
    let Value::Array(entries) = &commit.metadata else {
        panic!("the metadata is an array")
    };
    let keys: Vec<&str> = entries
        .iter()
        .map(|entry| match entry {
            Value::Tuple(fields) => fields[0].as_str().unwrap(),
            other => panic!("an entry {other:?}"),
        })
        .collect();
    assert_eq!(
        keys,
        [
            "k",
            "ostree.ref-binding",
            "ostree.composefs.digest.v0",
            "ostree.sizes"
        ]
    );
    assert_eq!(commit.metadata.dict_get("ostree.sizes"), Some(&sizes));
}

/// The commit takes the timestamp of the client. With no timestamp, it takes
/// the clock of the server, also when the server process has
/// `SOURCE_DATE_EPOCH`. That case runs in a child process, so no test writes
/// to the environment of this process.
#[test]
fn the_timestamp_rule() {
    let tmp = TmpDir::new("sc-timestamp");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let sc = ServerCommit {
        timestamp: Some(12_345),
        ..server_commit("given")
    };
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &tree_objects(),
        sc,
    ));
    assert_eq!(load(&repo, &new_commit(&report)).1.timestamp, 12_345);

    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let before = now();
    let sc = ServerCommit {
        timestamp: None,
        ..server_commit("clock")
    };
    let report = committed(push_sc(&repo, &policy_allowing(&["c:**"]), &[], sc));
    let after = now();
    let timestamp = load(&repo, &new_commit(&report)).1.timestamp;
    assert!(
        (before..=after).contains(&timestamp),
        "{before} {timestamp} {after}"
    );

    let before = now();
    writer_child_with(repo.path(), "child", |command| {
        command.env("SOURCE_DATE_EPOCH", "1");
    })
    .wait();
    let after = now();
    let repo = block_on(Repo::open(repo.path())).unwrap();
    let commit = ref_at(&repo, "refs/heads/child").unwrap();
    let timestamp = load(&repo, &commit).1.timestamp;
    assert!(
        (before..=after).contains(&timestamp),
        "{before} {timestamp} {after}"
    );
}

// ---------------------------------------------------------------------------
// Signatures.
// ---------------------------------------------------------------------------

/// The server key of the policy signs the commit, over the stored commit
/// bytes.
#[test]
fn server_keys_sign_the_commit() {
    let tmp = TmpDir::new("sc-sign");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let policy = ReceivePolicy {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..policy_allowing(&["c:**"])
    };
    let report = committed(push_sc(
        &repo,
        &policy,
        &tree_objects(),
        server_commit("main"),
    ));
    let commit = new_commit(&report);
    let (bytes, _) = load(&repo, &commit);
    assert_eq!(
        stored_signatures(&repo, &commit, ED25519_KEY),
        vec![ed25519_signature(SERVER_SECRET_B64, &bytes)]
    );
    let public = secret(SERVER_SECRET_B64)[32..].to_vec();
    let verifier = Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap();
    let outcome = block_on(repo.verify_commit(&commit, &[Arc::new(verifier)])).unwrap();
    assert!(outcome.valid, "the server signature verifies");
}

/// A server commit onto a tip that names an attachment signs the new commit
/// alone. The attachment gets no server signature.
#[test]
fn an_attachment_of_the_tip_gets_no_server_signature() {
    let tmp = TmpDir::new("sc-sign-dependency");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let att = build_commit(None, "dependency", Value::Array(Vec::new()), &[]);
    let tip = build_commit(
        None,
        "tip",
        Value::Array(Vec::new()),
        &[("lib/d", &att.checksum.as_bytes()[..])],
    );
    let mut objects = tree_objects();
    objects.extend([att.clone(), tip.clone()]);
    let updates = vec![RefUpdate {
        name: "main".into(),
        expected: Expected::Absent,
        new: Some(tip.checksum),
    }];
    committed(push_request(
        &repo,
        &policy_allowing(&["w:**"]),
        &["main"],
        &objects,
        &[],
        CommitRequest {
            updates,
            force: false,
            server_commit: None,
        },
    ));

    let policy = ReceivePolicy {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..policy_allowing(&["c:**"])
    };
    let report = committed(push_sc(&repo, &policy, &[], server_commit("main")));
    let commit = new_commit(&report);
    let (bytes, parsed) = load(&repo, &commit);
    assert_eq!(parsed.parent, Some(tip.checksum));
    assert!(parsed.related.is_empty());
    assert_eq!(
        stored_signatures(&repo, &commit, ED25519_KEY),
        vec![ed25519_signature(SERVER_SECRET_B64, &bytes)]
    );
    assert!(stored_signatures(&repo, &att.checksum, ED25519_KEY).is_empty());
    assert!(stored_signatures(&repo, &tip.checksum, ED25519_KEY).is_empty());
}

/// A policy with `verify` and no `allow_unsigned` accepts a server commit,
/// which carries no signature of the client.
#[test]
fn verify_does_not_apply() {
    let tmp = TmpDir::new("sc-verify");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let public = secret(OTHER_SECRET_B64)[32..].to_vec();
    let verifier: Arc<dyn Verifier> =
        Arc::new(Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap());
    let policy = ReceivePolicy {
        verify: ReceiveVerify::Keys(Arc::new(TrustedKeys::new(vec![verifier]).unwrap())),
        allow_unsigned: false,
        ..policy_allowing(&["c:**"])
    };
    let report = committed(push_sc(
        &repo,
        &policy,
        &tree_objects(),
        server_commit("main"),
    ));
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(new_commit(&report)));
}

/// Two key groups that read one key file sign the commit once.
#[test]
fn two_key_groups_with_one_key_file_sign_once() {
    let tmp = TmpDir::new("sc-one-key-twice");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let key = tmp.path().join("server.ed25519");
    std::fs::write(&key, format!("{SERVER_SECRET_B64}\n")).unwrap();
    let group = |name: &str| {
        format!(
            "[ex-ostrya key \"{name}\"]\ntype=ed25519\nsecret-key-file={}\n",
            key.display()
        )
    };
    let config = repo.path().join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "[ex-ostrya client \"c\"]\nauth=ssh:c\nallow=c:**\nsign=first;second\n{}{}",
        group("first"),
        group("second")
    ));
    std::fs::write(&config, text).unwrap();
    let repo = block_on(Repo::open(repo.path())).unwrap();
    let policies = block_on(ReceivePolicies::from_config(&repo)).unwrap();
    let policy = policies.get("c").unwrap();
    assert_eq!(policy.signers.len(), 2);
    let report = committed(push_sc(
        &repo,
        policy,
        &tree_objects(),
        server_commit("main"),
    ));
    let commit = new_commit(&report);
    let (bytes, _) = load(&repo, &commit);
    assert_eq!(
        stored_signatures(&repo, &commit, ED25519_KEY),
        vec![ed25519_signature(SERVER_SECRET_B64, &bytes)]
    );
}

/// An `orphan` server commit whose inputs equal those of a commit that the
/// repository holds gets the checksum of that commit. Its stored signature
/// stays, a second key adds one, and a key that signed it adds none. The
/// branch does not change.
#[test]
fn a_commit_with_equal_inputs_keeps_its_stored_signature() {
    let tmp = TmpDir::new("sc-equal");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let orphan = ServerCommit {
        orphan: true,
        ..server_commit("main")
    };
    let first = ReceivePolicy {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..policy_allowing(&["cd:**"])
    };
    let commit = new_commit(&committed(push_sc(
        &repo,
        &first,
        &tree_objects(),
        orphan.clone(),
    )));
    let bytes = load(&repo, &commit).0;
    let both = ReceivePolicy {
        signers: vec![
            server_signer(SERVER_SECRET_B64),
            server_signer(SECOND_SERVER_SECRET_B64),
        ],
        ..policy_allowing(&["cd:**"])
    };
    let report = committed(push_sc(&repo, &both, &[], orphan));
    assert_eq!(
        outcomes(&report),
        vec![RefOutcome {
            name: "main".into(),
            old: Some(commit),
            new: Some(commit),
        }]
    );
    assert_eq!(
        stored_signatures(&repo, &commit, ED25519_KEY),
        vec![
            ed25519_signature(SERVER_SECRET_B64, &bytes),
            ed25519_signature(SECOND_SERVER_SECRET_B64, &bytes),
        ]
    );
}

/// A GPG server key signs the commit under the update lock, and the
/// signature verifies.
#[cfg(feature = "sign-gpg")]
#[test]
fn a_gpg_server_key_signs_the_commit() {
    if !common::gnupg_available(&["gpg", "gpgconf"]) {
        eprintln!("skipping a_gpg_server_key_signs_the_commit: no GnuPG");
        return;
    }
    let tmp = TmpDir::new("sc-gpg");
    let home = common::receive::GnupgHome::new(
        &tmp.path().join("gnupg"),
        "Receive Server <server@example.org>",
    );
    let signer = ostrya::GpgSigner::new("server@example.org").with_homedir(&home.dir);
    let policy = ReceivePolicy {
        signers: vec![Arc::new(block_on(SigningKey::gpg(signer)).unwrap())],
        ..policy_allowing(&["c:**"])
    };
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let report = committed(push_sc(
        &repo,
        &policy,
        &tree_objects(),
        server_commit("main"),
    ));
    let commit = new_commit(&report);
    assert_eq!(stored_signatures(&repo, &commit, "ostree.gpgsigs").len(), 1);
    let verifier = ostrya::GpgVerifier::from_keyring_bytes([home.export()]).unwrap();
    let outcome = block_on(repo.verify_commit(&commit, &[Arc::new(verifier)])).unwrap();
    assert!(outcome.valid, "the server signature verifies");
}

// ---------------------------------------------------------------------------
// Attachments.
// ---------------------------------------------------------------------------

/// The server commit on `main` with the attachments `related`, in this order.
fn with_related(related: &[(&str, Checksum)]) -> ServerCommit {
    ServerCommit {
        related: related
            .iter()
            .map(|(name, commit)| ((*name).to_owned(), *commit))
            .collect(),
        ..server_commit("main")
    }
}

/// A commit over the fixture tree with the subject `subject` and the field 2
/// entries `related`.
fn attachment(subject: &str, related: &[(&str, &Checksum)]) -> Obj {
    let related: Vec<(&str, &[u8])> = related
        .iter()
        .map(|(name, commit)| (*name, &commit.as_bytes()[..]))
        .collect();
    build_commit(None, subject, Value::Array(Vec::new()), &related)
}

/// Stores the commit objects `commits` in `repo` outside a session, with no
/// partial marker.
fn hold(repo: &Repo, commits: &[&Obj]) {
    block_on(async {
        let txn = repo.transaction().await.unwrap();
        for commit in commits {
            let written = txn
                .write_metadata(ObjectType::Commit, None, &commit.bytes)
                .await
                .unwrap();
            assert_eq!(written, commit.checksum);
        }
        txn.commit().await.unwrap();
    });
}

/// The tree objects and the commit objects `commits`.
fn with_commits(commits: &[&Obj]) -> Vec<Obj> {
    let mut objects = tree_objects();
    objects.extend(commits.iter().map(|&commit| commit.clone()));
    objects
}

/// `true` if the repository holds the commit object `commit`.
fn holds(repo: &Repo, commit: &Checksum) -> bool {
    block_on(repo.has_object(ObjectType::Commit, commit)).unwrap()
}

/// `true` if the repository marks `commit` partial.
fn marked_partial(repo: &Repo, commit: &Checksum) -> bool {
    repo.path()
        .join(format!("state/{commit}.commitpartial"))
        .exists()
}

/// The bytes of a detached metadata dict with the string `value` under each
/// key of `keys`.
fn dict_of(keys: &[&str], value: &str) -> Vec<u8> {
    let mut dict = ostrya::DictBuilder::new();
    for key in keys {
        dict.insert_str(key, value);
    }
    ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict.build()).unwrap()
}

/// The keys of the stored detached metadata of `commit`, in order, or `None`
/// for no dict.
fn detached_keys(repo: &Repo, commit: &Checksum) -> Option<Vec<String>> {
    let dict = block_on(repo.read_commit_detached_metadata(commit)).unwrap()?;
    Some(
        dict.as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_tuple().unwrap()[0].as_str().unwrap().to_owned())
            .collect(),
    )
}

/// A server commit that names two staged attachments gives a commit whose
/// field 2 holds the entries of the client, sorted by name. The server holds
/// each attachment with no partial marker.
#[test]
fn a_server_commit_holds_the_attachments_of_the_client() {
    let tmp = TmpDir::new("sc-att");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let a = attachment("att-a", &[]);
    let b = attachment("att-b", &[]);
    let sc = with_related(&[("z", a.checksum), ("a", b.checksum)]);
    let report = committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &with_commits(&[&a, &b]),
        sc.clone(),
    ));
    let commit = new_commit(&report);
    let (bytes, parsed) = load(&repo, &commit);
    assert_eq!(bytes, expected_bytes(&sc, None, &["main"], None));
    assert_eq!(
        parsed.related,
        vec![
            ("a".to_owned(), b.checksum.as_bytes().to_vec()),
            ("z".to_owned(), a.checksum.as_bytes().to_vec()),
        ]
    );
    for att in [&a, &b] {
        assert!(holds(&repo, &att.checksum));
        assert!(!marked_partial(&repo, &att.checksum));
    }
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    assert!(staging_entries(repo.path()).is_empty());
}

/// A staged commit that is not in the attachments of the server commit is
/// `protocol`.
#[test]
fn a_staged_commit_outside_the_attachments_is_protocol() {
    let tmp = TmpDir::new("sc-att-stray");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let a = attachment("att-a", &[]);
    let stray = attachment("stray", &[]);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&a, &stray]),
            with_related(&[("a", a.checksum)]),
        ),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("is staged"), "{error:?}");
    assert!(
        error.message.contains(&stray.checksum.to_string()),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
}

/// An attachment that is neither staged nor held is `missing-objects`, and
/// the detail lists it. This applies to an attachment of the server commit
/// and to an attachment of a staged attachment.
#[test]
fn an_absent_attachment_is_missing_objects() {
    let tmp = TmpDir::new("sc-att-absent");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let absent = attachment("absent", &[]);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &tree_objects(),
            with_related(&[("a", absent.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert_eq!(
        error.missing,
        vec![ostrya::ObjectName::new(absent.checksum, ObjectType::Commit)]
    );
    assert!(
        error.message.contains("neither staged nor present"),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);

    let staged = attachment("staged", &[("below", &absent.checksum)]);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&staged]),
            with_related(&[("a", staged.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert_eq!(
        error.missing,
        vec![ostrya::ObjectName::new(absent.checksum, ObjectType::Commit)]
    );
    assert_unchanged(&repo, &before);
}

/// An attachment that the repository holds and marks partial is
/// `missing-objects`, with no object listed.
#[test]
fn a_held_partial_attachment_is_missing_objects() {
    let tmp = TmpDir::new("sc-att-partial");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let a = attachment("att-a", &[]);
    hold(&repo, &[&a]);
    common::mark_partial(&repo, &a.checksum);
    let before = snapshot(&repo);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &tree_objects(),
            with_related(&[("a", a.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert!(error.missing.is_empty(), "{error:?}");
    assert!(error.message.contains("partial"), "{error:?}");
    assert!(error.message.contains(&a.checksum.to_string()), "{error:?}");
    assert_unchanged(&repo, &before);
}

/// The server checks the states of the attachments before it walks a tree.
/// A server commit that names a held partial attachment, or an absent
/// attachment, and whose tree the server does not hold, fails for the
/// attachment.
#[test]
fn the_attachments_are_checked_before_the_tree_walk() {
    let tmp = TmpDir::new("sc-att-first");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let partial = attachment("partial", &[]);
    hold(&repo, &[&partial]);
    common::mark_partial(&repo, &partial.checksum);
    let absent = attachment("absent", &[]);
    let before = snapshot(&repo);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &[],
            with_related(&[("a", partial.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert!(error.missing.is_empty(), "{error:?}");
    assert!(error.message.contains("partial"), "{error:?}");
    assert!(
        error.message.contains(&partial.checksum.to_string()),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);

    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &[],
            with_related(&[("a", absent.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert_eq!(
        error.missing,
        vec![ostrya::ObjectName::new(absent.checksum, ObjectType::Commit)]
    );
    assert_unchanged(&repo, &before);
}

/// The server reads no field 2 of an attachment that the repository marks
/// partial. A staged commit or a detached metadata dict for a commit below
/// such an attachment is then `missing-objects` for the partial attachment,
/// as in a mirror push of the same commits. This applies to a staged commit,
/// to a staged commit with its dict, and to a dict alone.
#[test]
fn an_object_below_a_held_partial_attachment_is_missing_objects() {
    let tmp = TmpDir::new("sc-att-partial-below");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let b = attachment("att-b", &[]);
    let a = attachment("att-a", &[("b", &b.checksum)]);
    hold(&repo, &[&a]);
    common::mark_partial(&repo, &a.checksum);
    let before = snapshot(&repo);
    let dict = vec![(b.checksum, dict_of(&["k"], "b"))];
    for (case, objects, meta) in [
        ("staged", with_commits(&[&b]), Vec::new()),
        ("staged with a dict", with_commits(&[&b]), dict.clone()),
        ("dict", tree_objects(), dict),
    ] {
        let error = refused(
            push_request(
                &repo,
                &policy_allowing(&["c:**"]),
                &["main"],
                &objects,
                &meta,
                request(with_related(&[("a", a.checksum)])),
            ),
            ErrorCode::MissingObjects,
        );
        assert!(error.missing.is_empty(), "{case}: {error:?}");
        assert!(error.message.contains("partial"), "{case}: {error:?}");
        assert!(
            error.message.contains(&a.checksum.to_string()),
            "{case}: {error:?}"
        );
        assert_unchanged(&repo, &before);
    }
}

/// Two attachments with one name are `protocol`.
#[test]
fn two_attachments_with_one_name_are_protocol() {
    let tmp = TmpDir::new("sc-att-dup");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let a = attachment("att-a", &[]);
    let b = attachment("att-b", &[]);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&a, &b]),
            with_related(&[("x", a.checksum), ("x", b.checksum)]),
        ),
        ErrorCode::Protocol,
    );
    assert!(
        error.message.contains("two entries have the name x"),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
}

/// The attachments of an attachment are in the set of the server commit: a
/// staged attachment of a staged attachment, a staged attachment of a held
/// attachment, and a held attachment of a staged attachment.
#[test]
fn an_attachment_of_an_attachment_is_an_attachment_of_the_server_commit() {
    let tmp = TmpDir::new("sc-att-deep");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let policy = policy_allowing(&["c:**"]);

    let below = attachment("below-1", &[]);
    let above = attachment("above-1", &[("lib", &below.checksum)]);
    committed(push_sc(
        &repo,
        &policy,
        &with_commits(&[&above, &below]),
        with_related(&[("a", above.checksum)]),
    ));
    assert!(holds(&repo, &below.checksum));

    let below = attachment("below-2", &[]);
    let above = attachment("above-2", &[("lib", &below.checksum)]);
    hold(&repo, &[&above]);
    committed(push_sc(
        &repo,
        &policy,
        std::slice::from_ref(&below),
        with_related(&[("a", above.checksum)]),
    ));
    assert!(holds(&repo, &below.checksum));

    let below = attachment("below-3", &[]);
    let above = attachment("above-3", &[("lib", &below.checksum)]);
    hold(&repo, &[&below]);
    committed(push_sc(
        &repo,
        &policy,
        std::slice::from_ref(&above),
        with_related(&[("a", above.checksum)]),
    ));
    assert!(holds(&repo, &above.checksum));
}

/// The completeness walk covers the tree of a staged attachment.
#[test]
fn the_tree_of_a_staged_attachment_is_walked() {
    let tmp = TmpDir::new("sc-att-tree");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let dirtree = sha(b"an absent dirtree");
    let bytes = Commit {
        metadata: Value::Array(Vec::new()),
        parent: None,
        related: Vec::new(),
        subject: "other tree".into(),
        body: String::new(),
        timestamp: TIMESTAMP,
        root_dirtree: dirtree,
        root_dirmeta: checksum(ROOT_DIRMETA),
    }
    .serialize()
    .unwrap();
    let a = Obj {
        ty: ObjectType::Commit,
        checksum: sha(&bytes),
        encoding: Encoding::Raw,
        bytes,
    };
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&a]),
            with_related(&[("a", a.checksum)]),
        ),
        ErrorCode::MissingObjects,
    );
    assert_eq!(
        error.missing,
        vec![ostrya::ObjectName::new(dirtree, ObjectType::DirTree)]
    );
    assert_unchanged(&repo, &before);
}

/// The dict of a staged attachment merges with no signature. The dict of a
/// held attachment drops with no merge. A dict for a held commit outside the
/// attachments is `protocol`.
#[test]
fn the_dict_of_a_staged_attachment_merges_and_of_a_held_attachment_drops() {
    let tmp = TmpDir::new("sc-att-dict");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let staged = attachment("staged", &[]);
    let held = attachment("held", &[]);
    let outside = attachment("outside", &[]);
    hold(&repo, &[&held, &outside]);
    let policy = ReceivePolicy {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..policy_allowing(&["c:**"])
    };
    let sc = with_related(&[("s", staged.checksum), ("h", held.checksum)]);

    let before = snapshot(&repo);
    let error = refused(
        push_request(
            &repo,
            &policy,
            &["main"],
            &with_commits(&[&staged]),
            &[(outside.checksum, dict_of(&["k"], "outside"))],
            request(sc.clone()),
        ),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("detached metadata"), "{error:?}");
    assert_unchanged(&repo, &before);

    let report = committed(push_request(
        &repo,
        &policy,
        &["main"],
        &with_commits(&[&staged]),
        &[
            (staged.checksum, dict_of(&["k"], "staged")),
            (held.checksum, dict_of(&["k"], "held")),
        ],
        request(sc),
    ));
    let commit = new_commit(&report);
    assert_eq!(
        detached_keys(&repo, &staged.checksum),
        Some(vec!["k".to_owned()])
    );
    assert_eq!(detached_keys(&repo, &held.checksum), None);
    assert!(stored_signatures(&repo, &staged.checksum, ED25519_KEY).is_empty());
    let (bytes, _) = load(&repo, &commit);
    assert_eq!(
        stored_signatures(&repo, &commit, ED25519_KEY),
        vec![ed25519_signature(SERVER_SECRET_B64, &bytes)]
    );
}

/// With `keep-detached-related=false`, the server drops `ostrya.related` from
/// the dict of a staged attachment.
#[test]
fn keep_detached_related_false_filters_the_dict_of_a_staged_attachment() {
    let tmp = TmpDir::new("sc-att-keep");
    let repo = new_repo(
        &tmp,
        RepoMode::Archive,
        "\n[ex-ostrya]\nkeep-detached-related=false\n",
    );
    let staged = attachment("staged", &[]);
    let mut dict = ostrya::DictBuilder::new();
    dict.insert_str("kept", "a");
    dict.insert(
        "ostrya.related",
        Type::parse("a(say)").unwrap(),
        Value::Array(vec![Value::Tuple(vec![
            Value::Str("layer/base".into()),
            Value::Bytes(staged.checksum.as_bytes().to_vec()),
        ])]),
    );
    let dict = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict.build()).unwrap();
    committed(push_request(
        &repo,
        &policy_allowing(&["c:**"]),
        &["main"],
        &with_commits(&[&staged]),
        &[(staged.checksum, dict)],
        request(with_related(&[("s", staged.checksum)])),
    ));
    assert_eq!(
        detached_keys(&repo, &staged.checksum),
        Some(vec!["kept".to_owned()])
    );
}

/// The server signs the server commit alone. A staged attachment gets no
/// server signature.
#[test]
fn a_staged_attachment_gets_no_server_signature() {
    let tmp = TmpDir::new("sc-att-sign");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let staged = attachment("staged", &[]);
    let policy = ReceivePolicy {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..policy_allowing(&["c:**"])
    };
    let report = committed(push_sc(
        &repo,
        &policy,
        &with_commits(&[&staged]),
        with_related(&[("s", staged.checksum)]),
    ));
    let commit = new_commit(&report);
    assert_eq!(stored_signatures(&repo, &commit, ED25519_KEY).len(), 1);
    assert!(stored_signatures(&repo, &staged.checksum, ED25519_KEY).is_empty());
    assert_eq!(detached_keys(&repo, &staged.checksum), None);
}

/// The publication removes the partial marker of a staged attachment.
#[test]
fn a_staged_attachment_loses_its_partial_marker() {
    let tmp = TmpDir::new("sc-att-marker");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let staged = attachment("staged", &[]);
    common::mark_partial(&repo, &staged.checksum);
    committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &with_commits(&[&staged]),
        with_related(&[("s", staged.checksum)]),
    ));
    assert!(holds(&repo, &staged.checksum));
    assert!(!marked_partial(&repo, &staged.checksum));
}

/// An entry of field 2 of a held attachment with a checksum that is not 32
/// bytes is `internal`. The same entry in a staged attachment is `protocol`.
#[test]
fn a_defective_entry_of_a_held_attachment_is_internal() {
    let tmp = TmpDir::new("sc-att-defect");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let short = [7u8; 31];
    let held = build_commit(None, "held", Value::Array(Vec::new()), &[("x", &short)]);
    hold(&repo, &[&held]);
    let before = snapshot(&repo);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &tree_objects(),
            with_related(&[("h", held.checksum)]),
        ),
        ErrorCode::Internal,
    );
    assert!(
        error.message.contains(&held.checksum.to_string()),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);

    let staged = build_commit(None, "staged", Value::Array(Vec::new()), &[("x", &short)]);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&staged]),
            with_related(&[("s", staged.checksum)]),
        ),
        ErrorCode::Protocol,
    );
    assert!(
        error.message.contains(&staged.checksum.to_string()),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
}

/// A staged attachment whose commit object does not parse is `protocol`, and
/// the message names the attachment.
#[test]
fn a_staged_attachment_that_does_not_parse_is_protocol() {
    let tmp = TmpDir::new("sc-att-unparsable");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let bytes = b"not a commit".to_vec();
    let broken = Obj {
        ty: ObjectType::Commit,
        checksum: sha(&bytes),
        encoding: Encoding::Raw,
        bytes,
    };
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &with_commits(&[&broken]),
            with_related(&[("a", broken.checksum)]),
        ),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("does not parse"), "{error:?}");
    assert!(
        error.message.contains(&broken.checksum.to_string()),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
}

/// An attachment that the server commit names, and that another attachment
/// of the server commit also names, is one commit of the set. The server
/// commit keeps both entries, and the server holds each attachment with no
/// partial marker. This applies to a staged and to a held attachment at the
/// two levels.
#[test]
fn an_attachment_at_two_levels_is_one_attachment() {
    let tmp = TmpDir::new("sc-att-two-levels");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let policy = policy_allowing(&["c:**"]);

    let inner = attachment("inner-1", &[]);
    let outer = attachment("outer-1", &[("lib", &inner.checksum)]);
    let report = committed(push_sc(
        &repo,
        &policy,
        &with_commits(&[&outer, &inner]),
        with_related(&[("outer", outer.checksum), ("inner", inner.checksum)]),
    ));
    let (_, parsed) = load(&repo, &new_commit(&report));
    assert_eq!(
        parsed.related,
        vec![
            ("inner".to_owned(), inner.checksum.as_bytes().to_vec()),
            ("outer".to_owned(), outer.checksum.as_bytes().to_vec()),
        ]
    );
    for att in [&outer, &inner] {
        assert!(holds(&repo, &att.checksum));
        assert!(!marked_partial(&repo, &att.checksum));
    }

    let inner = attachment("inner-2", &[]);
    let outer = attachment("outer-2", &[("lib", &inner.checksum)]);
    hold(&repo, &[&inner]);
    let report = committed(push_sc(
        &repo,
        &policy,
        std::slice::from_ref(&outer),
        with_related(&[("inner", inner.checksum), ("outer", outer.checksum)]),
    ));
    let (_, parsed) = load(&repo, &new_commit(&report));
    assert_eq!(parsed.related.len(), 2, "{:?}", parsed.related);
    assert!(holds(&repo, &outer.checksum));
    assert!(!marked_partial(&repo, &outer.checksum));
    let fsck = block_on(repo.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");
    assert_eq!(fsck.commits_partial, 0);
    assert!(staging_entries(repo.path()).is_empty());
}

// ---------------------------------------------------------------------------
// The refusals before the update lock.
// ---------------------------------------------------------------------------

/// A tree that the session did not send and the repository does not hold is
/// `missing-objects`, and the detail names the root dirtree.
#[test]
fn missing_tree_objects_are_missing_objects() {
    let tmp = TmpDir::new("sc-missing");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &[],
            server_commit("main"),
        ),
        ErrorCode::MissingObjects,
    );
    assert!(
        error
            .missing
            .iter()
            .any(|n| n.ty == ObjectType::DirTree && n.checksum == checksum(ROOT_DIRTREE)),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
}

/// A detached metadata dict, and a staged commit object, in a session with a
/// server commit are `protocol`.
#[test]
fn detached_metadata_in_a_server_commit_session_is_protocol() {
    let tmp = TmpDir::new("sc-detached");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let dict =
        ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &Value::Array(Vec::new())).unwrap();
    let commit = sha(&expected_bytes(
        &server_commit("main"),
        None,
        &["main"],
        None,
    ));
    let error = refused(
        push_request(
            &repo,
            &policy_allowing(&["c:**"]),
            &["main"],
            &tree_objects(),
            &[(commit, dict)],
            request(server_commit("main")),
        ),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("detached metadata"), "{error:?}");
    assert_unchanged(&repo, &before);

    let error = refused(
        push_sc(
            &repo,
            &policy_allowing(&["c:**"]),
            &fixture_objects(Encoding::Raw),
            server_commit("main"),
        ),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("is staged"), "{error:?}");
    assert_unchanged(&repo, &before);
}

/// The form of the message: a server commit with an update, a server commit
/// with `force`, a tag that `Hello` does not name, and a ref that the message
/// writes two times are each `protocol`.
#[test]
fn the_form_of_a_server_commit_message() {
    let tmp = TmpDir::new("sc-form");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let policy = policy_allowing(&["c:**", "t:**", "w:**"]);
    let with_update = CommitRequest {
        updates: vec![RefUpdate {
            name: "other".into(),
            expected: Expected::Absent,
            new: Some(checksum(ROOT_DIRTREE)),
        }],
        ..request(server_commit("main"))
    };
    let with_force = CommitRequest {
        force: true,
        ..request(server_commit("main"))
    };
    let tagged = |tags: &[&str]| ServerCommit {
        tags: tags.iter().map(|&t| t.into()).collect(),
        ..server_commit("main")
    };
    let cases: [(&[&str], CommitRequest, &str); 5] = [
        (&["main", "other"], with_update, "ref updates"),
        (&["main"], with_force, "force"),
        (&["main"], request(tagged(&["v1"])), "'v1' was not named"),
        (&["main"], request(tagged(&["main"])), "more than once"),
        (
            &["main", "v1"],
            request(tagged(&["v1", "v1"])),
            "more than once",
        ),
    ];
    for (names, request, needle) in cases {
        let error = refused(
            push_request(&repo, &policy, names, &tree_objects(), &[], request),
            ErrorCode::Protocol,
        );
        assert!(error.message.contains(needle), "{needle}: {error:?}");
        assert_unchanged(&repo, &before);
    }
}

/// The bytes of a `v` that holds a `y` under `levels` levels of maybe.
fn nested_maybe(levels: usize) -> Vec<u8> {
    let ty = (0..levels).fold(Type::Byte, |ty, _| Type::maybe(ty));
    let value = (0..levels).fold(Value::Byte(1), |value, _| {
        Value::Maybe(Some(Box::new(value)))
    });
    v(&Value::variant(ty, value))
}

/// A metadata value that a commit cannot hold within the depth limit is
/// `protocol` before the update lock, and the session writes nothing. A `y`
/// under 125 levels of maybe is the deepest value that a commit holds, and
/// the commit holds its bytes. The message carries 126 levels.
#[test]
fn a_metadata_value_too_deep_for_a_commit_is_protocol() {
    let tmp = TmpDir::new("sc-depth");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let policy = policy_allowing(&["c:**"]);
    let deep = |branch: &str, levels: usize| ServerCommit {
        metadata: vec![("deep".into(), nested_maybe(levels))],
        ..server_commit(branch)
    };
    let before = snapshot(&repo);
    let error = refused(
        push_sc(&repo, &policy, &tree_objects(), deep("main", 126)),
        ErrorCode::Protocol,
    );
    assert!(error.message.contains("'deep'"), "{error:?}");
    assert_unchanged(&repo, &before);

    let sc = deep("main", 125);
    let report = committed(push_sc(&repo, &policy, &tree_objects(), sc.clone()));
    let commit = new_commit(&report);
    assert_eq!(
        load(&repo, &commit).0,
        expected_bytes(&sc, None, &["main"], None)
    );
}

/// A branch or a tag of 64 lowercase hex characters, and a bound name that
/// fails the refspec rule or holds `:`, are `invalid-ref`.
#[test]
fn invalid_names_are_invalid_ref() {
    let tmp = TmpDir::new("sc-names");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let before = snapshot(&repo);
    let hex = "a".repeat(64);
    let policy = policy_allowing(&["c:**", "t:**"]);
    let cases = [
        (vec![hex.clone()], server_commit(&hex)),
        (
            vec!["main".to_owned(), hex.clone()],
            ServerCommit {
                tags: vec![hex.clone()],
                ..server_commit("main")
            },
        ),
        (
            vec!["main".to_owned()],
            ServerCommit {
                bind_refs: vec!["origin:main".into()],
                ..server_commit("main")
            },
        ),
        (
            vec!["main".to_owned()],
            ServerCommit {
                bind_refs: vec!["a b".into()],
                ..server_commit("main")
            },
        ),
    ];
    for (names, sc) in cases {
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let error = refused(
            server_push(&repo, &policy, &names, &tree_objects(), sc),
            ErrorCode::InvalidRef,
        );
        assert!(error.message.contains("invalid"), "{error:?}");
        assert_unchanged(&repo, &before);
    }
}

/// In the local refs of a repository with a collection id, a server commit
/// cannot write `ostree-metadata`, as a branch or as a tag.
#[test]
fn ostree_metadata_is_ref_denied_in_the_local_refs_of_a_collection_repo() {
    let tmp = TmpDir::new("sc-anchor-ref");
    let repo = new_repo(&tmp, RepoMode::Archive, "collection-id=org.example.C\n");
    let before = snapshot(&repo);
    let policy = policy_allowing(&["c:**", "t:**"]);
    for sc in [
        server_commit("ostree-metadata"),
        ServerCommit {
            tags: vec!["ostree-metadata".into()],
            ..server_commit("main")
        },
    ] {
        let error = refused(
            push_sc(&repo, &policy, &tree_objects(), sc),
            ErrorCode::RefDenied,
        );
        assert!(error.message.contains("anchor"), "{error:?}");
        assert_unchanged(&repo, &before);
    }
}

/// In a repository with a collection id and a policy that regenerates the
/// summary, a server commit also writes the anchor commit, and the summary
/// names the new commit.
#[test]
fn a_collection_repo_writes_the_anchor_after_a_server_commit() {
    let tmp = TmpDir::new("sc-anchor");
    let repo = new_repo(&tmp, RepoMode::Archive, "collection-id=org.example.C\n");
    let policy = ReceivePolicy {
        update_summary: true,
        ..policy_allowing(&["c:**"])
    };
    let report = committed(push_sc(
        &repo,
        &policy,
        &tree_objects(),
        server_commit("main"),
    ));
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let commit = new_commit(&report);
    assert_eq!(
        load(&repo, &commit).1.collection_binding(),
        Some("org.example.C")
    );
    let anchor = block_on(repo.resolve_ref_tip(&Ref::local("ostree-metadata")))
        .unwrap()
        .expect("the anchor ref");
    let summary = Summary::parse(&block_on(repo.read_summary()).unwrap().unwrap()).unwrap();
    assert_eq!(summary.lookup("ostree-metadata"), Some(anchor));
    assert_eq!(summary.lookup("main"), Some(commit));
}

// ---------------------------------------------------------------------------
// Races.
// ---------------------------------------------------------------------------

/// Runs two sessions of `repo` at the same time, each one with its policy and
/// its server commit, and no object.
fn race(
    repo: &Repo,
    first: (&ReceivePolicy, ServerCommit),
    second: (&ReceivePolicy, ServerCommit),
) -> (Pushed, Pushed) {
    let (c1, in1, out1) = connect();
    let (c2, in2, out2) = connect();
    let names1 = hello_names(&first.1);
    let names2 = hello_names(&second.1);
    let ((r1, reply1), (r2, reply2)) = block_on(futures_lite::future::zip(
        futures_lite::future::zip(
            repo.receive(in1, out1, first.0),
            script(c1, names1, &[], &[], request(first.1)),
        ),
        futures_lite::future::zip(
            repo.receive(in2, out2, second.0),
            script(c2, names2, &[], &[], request(second.1)),
        ),
    ));
    ((r1, reply1), (r2, reply2))
}

/// Two server commits on one branch at the same time both succeed. The
/// second one under the update lock takes the first one as its parent.
#[test]
fn two_server_commits_on_one_branch_chain() {
    let tmp = TmpDir::new("sc-race-chain");
    let (repo, tip) = repo_with_main(&tmp, "");
    let policy = policy_allowing(&["c:**"]);
    let one = ServerCommit {
        subject: "one".into(),
        ..server_commit("main")
    };
    let two = ServerCommit {
        subject: "two".into(),
        ..server_commit("main")
    };
    let (a, b) = race(&repo, (&policy, one), (&policy, two));
    let (a, b) = (committed(a), committed(b));
    let (early, late) = if a.refs[0].old == Some(tip) {
        (a, b)
    } else {
        (b, a)
    };
    let first = new_commit(&early);
    let second = new_commit(&late);
    assert_eq!(early.refs[0].old, Some(tip));
    assert_eq!(late.refs[0].old, Some(first));
    assert_eq!(load(&repo, &first).1.parent, Some(tip));
    assert_eq!(load(&repo, &second).1.parent, Some(first));
    assert_eq!(ref_at(&repo, "refs/heads/main"), Some(second));
}

/// Two server commits that create one tag at the same time: one succeeds,
/// and the other is `ref-mismatch` with the commit of the winner.
#[test]
fn two_server_commits_that_create_one_tag() {
    let tmp = TmpDir::new("sc-race-tag");
    let (repo, _) = repo_with_main(&tmp, "");
    let policy = policy_allowing(&["c:**", "t:v1"]);
    let tagged = |branch: &str| ServerCommit {
        tags: vec!["v1".into()],
        ..server_commit(branch)
    };
    let (a, b) = race(&repo, (&policy, tagged("main")), (&policy, tagged("other")));
    let (ok, failed) = match (a.0.is_ok(), b.0.is_ok()) {
        (true, false) => (a, b),
        (false, true) => (b, a),
        other => panic!("expected one success, got {other:?}"),
    };
    let winner = new_commit(&committed(ok));
    let error = refused(failed, ErrorCode::RefMismatch);
    let current = error.current.unwrap();
    assert_eq!(current.name, "v1");
    assert_eq!(current.commit, Some(winner));
    assert_eq!(ref_at(&repo, "refs/heads/v1"), Some(winner));
}

/// An `orphan` server commit with `c` alone on an absent branch races a
/// server commit that creates the branch. If the orphan commit comes second,
/// it is `non-fast-forward`. If it comes first, both succeed, and the other
/// commit takes it as its parent.
#[test]
fn an_orphan_commit_that_comes_second_is_non_fast_forward() {
    let tmp = TmpDir::new("sc-race-orphan");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    committed(push_sc(
        &repo,
        &policy_allowing(&["c:**"]),
        &tree_objects(),
        server_commit("seed"),
    ));
    let policy = policy_allowing(&["c:**"]);
    let orphan = ServerCommit {
        subject: "orphan".into(),
        orphan: true,
        ..server_commit("main")
    };
    let normal = ServerCommit {
        subject: "normal".into(),
        ..server_commit("main")
    };
    let (o, n) = race(&repo, (&policy, orphan), (&policy, normal));
    match (o.0.is_ok(), n.0.is_ok()) {
        (false, true) => {
            let created = new_commit(&committed(n));
            refused(o, ErrorCode::NonFastForward);
            assert_eq!(ref_at(&repo, "refs/heads/main"), Some(created));
        }
        (true, true) => {
            let root = new_commit(&committed(o));
            let child = new_commit(&committed(n));
            assert_eq!(load(&repo, &child).1.parent, Some(root));
            assert_eq!(ref_at(&repo, "refs/heads/main"), Some(child));
        }
        other => panic!("unexpected outcome {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Comparison with the `ostree` command.
// ---------------------------------------------------------------------------

/// The commit of the server with the inputs of a commit of `ostree commit`
/// has the checksum of that commit.
///
/// Each case runs `ostree commit --no-xattrs -b BRANCH` with `--bind-ref`
/// names, a subject, a body, and metadata, in an `archive` repository of the
/// tool. The port then reads the commit and its tree objects from that
/// repository. A session sends the tree objects and a server commit with the
/// fields of the commit: its subject, body, timestamp, and metadata without
/// the two binding keys. The reply must give the checksum of the tool.
#[cfg(target_os = "linux")]
mod tool {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    /// The timestamp of each commit of the tool.
    const EPOCH: &str = "1700000000";

    /// A tree with a file, a directory with a file, and a symlink.
    fn tree(base: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let root = base.join("tree");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("a"), "alpha\n").unwrap();
        std::fs::write(root.join("dir/b"), "beta\n").unwrap();
        std::os::unix::fs::symlink("a", root.join("link")).unwrap();
        for (path, mode) in [("a", 0o644), ("dir/b", 0o755), ("dir", 0o755), ("", 0o755)] {
            std::fs::set_permissions(root.join(path), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        root
    }

    fn run(repo: &Path, args: &[&str]) -> String {
        let out = Command::new("ostree")
            .arg(format!("--repo={}", repo.display()))
            .args(args)
            .env("SOURCE_DATE_EPOCH", EPOCH)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "ostree {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    }

    /// An `archive` repository of the tool at `<base>/tool`, with the
    /// collection id `collection`.
    fn tool_repo(base: &Path, collection: Option<&str>) -> PathBuf {
        let repo = base.join("tool");
        let mut args = vec!["init".to_owned(), "--mode=archive".to_owned()];
        if let Some(id) = collection {
            args.push(format!("--collection-id={id}"));
        }
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        run(&repo, &args);
        repo
    }

    /// Runs `ostree commit --no-xattrs` of `tree` in `repo` with `args` and
    /// the subject `subject`, and returns the commit.
    fn tool_commit(repo: &Path, tree: &Path, subject: &str, args: &[&str]) -> Checksum {
        let subject = format!("--subject={subject}");
        let mut all = vec![
            "commit",
            "--no-xattrs",
            subject.as_str(),
            "--body=Body\nline",
            "--add-metadata-string=version=1.0",
            "--add-metadata=n=uint32 1",
            "--add-metadata-string=version=2.0",
        ];
        all.extend_from_slice(args);
        all.push(tree.to_str().unwrap());
        checksum(run(repo, &all).trim())
    }

    /// The server commit of the commit `commit` of the tool repository
    /// `tool`, on `branch` with `tags`, `bind_refs`, and `orphan`.
    fn fields(
        tool: &Path,
        commit: &Checksum,
        branch: &str,
        tags: &[&str],
        bind_refs: &[&str],
        orphan: bool,
    ) -> ServerCommit {
        let repo = block_on(Repo::open(tool)).unwrap();
        let (_, parsed) = load(&repo, commit);
        let Value::Array(entries) = parsed.metadata else {
            panic!("the metadata is an array")
        };
        let metadata = entries
            .into_iter()
            .filter_map(|entry| {
                let Value::Tuple(mut fields) = entry else {
                    panic!("an entry")
                };
                let value = fields.pop().unwrap();
                let Value::Str(key) = fields.pop().unwrap() else {
                    panic!("a key")
                };
                (key != "ostree.ref-binding" && key != "ostree.collection-binding")
                    .then(|| (key, v(&value)))
            })
            .collect();
        let names = |names: &[&str]| names.iter().map(|&n| n.to_owned()).collect();
        ServerCommit {
            branch: branch.into(),
            tags: names(tags),
            bind_refs: names(bind_refs),
            root_dirtree: parsed.root_dirtree,
            root_dirmeta: parsed.root_dirmeta,
            subject: parsed.subject,
            body: parsed.body,
            metadata,
            related: Vec::new(),
            timestamp: Some(parsed.timestamp),
            orphan,
        }
    }

    /// The tree objects of `commit` of the tool repository `tool`, with the
    /// content objects as their `.filez` files.
    fn tree_of(tool: &Path, commit: &Checksum) -> Vec<Obj> {
        commit_objects(tool, commit, Encoding::Deflate)
            .into_iter()
            .filter(|o| o.ty != ObjectType::Commit)
            .collect()
    }

    /// Sends the tree of `commit` of the tool and the server commit `sc` to
    /// `port`, and returns the new commit. With a `collection`, the branch and
    /// each tag of `sc` are `@ID:NAME`.
    fn server(
        port: &Repo,
        policy: &ReceivePolicy,
        collection: Option<&str>,
        tool: &Path,
        commit: &Checksum,
        mut sc: ServerCommit,
    ) -> Checksum {
        if let Some(id) = collection {
            sc.branch = format!("@{id}:{}", sc.branch);
            for tag in &mut sc.tags {
                *tag = format!("@{id}:{tag}");
            }
        }
        let names = hello_names(&sc);
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        let objects = tree_of(tool, commit);
        let report = committed(push_request(
            port,
            policy,
            &names,
            &objects,
            &[],
            request(sc),
        ));
        new_commit(&report)
    }

    /// Returns `true` if the tool is installed, else writes the skip.
    fn available(test: &str) -> bool {
        let found = common::ostree_available();
        if !found {
            eprintln!("skipping {test}: `ostree` is not installed");
        }
        found
    }

    /// With no collection id on either side, a server commit equals
    /// `ostree commit -b main --bind-ref v1 --bind-ref alias`, where `v1` is
    /// a tag and `alias` a bound name. A second commit on the branch takes the
    /// tip as its parent on both sides. An `orphan` commit with `cd` equals
    /// `--parent=none`. `ostree fsck` passes on the repository of the port,
    /// and `ostree show` reads the commit.
    #[test]
    fn a_server_commit_equals_the_commit_of_the_tool() {
        if !available("a_server_commit_equals_the_commit_of_the_tool") {
            return;
        }
        let tmp = TmpDir::new("sc-tool-local");
        let tree = tree(tmp.path());
        let tool = tool_repo(tmp.path(), None);
        let port = new_repo(&tmp, RepoMode::Archive, "");
        let policy = policy_allowing(&["cd:main", "t:v1", "t:v2"]);

        let first = tool_commit(
            &tool,
            &tree,
            "first",
            &["-b", "main", "--bind-ref=v1", "--bind-ref=alias"],
        );
        let sc = fields(&tool, &first, "main", &["v1"], &["alias"], false);
        assert_eq!(server(&port, &policy, None, &tool, &first, sc), first);
        assert_eq!(ref_at(&port, "refs/heads/v1"), Some(first));
        assert_eq!(ref_at(&port, "refs/heads/alias"), None);

        let second = tool_commit(&tool, &tree, "second", &["-b", "main"]);
        let sc = fields(&tool, &second, "main", &[], &[], false);
        assert_eq!(server(&port, &policy, None, &tool, &second, sc), second);
        assert_eq!(load(&port, &second).1.parent, Some(first));

        let orphan = tool_commit(&tool, &tree, "orphan", &["-b", "main", "--parent=none"]);
        let sc = fields(&tool, &orphan, "main", &[], &[], true);
        assert_eq!(server(&port, &policy, None, &tool, &orphan, sc), orphan);
        assert_eq!(ref_at(&port, "refs/heads/main"), Some(orphan));

        tool_fsck(port.path());
        let shown = run(port.path(), &["show", &orphan.to_hex()]);
        assert!(shown.contains(&orphan.to_hex()), "{shown}");
        assert!(shown.contains("orphan"), "{shown}");
    }

    /// With the collection id `org.example.T` in the repository of the tool,
    /// a server commit equals the commit of the tool in two namespaces of the
    /// port: the local refs of a repository with the same id, and the
    /// collection `org.example.T` of a repository with another id or with no
    /// id. `ostree refs -c` lists the collection ref that the port writes.
    #[test]
    fn a_server_commit_equals_the_commit_of_the_tool_with_a_collection() {
        if !available("a_server_commit_equals_the_commit_of_the_tool_with_a_collection") {
            return;
        }
        const ID: &str = "org.example.T";
        let tmp = TmpDir::new("sc-tool-collection");
        let tree = tree(tmp.path());
        let tool = tool_repo(tmp.path(), Some(ID));
        let first = tool_commit(&tool, &tree, "first", &["-b", "main", "--bind-ref=v1"]);
        let second = tool_commit(&tool, &tree, "second", &["-b", "main"]);
        for (core, hello, relpath) in [
            (format!("collection-id={ID}\n"), None, "refs/heads"),
            (
                "collection-id=org.example.Other\n".to_owned(),
                Some(ID),
                "refs/mirrors/org.example.T",
            ),
            (String::new(), Some(ID), "refs/mirrors/org.example.T"),
        ] {
            let base = TmpDir::new("sc-tool-port");
            let port = new_repo(&base, RepoMode::Archive, &core);
            let policy = match hello {
                Some(id) => collections_policy(&[id], &["c:main", "t:v1", "t:v2"]),
                None => policy_allowing(&["c:main", "t:v1", "t:v2"]),
            };
            let sc = fields(&tool, &first, "main", &["v1"], &[], false);
            assert_eq!(
                server(&port, &policy, hello, &tool, &first, sc),
                first,
                "{core} {hello:?}"
            );
            let sc = fields(&tool, &second, "main", &[], &[], false);
            assert_eq!(
                server(&port, &policy, hello, &tool, &second, sc),
                second,
                "{core} {hello:?}"
            );
            assert_eq!(ref_at(&port, &format!("{relpath}/main")), Some(second));
            assert_eq!(ref_at(&port, &format!("{relpath}/v1")), Some(first));
            tool_fsck(port.path());
            if hello.is_some() {
                let listed = run(port.path(), &["refs", "-c"]);
                assert!(listed.contains("(org.example.T, main)"), "{listed}");
                assert!(listed.contains("(org.example.T, v1)"), "{listed}");
            }
        }
    }
}

/// A server commit that a key group with an X.509 chain signs carries the
/// signature, the chain, and the CRL of the group. A verifier that trusts
/// the root of the chain alone verifies the commit.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn a_server_commit_carries_the_chain_of_the_key_group() {
    use ostrya::sign::{X509_CHAINS_KEY, X509_CRLS_KEY, X509Check};
    use ostrya::spki::{SpkiVerifier, X509Trust, x509_certificates, x509_crls};

    let x509 = |name: &str| common::fixture_root().join("../x509").join(name);
    let fixture = |name: &str| std::fs::read(x509(name)).unwrap();
    let tmp = TmpDir::new("sc-key-group-x509");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let config = repo.path().join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "[ex-ostrya client \"c\"]\nauth=ssh:c\nallow=c:**\nsign=k\n\
         [ex-ostrya key \"k\"]\ntype=spki\nsecret-key-file={}\n\
         certificate-chain-file={}\ncrl-file={}\n",
        x509("leaf-p256.key.pem").display(),
        x509("chain-p256.pem").display(),
        x509("intermediate.crl.pem").display()
    ));
    std::fs::write(&config, text).unwrap();
    let repo = block_on(Repo::open(repo.path())).unwrap();
    let policies = block_on(ReceivePolicies::from_config(&repo)).unwrap();
    let report = committed(push_sc(
        &repo,
        policies.get("c").unwrap(),
        &tree_objects(),
        server_commit("main"),
    ));
    let commit = new_commit(&report);
    assert_eq!(
        stored_signatures(&repo, &commit, "ostree.sign.spki").len(),
        1
    );
    let dict = block_on(repo.read_commit_detached_metadata(&commit))
        .unwrap()
        .unwrap();
    let list = |key: &str| {
        let (_, value) = dict.dict_get(key).unwrap().as_variant().unwrap();
        value.as_array().unwrap().to_vec()
    };
    let bytes = |value: &Value| value.as_bytes().unwrap().to_vec();
    let chains: Vec<Vec<Vec<u8>>> = list(X509_CHAINS_KEY)
        .iter()
        .map(|chain| chain.as_array().unwrap().iter().map(bytes).collect())
        .collect();
    let crls: Vec<Vec<u8>> = list(X509_CRLS_KEY).iter().map(bytes).collect();
    assert_eq!(
        chains,
        vec![x509_certificates(&fixture("chain-p256.pem"), "c").unwrap()]
    );
    assert_eq!(
        crls,
        x509_crls(&fixture("intermediate.crl.pem"), "crl").unwrap()
    );

    let trust = X509Trust::new(
        x509_certificates(&fixture("root.pem"), "root").unwrap(),
        ["*"],
    )
    .unwrap();
    let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
        .unwrap()
        .with_x509(trust, X509Check::Existing);
    let (bytes, _) = load(&repo, &commit);
    assert!(
        verifier
            .verify_metadata(&bytes, Some(&dict), &[])
            .unwrap()
            .valid
    );
}

/// A union of the stored chains of a server commit with equal inputs and the
/// chain of a key of `sign` of more than 16 chains fails the session as
/// `internal`, before a write. The stored dict stays.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn a_server_chain_over_the_limit_fails_before_a_write() {
    use ostrya::spki::{X509Chain, spki_secret_keys};

    let x509 =
        |name: &str| std::fs::read(common::fixture_root().join("../x509").join(name)).unwrap();
    let tmp = TmpDir::new("sc-key-group-x509-limit");
    let repo = new_repo(&tmp, RepoMode::Archive, "");
    let orphan = ServerCommit {
        orphan: true,
        ..server_commit("main")
    };
    let commit = new_commit(&committed(push_sc(
        &repo,
        &policy_allowing(&["cd:**"]),
        &tree_objects(),
        orphan.clone(),
    )));
    let chains = (0..16u8)
        .map(|byte| Value::Array(vec![Value::Bytes(vec![byte])]))
        .collect();
    let stored = Value::Array(vec![Value::Tuple(vec![
        Value::Str(ostrya::sign::X509_CHAINS_KEY.into()),
        Value::variant(Type::parse("aaay").unwrap(), Value::Array(chains)),
    ])]);
    block_on(repo.write_commit_detached_metadata(&commit, Some(&stored))).unwrap();
    let meta = block_on(repo.read_commit_detached_metadata(&commit)).unwrap();
    let before = snapshot(&repo);
    let signer = spki_secret_keys(x509("leaf-p256.key.pem"), "k")
        .unwrap()
        .remove(0)
        .with_x509(
            vec![X509Chain::from_pem(&x509("chain-p256.pem"), "c").unwrap()],
            Vec::new(),
        )
        .unwrap();
    let policy = ReceivePolicy {
        signers: vec![Arc::new(SigningKey::spki_x509(signer).unwrap())],
        ..policy_allowing(&["cd:**"])
    };
    let error = refused(push_sc(&repo, &policy, &[], orphan), ErrorCode::Internal);
    assert!(
        error.message.contains(
            "the merged detached metadata holds more than 16 different elements under \
             'ostrya.x509.chains'"
        ),
        "{error:?}"
    );
    assert_unchanged(&repo, &before);
    assert_eq!(
        block_on(repo.read_commit_detached_metadata(&commit)).unwrap(),
        meta
    );
}
