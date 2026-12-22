//! Tests of `Repo::push_onto_over_stream` against `Repo::receive` over two
//! in-process pipes. The push sends the tree of a local commit, and the
//! server makes a server commit with the fields of that commit.
//!
//! The tests compare the commit of the server with a commit that the test
//! builds from the fields of the local commit, the tip of the server branch
//! as its parent, and the bindings of the namespace. They also cover the
//! options of the push and its refusals.

#![cfg(all(feature = "push", feature = "receive"))]

mod common;

use std::collections::HashSet;
use std::io;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use common::receive::{PIPE_CAP, collections_policy, new_repo, outcomes, pipe, policy_allowing};
use common::{Counting, TmpDir, attachment_error, mark_partial, store_with_field2};
use futures_io::AsyncWrite;
use futures_lite::future::zip;
use ostrya::remote::proto::{FrameReader, Message, ObjectRead};
use ostrya::remote::{self, PushOutcome};
use ostrya::{
    Checksum, Commit, CommitModifier, CommitModifierFlags, CommitOptions, DictBuilder,
    Ed25519Signer, Error, MutableTree, ObjectName, ObjectType, PushOntoOptions, ReceivePolicy,
    ReceiveReport, Ref, Repo, RepoMode, Type, Value,
};
use ostrya_rt::block_on;

/// The base64 of a 64-byte ed25519 secret key (seed, then public key).
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";

/// The timestamp of each local commit.
const TIMESTAMP: u64 = 1_700_000_000;

/// A client repository and a server repository, each in a directory of its
/// own.
struct Pair {
    _client_dir: TmpDir,
    _server_dir: TmpDir,
    client: Repo,
    server: Repo,
}

impl Pair {
    /// A client repository whose config has the core keys `client_core`, and
    /// an archive server repository with the core keys `server_core`.
    fn new(tag: &str, client_core: &str, server_core: &str) -> Pair {
        let client_dir = TmpDir::new(&format!("push-onto-{tag}-client"));
        let server_dir = TmpDir::new(&format!("push-onto-{tag}-server"));
        let client = new_repo(&client_dir, RepoMode::BareUser, client_core);
        let server = new_repo(&server_dir, RepoMode::Archive, server_core);
        Pair {
            _client_dir: client_dir,
            _server_dir: server_dir,
            client,
            server,
        }
    }
}

fn string(s: &str) -> Value {
    Value::variant(Type::Str, Value::Str(s.into()))
}

fn entry(key: &str, value: Value) -> Value {
    Value::Tuple(vec![Value::Str(key.into()), value])
}

/// The value of an `ostree.sizes` entry with one record.
fn sizes() -> Value {
    Value::variant(
        Type::parse("a(ayay)").unwrap(),
        Value::Array(vec![Value::Tuple(vec![
            Value::Bytes(vec![0xab; 32]),
            Value::Bytes(vec![5, 7]),
        ])]),
    )
}

/// The value of an `ostree.composefs.digest.v0` entry.
fn digest() -> Value {
    Value::variant(Type::parse("ay").unwrap(), Value::Bytes(vec![0xcd; 32]))
}

/// The metadata of a local commit: two entries with one key twice, the
/// bindings of the local repository, a composefs digest, and sizes, in the
/// order of a commit of the `ostree` command.
fn local_metadata() -> Value {
    Value::Array(vec![
        entry("version", string("1")),
        entry("xa.note", string("note")),
        entry("version", string("2")),
        entry(
            "ostree.ref-binding",
            ostrya_core::ref_binding(&["main", "local/only"]),
        ),
        entry("ostree.collection-binding", string("org.example.Local")),
        entry("ostree.composefs.digest.v0", digest()),
        entry("ostree.sizes", sizes()),
    ])
}

/// Commits a tree onto `branch` of `repo` with `metadata`, and signs the
/// commit. The tree holds a file `file` with `content`, a symlink `link` to
/// it, and a directory `sub` whose file is the same in each commit.
fn commit(repo: &Repo, branch: &str, content: &str, metadata: Value) -> Checksum {
    commit_with(
        repo,
        branch,
        content,
        metadata,
        CommitModifierFlags::empty(),
        &[],
    )
}

/// [`commit`] with the modifier flags `flags` added to the flags of
/// [`commit`], and with the attachments `attachments` in field 2.
fn commit_with(
    repo: &Repo,
    branch: &str,
    content: &str,
    metadata: Value,
    flags: CommitModifierFlags,
    attachments: &[(&str, Checksum)],
) -> Checksum {
    let tree = repo
        .path()
        .parent()
        .unwrap()
        .join(format!("tree-{branch}-{content}"));
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("file"), content).unwrap();
    std::fs::write(tree.join("sub/nested"), "the same in each commit\n").unwrap();
    let _ = std::fs::remove_file(tree.join("link"));
    std::os::unix::fs::symlink("file", tree.join("link")).unwrap();
    let signer =
        Ed25519Signer::from_secret_key(&ostrya::base64::decode(SECRET_B64).unwrap()).unwrap();
    block_on(async {
        let txn = repo.transaction().await.unwrap();
        let dfd = std::fs::File::open(&tree).unwrap();
        let mut modifier = CommitModifier::new(
            CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS | flags,
        );
        let mut mtree = MutableTree::new();
        txn.write_dfd_to_mtree(dfd.as_fd(), Path::new("."), &mut mtree, Some(&mut modifier))
            .await
            .unwrap();
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let checksum = txn
            .write_commit(
                CommitOptions {
                    parent: None,
                    subject: Some(format!("subject {content}")),
                    body: Some("body".into()),
                    timestamp: Some(TIMESTAMP),
                    metadata: Some(metadata),
                    attachments: attachments
                        .iter()
                        .map(|(name, checksum)| ((*name).to_owned(), *checksum))
                        .collect(),
                },
                &root,
            )
            .await
            .unwrap();
        txn.sign_commit(&checksum, &signer).await.unwrap();
        txn.set_ref(&Ref::local(branch), Some(&checksum));
        txn.commit().await.unwrap();
        checksum
    })
}

fn load(repo: &Repo, checksum: &Checksum) -> Commit {
    block_on(repo.load_commit(checksum)).unwrap().0
}

fn tip(repo: &Repo, name: &str) -> Option<Checksum> {
    block_on(repo.resolve_rev(name, true)).unwrap()
}

fn has_object(repo: &Repo, ty: ObjectType, checksum: &Checksum) -> bool {
    block_on(repo.has_object(ty, checksum)).unwrap()
}

/// The checksum of the commit that the server makes from `local`, with
/// `parent`, the timestamp `timestamp`, the ref binding `bound`, and the
/// collection binding `collection`.
///
/// Field 2 holds the entries of field 2 of `local`. The metadata holds the
/// entries of `local` without the bindings, the composefs digest, and the
/// sizes. Then come the ref binding, the collection binding, the digest, and
/// the sizes.
fn expected(
    local: &Commit,
    parent: Option<Checksum>,
    timestamp: u64,
    bound: &[&str],
    collection: Option<&str>,
) -> Checksum {
    let entries = local.metadata.as_array().unwrap();
    let key = |e: &Value| e.as_tuple().unwrap()[0].as_str().unwrap().to_owned();
    let tail = ["ostree.composefs.digest.v0", "ostree.sizes"];
    let mut metadata: Vec<Value> = entries
        .iter()
        .filter(|e| !key(e).starts_with("ostree."))
        .cloned()
        .collect();
    metadata.push(entry("ostree.ref-binding", ostrya_core::ref_binding(bound)));
    if let Some(id) = collection {
        metadata.push(entry("ostree.collection-binding", string(id)));
    }
    for name in tail {
        metadata.extend(entries.iter().filter(|e| key(e) == name).cloned());
    }
    Commit {
        metadata: Value::Array(metadata),
        parent,
        related: local.related.clone(),
        subject: local.subject.clone(),
        body: local.body.clone(),
        timestamp,
        root_dirtree: local.root_dirtree,
        root_dirmeta: local.root_dirmeta,
    }
    .checksum()
    .unwrap()
}

type Pushed = (ostrya::Result<ReceiveReport>, ostrya::Result<PushOutcome>);

/// One server commit from the client into the server under `policy`.
fn push_under(pair: &Pair, policy: &ReceivePolicy, opts: PushOntoOptions) -> Pushed {
    let (client_out, server_in) = pipe(PIPE_CAP);
    let (server_out, client_in) = pipe(PIPE_CAP);
    block_on(zip(
        pair.server.receive(server_in, server_out, policy),
        pair.client
            .push_onto_over_stream(client_in, client_out, opts),
    ))
}

/// The policy of these tests: a server commit and a tag on each ref.
fn policy() -> ReceivePolicy {
    policy_allowing(&["c:**", "t:**"])
}

/// One server commit that must succeed under [`policy`]. Checks the outcome
/// against the report of the server, and returns the commit and the outcome.
fn pushed(pair: &Pair, opts: PushOntoOptions) -> (Checksum, PushOutcome) {
    let (report, outcome) = push_under(pair, &policy(), opts);
    let report = report.unwrap();
    let outcome = outcome.unwrap();
    assert_eq!(outcome.refs, outcomes(&report));
    let commit = outcome.commit.expect("the server names its commit");
    for r in &outcome.refs {
        assert_eq!(r.new, Some(commit), "{r:?}");
    }
    (commit, outcome)
}

/// Reads `text` as a ref. Text that is no ref is a local ref of that name,
/// which the push refuses.
fn r(text: &str) -> Ref {
    text.parse().unwrap_or_else(|_| Ref::local(text))
}

fn refs(texts: &[&str]) -> Vec<Ref> {
    texts.iter().map(|text| r(text)).collect()
}

fn onto(rev: &str, branch: &str) -> PushOntoOptions {
    PushOntoOptions {
        rev: rev.into(),
        onto: r(branch),
        ..PushOntoOptions::default()
    }
}

/// Returns the commit of the ref file `relpath` of `repo`.
fn ref_file(repo: &Repo, relpath: &str) -> Option<Checksum> {
    std::fs::read_to_string(repo.path().join(relpath))
        .ok()
        .map(|text| text.trim_end().parse().unwrap())
}

/// The first server commit has no parent, and a second one has the tip of
/// the branch as its parent. Each commit holds the fields and the metadata of
/// its local commit, with the bindings of the server, and the timestamp of
/// the local commit. The server holds no local commit object and no
/// detached metadata, and the second push sends only the objects that the
/// first did not send.
#[test]
fn a_server_commit_takes_the_fields_of_the_local_commit() {
    let pair = Pair::new("fields", "", "");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let local1 = load(&pair.client, &c1);
    let (s1, outcome) = pushed(&pair, onto("main", "srv/main"));
    assert_eq!(s1, expected(&local1, None, TIMESTAMP, &["srv/main"], None));
    // The bytes of a server commit of a local commit with no attachment.
    assert_eq!(
        s1.to_hex(),
        "7d1cf272889b99e6ed18d623fdd341d2afeb5e8744a3a4b27c95d3ed49d669a1"
    );
    assert_eq!(outcome.refs[0].old, None);
    assert_eq!(tip(&pair.server, "srv/main"), Some(s1));
    assert_eq!(load(&pair.server, &s1).timestamp, TIMESTAMP);
    let first_sent = outcome.stats.objects_sent;
    assert_eq!(first_sent, outcome.stats.objects_total);

    let c2 = commit(&pair.client, "main", "two", local_metadata());
    let local2 = load(&pair.client, &c2);
    let (s2, outcome) = pushed(&pair, onto(&c2.to_hex(), "srv/main"));
    assert_eq!(
        s2,
        expected(&local2, Some(s1), TIMESTAMP, &["srv/main"], None)
    );
    assert_eq!(outcome.refs[0].old, Some(s1));
    assert_eq!(tip(&pair.server, "srv/main"), Some(s2));
    // The new file and the dirtree of the root are new. The symlink, the
    // directory `sub`, and the dirmeta are on the server.
    assert_eq!(outcome.stats.objects_needed, 2, "{:?}", outcome.stats);
    assert_eq!(outcome.stats.objects_sent, 2, "{:?}", outcome.stats);

    for (local, server) in [(c1, s1), (c2, s2)] {
        assert!(!has_object(&pair.server, ObjectType::Commit, &local));
        assert!(!has_object(&pair.server, ObjectType::CommitMeta, &local));
        assert!(!has_object(&pair.server, ObjectType::CommitMeta, &server));
    }
    let fsck = block_on(pair.server.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");
    assert_eq!(fsck.commits_partial, 0);
}

/// A detached metadata dict with one property.
fn detached_dict() -> Value {
    let mut builder = DictBuilder::new();
    builder.insert_str("xa.note", "attachment");
    builder.build()
}

/// Asserts that `server` holds `commit` with no marker and each object of
/// its tree.
fn assert_complete(client: &Repo, server: &Repo, commit: &Checksum) {
    assert_eq!(
        block_on(server.commit_state(commit)).unwrap(),
        ostrya::CommitState::Normal,
        "{commit}"
    );
    for name in block_on(client.traverse_commit(commit, 0)).unwrap() {
        assert!(
            block_on(server.has_object(name.ty, &name.checksum)).unwrap(),
            "{commit}: {name:?}"
        );
    }
}

/// Removes the root dirtree of `commit` from the store of the bare-user
/// repository `repo`.
fn remove_root_dirtree(repo: &Repo, commit: &Checksum) {
    let root = load(repo, commit).root_dirtree;
    let path = ostrya::loose_path(&root, ObjectType::DirTree, RepoMode::BareUser);
    std::fs::remove_file(repo.path().join("objects").join(path)).unwrap();
}

/// Commits `inner` on `dep/inner` of `repo`, `outer` on `dep/outer` with
/// field 2 `boot/inner` and a detached metadata dict, and `main` with field 2
/// `boot/outer` and the content `content`. Returns `main`, `outer`, and
/// `inner`.
fn attachment_chain(repo: &Repo, content: &str) -> (Checksum, Checksum, Checksum) {
    let none = Value::Array(Vec::new());
    let flags = CommitModifierFlags::empty();
    let inner = commit(repo, "dep/inner", "inner", none.clone());
    let outer = commit_with(
        repo,
        "dep/outer",
        "outer",
        none,
        flags,
        &[("boot/inner", inner)],
    );
    block_on(repo.write_commit_detached_metadata(&outer, Some(&detached_dict()))).unwrap();
    let main = commit_with(
        repo,
        "main",
        content,
        local_metadata(),
        flags,
        &[("boot/outer", outer)],
    );
    (main, outer, inner)
}

/// A server commit holds field 2 of the local commit. The first push sends
/// each attachment of the full set, complete and with its detached metadata,
/// and the server writes no ref for an attachment. A second push onto the
/// branch, and a push with `orphan`, send no attachment object and walk no
/// tree of an attachment.
#[test]
fn a_server_commit_takes_the_attachments_of_the_local_commit() {
    let pair = Pair::new("attachments", "", "");
    let (c1, outer, inner) = attachment_chain(&pair.client, "one");
    let local1 = load(&pair.client, &c1);
    let (s1, outcome) = pushed(&pair, onto("main", "srv/main"));
    assert_eq!(s1, expected(&local1, None, TIMESTAMP, &["srv/main"], None));
    let server1 = load(&pair.server, &s1);
    assert_eq!(server1.related, local1.related);
    assert_eq!(server1.parent, None);
    assert_eq!(outcome.stats.objects_sent, outcome.stats.objects_total);
    assert_complete(&pair.client, &pair.server, &outer);
    assert_complete(&pair.client, &pair.server, &inner);
    assert_eq!(
        block_on(pair.server.read_commit_detached_metadata(&outer)).unwrap(),
        Some(detached_dict())
    );
    assert!(!has_object(&pair.server, ObjectType::Commit, &c1));
    assert!(!has_object(&pair.server, ObjectType::CommitMeta, &c1));
    assert!(!has_object(&pair.server, ObjectType::CommitMeta, &s1));
    assert_eq!(
        block_on(pair.server.list_refs(None)).unwrap(),
        [("srv/main".to_owned(), s1)]
    );
    let fsck = block_on(pair.server.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");

    // The server holds the attachments. The first round offers the commit of
    // each attachment, and the push walks no tree of an attachment and sends
    // no attachment object.
    remove_root_dirtree(&pair.client, &outer);
    remove_root_dirtree(&pair.client, &inner);
    let c2 = commit_with(
        &pair.client,
        "main",
        "two",
        local_metadata(),
        CommitModifierFlags::empty(),
        &[("boot/outer", outer)],
    );
    let local2 = load(&pair.client, &c2);
    let (s2, outcome) = pushed(&pair, onto("main", "srv/main"));
    assert_eq!(
        s2,
        expected(&local2, Some(s1), TIMESTAMP, &["srv/main"], None)
    );
    assert_eq!(load(&pair.server, &s2).related, local2.related);
    // The new file and the dirtree of the root are new.
    assert_eq!(outcome.stats.objects_needed, 2, "{:?}", outcome.stats);
    assert_eq!(outcome.stats.objects_sent, 2, "{:?}", outcome.stats);

    let (report, client) = push_under(
        &pair,
        &policy_allowing(&["cd:**"]),
        PushOntoOptions {
            orphan: true,
            ..onto("main", "srv/main")
        },
    );
    report.unwrap();
    let outcome = client.unwrap();
    let orphan = outcome.commit.unwrap();
    assert_eq!(
        orphan,
        expected(&local2, None, TIMESTAMP, &["srv/main"], None)
    );
    assert_eq!(load(&pair.server, &orphan).related, local2.related);
    assert_eq!(outcome.stats.objects_sent, 0, "{:?}", outcome.stats);
    assert_eq!(tip(&pair.server, "srv/main"), Some(orphan));
    assert!(!has_object(&pair.server, ObjectType::Commit, &c2));
    let fsck = block_on(pair.server.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");
}

/// The revision of a server commit can be a revision chain. The server commit
/// takes the fields of the final commit. A partial commit before the final
/// commit does not stop the push, and a partial final commit is refused
/// before a byte.
#[test]
fn a_server_commit_takes_the_final_commit_of_a_revision_chain() {
    let pair = Pair::new("chain", "", "");
    let (main, outer, inner) = attachment_chain(&pair.client, "one");
    mark_partial(&pair.client, &main);
    let local = load(&pair.client, &outer);
    let (server, _) = pushed(&pair, onto("main#boot/outer", "srv/outer"));
    assert_eq!(
        server,
        expected(&local, None, TIMESTAMP, &["srv/outer"], None)
    );
    assert_eq!(load(&pair.server, &server).related, local.related);
    assert_complete(&pair.client, &pair.server, &inner);
    assert_eq!(tip(&pair.server, "srv/outer"), Some(server));

    mark_partial(&pair.client, &outer);
    let (e, written) = refused(&pair.client, onto("main#boot/outer", "srv/outer"));
    assert_eq!(
        invalid_input(&e),
        format!("commit {outer} is marked partial in the local repository")
    );
    assert_eq!(written, 0);
}

/// An attachment that the local repository does not hold or marks partial,
/// at each level of the full set, and a field 2 with a defective entry,
/// with two entries of one name, or with entries out of order, are refused
/// before the push writes a byte.
#[test]
fn an_attachment_the_client_cannot_send_is_refused_before_a_byte() {
    let pair = Pair::new("attachments-refused", "", "");
    let (c1, outer, inner) = attachment_chain(&pair.client, "one");
    let marker = |commit: &Checksum| {
        pair.client
            .path()
            .join(format!("state/{commit}.commitpartial"))
    };

    for (partial, naming, name) in [(outer, c1, "boot/outer"), (inner, outer, "boot/inner")] {
        mark_partial(&pair.client, &partial);
        let (e, written) = refused(&pair.client, onto("main", "main"));
        assert_eq!(
            attachment_error(e),
            (
                Some(naming),
                format!("attachment {name} names commit {partial}, which is partial")
            )
        );
        assert_eq!(written, 0, "{name}");
        std::fs::remove_file(marker(&partial)).unwrap();
    }

    let a = outer.as_bytes().as_slice();
    let b = inner.as_bytes().as_slice();
    for (field, reason) in [
        (vec![("", a)], "entry 0 has an empty name".to_owned()),
        (
            vec![("boot/outer", &a[..31])],
            "entry 0 (boot/outer) has a checksum of 31 bytes, not 32".to_owned(),
        ),
        (
            vec![("boot/a", a), ("boot/a", b)],
            "two entries have the name boot/a".to_owned(),
        ),
        (
            vec![("boot/b", a), ("boot/a", b)],
            "entries are not sorted by name: boot/a follows boot/b".to_owned(),
        ),
    ] {
        let local = block_on(store_with_field2(&pair.client, &c1, &field));
        let (e, written) = refused(&pair.client, onto(&local.to_hex(), "main"));
        assert_eq!(attachment_error(e), (Some(local), reason.clone()));
        assert_eq!(written, 0, "{reason}");
    }

    // A defective entry in field 2 of an attachment names that attachment.
    for (field, reason) in [
        (vec![("", b)], "entry 0 has an empty name".to_owned()),
        (
            vec![("boot/inner", &b[..31])],
            "entry 0 (boot/inner) has a checksum of 31 bytes, not 32".to_owned(),
        ),
    ] {
        let defective = block_on(store_with_field2(&pair.client, &outer, &field));
        let local = block_on(store_with_field2(
            &pair.client,
            &c1,
            &[("boot/outer", defective.as_bytes())],
        ));
        let (e, written) = refused(&pair.client, onto(&local.to_hex(), "main"));
        assert_eq!(attachment_error(e), (Some(defective), reason.clone()));
        assert_eq!(written, 0, "{reason}");
    }

    // An attachment at the second level that the local repository does not
    // hold names the attachment of the first level.
    let path = ostrya::loose_path(&inner, ObjectType::Commit, RepoMode::BareUser);
    std::fs::remove_file(pair.client.path().join("objects").join(path)).unwrap();
    let (e, written) = refused(&pair.client, onto("main", "main"));
    assert_eq!(
        attachment_error(e),
        (
            Some(outer),
            format!(
                "attachment boot/inner names commit {inner}, which the repository does not hold"
            )
        )
    );
    assert_eq!(written, 0);
}

/// A writer that passes each byte to `inner` and keeps a copy in `copy`.
struct Tee<W> {
    inner: W,
    copy: Arc<Mutex<Vec<u8>>>,
}

impl<W: AsyncWrite + Unpin> AsyncWrite for Tee<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        let n = std::task::ready!(Pin::new(&mut me.inner).poll_write(cx, buf))?;
        me.copy.lock().unwrap().extend_from_slice(&buf[..n]);
        Poll::Ready(Ok(n))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
    }
}

/// The messages that the client wrote, without the object bytes.
struct Wire {
    messages: Vec<Message>,
}

impl Wire {
    /// The names of each `Have` round, in order.
    fn haves(&self) -> Vec<&[ObjectName]> {
        self.messages
            .iter()
            .filter_map(|m| match m {
                Message::Have(names) => Some(names.as_slice()),
                _ => None,
            })
            .collect()
    }

    /// The name of each object that the client sent, in order. A detached
    /// metadata object has the type `CommitMeta` and the checksum of its
    /// commit.
    fn sent(&self) -> Vec<ObjectName> {
        self.messages
            .iter()
            .filter_map(|m| match m {
                Message::ObjectHeader(header) => Some(header.name),
                _ => None,
            })
            .collect()
    }
}

/// [`push_under`] under [`policy`] that also reads back the messages that
/// the client wrote.
fn push_on_wire(pair: &Pair, opts: PushOntoOptions) -> (Pushed, Wire) {
    let copy = Arc::new(Mutex::new(Vec::new()));
    let (client_out, server_in) = pipe(PIPE_CAP);
    let (server_out, client_in) = pipe(PIPE_CAP);
    let output = Tee {
        inner: client_out,
        copy: Arc::clone(&copy),
    };
    let pushed = block_on(zip(
        pair.server.receive(server_in, server_out, &policy()),
        pair.client.push_onto_over_stream(client_in, output, opts),
    ));
    let bytes = std::mem::take(&mut *copy.lock().unwrap());
    let messages = block_on(async {
        let mut reader = FrameReader::new(futures_lite::io::Cursor::new(bytes));
        let mut messages = Vec::new();
        let mut buf = vec![0; 64 * 1024];
        while let Some(message) = reader.read_message().await.unwrap() {
            if matches!(message, Message::ObjectHeader(_)) {
                while let ObjectRead::Data(_) = reader.read_object_data(&mut buf).await.unwrap() {}
            }
            messages.push(message);
        }
        messages
    });
    (pushed, Wire { messages })
}

/// The objects of the tree of `commit` in `repo`, without the commit.
fn tree_objects(repo: &Repo, commit: &Checksum) -> HashSet<ObjectName> {
    block_on(repo.traverse_commit(commit, 0))
        .unwrap()
        .into_iter()
        .filter(|name| name.ty != ObjectType::Commit)
        .collect()
}

/// A local commit with no attachment gets one `Have` round, which offers the
/// objects of its tree alone. The push sends no commit object and no
/// detached metadata.
#[test]
fn a_commit_with_no_attachment_gets_one_have_round() {
    let pair = Pair::new("one-round", "", "");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let ((report, outcome), wire) = push_on_wire(&pair, onto("main", "srv/main"));
    report.unwrap();
    outcome.unwrap();
    let haves = wire.haves();
    assert_eq!(haves.len(), 1, "{haves:?}");
    let offered: HashSet<ObjectName> = haves[0].iter().copied().collect();
    assert_eq!(offered.len(), haves[0].len(), "{haves:?}");
    assert_eq!(offered, tree_objects(&pair.client, &c1));
    let sent = wire.sent();
    assert!(!sent.is_empty());
    for name in &sent {
        assert!(
            name.ty != ObjectType::Commit && name.ty != ObjectType::CommitMeta,
            "{name:?}"
        );
    }
}

/// The server holds the attachment `outer` but lacks `inner`, which `outer`
/// names. The push sends `inner` complete with its detached metadata, in a
/// second `Have` round, and sends nothing of `outer`.
#[test]
fn a_push_sends_an_attachment_below_an_attachment_the_server_holds() {
    let pair = Pair::new("attachment-below-held", "", "");
    let (_, outer, inner) = attachment_chain(&pair.client, "one");
    block_on(
        pair.client
            .write_commit_detached_metadata(&inner, Some(&detached_dict())),
    )
    .unwrap();
    let (s1, _) = pushed(&pair, onto("main", "srv/main"));
    let inner_root = load(&pair.client, &inner).root_dirtree;
    for (checksum, ty) in [
        (inner, ObjectType::Commit),
        (inner, ObjectType::CommitMeta),
        (inner_root, ObjectType::DirTree),
    ] {
        let path = ostrya::loose_path(&checksum, ty, RepoMode::Archive);
        std::fs::remove_file(pair.server.path().join("objects").join(path)).unwrap();
    }
    assert_eq!(
        block_on(pair.server.commit_state(&outer)).unwrap(),
        ostrya::CommitState::Normal
    );
    remove_root_dirtree(&pair.client, &outer);

    let c2 = commit_with(
        &pair.client,
        "main",
        "two",
        local_metadata(),
        CommitModifierFlags::empty(),
        &[("boot/outer", outer)],
    );
    let ((report, outcome), wire) = push_on_wire(&pair, onto("main", "srv/main"));
    report.unwrap();
    let s2 = outcome.unwrap().commit.unwrap();
    assert_eq!(
        s2,
        expected(
            &load(&pair.client, &c2),
            Some(s1),
            TIMESTAMP,
            &["srv/main"],
            None
        )
    );
    assert_eq!(tip(&pair.server, "srv/main"), Some(s2));
    assert_complete(&pair.client, &pair.server, &inner);
    assert_eq!(
        block_on(pair.server.read_commit_detached_metadata(&inner)).unwrap(),
        Some(detached_dict())
    );
    assert_eq!(wire.haves().len(), 2, "{:?}", wire.haves());
    assert!(
        wire.haves()[1].contains(&ObjectName::new(inner_root, ObjectType::DirTree)),
        "{:?}",
        wire.haves()
    );
    let sent = wire.sent();
    for name in [
        ObjectName::new(inner, ObjectType::Commit),
        ObjectName::new(inner, ObjectType::CommitMeta),
        ObjectName::new(inner_root, ObjectType::DirTree),
    ] {
        assert!(sent.contains(&name), "{name:?}: {sent:?}");
    }
    assert!(
        sent.iter()
            .all(|name| name.checksum != outer && name.checksum != c2),
        "{sent:?}"
    );
    let fsck = block_on(pair.server.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");
}

/// The local commit names `outer` and `inner`, and `outer` also names
/// `inner`. The first round offers the commit of each attachment one time,
/// and the push sends each object one time. The server commit holds field 2
/// of the local commit, and the server holds each attachment complete.
#[test]
fn an_attachment_at_two_levels_is_offered_and_sent_once() {
    let pair = Pair::new("attachment-two-levels", "", "");
    let (_, outer, inner) = attachment_chain(&pair.client, "one");
    let c1 = commit_with(
        &pair.client,
        "main",
        "two",
        local_metadata(),
        CommitModifierFlags::empty(),
        &[("boot/inner", inner), ("boot/outer", outer)],
    );
    let local = load(&pair.client, &c1);
    let ((report, outcome), wire) = push_on_wire(&pair, onto("main", "srv/main"));
    report.unwrap();
    let s1 = outcome.unwrap().commit.unwrap();
    assert_eq!(s1, expected(&local, None, TIMESTAMP, &["srv/main"], None));
    assert_eq!(load(&pair.server, &s1).related, local.related);
    let haves = wire.haves();
    for attachment in [outer, inner] {
        let name = ObjectName::new(attachment, ObjectType::Commit);
        let offers = haves
            .iter()
            .flat_map(|round| round.iter())
            .filter(|&&offered| offered == name)
            .count();
        assert_eq!(offers, 1, "{name:?}: {haves:?}");
    }
    let sent = wire.sent();
    let distinct: HashSet<ObjectName> = sent.iter().copied().collect();
    assert_eq!(distinct.len(), sent.len(), "{sent:?}");
    for name in [
        ObjectName::new(outer, ObjectType::Commit),
        ObjectName::new(outer, ObjectType::CommitMeta),
        ObjectName::new(inner, ObjectType::Commit),
    ] {
        assert!(sent.contains(&name), "{name:?}: {sent:?}");
    }
    assert_complete(&pair.client, &pair.server, &outer);
    assert_complete(&pair.client, &pair.server, &inner);
    let fsck = block_on(pair.server.fsck(&ostrya::FsckOptions::default())).unwrap();
    assert!(fsck.is_ok(), "{fsck:?}");
}

/// An attachment that the server holds and marks partial gets no object
/// from the push, and the server refuses the server commit with
/// `missing-objects`. The branch does not move.
#[test]
fn an_attachment_the_server_holds_partial_refuses_the_push() {
    let pair = Pair::new("attachment-server-partial", "", "");
    let (_, outer, _) = attachment_chain(&pair.client, "one");
    let (s1, _) = pushed(&pair, onto("main", "srv/main"));
    mark_partial(&pair.server, &outer);
    commit_with(
        &pair.client,
        "main",
        "two",
        local_metadata(),
        CommitModifierFlags::empty(),
        &[("boot/outer", outer)],
    );
    let (report, outcome) = push_under(&pair, &policy(), onto("main", "srv/main"));
    match report {
        Err(Error::Remote(e)) => {
            assert_eq!(e.code(), Some(remote::ErrorCode::MissingObjects), "{e}")
        }
        other => panic!("expected a refusal, got {other:?}"),
    }
    match outcome {
        Err(Error::Remote(remote::Error::MissingObjects { message, missing })) => {
            assert!(missing.is_empty(), "{missing:?}");
            assert!(message.contains("partial"), "{message}");
            assert!(message.contains(&outer.to_string()), "{message}");
        }
        other => panic!("expected missing-objects, got {other:?}"),
    }
    assert_eq!(tip(&pair.server, "srv/main"), Some(s1));
}

/// Tags and bound names join the ref binding, the timestamp option replaces
/// the timestamp of the local commit, `orphan` makes a root commit, and the
/// collection option selects the namespace and the collection binding.
#[test]
fn the_options_of_a_server_commit_reach_the_commit() {
    let pair = Pair::new("options", "", "collection-id=org.example.Server\n");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let local = load(&pair.client, &c1);

    let (s1, outcome) = pushed(
        &pair,
        PushOntoOptions {
            tags: refs(&["v2", "v1"]),
            bind_refs: vec!["bound".into(), "bound".into()],
            timestamp: Some(42),
            ..onto("main", "main")
        },
    );
    let bound = ["main", "v2", "v1", "bound", "bound"];
    assert_eq!(
        s1,
        expected(&local, None, 42, &bound, Some("org.example.Server"))
    );
    let names: Vec<&str> = outcome.refs.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["main", "v2", "v1"]);
    for name in ["main", "v1", "v2"] {
        assert_eq!(tip(&pair.server, name), Some(s1), "{name}");
    }
    assert_eq!(tip(&pair.server, "bound"), None);

    // `orphan` on a present branch needs `d`.
    let (report, client) = push_under(
        &pair,
        &policy(),
        PushOntoOptions {
            orphan: true,
            ..onto("main", "main")
        },
    );
    assert!(
        matches!(client, Err(Error::Remote(remote::Error::NonFastForward(_)))),
        "{client:?}"
    );
    assert!(report.is_err());
    let (report, client) = push_under(
        &pair,
        &policy_allowing(&["cd:**"]),
        PushOntoOptions {
            orphan: true,
            ..onto("main", "main")
        },
    );
    report.unwrap();
    let orphan = client.unwrap().commit.unwrap();
    assert_eq!(
        orphan,
        expected(
            &local,
            None,
            TIMESTAMP,
            &["main"],
            Some("org.example.Server")
        )
    );
    assert_eq!(tip(&pair.server, "main"), Some(orphan));

    // A collection names the namespace, and the bindings of the local commit
    // do not apply.
    let (report, client) = push_under(
        &pair,
        &collections_policy(&["org.example.Other"], &["c:**"]),
        PushOntoOptions {
            collection: Some("org.example.Other".into()),
            ..onto("main", "main")
        },
    );
    report.unwrap();
    let mirrored = client.unwrap().commit.unwrap();
    assert_eq!(
        mirrored,
        expected(
            &local,
            None,
            TIMESTAMP,
            &["main"],
            Some("org.example.Other")
        )
    );
    let mirror = pair
        .server
        .path()
        .join("refs/mirrors/org.example.Other/main");
    assert_eq!(
        std::fs::read_to_string(mirror).ok(),
        Some(format!("{mirrored}\n"))
    );
    assert_eq!(tip(&pair.server, "main"), Some(orphan));
}

/// Returns the metadata entries of the serialized commit object `bytes`:
/// each key and the bytes of its `v`, in order.
///
/// The function reads the framing of the object and of the dict from the
/// bytes, and decodes no value. The commit `(a{sv}aya(say)sstayay)` ends with
/// the framing offsets of its members in reverse order, so its last offset
/// is the end of the dict. The dict ends with one offset for the end of each
/// entry. An entry `{sv}` is the key and its NUL, padding to 8 bytes, the
/// `v`, and one offset for the end of the key.
fn raw_metadata_entries(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
    fn offset_size(len: usize) -> usize {
        match len {
            0..=0xff => 1,
            0x100..=0xffff => 2,
            _ => 4,
        }
    }
    fn read_offset(bytes: &[u8], at: usize, size: usize) -> usize {
        let mut le = [0u8; 8];
        le[..size].copy_from_slice(&bytes[at..at + size]);
        u64::from_le_bytes(le) as usize
    }
    let size = offset_size(bytes.len());
    let dict = &bytes[..read_offset(bytes, bytes.len() - size, size)];
    if dict.is_empty() {
        return Vec::new();
    }
    let size = offset_size(dict.len());
    let table = read_offset(dict, dict.len() - size, size);
    let mut start = 0;
    let mut out = Vec::new();
    for at in (table..dict.len()).step_by(size) {
        let end = read_offset(dict, at, size);
        let entry = &dict[start..end];
        let key_end = entry.iter().position(|&b| b == 0).unwrap();
        let value_start = (key_end + 1).next_multiple_of(8);
        let value_end = entry.len() - offset_size(entry.len());
        out.push((
            String::from_utf8(entry[..key_end].to_vec()).unwrap(),
            entry[value_start..value_end].to_vec(),
        ));
        start = end.next_multiple_of(8);
    }
    out
}

fn object_bytes(repo: &Repo, checksum: &Checksum) -> Vec<u8> {
    block_on(repo.load_object_bytes(ObjectType::Commit, checksum)).unwrap()
}

/// Each metadata entry of the server commit, other than the bindings, holds
/// the bytes of the same entry in the local commit object, in the order of a
/// commit of the `ostree` command. The local commit holds `ostree.sizes` from
/// size generation and an `ostree.composefs.digest.v0` entry.
#[test]
fn the_metadata_entries_of_a_server_commit_are_the_bytes_of_the_local_object() {
    let client_dir = TmpDir::new("push-onto-raw-client");
    let server_dir = TmpDir::new("push-onto-raw-server");
    let pair = Pair {
        client: new_repo(&client_dir, RepoMode::Archive, ""),
        server: new_repo(&server_dir, RepoMode::Archive, ""),
        _client_dir: client_dir,
        _server_dir: server_dir,
    };
    let nested = Value::variant(
        Type::parse("(uaymv)").unwrap(),
        Value::Tuple(vec![
            Value::U32(7),
            Value::Bytes(vec![1, 2, 3]),
            Value::Maybe(Some(Box::new(Value::variant(
                Type::Bool,
                Value::Bool(true),
            )))),
        ]),
    );
    let mut metadata = local_metadata();
    if let Value::Array(entries) = &mut metadata {
        // `ostree.sizes` comes from size generation.
        entries.retain(|e| e.as_tuple().unwrap()[0].as_str() != Some("ostree.sizes"));
        entries.insert(1, entry("xa.nested", nested));
    }
    let local = commit_with(
        &pair.client,
        "main",
        "one",
        metadata,
        CommitModifierFlags::GENERATE_SIZES,
        &[],
    );
    let (server, _) = pushed(&pair, onto("main", "srv/main"));

    let local = raw_metadata_entries(&object_bytes(&pair.client, &local));
    let keys: Vec<&str> = local.iter().map(|(k, _)| k.as_str()).collect();
    assert_eq!(
        keys,
        [
            "version",
            "xa.nested",
            "xa.note",
            "version",
            "ostree.ref-binding",
            "ostree.collection-binding",
            "ostree.composefs.digest.v0",
            "ostree.sizes",
        ]
    );
    let tail = ["ostree.composefs.digest.v0", "ostree.sizes"];
    let mut want: Vec<_> = local
        .iter()
        .filter(|(k, _)| !k.starts_with("ostree."))
        .collect();
    for name in tail {
        want.extend(local.iter().filter(|(k, _)| k == name));
    }
    let server = raw_metadata_entries(&object_bytes(&pair.server, &server));
    let got: Vec<_> = server
        .iter()
        .filter(|(k, _)| !k.ends_with("-binding"))
        .collect();
    assert_eq!(got, want);
}

/// The object files of the store of `repo`.
fn object_files(repo: &Repo) -> HashSet<PathBuf> {
    fn walk(dir: &Path, out: &mut HashSet<PathBuf>) {
        for entry in std::fs::read_dir(dir).unwrap().flatten() {
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                walk(&path, out);
            } else {
                out.insert(path);
            }
        }
    }
    let mut out = HashSet::new();
    walk(&repo.path().join("objects"), &mut out);
    out
}

/// The error of a push that the client refuses before it writes a byte, and
/// the number of bytes it wrote.
fn refused(repo: &Repo, opts: PushOntoOptions) -> (Error, u64) {
    let written = Arc::new(AtomicU64::new(0));
    let output = Counting {
        inner: futures_lite::io::sink(),
        written: Arc::clone(&written),
    };
    let result = block_on(repo.push_onto_over_stream(futures_lite::io::empty(), output, opts));
    let error = result.expect_err("the push is refused");
    (error, written.load(Ordering::Relaxed))
}

fn invalid_input(e: &Error) -> &str {
    match e {
        Error::Remote(remote::Error::InvalidInput(m)) => m,
        other => panic!("expected InvalidInput, got {other:?}"),
    }
}

/// The names, the collection, and the local commit are checked before the
/// push writes a byte.
#[test]
fn a_bad_name_or_a_bad_local_commit_is_refused_before_a_byte() {
    let pair = Pair::new("refused", "", "");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let hex = "ab".repeat(32);
    for (opts, name) in [
        (onto("main", "a:b"), "a:b"),
        (onto("main", "main^"), "main^"),
        (onto("main", &hex), hex.as_str()),
        (
            PushOntoOptions {
                tags: refs(&["t:x"]),
                ..onto("main", "main")
            },
            "t:x",
        ),
        (
            PushOntoOptions {
                bind_refs: vec!["o:b".into()],
                ..onto("main", "main")
            },
            "o:b",
        ),
    ] {
        let (e, written) = refused(&pair.client, opts);
        assert!(
            matches!(&e, Error::InvalidRefspec(n) if n == name),
            "{name}: {e:?}"
        );
        assert_eq!(written, 0, "{name}");
    }
    for (opts, needle) in [
        (
            PushOntoOptions {
                tags: refs(&["main"]),
                ..onto("main", "main")
            },
            "also the branch",
        ),
        (
            PushOntoOptions {
                tags: refs(&["t", "t"]),
                ..onto("main", "main")
            },
            "named twice",
        ),
        (
            PushOntoOptions {
                collection: Some("no-dot".into()),
                ..onto("main", "main")
            },
            "invalid collection id",
        ),
        (
            PushOntoOptions {
                collection: Some("org.example.X".into()),
                ..onto("main", "@org.example.Y:a")
            },
            "names the collection 'org.example.Y'",
        ),
        (
            PushOntoOptions {
                collection: Some("org.example.X".into()),
                tags: refs(&["@org.example.Y:t"]),
                ..onto("main", "a")
            },
            "names the collection 'org.example.Y'",
        ),
        (
            PushOntoOptions {
                collection: Some("org.example.X".into()),
                tags: refs(&["@org.example.X:a"]),
                ..onto("main", "a")
            },
            "also the branch",
        ),
        (
            PushOntoOptions {
                tags: refs(&["@org.example.Y:t"]),
                ..onto("main", "@org.example.X:a")
            },
            "two namespaces",
        ),
    ] {
        let (e, written) = refused(&pair.client, opts);
        assert!(invalid_input(&e).contains(needle), "{e:?}");
        assert_eq!(written, 0, "{needle}");
    }
    let (e, written) = refused(&pair.client, onto("absent", "main"));
    assert!(matches!(e, Error::RefNotFound(_)), "{e:?}");
    assert_eq!(written, 0);

    mark_partial(&pair.client, &c1);
    let (e, written) = refused(&pair.client, onto("main", "main"));
    assert!(invalid_input(&e).contains("partial"), "{e:?}");
    assert_eq!(written, 0);

    // A commit with an attachment that the local repository does not hold.
    let absent = Checksum::from_bytes([0x11; 32]);
    let related = block_on(store_with_field2(
        &pair.client,
        &c1,
        &[("related", absent.as_bytes())],
    ));
    let (e, written) = refused(&pair.client, onto(&related.to_hex(), "main"));
    assert_eq!(
        attachment_error(e),
        (
            Some(related),
            format!("attachment related names commit {absent}, which the repository does not hold")
        )
    );
    assert_eq!(written, 0);
}

/// A tag that the server holds and a client group with no `c` refuse the
/// push. The tag is refused after `HelloReply` and before any object.
#[test]
fn an_existing_tag_and_a_client_with_no_c_are_refused() {
    let pair = Pair::new("server-refused", "", "");
    commit(&pair.client, "main", "one", local_metadata());
    let (first, _) = pushed(
        &pair,
        PushOntoOptions {
            tags: refs(&["v1"]),
            ..onto("main", "main")
        },
    );
    commit(&pair.client, "main", "two", local_metadata());

    let before = object_files(&pair.server);
    let (report, client) = push_under(
        &pair,
        &policy(),
        PushOntoOptions {
            tags: refs(&["v1"]),
            ..onto("main", "main")
        },
    );
    match client {
        Err(Error::Remote(remote::Error::RefMismatch { name, current, .. })) => {
            assert_eq!(name, "v1");
            assert_eq!(current, Some(first));
        }
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(report, Err(Error::Remote(remote::Error::Aborted))),
        "{report:?}"
    );
    assert_eq!(object_files(&pair.server), before);
    assert_eq!(tip(&pair.server, "main"), Some(first));

    let (report, client) = push_under(&pair, &policy_allowing(&["w:**"]), onto("main", "main"));
    assert!(
        matches!(client, Err(Error::Remote(remote::Error::RefDenied(_)))),
        "{client:?}"
    );
    assert!(report.is_err());
    assert_eq!(tip(&pair.server, "main"), Some(first));
}

/// A branch and tags of a collection go to the mirror refs of the
/// collection. The server binds the commit to the collection, and binds the
/// name part of the branch and of each tag.
#[test]
fn a_server_commit_onto_a_collection_ref_writes_the_mirror_refs() {
    let pair = Pair::new("collection", "", "collection-id=org.example.Server\n");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let local = load(&pair.client, &c1);
    let x = Some("org.example.X");
    let policy = collections_policy(&["org.example.X"], &["c:**", "t:**"]);

    let (report, client) = push_under(
        &pair,
        &policy,
        PushOntoOptions {
            tags: refs(&["@org.example.X:t"]),
            ..onto("main", "@org.example.X:a")
        },
    );
    report.unwrap();
    let outcome = client.unwrap();
    let s1 = outcome.commit.unwrap();
    assert_eq!(s1, expected(&local, None, TIMESTAMP, &["a", "t"], x));
    let names: Vec<&str> = outcome.refs.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["@org.example.X:a", "@org.example.X:t"]);
    for name in ["a", "t"] {
        let relpath = format!("refs/mirrors/org.example.X/{name}");
        assert_eq!(ref_file(&pair.server, &relpath), Some(s1), "{name}");
        assert_eq!(tip(&pair.server, name), None, "{name}");
    }

    // The collection of the push adds `@ID:` to a plain branch, and keeps an
    // `@ID:` branch of the same id.
    for (opts, branch) in [
        (onto("main", "b"), "b"),
        (onto("main", "@org.example.X:c"), "c"),
    ] {
        let (report, client) = push_under(
            &pair,
            &policy,
            PushOntoOptions {
                collection: Some("org.example.X".into()),
                ..opts
            },
        );
        report.unwrap();
        let commit = client.unwrap().commit.unwrap();
        assert_eq!(commit, expected(&local, None, TIMESTAMP, &[branch], x));
        let relpath = format!("refs/mirrors/org.example.X/{branch}");
        assert_eq!(ref_file(&pair.server, &relpath), Some(commit), "{branch}");
    }
}

/// A branch and a tag of the collection id of the server are local refs, so
/// `@OWN:a` with the tag `t` writes `refs/heads/`.
#[test]
fn a_server_commit_onto_the_own_collection_writes_the_local_refs() {
    let pair = Pair::new("own", "", "collection-id=org.example.Server\n");
    let c1 = commit(&pair.client, "main", "one", local_metadata());
    let local = load(&pair.client, &c1);
    let (report, client) = push_under(
        &pair,
        &policy(),
        PushOntoOptions {
            tags: refs(&["t"]),
            ..onto("main", "@org.example.Server:a")
        },
    );
    // The report names the canonical refs, and the outcome repeats the text
    // of the client.
    let report = report.unwrap();
    let canonical: Vec<String> = report.refs.iter().map(|r| r.name.to_string()).collect();
    assert_eq!(canonical, ["a", "t"]);
    let outcome = client.unwrap();
    let s1 = outcome.commit.unwrap();
    assert_eq!(
        s1,
        expected(
            &local,
            None,
            TIMESTAMP,
            &["a", "t"],
            Some("org.example.Server")
        )
    );
    let names: Vec<&str> = outcome.refs.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, ["@org.example.Server:a", "t"]);
    assert_eq!(ref_file(&pair.server, "refs/heads/a"), Some(s1));
    assert_eq!(ref_file(&pair.server, "refs/heads/t"), Some(s1));
    assert!(
        !pair
            .server
            .path()
            .join("refs/mirrors/org.example.Server")
            .exists()
    );
}

/// A branch and a tag in two namespaces of the server are refused after
/// `HelloReply` and before any object. A tag needs `t` or `w` in its
/// namespace.
#[test]
fn a_server_commit_in_two_namespaces_is_refused_before_any_object() {
    let pair = Pair::new("two-namespaces", "", "collection-id=org.example.Server\n");
    commit(&pair.client, "main", "one", local_metadata());
    let mut policy = policy_allowing(&["c:**", "t:**"]);
    policy.rules.collections = collections_policy(&["org.example.X"], &["c:**", "t:**"])
        .rules
        .collections;
    let before = object_files(&pair.server);
    let (report, client) = push_under(
        &pair,
        &policy,
        PushOntoOptions {
            tags: refs(&["@org.example.X:t"]),
            ..onto("main", "main")
        },
    );
    match &client {
        Err(Error::Remote(remote::Error::InvalidInput(message))) => assert!(
            message.contains("'main' and '@org.example.X:t'") && message.contains("two namespaces"),
            "{message}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(
        matches!(report, Err(Error::Remote(remote::Error::Aborted))),
        "{report:?}"
    );
    assert_eq!(object_files(&pair.server), before);
    assert_eq!(tip(&pair.server, "main"), None);

    // The tag `@OWN:t` is a local ref, so it is in the namespace of `main`.
    let (report, client) = push_under(
        &pair,
        &policy,
        PushOntoOptions {
            tags: refs(&["@org.example.Server:t"]),
            ..onto("main", "main")
        },
    );
    report.unwrap();
    let commit = client.unwrap().commit.unwrap();
    assert_eq!(tip(&pair.server, "t"), Some(commit));

    // A tag with no `t` and no `w` in its namespace is refused.
    let (report, client) = push_under(
        &pair,
        &collections_policy(&["org.example.X"], &["c:a"]),
        PushOntoOptions {
            tags: refs(&["@org.example.X:u"]),
            ..onto("main", "@org.example.X:a")
        },
    );
    assert!(
        matches!(client, Err(Error::Remote(remote::Error::RefDenied(_)))),
        "{client:?}"
    );
    assert!(report.is_err());
    assert_eq!(ref_file(&pair.server, "refs/mirrors/org.example.X/a"), None);
}

/// A server commit whose `Commit` frame is over the `max-frame` of the
/// server fails after `HelloReply`, and the server stores no object.
#[test]
fn a_server_commit_over_the_frame_limit_is_refused_before_any_object() {
    let pair = Pair::new("frame", "", "");
    let big = Value::variant(
        Type::parse("ay").unwrap(),
        Value::Bytes(vec![7; remote::proto::MAX_FRAME as usize]),
    );
    commit(
        &pair.client,
        "main",
        "one",
        Value::Array(vec![entry("xa.big", big)]),
    );
    let before = object_files(&pair.server);
    let (report, client) = push_under(&pair, &policy(), onto("main", "main"));
    assert!(
        matches!(client, Err(Error::Remote(remote::Error::LimitExceeded(_)))),
        "{client:?}"
    );
    assert!(
        matches!(report, Err(Error::Remote(remote::Error::Aborted))),
        "{report:?}"
    );
    assert_eq!(object_files(&pair.server), before);
    assert_eq!(tip(&pair.server, "main"), None);
}

/// The options are `Send` and `Sync`, so they can move across tasks and
/// threads.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PushOntoOptions>();
};

/// The futures of a server commit can run on a multi-threaded executor.
#[allow(dead_code)]
fn push_onto_futures_are_send(
    repo: &Repo,
    endpoint: remote::Endpoint,
    input: common::receive::PipeReader,
    output: common::receive::PipeWriter,
) {
    fn assert_send<T: Send>(_: &T) {}
    assert_send(&repo.push_onto(endpoint, PushOntoOptions::default()));
    assert_send(&repo.push_onto_over_stream(input, output, PushOntoOptions::default()));
}
