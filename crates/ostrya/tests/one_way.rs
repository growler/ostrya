//! Tests of `Repo::receive_stream` and `Repo::receive_stream_to_commit`: one
//! one-way stream into one transaction, and the refusal of a one-way `Hello`
//! by the two-way receiver.
//!
//! The tests write each stream by hand with the frame codec of
//! `ostrya::remote::proto`. A stream carries the objects of the golden fixture
//! commit, which binds the ref `test/main`. A stream that commits runs through
//! an in-process pipe. The receiver reads a stream that fails from a byte
//! buffer, so a test can cut the stream or change a byte.

#![cfg(feature = "receive")]

mod common;

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use common::receive::{
    ED25519_KEY, OTHER_SECRET_B64, Obj, PIPE_CAP, SECRET_B64, SERVER_SECRET_B64,
    assert_nothing_published, build_commit, commit_objects, ed25519_signature, ed25519_signatures,
    fixture_objects, new_repo, outcomes, pipe, policy_allowing, returned_code, server_signer,
    session, signed_dict, staging_entries, trust,
};
use common::{
    CHAIN_C, COMMIT, Chain, DIAMOND_A, DIAMOND_B, TmpDir, file_inventory, foreign_holder,
    lock_holder_main, tool_fsck, write_chain, write_diamond,
};
use futures_io::AsyncWrite;
use futures_lite::io::AsyncWriteExt;
use ostrya::remote::proto::{
    CommitRequest, FrameWriter, Hello, Message, ObjectHeader, ServerCommit,
};
use ostrya::remote::{self, Encoding, ErrorCode, Expected, RefOutcome, RefUpdate};
use ostrya::verify::TrustedKeys;
use ostrya::{
    Checksum, DictBuilder, Error, FsckOptions, MAX_METADATA_SIZE, ObjectName, ObjectType,
    ReceivePattern, ReceiveReport, ReceiveService, ReceiveVerify, Ref, Repo, RepoMode, SigningKey,
    StreamPolicy, StreamRule, Type, Value,
};
use ostrya_rt::block_on;

#[test]
#[ignore = "helper process for the lock tests"]
fn lock_holder_subprocess() {
    lock_holder_main();
}

fn fixture_commit() -> Checksum {
    Checksum::from_hex(COMMIT).unwrap()
}

fn update(name: &str, expected: Expected, new: Option<Checksum>) -> RefUpdate {
    RefUpdate {
        name: name.into(),
        expected,
        new,
    }
}

/// The two updates of a stream of the fixture commit: a plain ref and a
/// remote ref.
fn updates() -> Vec<RefUpdate> {
    vec![
        update("test/main", Expected::Absent, Some(fixture_commit())),
        update("origin:test/main", Expected::Any, Some(fixture_commit())),
    ]
}

/// The detached metadata of the fixture commit that a stream carries.
fn detached_meta() -> Vec<u8> {
    let mut dict = DictBuilder::new();
    dict.insert_str("k", "v");
    ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict.build()).unwrap()
}

/// A policy that accepts every remote ref, with a server key on each rule, a
/// summary key, and summary regeneration. The one-way receiver ignores the
/// keys and the summary step.
fn policy() -> StreamPolicy {
    let secret = ostrya::base64::decode(SERVER_SECRET_B64).unwrap();
    let signer = Arc::new(SigningKey::ed25519(&secret).unwrap());
    let rule = StreamRule {
        signers: vec![signer.clone()],
        ..StreamRule::default()
    };
    StreamPolicy {
        default_rule: rule.clone(),
        rules: vec![(ReceivePattern::parse("*:**").unwrap(), rule)],
        summary_signers: vec![signer],
        update_summary: true,
        ..StreamPolicy::default()
    }
}

// ---------------------------------------------------------------------------
// The stream.
// ---------------------------------------------------------------------------

/// A sink that keeps the offset after each write. The frame writer writes a
/// frame in one write and a chunk in two writes. The offsets are the
/// boundaries of each frame, each chunk length, and each chunk.
#[derive(Default)]
struct Recorder {
    bytes: Vec<u8>,
    marks: Vec<usize>,
}

impl AsyncWrite for Recorder {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        me.bytes.extend_from_slice(buf);
        me.marks.push(me.bytes.len());
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_close(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// A one-way stream written by hand.
struct Stream {
    writer: FrameWriter<Recorder>,
}

impl Stream {
    /// A stream that starts with `Hello` for `refs`, with `one-way` set to
    /// `one_way`.
    fn hello(refs: &[&str], one_way: bool) -> Stream {
        let mut stream = Stream {
            writer: FrameWriter::new(Recorder::default()),
        };
        stream.message(&Message::Hello(Hello {
            version: 1,
            agent: None,
            refs: refs.iter().map(|r| r.to_string()).collect(),
            one_way,
        }));
        stream
    }

    /// A one-way `Hello` for the refs of [`updates`].
    fn new() -> Stream {
        Stream::hello(&["test/main", "origin:test/main"], true)
    }

    fn message(&mut self, msg: &Message) -> &mut Stream {
        block_on(self.writer.write_message(msg)).unwrap();
        self
    }

    fn header(&mut self, o: &Obj) -> &mut Stream {
        self.message(&Message::ObjectHeader(ObjectHeader {
            name: ObjectName::new(o.checksum, o.ty),
            encoding: o.encoding,
        }))
    }

    /// One object: its header, its bytes in pieces of 40 KiB, and the end
    /// chunk.
    fn object(&mut self, o: &Obj) -> &mut Stream {
        self.header(o);
        block_on(async {
            for piece in o.bytes.chunks(40 * 1024) {
                self.writer.write_object_data(piece).await.unwrap();
            }
            self.writer.end_object().await.unwrap();
        });
        self
    }

    /// One object stream: each of `objects`, the detached metadata of the
    /// fixture commit, and `ObjectsEnd`.
    fn objects(&mut self, objects: &[Obj]) -> &mut Stream {
        for o in objects {
            self.object(o);
        }
        self.object(&Obj {
            ty: ObjectType::CommitMeta,
            checksum: fixture_commit(),
            encoding: Encoding::Raw,
            bytes: detached_meta(),
        });
        self.message(&Message::ObjectsEnd)
    }

    /// One object stream: each of `objects`, each detached metadata dict of
    /// `meta`, and `ObjectsEnd`.
    fn objects_with(&mut self, objects: &[Obj], meta: &[(Checksum, Vec<u8>)]) -> &mut Stream {
        for o in objects {
            self.object(o);
        }
        for (commit, dict) in meta {
            self.object(&Obj {
                ty: ObjectType::CommitMeta,
                checksum: *commit,
                encoding: Encoding::Raw,
                bytes: dict.clone(),
            });
        }
        self.message(&Message::ObjectsEnd)
    }

    fn commit(&mut self, updates: Vec<RefUpdate>) -> &mut Stream {
        self.message(&Message::Commit(CommitRequest {
            updates,
            force: false,
            server_commit: None,
        }))
    }

    /// The bytes of the stream and the offset after each write.
    fn finish(self) -> (Vec<u8>, Vec<usize>) {
        let Recorder { bytes, marks } = self.writer.into_inner();
        (bytes, marks)
    }

    fn bytes(self) -> Vec<u8> {
        self.finish().0
    }
}

/// The whole stream of the fixture commit in `encoding`.
fn fixture_stream(encoding: Encoding) -> Stream {
    let mut stream = Stream::new();
    stream.objects(&fixture_objects(encoding)).commit(updates());
    stream
}

/// Runs `receive_stream` over an in-process pipe and writes `bytes` into the
/// pipe.
fn receive_piped(
    repo: &Repo,
    policy: &StreamPolicy,
    bytes: Vec<u8>,
) -> ostrya::Result<ReceiveReport> {
    let (mut writer, reader) = pipe(PIPE_CAP);
    let (result, ()) = block_on(futures_lite::future::zip(
        repo.receive_stream(reader, policy),
        async move {
            writer.write_all(&bytes).await.unwrap();
            // The block drops the writer at its end, so the receiver reads
            // an end of file.
        },
    ));
    result
}

fn receive(repo: &Repo, policy: &StreamPolicy, bytes: &[u8]) -> ostrya::Result<ReceiveReport> {
    block_on(repo.receive_stream(bytes, policy))
}

fn receive_to_commit(
    repo: &Repo,
    policy: &StreamPolicy,
    bytes: &[u8],
) -> ostrya::Result<ReceiveReport> {
    block_on(repo.receive_stream_to_commit(bytes, policy))
}

fn assert_protocol(result: ostrya::Result<ReceiveReport>) {
    assert!(
        matches!(result, Err(Error::Remote(remote::Error::Protocol(_)))),
        "{result:?}"
    );
}

/// A new empty `bare-user` repository and its objects.
fn empty_repo(tmp: &TmpDir, core: &str) -> (Repo, Vec<(String, Vec<u8>)>) {
    let repo = new_repo(tmp, RepoMode::BareUser, core);
    let before = file_inventory(repo.path(), "objects");
    (repo, before)
}

// ---------------------------------------------------------------------------
// The commit.
// ---------------------------------------------------------------------------

/// A stream of the fixture commit lands in a `bare-user` repository, in each
/// encoding, with a plain ref, a remote ref, and the detached metadata. The
/// receiver ignores the keys and the summary step of the policy. The detached
/// metadata gets no server signature, and the receiver writes no summary and
/// no anchor commit.
#[test]
fn a_stream_commits_the_fixture_commit() {
    let tool = common::ostree_available();
    if !tool {
        eprintln!("skipping the ostree fsck check: ostree is not installed");
    }
    let policy = policy();
    for encoding in [Encoding::Raw, Encoding::Deflate] {
        let tmp = TmpDir::new("one-way-commit");
        let repo = new_repo(&tmp, RepoMode::BareUser, "collection-id=org.example.C\n");
        let objects = fixture_objects(encoding);
        let report = receive_piped(&repo, &policy, fixture_stream(encoding).bytes())
            .unwrap_or_else(|e| panic!("{encoding:?}: the stream failed: {e}"));
        let outcome = |name: &str| RefOutcome {
            name: name.into(),
            old: None,
            new: Some(fixture_commit()),
        };
        assert_eq!(
            outcomes(&report),
            vec![outcome("test/main"), outcome("origin:test/main")]
        );
        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert_eq!(
            report.stats.metadata_written + report.stats.content_written,
            objects.len() as u32,
            "{encoding:?}"
        );
        let line = format!("{COMMIT}\n").into_bytes();
        assert_eq!(
            file_inventory(repo.path(), "refs"),
            vec![
                ("refs/heads/test/main".to_owned(), line.clone()),
                ("refs/remotes/origin/test/main".to_owned(), line),
            ],
            "the refs of the stream alone, and no anchor commit"
        );
        assert!(!repo.path().join("summary").exists());
        assert!(!repo.path().join("summary.sig").exists());
        assert!(staging_entries(repo.path()).is_empty());

        let reopened = block_on(Repo::open(repo.path())).unwrap();
        let dict = block_on(reopened.read_commit_detached_metadata(&fixture_commit()))
            .unwrap()
            .expect("the detached metadata is stored");
        assert!(dict.dict_get("k").is_some());
        assert!(dict.dict_get(ED25519_KEY).is_none(), "no server signature");
        let fsck = block_on(reopened.fsck(&FsckOptions::default())).unwrap();
        assert!(fsck.is_ok(), "{fsck:?}");
        assert_eq!(fsck.commits_partial, 0);
        assert_eq!(fsck.commits_checked, 1);
        if tool {
            tool_fsck(repo.path());
        }
    }
}

/// The longest time that `receive_stream_to_commit` can take for the stream
/// of the fixture commit on an open pipe.
const LIMIT: Duration = Duration::from_secs(30);

/// `receive_stream_to_commit` commits the stream of the fixture commit on a
/// pipe that stays open after `Commit`. The call returns before the writer
/// closes the pipe, in less than [`LIMIT`].
#[test]
fn a_stream_to_commit_commits_on_an_open_pipe() {
    let tmp = TmpDir::new("one-way-to-commit");
    let repo = new_repo(&tmp, RepoMode::BareUser, "");
    let policy = policy();
    let bytes = fixture_stream(Encoding::Raw).bytes();
    let (mut writer, reader) = pipe(PIPE_CAP);
    let (result, ()) = block_on(futures_lite::future::or(
        futures_lite::future::zip(repo.receive_stream_to_commit(reader, &policy), async {
            // The block borrows the writer, so the pipe stays open.
            writer.write_all(&bytes).await.unwrap();
        }),
        async {
            ostrya_rt::Timer::after(LIMIT).await;
            panic!("the stream to Commit took longer than {LIMIT:?}");
        },
    ));
    drop(writer);
    let report = result.unwrap();
    let outcome = |name: &str| RefOutcome {
        name: name.into(),
        old: None,
        new: Some(fixture_commit()),
    };
    assert_eq!(
        outcomes(&report),
        vec![outcome("test/main"), outcome("origin:test/main")]
    );
    let line = format!("{COMMIT}\n").into_bytes();
    assert_eq!(
        file_inventory(repo.path(), "refs"),
        vec![
            ("refs/heads/test/main".to_owned(), line.clone()),
            ("refs/remotes/origin/test/main".to_owned(), line),
        ]
    );
}

/// The one-way receiver accepts a repository with `[core] locking=false`,
/// which the two-way receiver refuses.
#[test]
fn a_stream_commits_into_a_repository_without_locking() {
    let tmp = TmpDir::new("one-way-no-locking");
    let repo = new_repo(&tmp, RepoMode::BareUser, "locking=false\n");
    let policy = policy();
    let report = receive_piped(&repo, &policy, fixture_stream(Encoding::Raw).bytes()).unwrap();
    assert_eq!(report.refs.len(), 2);
    assert!(repo.path().join("refs/heads/test/main").exists());

    let two_way = policy_allowing(&["w:**"]);
    let (result, error) = session(&repo, &two_way, |mut c| async move {
        c.hello(&["test/main"]).await.unwrap();
        c.error().await
    });
    assert_eq!(error.code, ErrorCode::LockingDisabled);
    assert_eq!(returned_code(&result), Some(ErrorCode::LockingDisabled));
}

/// If another process holds the repository lock exclusive, the stream waits.
/// After `lock-timeout-secs`, the stream fails with `LockTimeout`, and
/// nothing is published.
#[test]
fn a_held_repository_lock_times_out() {
    let tmp = TmpDir::new("one-way-repo-lock");
    let (repo, before) = empty_repo(&tmp, "lock-timeout-secs=1\n");
    let policy = policy();
    let bytes = fixture_stream(Encoding::Raw).bytes();
    let holder = foreign_holder(repo.path(), ".lock");
    let started = Instant::now();
    let result = receive(&repo, &policy, &bytes);
    let waited = started.elapsed();
    drop(holder);
    assert!(
        matches!(result, Err(Error::LockTimeout { secs: 1 })),
        "{result:?}"
    );
    assert!(
        waited >= Duration::from_secs(1),
        "the stream returned after {waited:?}"
    );
    assert_nothing_published(&repo, &before);
}

/// Under `[core] locking=false`, the commit also takes the update lock. If
/// another process holds the update lock past `lock-timeout-secs`, the stream
/// fails with `LockTimeout`, and nothing is published.
#[test]
fn locking_false_still_takes_the_update_lock() {
    let tmp = TmpDir::new("one-way-update-lock");
    let (repo, before) = empty_repo(&tmp, "locking=false\nlock-timeout-secs=0\n");
    let holder = foreign_holder(repo.path(), ".update.lock");
    let result = receive(&repo, &policy(), &fixture_stream(Encoding::Raw).bytes());
    drop(holder);
    assert!(
        matches!(result, Err(Error::LockTimeout { secs: 0 })),
        "{result:?}"
    );
    assert_nothing_published(&repo, &before);
}

// ---------------------------------------------------------------------------
// Refusals.
// ---------------------------------------------------------------------------

/// A message that a one-way stream does not carry is `protocol` at each
/// position, and nothing is published.
#[test]
fn messages_out_of_place_are_protocol() {
    let tmp = TmpDir::new("one-way-order");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = policy();
    let objects = fixture_objects(Encoding::Raw);
    let have = Message::Have(vec![ObjectName::new(fixture_commit(), ObjectType::Commit)]);

    let mut cases: Vec<(&str, Vec<u8>)> = Vec::new();
    cases.push(("a Hello without one-way", {
        let mut s = Stream::hello(&["test/main", "origin:test/main"], false);
        s.objects(&objects).commit(updates());
        s.bytes()
    }));
    cases.push(("a Hello without one-way of another version", {
        let mut s = Stream {
            writer: FrameWriter::new(Recorder::default()),
        };
        s.message(&Message::Hello(Hello {
            version: 2,
            agent: None,
            refs: vec!["test/main".into()],
            one_way: false,
        }));
        s.bytes()
    }));
    cases.push(("a first frame that is not Hello", {
        let mut s = Stream {
            writer: FrameWriter::new(Recorder::default()),
        };
        s.objects(&objects).commit(updates());
        s.bytes()
    }));
    cases.push(("Have", {
        let mut s = Stream::new();
        s.message(&have).objects(&objects).commit(updates());
        s.bytes()
    }));
    cases.push(("Have after the objects", {
        let mut s = Stream::new();
        s.objects(&objects).message(&have).commit(updates());
        s.bytes()
    }));
    cases.push(("a second Hello", {
        let mut s = Stream::new();
        s.objects(&objects);
        s.message(&Message::Hello(Hello {
            version: 1,
            agent: None,
            refs: vec![],
            one_way: true,
        }));
        s.commit(updates());
        s.bytes()
    }));
    cases.push(("Abort after Hello", {
        let mut s = Stream::new();
        s.message(&Message::Abort);
        s.bytes()
    }));
    cases.push(("Abort between two objects", {
        let mut s = Stream::new();
        s.object(&objects[0]).message(&Message::Abort);
        s.bytes()
    }));
    cases.push(("Abort after ObjectsEnd", {
        let mut s = Stream::new();
        s.objects(&objects).message(&Message::Abort);
        s.bytes()
    }));
    cases.push(("an update that expects a commit", {
        let mut s = Stream::new();
        s.objects(&objects).commit(vec![
            update("test/main", Expected::Absent, Some(fixture_commit())),
            update(
                "origin:test/main",
                Expected::Commit(fixture_commit()),
                Some(fixture_commit()),
            ),
        ]);
        s.bytes()
    }));
    cases.push(("a delete", {
        let mut s = Stream::new();
        s.objects(&objects).commit(vec![
            update("test/main", Expected::Absent, Some(fixture_commit())),
            update("origin:test/main", Expected::Any, None),
        ]);
        s.bytes()
    }));
    for (case, bytes) in cases {
        let result = receive(&repo, &policy, &bytes);
        assert!(
            matches!(result, Err(Error::Remote(remote::Error::Protocol(_)))),
            "{case}: {result:?}"
        );
        assert_nothing_published(&repo, &before);
    }
}

/// Every byte after `Commit` is `protocol`: one byte, a whole frame, a part
/// of a frame length, and a frame length over the limit. The receiver reads
/// to the end of the input before the commit checks, so nothing is published.
#[test]
fn bytes_after_commit_are_protocol() {
    let tmp = TmpDir::new("one-way-trailing");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = policy();
    let stream = fixture_stream(Encoding::Raw).bytes();
    let objects_end = [0, 0, 0, 1, 6];
    for tail in [
        &[0][..],
        &objects_end[..],
        &[0, 0][..],
        &[0xff, 0xff, 0xff, 0xff][..],
    ] {
        let mut bytes = stream.clone();
        bytes.extend_from_slice(tail);
        assert_protocol(receive(&repo, &policy, &bytes));
        assert_nothing_published(&repo, &before);
    }
}

/// A reader of a byte buffer that returns `Pending` before each read, as a
/// reader that reads on a blocking pool does. A read at the end of the
/// buffer also returns `Pending` first.
struct Yielding<'a> {
    bytes: &'a [u8],
    ready: bool,
}

impl futures_io::AsyncRead for Yielding<'_> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.get_mut();
        if !me.ready {
            me.ready = true;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        me.ready = false;
        let n = buf.len().min(me.bytes.len());
        buf[..n].copy_from_slice(&me.bytes[..n]);
        me.bytes = &me.bytes[n..];
        Poll::Ready(Ok(n))
    }
}

/// `receive_stream` commits from a reader that returns `Pending` before each
/// read, also before the read of the end of input after `Commit`.
#[test]
fn a_stream_commits_from_a_reader_that_yields_before_each_read() {
    let tmp = TmpDir::new("one-way-yielding");
    let repo = new_repo(&tmp, RepoMode::BareUser, "");
    let bytes = fixture_stream(Encoding::Raw).bytes();
    let reader = Yielding {
        bytes: &bytes,
        ready: false,
    };
    block_on(repo.receive_stream(reader, &policy())).unwrap();
    assert!(repo.path().join("refs/heads/test/main").exists());
}

/// The size of the read buffer of the receiver of a one-way stream.
const READ_BUFFER: usize = 64 * 1024;

/// `receive_stream_to_commit` ignores the bytes after `Commit`, and the
/// stream commits. The tails are one byte, a whole frame, a part of a frame
/// length, and a frame length over the limit. The input is shorter than
/// [`READ_BUFFER`], so the tail comes in the same read as `Commit`.
#[test]
fn bytes_after_commit_are_ignored_by_a_stream_to_commit() {
    let policy = policy();
    let stream = fixture_stream(Encoding::Raw).bytes();
    let objects_end = [0, 0, 0, 1, 6];
    let outcome = |name: &str| RefOutcome {
        name: name.into(),
        old: None,
        new: Some(fixture_commit()),
    };
    for tail in [
        &[0][..],
        &objects_end[..],
        &[0, 0][..],
        &[0xff, 0xff, 0xff, 0xff][..],
    ] {
        let tmp = TmpDir::new("one-way-to-commit-trailing");
        let repo = new_repo(&tmp, RepoMode::BareUser, "");
        let mut bytes = stream.clone();
        bytes.extend_from_slice(tail);
        assert!(bytes.len() < READ_BUFFER, "{} bytes", bytes.len());
        let report = receive_to_commit(&repo, &policy, &bytes)
            .unwrap_or_else(|e| panic!("{tail:?}: the stream failed: {e}"));
        assert_eq!(
            outcomes(&report),
            vec![outcome("test/main"), outcome("origin:test/main")],
            "{tail:?}"
        );
        assert!(
            repo.path().join("refs/heads/test/main").exists(),
            "{tail:?}"
        );
    }
}

/// If the sender abandons an object with the abandon marker and `Abort`, the
/// stream ends with `Aborted`. If another frame follows the marker, the
/// stream is `protocol`. Nothing is published.
#[test]
fn an_abandoned_object_is_aborted() {
    let tmp = TmpDir::new("one-way-abandon");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = policy();
    let objects = fixture_objects(Encoding::Raw);
    let large = objects
        .iter()
        .max_by_key(|o| o.bytes.len())
        .expect("the fixture has objects");

    let mut s = Stream::new();
    s.object(&objects[0]).header(large);
    block_on(async {
        let half = &large.bytes[..large.bytes.len() / 2];
        s.writer.write_object_data(half).await.unwrap();
        s.writer.abandon_object().await.unwrap();
    });
    let (abandoned, marks) = s.finish();
    let result = receive(&repo, &policy, &abandoned);
    assert!(
        matches!(result, Err(Error::Remote(remote::Error::Aborted))),
        "{result:?}"
    );
    assert_nothing_published(&repo, &before);

    // The `Abort` frame is the last write. Put `ObjectsEnd` in its place.
    let mut other = abandoned[..marks[marks.len() - 2]].to_vec();
    other.extend_from_slice(&[0, 0, 0, 1, 6]);
    assert_protocol(receive(&repo, &policy, &other));
    assert_nothing_published(&repo, &before);
}

/// A `Commit` with a server commit is `protocol`, and nothing is published.
/// The stream sends the tree of the fixture commit and no update.
#[test]
fn a_server_commit_is_protocol() {
    let tmp = TmpDir::new("one-way-server-commit");
    let (repo, before) = empty_repo(&tmp, "");
    let tree: Vec<Obj> = fixture_objects(Encoding::Raw)
        .into_iter()
        .filter(|o| o.ty != ObjectType::Commit)
        .collect();
    let mut stream = Stream::hello(&["main"], true);
    for o in &tree {
        stream.object(o);
    }
    stream.message(&Message::ObjectsEnd);
    stream.message(&Message::Commit(CommitRequest {
        updates: Vec::new(),
        force: false,
        server_commit: Some(Box::new(ServerCommit {
            branch: "main".into(),
            tags: Vec::new(),
            bind_refs: Vec::new(),
            root_dirtree: Checksum::from_hex(common::ROOT_DIRTREE).unwrap(),
            root_dirmeta: Checksum::from_hex(common::ROOT_DIRMETA).unwrap(),
            subject: String::new(),
            body: String::new(),
            metadata: Vec::new(),
            related: Vec::new(),
            timestamp: None,
            orphan: false,
        })),
    }));
    let result = receive(&repo, &policy(), &stream.bytes());
    match &result {
        Err(Error::Remote(remote::Error::Protocol(m))) => {
            assert!(m.contains("server commit"), "{m}")
        }
        other => panic!("expected protocol, got {other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

/// If a stream ends before `Commit` is complete, the result is an end of
/// file, and nothing is published. The test cuts the stream of each encoding
/// at these positions, and gives each cut to `receive_stream`:
///
/// - at each frame or chunk boundary
/// - one byte after a boundary
/// - one byte before a boundary
/// - at offset 0, which gives the empty stream
///
/// The test also gives `receive_stream_to_commit` the stream of each encoding
/// with no last byte, which cuts the `Commit` frame.
#[test]
fn a_cut_stream_is_an_end_of_file() {
    let tmp = TmpDir::new("one-way-cut");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = policy();
    for encoding in [Encoding::Raw, Encoding::Deflate] {
        let (bytes, marks) = fixture_stream(encoding).finish();
        let mut cuts = vec![0];
        for &mark in &marks {
            cuts.extend([mark - 1, mark, mark + 1]);
        }
        cuts.retain(|&cut| cut < bytes.len());
        cuts.sort_unstable();
        cuts.dedup();
        assert!(cuts.len() > 30, "{encoding:?}: {} cuts", cuts.len());
        for cut in cuts {
            let result = receive(&repo, &policy, &bytes[..cut]);
            match result {
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                other => panic!("{encoding:?}: a cut at {cut} of {}: {other:?}", bytes.len()),
            }
            assert_nothing_published(&repo, &before);
        }
        let cut = bytes.len() - 1;
        match receive_to_commit(&repo, &policy, &bytes[..cut]) {
            Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
            other => panic!(
                "receive_stream_to_commit: {encoding:?}: a cut at {cut} of {}: {other:?}",
                bytes.len()
            ),
        }
        assert_nothing_published(&repo, &before);
    }
}

/// A stream with one changed byte in a content object, or in the commit
/// object, is `checksum-mismatch`, and nothing is published.
#[test]
fn a_corrupted_object_is_checksum_mismatch() {
    let tmp = TmpDir::new("one-way-corrupt");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = policy();
    for ty in [ObjectType::File, ObjectType::Commit] {
        let mut objects = fixture_objects(Encoding::Raw);
        let o = objects
            .iter_mut()
            .filter(|o| o.ty == ty)
            .max_by_key(|o| o.bytes.len())
            .unwrap();
        let last = o.bytes.len() - 1;
        o.bytes[last] ^= 0x01;
        let mut s = Stream::new();
        s.objects(&objects).commit(updates());
        let result = receive(&repo, &policy, &s.bytes());
        assert!(
            matches!(
                result,
                Err(Error::Remote(remote::Error::ChecksumMismatch(_)))
            ),
            "{ty:?}: {result:?}"
        );
        assert_nothing_published(&repo, &before);
    }
}

/// The stored and the incoming detached metadata of a commit are each under
/// the size limit. If their merge is over the limit, the stream is
/// `limit-exceeded`, and nothing is published.
#[test]
fn merged_detached_metadata_over_the_limit_is_limit_exceeded() {
    let tmp = TmpDir::new("one-way-meta-limit");
    let repo = new_repo(&tmp, RepoMode::BareUser, "");
    let dict = |key: &str| {
        let mut dict = DictBuilder::new();
        dict.insert_bytes(key, &vec![0; 65 << 20]);
        ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict.build()).unwrap()
    };
    let stored = dict("a");
    let incoming = dict("k");
    assert!(stored.len() as u64 <= MAX_METADATA_SIZE);
    assert!((stored.len() + incoming.len()) as u64 > MAX_METADATA_SIZE);
    let path = repo.path().join("objects").join(ostrya::loose_path(
        &fixture_commit(),
        ObjectType::CommitMeta,
        repo.mode(),
    ));
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, stored).unwrap();
    let before = file_inventory(repo.path(), "objects");

    let mut s = Stream::new();
    for o in fixture_objects(Encoding::Raw) {
        s.object(&o);
    }
    s.object(&Obj {
        ty: ObjectType::CommitMeta,
        checksum: fixture_commit(),
        encoding: Encoding::Raw,
        bytes: incoming,
    })
    .message(&Message::ObjectsEnd)
    .commit(updates());
    let result = receive(&repo, &policy(), &s.bytes());
    assert!(
        matches!(
            &result,
            Err(Error::Remote(remote::Error::LimitExceeded(m))) if m.contains("merged detached metadata")
        ),
        "{result:?}"
    );
    assert_nothing_published(&repo, &before);
}

/// With `keep-detached-related=false` in the repository, a one-way stream
/// drops `ostrya.related` from the incoming dict and stores each other
/// property. A value that is not a boolean fails the stream at `Hello`, and
/// nothing is published.
#[test]
fn the_switch_applies_to_a_one_way_stream() {
    let mut dict = DictBuilder::new();
    dict.insert_str("k", "v");
    dict.insert(
        "ostrya.related",
        Type::parse("a(say)").unwrap(),
        Value::Array(vec![Value::Tuple(vec![
            Value::Str("layer/base".to_owned()),
            Value::Bytes(fixture_commit().as_bytes().to_vec()),
        ])]),
    );
    let incoming = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict.build()).unwrap();
    let stream = || {
        let mut s = Stream::new();
        for o in fixture_objects(Encoding::Raw) {
            s.object(&o);
        }
        s.object(&Obj {
            ty: ObjectType::CommitMeta,
            checksum: fixture_commit(),
            encoding: Encoding::Raw,
            bytes: incoming.clone(),
        })
        .message(&Message::ObjectsEnd)
        .commit(updates());
        s.bytes()
    };

    let tmp = TmpDir::new("one-way-keep-related");
    let repo = new_repo(
        &tmp,
        RepoMode::BareUser,
        "\n[ex-ostrya]\nkeep-detached-related=false\n",
    );
    receive(&repo, &policy(), &stream()).unwrap();
    let stored = block_on(repo.read_commit_detached_metadata(&fixture_commit()))
        .unwrap()
        .unwrap();
    assert!(stored.dict_get("k").is_some(), "{stored:?}");
    assert!(stored.dict_get("ostrya.related").is_none(), "{stored:?}");

    let tmp = TmpDir::new("one-way-keep-related-malformed");
    let (repo, before) = empty_repo(&tmp, "\n[ex-ostrya]\nkeep-detached-related=maybe\n");
    let result = receive(&repo, &policy(), &stream());
    assert!(matches!(&result, Err(Error::Core(_))), "{result:?}");
    let Err(e) = &result else { unreachable!() };
    assert!(e.to_string().contains("keep-detached-related"), "{e}");
    assert_nothing_published(&repo, &before);
}

/// A one-way `Hello` gets no reply, so the size of a reply does not limit its
/// names. A `Hello` whose two-way reply cannot fit in a frame passes. A
/// stream of this `Hello` alone ends with an end of file before `Commit`.
#[test]
fn a_one_way_hello_has_no_bound_of_the_reply() {
    let tmp = TmpDir::new("one-way-many-names");
    let (repo, before) = empty_repo(&tmp, "");
    let names: Vec<String> = (0..40_000).map(|i| i.to_string()).collect();
    let many: Vec<&str> = names.iter().map(String::as_str).collect();
    let hello = Hello {
        version: 1,
        agent: None,
        refs: names.clone(),
        one_way: false,
    };
    assert!(matches!(
        ReceiveService::check_hello(&repo, &hello),
        Err(Error::Remote(remote::Error::LimitExceeded(_)))
    ));
    match receive(&repo, &policy(), &Stream::hello(&many, true).bytes()) {
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

/// Returns a commit over the fixture tree with the collection binding
/// `collection` and the ref binding `refs`, each key absent for `None`.
fn bound_commit(subject: &str, collection: Option<&str>, refs: Option<&[&str]>) -> Obj {
    let mut metadata = DictBuilder::new();
    if let Some(refs) = refs {
        let refs: Vec<String> = refs.iter().map(|&r| r.to_owned()).collect();
        metadata.insert_strv("ostree.ref-binding", &refs);
    }
    if let Some(id) = collection {
        metadata.insert_str("ostree.collection-binding", id);
    }
    build_commit(None, subject, metadata.build(), &[])
}

/// The stream of the fixture tree and `commit`, with one update of `name`
/// to `commit`.
fn stream_to(name: &str, commit: &Obj) -> Vec<u8> {
    let mut objects: Vec<Obj> = fixture_objects(Encoding::Raw)
        .into_iter()
        .filter(|o| o.ty != ObjectType::Commit)
        .collect();
    objects.push(commit.clone());
    let mut stream = Stream::hello(&[name], true);
    stream.objects_with(&objects, &[]).commit(vec![update(
        name,
        Expected::Any,
        Some(commit.checksum),
    )]);
    stream.bytes()
}

/// A one-way stream writes `@ID:NAME` under `refs/mirrors/ID/` only with a
/// pattern rule of the collection `ID`: a collection ref takes no default
/// rule. `@OWN:NAME`, with `OWN` the collection id of the receiver, is a
/// local ref and takes the default rule.
#[test]
fn a_one_way_collection_ref_needs_a_pattern_rule() {
    let tmp = TmpDir::new("one-way-collection");
    let (repo, before) = empty_repo(&tmp, "collection-id=org.example.C\n");
    let x = bound_commit("x", Some("org.example.X"), Some(&["a"]));
    let bytes = stream_to("@org.example.X:a", &x);
    match receive(&repo, &StreamPolicy::default(), &bytes) {
        Err(Error::Remote(remote::Error::RefDenied(m))) => {
            assert!(m.contains("'@org.example.X:a'"), "{m}")
        }
        other => panic!("{other:?}"),
    }
    let other = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("@org.example.Y:**").unwrap(),
            StreamRule::default(),
        )],
        ..StreamPolicy::default()
    };
    match receive(&repo, &other, &bytes) {
        Err(Error::Remote(remote::Error::RefDenied(_))) => {}
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let policy = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("@org.example.X:**").unwrap(),
            StreamRule::default(),
        )],
        ..StreamPolicy::default()
    };
    let report = receive(&repo, &policy, &bytes).unwrap();
    assert_eq!(report.refs[0].name, Ref::collection("org.example.X", "a"));
    assert_eq!(
        block_on(repo.resolve_ref_tip(&Ref::collection("org.example.X", "a"))).unwrap(),
        Some(x.checksum)
    );

    let own = bound_commit("own", Some("org.example.C"), None);
    let report = receive(
        &repo,
        &StreamPolicy::default(),
        &stream_to("@org.example.C:b", &own),
    )
    .unwrap();
    assert_eq!(report.refs[0].name, Ref::local("b"));
    assert_eq!(
        std::fs::read_to_string(repo.path().join("refs/heads/b")).unwrap(),
        format!("{}\n", own.checksum)
    );
}

/// In a receiver whose collection id is `OWN`, the pattern `@OWN:NAME`
/// selects the local ref `NAME`, as the pattern `NAME` does. A deny rule
/// `@OWN:secret` refuses a stream that writes `@OWN:secret` or `secret`,
/// and the default rule still takes the other local refs.
#[test]
fn a_one_way_pattern_of_the_own_collection_selects_the_local_refs() {
    let tmp = TmpDir::new("one-way-own-pattern");
    let (repo, before) = empty_repo(&tmp, "collection-id=org.example.C\n");
    let policy = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("@org.example.C:secret").unwrap(),
            StreamRule {
                accept: false,
                ..StreamRule::default()
            },
        )],
        ..StreamPolicy::default()
    };
    let own = bound_commit("own", Some("org.example.C"), None);
    for name in ["@org.example.C:secret", "secret"] {
        match receive(&repo, &policy, &stream_to(name, &own)) {
            Err(Error::Remote(remote::Error::RefDenied(m))) => {
                assert!(m.contains("refuses updates of ref 'secret'"), "{m}")
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_nothing_published(&repo, &before);
    assert!(!repo.path().join("refs/heads/secret").exists());
    let report = receive(&repo, &policy, &stream_to("public", &own)).unwrap();
    assert_eq!(report.refs[0].name, Ref::local("public"));
}

/// A one-way stream checks the bindings of each collection ref. A commit
/// with no collection binding is refused on `@ID:NAME`, also under
/// `disable_verify_bindings`. The ref binding holds the name without the
/// `@ID:` part, and `disable_verify_bindings` skips that check alone.
#[test]
fn a_one_way_collection_ref_checks_its_bindings() {
    let tmp = TmpDir::new("one-way-collection-bindings");
    let (repo, before) = empty_repo(&tmp, "");
    let strict = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("@org.example.X:**").unwrap(),
            StreamRule::default(),
        )],
        ..StreamPolicy::default()
    };
    let loose = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("@org.example.X:**").unwrap(),
            StreamRule::default(),
        )],
        disable_verify_bindings: true,
        ..StreamPolicy::default()
    };
    let unbound = bound_commit("unbound", None, None);
    for policy in [&strict, &loose] {
        match receive(&repo, policy, &stream_to("@org.example.X:a", &unbound)) {
            Err(Error::Remote(remote::Error::BindingMismatch(m))) => {
                assert!(m.contains("no collection binding"), "{m}")
            }
            other => panic!("{other:?}"),
        }
    }
    let main = bound_commit("main", Some("org.example.X"), Some(&["main"]));
    let stable = stream_to("@org.example.X:stable", &main);
    match receive(&repo, &strict, &stable) {
        Err(Error::Remote(remote::Error::BindingMismatch(m))) => {
            assert!(m.contains("'stable'"), "{m}")
        }
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
    receive(&repo, &strict, &stream_to("@org.example.X:main", &main)).unwrap();
    receive(&repo, &loose, &stable).unwrap();
    assert_eq!(
        block_on(repo.resolve_ref_tip(&Ref::collection("org.example.X", "stable"))).unwrap(),
        Some(main.checksum)
    );
}

/// A one-way stream into a repository with no collection id writes a local
/// ref or a remote ref to a commit with a collection binding: the collection
/// check does not run. A repository with a collection id refuses a commit
/// bound to another collection on a local ref and on a remote ref.
#[test]
fn a_one_way_local_or_remote_ref_skips_the_collection_check_with_no_own_id() {
    let policy = StreamPolicy {
        rules: vec![(
            ReceivePattern::parse("*:**").unwrap(),
            StreamRule::default(),
        )],
        ..StreamPolicy::default()
    };
    let main = bound_commit("main", Some("org.example.A"), Some(&["main"]));
    let tmp = TmpDir::new("one-way-binding-no-id");
    let (repo, _) = empty_repo(&tmp, "");
    let tmp_own = TmpDir::new("one-way-binding-own");
    let (repo_own, before) = empty_repo(&tmp_own, "collection-id=org.example.B\n");
    for name in ["main", "origin:main"] {
        let r: Ref = name.parse().unwrap();
        let bytes = stream_to(name, &main);
        let report = receive(&repo, &policy, &bytes).unwrap();
        assert_eq!(report.refs[0].name, r);
        assert_eq!(
            block_on(repo.resolve_ref_tip(&r)).unwrap(),
            Some(main.checksum),
            "{name}"
        );
        match receive(&repo_own, &policy, &bytes) {
            Err(Error::Remote(remote::Error::BindingMismatch(m))) => {
                assert!(
                    m.contains("'org.example.A'") && m.contains("'org.example.B'"),
                    "{name}: {m}"
                )
            }
            other => panic!("{name}: {other:?}"),
        }
    }
    assert_nothing_published(&repo_own, &before);
}

// ---------------------------------------------------------------------------
// The two-way receiver.
// ---------------------------------------------------------------------------

/// A two-way session refuses a `Hello` with `one-way` true as `protocol`,
/// before it checks the version.
#[test]
fn the_two_way_receiver_refuses_a_one_way_hello() {
    let one_way = Hello {
        version: 2,
        agent: None,
        refs: vec!["test/main".into()],
        one_way: true,
    };
    let tmp = TmpDir::new("one-way-two-way");
    let (repo, before) = empty_repo(&tmp, "");
    let policy = Arc::new(policy_allowing(&["w:**"]));
    let hello = one_way.clone();
    let (result, error) = session(&repo, &policy, |mut c| async move {
        c.send(&Message::Hello(hello)).await.unwrap();
        c.error().await
    });
    assert_eq!(error.code, ErrorCode::Protocol, "{error:?}");
    assert_eq!(returned_code(&result), Some(ErrorCode::Protocol));
    assert_nothing_published(&repo, &before);

    let opened = block_on(ReceiveService::hello(repo.clone(), policy, 1, one_way));
    assert!(
        matches!(opened, Err(Error::Remote(remote::Error::Protocol(_)))),
        "{:?}",
        opened.map(|(_, reply)| reply)
    );
    assert_nothing_published(&repo, &before);
}

/// A ref name of 64 lowercase hex characters, which a revision reads as a
/// commit checksum, passes `Hello`. The update that writes a commit to it is
/// `invalid-ref` at `Commit`, and nothing is published.
#[test]
fn a_write_to_a_checksum_shaped_name_is_invalid_ref_at_commit() {
    let tmp = TmpDir::new("one-way-hex-ref");
    let (repo, before) = empty_repo(&tmp, "");
    let hex = "a".repeat(64);
    // A stream of `Hello` alone ends with an end of file before `Commit`, so
    // `Hello` accepted the name.
    match receive(&repo, &policy(), &Stream::hello(&[&hex], true).bytes()) {
        Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
        other => panic!("{other:?}"),
    }
    let mut stream = Stream::hello(&[&hex], true);
    stream
        .objects(&fixture_objects(Encoding::Raw))
        .commit(vec![update(&hex, Expected::Absent, Some(fixture_commit()))]);
    match receive(&repo, &policy(), &stream.bytes()) {
        Err(Error::Remote(remote::Error::InvalidRef(m))) => {
            assert_eq!(m, format!("invalid ref name '{hex}'"));
        }
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

// ---------------------------------------------------------------------------
// Attachments.
// ---------------------------------------------------------------------------

/// The objects of the fixture tree, then `commits`.
fn with_tree(commits: &[&Obj]) -> Vec<Obj> {
    let mut objects: Vec<Obj> = fixture_objects(Encoding::Raw)
        .into_iter()
        .filter(|o| o.ty != ObjectType::Commit)
        .collect();
    objects.extend(commits.iter().map(|commit| (*commit).clone()));
    objects
}

/// A commit over the fixture tree with the subject `subject` and one field 2
/// entry for each of `atts`.
fn commit_naming(subject: &str, atts: &[(&str, &[u8])]) -> Obj {
    build_commit(None, subject, Value::Array(Vec::new()), atts)
}

/// The detached metadata of `commit` with a signature of each key of
/// `secrets`.
fn signed(commit: &Obj, secrets: &[&str]) -> (Checksum, Vec<u8>) {
    (commit.checksum, signed_dict(&commit.bytes, secrets))
}

/// A stream with `Hello` for `refs`, one object stream of `objects` and
/// `meta`, and `Commit` with an update from absent to each commit of
/// `updates`.
fn attachment_stream(
    objects: &[Obj],
    meta: &[(Checksum, Vec<u8>)],
    updates: &[(&str, Checksum)],
) -> Vec<u8> {
    let names: Vec<&str> = updates.iter().map(|(name, _)| *name).collect();
    let mut stream = Stream::hello(&names, true);
    stream.objects_with(objects, meta).commit(
        updates
            .iter()
            .map(|(name, commit)| update(name, Expected::Absent, Some(*commit)))
            .collect(),
    );
    stream.bytes()
}

/// A policy whose rule of each of `refs` verifies with the key of its
/// secret.
fn verify_policy(refs: &[(&str, &str)]) -> StreamPolicy {
    StreamPolicy {
        rules: refs
            .iter()
            .map(|(name, secret)| {
                (
                    ReceivePattern::parse(name).unwrap(),
                    StreamRule {
                        verify: ReceiveVerify::Keys(trust(secret)),
                        ..StreamRule::default()
                    },
                )
            })
            .collect(),
        ..StreamPolicy::default()
    }
}

/// A staged attachment that two new commits name gets no verification under
/// the rules of their refs. An attachment with no dict passes and gets no
/// signature. An attachment with a signature of a key that no rule trusts
/// passes and keeps that signature.
#[test]
fn an_attachment_gets_no_rule_of_the_targets_that_name_it() {
    let att = commit_naming("dependency", &[]);
    let a = commit_naming("a", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let b = commit_naming("b", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let policy = verify_policy(&[("a", SECRET_B64), ("b", OTHER_SECRET_B64)]);
    let objects = with_tree(&[&att, &a, &b]);
    let updates = [("a", a.checksum), ("b", b.checksum)];
    let targets = [signed(&a, &[SECRET_B64]), signed(&b, &[OTHER_SECRET_B64])];

    let tmp = TmpDir::new("one-way-dep-two-rules");
    let (repo, _) = empty_repo(&tmp, "");
    let bytes = attachment_stream(&objects, &targets, &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert!(block_on(repo.has_object(ObjectType::Commit, &att.checksum)).unwrap());
    assert!(ed25519_signatures(&repo, &att.checksum).is_empty());

    let tmp = TmpDir::new("one-way-dep-untrusted");
    let (repo, _) = empty_repo(&tmp, "");
    let mut meta = targets.to_vec();
    meta.push(signed(&att, &[SERVER_SECRET_B64]));
    let bytes = attachment_stream(&objects, &meta, &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert_eq!(
        ed25519_signatures(&repo, &att.checksum),
        [ed25519_signature(SERVER_SECRET_B64, &att.bytes)]
    );
}

/// An attachment of the new commit of ref `a` that is also the new commit of
/// ref `b` gets the verification of the rule of `b` alone. A signature of the
/// key of `a` alone is `signature-required`, and the refusal names the
/// attachment as a new commit. A signature of the key of `b` passes.
#[test]
fn an_attachment_that_is_also_a_new_commit_gets_the_rule_of_its_ref() {
    let att = commit_naming("dependency", &[]);
    let a = commit_naming("a", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let policy = verify_policy(&[("a", SECRET_B64), ("b", OTHER_SECRET_B64)]);
    let objects = with_tree(&[&att, &a]);
    let updates = [("a", a.checksum), ("b", att.checksum)];

    let tmp = TmpDir::new("one-way-dep-new-commit");
    let (repo, before) = empty_repo(&tmp, "");
    let meta = [signed(&a, &[SECRET_B64]), signed(&att, &[SECRET_B64])];
    let result = receive(
        &repo,
        &policy,
        &attachment_stream(&objects, &meta, &updates),
    );
    match result {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => {
            assert!(m.starts_with(&format!("commit {}: ", att.checksum)), "{m}")
        }
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let meta = [signed(&a, &[SECRET_B64]), signed(&att, &[OTHER_SECRET_B64])];
    let bytes = attachment_stream(&objects, &meta, &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("a".to_owned(), a.checksum), ("b".to_owned(), att.checksum)]
    );
}

/// An attachment whose bytes do not hash to the checksum that field 2 names
/// is `checksum-mismatch`. The stream sends the bytes of another commit
/// under the checksum of the attachment, and nothing is published.
#[test]
fn an_attachment_with_the_bytes_of_another_commit_is_checksum_mismatch() {
    let att = commit_naming("dependency", &[]);
    let other = commit_naming("other", &[]);
    let target = commit_naming("target", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let forged = Obj {
        bytes: other.bytes.clone(),
        ..att.clone()
    };
    let tmp = TmpDir::new("one-way-dep-forged");
    let (repo, before) = empty_repo(&tmp, "");
    let bytes = attachment_stream(
        &with_tree(&[&forged, &target]),
        &[],
        &[("main", target.checksum)],
    );
    match receive(&repo, &StreamPolicy::default(), &bytes) {
        Err(Error::Remote(remote::Error::ChecksumMismatch(m))) => assert_eq!(
            m,
            format!(
                "commit object {}: the bytes hash to {}",
                att.checksum, other.checksum
            )
        ),
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

/// An attachment that the stream neither stages nor finds in the repository
/// is `missing-objects`, and the error lists it.
#[test]
fn an_absent_attachment_is_missing_objects() {
    let att = commit_naming("dependency", &[]);
    let target = commit_naming("target", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let tmp = TmpDir::new("one-way-dep-absent");
    let (repo, before) = empty_repo(&tmp, "");
    let bytes = attachment_stream(&with_tree(&[&target]), &[], &[("main", target.checksum)]);
    match receive(&repo, &StreamPolicy::default(), &bytes) {
        Err(Error::Remote(remote::Error::MissingObjects { missing, .. })) => {
            assert_eq!(missing, [ObjectName::new(att.checksum, ObjectType::Commit)])
        }
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

/// A defective field 2 entry is `protocol`.
#[test]
fn a_defective_attachment_entry_is_protocol() {
    let defective = commit_naming("defective", &[("lib/s", &[7; 31])]);
    let tmp = TmpDir::new("one-way-dep-protocol");
    let (repo, before) = empty_repo(&tmp, "");
    let bytes = attachment_stream(
        &with_tree(&[&defective]),
        &[],
        &[("main", defective.checksum)],
    );
    match receive(&repo, &StreamPolicy::default(), &bytes) {
        Err(Error::Remote(remote::Error::Protocol(m))) => assert!(
            m.starts_with(&format!(
                "related commits in field 2 of commit {}: ",
                defective.checksum
            )),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);
}

/// Writes the chain R -> C -> D into a new `archive` repository under `tmp`.
fn source_chain(tmp: &TmpDir) -> (Repo, Chain) {
    let src = new_repo(tmp, RepoMode::Archive, "");
    let chain = block_on(write_chain(&src, tmp.path(), "main"));
    (src, chain)
}

/// The objects of each commit of `commits` in `src`, with the file objects
/// in the raw encoding.
fn chain_objects(src: &Repo, commits: &[Checksum]) -> Vec<Obj> {
    commits
        .iter()
        .flat_map(|commit| commit_objects(src.path(), commit, Encoding::Raw))
        .collect()
}

/// Asserts that `repo` holds each commit of `commits` complete, with no
/// partial marker.
fn assert_held_complete(repo: &Repo, commits: &[Checksum]) {
    for commit in commits {
        for name in block_on(repo.traverse_commit(commit, 0)).unwrap() {
            assert!(
                block_on(repo.has_object(name.ty, &name.checksum)).unwrap(),
                "{name:?}"
            );
        }
        assert_eq!(
            block_on(repo.commit_state(commit)).unwrap(),
            ostrya::CommitState::Normal
        );
        assert!(
            !repo
                .path()
                .join(format!("state/{commit}.commitpartial"))
                .exists(),
            "{commit}"
        );
    }
}

/// A stream of the chain R -> C -> D that updates `main` to R commits. C is
/// a staged attachment, so its own entry gets the checks of a staged commit.
/// C and D get no ref.
#[test]
fn a_stream_with_a_chain_of_attachments_commits() {
    let src_tmp = TmpDir::new("one-way-dep-chain-src");
    let (src, chain) = source_chain(&src_tmp);
    let objects = chain_objects(&src, &[chain.r, chain.c, chain.d]);
    let tmp = TmpDir::new("one-way-dep-chain");
    let (repo, _) = empty_repo(&tmp, "");
    let bytes = attachment_stream(&objects, &[], &[("main", chain.r)]);
    let report = receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    assert_eq!(
        outcomes(&report),
        vec![RefOutcome {
            name: "main".into(),
            old: None,
            new: Some(chain.r),
        }]
    );
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("main".to_owned(), chain.r)]
    );
    assert_held_complete(&repo, &[chain.r, chain.c, chain.d]);
}

/// The receiver holds the chain R -> C -> D, and D has a dict. A second
/// stream updates a ref to a new commit that names C. It carries the objects
/// of C and D again, and a dict for each of them. The stream names D through
/// C alone, which the receiver holds. The receiver drops both dicts, so the
/// stored dict of D keeps its bytes and C gets no dict.
#[test]
fn a_dict_of_an_attachment_below_a_held_attachment_is_dropped() {
    let src_tmp = TmpDir::new("one-way-dep-chain-dict-src");
    let (src, chain) = source_chain(&src_tmp);
    let tmp = TmpDir::new("one-way-dep-chain-dict");
    let (repo, _) = empty_repo(&tmp, "");
    let d = Obj {
        ty: ObjectType::Commit,
        checksum: chain.d,
        encoding: Encoding::Raw,
        bytes: block_on(src.load_object_bytes(ObjectType::Commit, &chain.d)).unwrap(),
    };
    let c = Obj {
        bytes: block_on(src.load_object_bytes(ObjectType::Commit, &chain.c)).unwrap(),
        checksum: chain.c,
        ..d.clone()
    };
    let bytes = attachment_stream(
        &chain_objects(&src, &[chain.r, chain.c, chain.d]),
        &[signed(&d, &[SECRET_B64])],
        &[("main", chain.r)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    let meta_path = |commit: &Checksum| {
        repo.path().join("objects").join(ostrya::loose_path(
            commit,
            ObjectType::CommitMeta,
            repo.mode(),
        ))
    };
    let stored = std::fs::read(meta_path(&chain.d)).unwrap();

    let top = commit_naming("top", &[(CHAIN_C, &chain.c.as_bytes()[..])]);
    let mut objects = with_tree(&[&top]);
    objects.extend(chain_objects(&src, &[chain.c, chain.d]));
    let bytes = attachment_stream(
        &objects,
        &[
            signed(&c, &[OTHER_SECRET_B64]),
            signed(&d, &[OTHER_SECRET_B64]),
        ],
        &[("top", top.checksum)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    assert_eq!(std::fs::read(meta_path(&chain.d)).unwrap(), stored);
    assert_eq!(
        ed25519_signatures(&repo, &chain.d),
        [ed25519_signature(SECRET_B64, &d.bytes)]
    );
    assert!(!meta_path(&chain.c).exists());
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [
            ("main".to_owned(), chain.r),
            ("top".to_owned(), top.checksum)
        ]
    );
    assert_held_complete(&repo, &[top.checksum, chain.c, chain.d]);
}

/// The commit object `commit` of `src`, in the raw encoding.
fn commit_obj(src: &Repo, commit: Checksum) -> Obj {
    Obj {
        ty: ObjectType::Commit,
        checksum: commit,
        encoding: Encoding::Raw,
        bytes: block_on(src.load_object_bytes(ObjectType::Commit, &commit)).unwrap(),
    }
}

/// The path of the `.commitmeta` of `commit` in `repo`.
fn meta_path(repo: &Repo, commit: &Checksum) -> std::path::PathBuf {
    repo.path().join("objects").join(ostrya::loose_path(
        commit,
        ObjectType::CommitMeta,
        repo.mode(),
    ))
}

/// The receiver holds the chain R -> C -> D, and D has a dict. A second
/// stream updates a ref to a new commit that names R. It stages no commit of
/// the chain, and it carries a dict for R, C, and D. The stream names D
/// through R and C, two held levels down. The receiver drops the three
/// dicts, so the stored dict of D keeps its bytes, and R and C get no dict.
#[test]
fn a_dict_two_held_levels_below_the_session_is_dropped() {
    let src_tmp = TmpDir::new("one-way-dep-deep-dict-src");
    let (src, chain) = source_chain(&src_tmp);
    let tmp = TmpDir::new("one-way-dep-deep-dict");
    let (repo, _) = empty_repo(&tmp, "");
    let [r, c, d] = [chain.r, chain.c, chain.d].map(|commit| commit_obj(&src, commit));
    let bytes = attachment_stream(
        &chain_objects(&src, &[chain.r, chain.c, chain.d]),
        &[signed(&d, &[SECRET_B64])],
        &[("main", chain.r)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    let stored = std::fs::read(meta_path(&repo, &chain.d)).unwrap();

    let top = commit_naming("top", &[("app/fe", &chain.r.as_bytes()[..])]);
    let bytes = attachment_stream(
        &with_tree(&[&top]),
        &[
            signed(&r, &[OTHER_SECRET_B64]),
            signed(&c, &[OTHER_SECRET_B64]),
            signed(&d, &[OTHER_SECRET_B64]),
        ],
        &[("top", top.checksum)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    assert_eq!(std::fs::read(meta_path(&repo, &chain.d)).unwrap(), stored);
    assert_eq!(
        ed25519_signatures(&repo, &chain.d),
        [ed25519_signature(SECRET_B64, &d.bytes)]
    );
    assert!(!meta_path(&repo, &chain.r).exists());
    assert!(!meta_path(&repo, &chain.c).exists());
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [
            ("main".to_owned(), chain.r),
            ("top".to_owned(), top.checksum)
        ]
    );
    assert_held_complete(&repo, &[top.checksum, chain.r, chain.c, chain.d]);
}

/// The receiver holds the diamond R -> A, B -> D, and D has a dict. A second
/// stream updates a ref to a new commit that names A and B. It stages no
/// commit of the diamond, and it carries a dict for A, B, and D. A and B
/// both name D. The receiver drops the three dicts, so the stored dict of D
/// keeps its bytes, and A and B get no dict.
#[test]
fn a_dict_below_a_held_diamond_is_dropped() {
    let src_tmp = TmpDir::new("one-way-dep-diamond-dict-src");
    let src = new_repo(&src_tmp, RepoMode::Archive, "");
    let diamond = block_on(write_diamond(&src, src_tmp.path(), "main"));
    let tmp = TmpDir::new("one-way-dep-diamond-dict");
    let (repo, _) = empty_repo(&tmp, "");
    let [a, b, d] = [diamond.a, diamond.b, diamond.d].map(|commit| commit_obj(&src, commit));
    let bytes = attachment_stream(
        &chain_objects(&src, &[diamond.r, diamond.a, diamond.b, diamond.d]),
        &[signed(&d, &[SECRET_B64])],
        &[("main", diamond.r)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    let stored = std::fs::read(meta_path(&repo, &diamond.d)).unwrap();

    let top = commit_naming(
        "top",
        &[
            (DIAMOND_A, &diamond.a.as_bytes()[..]),
            (DIAMOND_B, &diamond.b.as_bytes()[..]),
        ],
    );
    let bytes = attachment_stream(
        &with_tree(&[&top]),
        &[
            signed(&a, &[OTHER_SECRET_B64]),
            signed(&b, &[OTHER_SECRET_B64]),
            signed(&d, &[OTHER_SECRET_B64]),
        ],
        &[("top", top.checksum)],
    );
    receive_piped(&repo, &StreamPolicy::default(), bytes).unwrap();
    assert_eq!(std::fs::read(meta_path(&repo, &diamond.d)).unwrap(), stored);
    assert_eq!(
        ed25519_signatures(&repo, &diamond.d),
        [ed25519_signature(SECRET_B64, &d.bytes)]
    );
    assert!(!meta_path(&repo, &diamond.a).exists());
    assert!(!meta_path(&repo, &diamond.b).exists());
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [
            ("main".to_owned(), diamond.r),
            ("top".to_owned(), top.checksum)
        ]
    );
    assert_held_complete(
        &repo,
        &[top.checksum, diamond.r, diamond.a, diamond.b, diamond.d],
    );
}

/// A one-way stream ignores the server keys of its rules, so a staged
/// attachment gets no server signature.
#[test]
fn an_attachment_gets_no_server_signature() {
    let att = commit_naming("dependency", &[]);
    let target = commit_naming("target", &[("lib/d", &att.checksum.as_bytes()[..])]);
    let rule = StreamRule {
        signers: vec![server_signer(SERVER_SECRET_B64)],
        ..StreamRule::default()
    };
    let policy = StreamPolicy {
        default_rule: rule,
        ..StreamPolicy::default()
    };
    let tmp = TmpDir::new("one-way-dep-no-signer");
    let (repo, _) = empty_repo(&tmp, "");
    let bytes = attachment_stream(
        &with_tree(&[&att, &target]),
        &[],
        &[("main", target.checksum)],
    );
    receive_piped(&repo, &policy, bytes).unwrap();
    assert!(ed25519_signatures(&repo, &att.checksum).is_empty());
    assert!(ed25519_signatures(&repo, &target.checksum).is_empty());
}

// ---------------------------------------------------------------------------
// The keys of a trust group.
// ---------------------------------------------------------------------------

/// The keys that `TrustedKeys::from_trust_group` reads from the config of the
/// receiving repository verify a one-way stream. A commit with no signature
/// is `signature-required`, and nothing is published. A commit with a
/// signature of the key of the group lands, and the ref names it.
#[test]
fn trust_group_keys_verify_a_stream() {
    let public = ostrya::base64::encode(&common::receive::secret(SECRET_B64)[32..]);
    let core = format!(
        "[ex-ostrya trust \"release\"]\nsign-verify=ed25519\n\
         verification-ed25519-key={public}\n"
    );
    let tmp = TmpDir::new("one-way-trust-group");
    let (repo, before) = empty_repo(&tmp, &core);
    let keys = block_on(TrustedKeys::from_trust_group(&repo, "release")).unwrap();
    let policy = StreamPolicy {
        default_rule: StreamRule {
            verify: ReceiveVerify::Keys(Arc::new(keys)),
            ..StreamRule::default()
        },
        ..StreamPolicy::default()
    };
    let target = commit_naming("target", &[]);
    let objects = with_tree(&[&target]);
    let updates = [("main", target.checksum)];

    let unsigned = attachment_stream(&objects, &[], &updates);
    match receive(&repo, &policy, &unsigned) {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => {
            assert!(
                m.starts_with(&format!("commit {}: ", target.checksum)),
                "{m}"
            )
        }
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let meta = [signed(&target, &[SECRET_B64])];
    let bytes = attachment_stream(&objects, &meta, &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("main".to_owned(), target.checksum)]
    );
}

/// A rule whose keys trust an X.509 anchor admits a commit whose chain
/// reaches the anchor, and refuses a commit whose leaf certificate is
/// expired. The refusal names the certificate and the system time.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn x509_keys_of_a_rule_refuse_an_expired_leaf() {
    use ostrya::sign::{X509Check, append_signature, append_x509};
    use ostrya::spki::{SpkiVerifier, X509Chain, X509Trust, spki_secret_keys, x509_certificates};
    use ostrya::{Signer, Verifier};

    let x509 =
        |name: &str| std::fs::read(common::fixture_root().join("../x509").join(name)).unwrap();
    let anchors = x509_certificates(&x509("root.pem"), "root").unwrap();
    let trust = X509Trust::new(anchors, ["*"]).unwrap();
    let verifier: Arc<dyn Verifier> = Arc::new(
        SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Admission),
    );
    let policy = StreamPolicy {
        default_rule: StreamRule {
            verify: ReceiveVerify::Keys(Arc::new(TrustedKeys::new(vec![verifier]).unwrap())),
            ..StreamRule::default()
        },
        ..StreamPolicy::default()
    };
    let chain_signed = |commit: &Obj, leaf: &str| -> (Checksum, Vec<u8>) {
        let signer = spki_secret_keys(x509(&format!("leaf-{leaf}.key.pem")), "k")
            .unwrap()
            .remove(0);
        let chain = X509Chain::from_pem(&x509(&format!("chain-{leaf}.pem")), "c").unwrap();
        let signer = signer.with_x509(vec![chain], Vec::new()).unwrap();
        let mut dict = Value::Array(Vec::new());
        let blob = block_on(signer.sign(&commit.bytes)).unwrap();
        append_signature(&mut dict, "ostree.sign.spki", blob).unwrap();
        append_x509(&mut dict, signer.attachments()).unwrap();
        let bytes = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict).unwrap();
        (commit.checksum, bytes)
    };
    let target = commit_naming("target", &[]);
    let objects = with_tree(&[&target]);
    let updates = [("main", target.checksum)];

    let tmp = TmpDir::new("one-way-x509-expired");
    let (repo, before) = empty_repo(&tmp, "");
    let bytes = attachment_stream(&objects, &[chain_signed(&target, "expired")], &updates);
    match receive(&repo, &policy, &bytes) {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => assert!(
            m.contains(
                "no sign-api signature is from a trusted key: certificate \
                 \"CN=ostrya test leaf expired\" expired at 2001-01-01T00:00:00Z; system time "
            ),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let bytes = attachment_stream(&objects, &[chain_signed(&target, "p256")], &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("main".to_owned(), target.checksum)]
    );
}

/// The keys of a trust group with an X.509 anchor admit a commit whose
/// chain reaches the anchor, and refuse a commit whose leaf certificate is
/// expired. The refusal names the certificate and the system time, and
/// nothing is published.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn trust_group_x509_keys_refuse_an_expired_leaf() {
    use ostrya::Signer;
    use ostrya::sign::{append_signature, append_x509};
    use ostrya::spki::{X509Chain, spki_secret_keys};

    let path = |name: &str| common::fixture_root().join("../x509").join(name);
    let x509 = |name: &str| std::fs::read(path(name)).unwrap();
    let core = format!(
        "[ex-ostrya trust \"release\"]\nsign-verify=spki\nverification-spki-ca-file={}\n\
         verification-spki-identity=uri:https://example.org/leaf-p256;\
         uri:https://example.org/leaf-expired\n",
        path("root.pem").display()
    );
    let tmp = TmpDir::new("one-way-trust-group-x509");
    let (repo, before) = empty_repo(&tmp, &core);
    let keys = block_on(TrustedKeys::from_trust_group(&repo, "release")).unwrap();
    let policy = StreamPolicy {
        default_rule: StreamRule {
            verify: ReceiveVerify::Keys(Arc::new(keys)),
            ..StreamRule::default()
        },
        ..StreamPolicy::default()
    };
    let chain_signed = |commit: &Obj, leaf: &str| -> (Checksum, Vec<u8>) {
        let signer = spki_secret_keys(x509(&format!("leaf-{leaf}.key.pem")), "k")
            .unwrap()
            .remove(0);
        let chain = X509Chain::from_pem(&x509(&format!("chain-{leaf}.pem")), "c").unwrap();
        let signer = signer.with_x509(vec![chain], Vec::new()).unwrap();
        let mut dict = Value::Array(Vec::new());
        let blob = block_on(signer.sign(&commit.bytes)).unwrap();
        append_signature(&mut dict, "ostree.sign.spki", blob).unwrap();
        append_x509(&mut dict, signer.attachments()).unwrap();
        let bytes = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict).unwrap();
        (commit.checksum, bytes)
    };
    let target = commit_naming("target", &[]);
    let objects = with_tree(&[&target]);
    let updates = [("main", target.checksum)];

    let bytes = attachment_stream(&objects, &[chain_signed(&target, "expired")], &updates);
    match receive(&repo, &policy, &bytes) {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => assert!(
            m.contains(
                "no sign-api signature is from a trusted key: certificate \
                 \"CN=ostrya test leaf expired\" expired at 2001-01-01T00:00:00Z; system time "
            ),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let bytes = attachment_stream(&objects, &[chain_signed(&target, "p256")], &updates);
    receive_piped(&repo, &policy, bytes).unwrap();
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("main".to_owned(), target.checksum)]
    );
}

/// The keys of a trust group with `verification-spki-revocation=required`
/// refuse a commit whose chain carries a CRL past its `nextUpdate`, and
/// nothing is published. A commit with a fresh CRL for each certificate
/// below the anchor lands. Each stream goes to its own repository, so the
/// CRL cache of one receive does not take part in the check of the other.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn trust_group_x509_keys_with_required_revocation_refuse_a_stale_crl() {
    use ostrya::Signer;
    use ostrya::sign::{append_signature, append_x509};
    use ostrya::spki::{X509Chain, spki_secret_keys, x509_crls};

    let path = |name: &str| common::fixture_root().join("../x509").join(name);
    let x509 = |name: &str| std::fs::read(path(name)).unwrap();
    let core = format!(
        "[ex-ostrya trust \"release\"]\nsign-verify=spki\nverification-spki-ca-file={}\n\
         verification-spki-identity=*\nverification-spki-revocation=required\n",
        path("root.pem").display()
    );
    let policy = |repo: &Repo| {
        let keys = block_on(TrustedKeys::from_trust_group(repo, "release")).unwrap();
        StreamPolicy {
            default_rule: StreamRule {
                verify: ReceiveVerify::Keys(Arc::new(keys)),
                ..StreamRule::default()
            },
            ..StreamPolicy::default()
        }
    };
    let chain_signed = |commit: &Obj, crls: &[&str]| -> (Checksum, Vec<u8>) {
        let crls = crls
            .iter()
            .flat_map(|name| x509_crls(&x509(name), name).unwrap())
            .collect();
        let signer = spki_secret_keys(x509("leaf-p256.key.pem"), "k")
            .unwrap()
            .remove(0);
        let chain = X509Chain::from_pem(&x509("chain-p256.pem"), "c").unwrap();
        let signer = signer.with_x509(vec![chain], crls).unwrap();
        let mut dict = Value::Array(Vec::new());
        let blob = block_on(signer.sign(&commit.bytes)).unwrap();
        append_signature(&mut dict, "ostree.sign.spki", blob).unwrap();
        append_x509(&mut dict, signer.attachments()).unwrap();
        let bytes = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict).unwrap();
        (commit.checksum, bytes)
    };
    let target = commit_naming("target", &[]);
    let objects = with_tree(&[&target]);
    let updates = [("main", target.checksum)];

    let tmp = TmpDir::new("one-way-trust-group-x509-required");
    let (repo, before) = empty_repo(&tmp, &core);
    let stale = chain_signed(&target, &["root.crl.pem", "intermediate-stale.crl.pem"]);
    let bytes = attachment_stream(&objects, &[stale], &updates);
    match receive(&repo, &policy(&repo), &bytes) {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => assert!(
            m.contains(
                "certificate \"CN=ostrya test leaf p256\" has no valid path to a trusted \
                 anchor: CrlExpired"
            ),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert_nothing_published(&repo, &before);

    let tmp = TmpDir::new("one-way-trust-group-x509-required-fresh");
    let (repo, _) = empty_repo(&tmp, &core);
    let fresh = chain_signed(&target, &["root.crl.pem", "intermediate.crl.pem"]);
    let bytes = attachment_stream(&objects, &[fresh], &updates);
    receive_piped(&repo, &policy(&repo), bytes).unwrap();
    assert_eq!(
        block_on(repo.list_refs(None)).unwrap(),
        [("main".to_owned(), target.checksum)]
    );
}

/// A one-way receive writes the CRLs that the X.509 check selects to the CRL
/// cache of the repository, also for a stream that it refuses. A CRL of the
/// stream that revokes the leaf refuses the stream.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
#[test]
fn x509_keys_of_a_rule_cache_the_crls_of_a_stream() {
    use ostrya::sign::{X509Check, append_signature, append_x509};
    use ostrya::spki::{
        SpkiVerifier, X509Chain, X509Trust, spki_secret_keys, x509_certificates, x509_crls,
    };
    use ostrya::{Signer, Verifier};

    let x509 =
        |name: &str| std::fs::read(common::fixture_root().join("../x509").join(name)).unwrap();
    let anchors = x509_certificates(&x509("root.pem"), "root").unwrap();
    let trust = X509Trust::new(anchors, ["*"]).unwrap();
    let verifier: Arc<dyn Verifier> = Arc::new(
        SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Admission),
    );
    let policy = StreamPolicy {
        default_rule: StreamRule {
            verify: ReceiveVerify::Keys(Arc::new(TrustedKeys::new(vec![verifier]).unwrap())),
            ..StreamRule::default()
        },
        ..StreamPolicy::default()
    };
    let crls = x509_crls(&x509("intermediate-2.crl.pem"), "crl").unwrap();
    let target = commit_naming("target", &[]);
    let signer = spki_secret_keys(x509("leaf-revoked.key.pem"), "k")
        .unwrap()
        .remove(0)
        .with_x509(
            vec![X509Chain::from_pem(&x509("chain-revoked.pem"), "c").unwrap()],
            crls.clone(),
        )
        .unwrap();
    let mut dict = Value::Array(Vec::new());
    let blob = block_on(signer.sign(&target.bytes)).unwrap();
    append_signature(&mut dict, "ostree.sign.spki", blob).unwrap();
    append_x509(&mut dict, signer.attachments()).unwrap();
    let detached = ostrya_core::to_bytes(&Type::parse("a{sv}").unwrap(), &dict).unwrap();
    let objects = with_tree(&[&target]);
    let updates = [("main", target.checksum)];

    let tmp = TmpDir::new("one-way-x509-crl");
    let (repo, _before) = empty_repo(&tmp, "");
    let bytes = attachment_stream(&objects, &[(target.checksum, detached)], &updates);
    match receive(&repo, &policy, &bytes) {
        Err(Error::Remote(remote::Error::SignatureRequired(m))) => assert!(
            m.ends_with(
                "certificate \"CN=ostrya test leaf revoked\" is revoked by the CRL of \
                 \"CN=ostrya test intermediate\""
            ),
            "{m}"
        ),
        other => panic!("{other:?}"),
    }
    assert!(block_on(repo.list_refs(None)).unwrap().is_empty());
    let cached: Vec<Vec<u8>> = common::file_inventory(repo.path(), "extensions/ostrya/x509-crl")
        .into_iter()
        .map(|(_, bytes)| bytes)
        .collect();
    assert_eq!(cached, crls);
}

// ---------------------------------------------------------------------------
// The sender.
// ---------------------------------------------------------------------------

/// Tests of `Repo::export_stream` from an `archive` repository into
/// `Repo::receive_stream`. A stream that commits runs through an in-process
/// pipe. A test keeps a stream that fails in a byte buffer, so it can cut the
/// stream or change a byte.
#[cfg(feature = "push")]
mod export {
    use std::ops::Range;
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(target_os = "linux")]
    use common::receive::is_root;
    use common::{Untouchable, attachment_error, mark_partial, store_with_field2};
    #[cfg(target_os = "linux")]
    use common::{is_sealed, regular_objects};
    use futures_lite::future::zip;
    use ostrya::remote::proto::ABANDON;
    use ostrya::remote::{Compression, PushStats};
    use ostrya::{
        CommitOptions, DirMeta, Ed25519Signer, ExportStreamOptions, FileMeta, MutableTree, Value,
    };
    use ostrya_core::Xattrs;

    use super::*;

    const S_IFREG: u32 = 0o100000;
    const S_IFDIR: u32 = 0o040000;
    const S_IFLNK: u32 = 0o120000;

    /// The size of the large file: over the chunk limit of 1 MiB.
    const LARGE: usize = 1_500_000;

    /// The kind bytes of the frames that the tests look for.
    const OBJECT_HEADER_FRAME: u8 = 5;
    const OBJECTS_END_FRAME: u8 = 6;
    const COMMIT_FRAME: u8 = 8;

    /// A version 2 file capability with the effective flag:
    /// cap_net_bind_service in the permitted set.
    const CAPABILITY: [u8; 20] = [1, 0, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    /// An `archive` repository with one commit: a setuid file, a file with
    /// `security.capability`, a regular file over 1 MiB, and a symlink, with
    /// detached metadata.
    struct Source {
        _dir: TmpDir,
        repo: Repo,
        commit: Checksum,
        setuid: Checksum,
        capable: Checksum,
        large: Checksum,
    }

    impl Source {
        fn new(tag: &str) -> Source {
            let dir = TmpDir::new(tag);
            let repo = new_repo(&dir, RepoMode::Archive, "");
            let (commit, [setuid, capable, large]) = commit_tree(&repo, None, &large_content());
            Source {
                _dir: dir,
                repo,
                commit,
                setuid,
                capable,
                large,
            }
        }
    }

    /// Pseudo-random bytes, which DEFLATE does not shrink to one chunk.
    fn large_content() -> Vec<u8> {
        let mut x: u32 = 0x9e37_79b9;
        (0..LARGE)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 17;
                x ^= x << 5;
                x as u8
            })
            .collect()
    }

    /// Commits the fixture tree into `repo` with `metadata`, with `large` as
    /// the bytes of the file `large`, and writes its detached metadata.
    /// Returns the commit and the checksums of the setuid file, the file with
    /// the capability, and the file `large`.
    fn commit_tree(
        repo: &Repo,
        metadata: Option<Value>,
        large: &[u8],
    ) -> (Checksum, [Checksum; 3]) {
        commit_tree_related(repo, None, metadata, large, &[])
    }

    /// Commits the fixture tree as [`commit_tree`] does, with the parent
    /// `parent` and the attachments `related` in field 2.
    fn commit_tree_related(
        repo: &Repo,
        parent: Option<Checksum>,
        metadata: Option<Value>,
        large: &[u8],
        related: &[(&str, Checksum)],
    ) -> (Checksum, [Checksum; 3]) {
        let meta = |mode: u32, xattrs: Xattrs| FileMeta {
            uid: 0,
            gid: 0,
            mode,
            xattrs,
        };
        let capability =
            Xattrs::new([(b"security.capability\0".to_vec(), CAPABILITY.to_vec())]).unwrap();
        block_on(async {
            let txn = repo.transaction().await.unwrap();
            let mut mtree = MutableTree::new();
            let setuid = txn
                .write_regfile_inline(None, &meta(S_IFREG | 0o4755, Xattrs::empty()), b"setuid\n")
                .await
                .unwrap();
            let capable = txn
                .write_regfile_inline(None, &meta(S_IFREG | 0o755, capability), b"capable\n")
                .await
                .unwrap();
            let large = txn
                .write_regfile_inline(None, &meta(S_IFREG | 0o644, Xattrs::empty()), large)
                .await
                .unwrap();
            let link = txn
                .write_symlink("large", &meta(S_IFLNK | 0o777, Xattrs::empty()), None)
                .await
                .unwrap();
            for (name, file) in [
                ("setuid", setuid),
                ("capable", capable),
                ("large", large),
                ("link", link),
            ] {
                mtree.replace_file(name, file).unwrap();
            }
            let dirmeta = DirMeta {
                uid: 0,
                gid: 0,
                mode: S_IFDIR | 0o755,
                xattrs: Xattrs::empty(),
            };
            let dm = txn
                .write_metadata(ObjectType::DirMeta, None, &dirmeta.serialize().unwrap())
                .await
                .unwrap();
            mtree.set_metadata_checksum(dm);
            let root = txn.write_mtree(&mut mtree).await.unwrap();
            let commit = txn
                .write_commit(
                    CommitOptions {
                        parent,
                        subject: Some("one-way".into()),
                        timestamp: Some(1_700_000_000),
                        metadata,
                        attachments: related
                            .iter()
                            .map(|(name, attachment)| ((*name).to_owned(), *attachment))
                            .collect(),
                        ..CommitOptions::default()
                    },
                    &root,
                )
                .await
                .unwrap();
            txn.commit().await.unwrap();
            let mut detached = DictBuilder::new();
            detached.insert_str("k", "v");
            repo.write_commit_detached_metadata(&commit, Some(&detached.build()))
                .await
                .unwrap();
            (commit, [setuid, capable, large])
        })
    }

    /// The metadata of a commit bound to `refs`.
    fn bound_to(refs: &[&str]) -> Value {
        let refs: Vec<String> = refs.iter().map(|r| (*r).to_owned()).collect();
        let mut dict = DictBuilder::new();
        dict.insert_strv("ostree.ref-binding", &refs);
        dict.build()
    }

    /// A policy that accepts privileged content and every remote ref.
    fn export_policy() -> StreamPolicy {
        StreamPolicy {
            rules: vec![(
                ReceivePattern::parse("*:**").unwrap(),
                StreamRule::default(),
            )],
            allow_privileged: true,
            ..StreamPolicy::default()
        }
    }

    /// `main`, which must be absent, and `origin:main` in any state, both to
    /// `commit`.
    fn options(commit: Checksum, compression: Compression) -> ExportStreamOptions {
        ExportStreamOptions {
            updates: vec![
                update("main", Expected::Absent, Some(commit)),
                update("origin:main", Expected::Any, Some(commit)),
            ],
            compression,
            ..ExportStreamOptions::default()
        }
    }

    /// Exports from `source` into an in-process pipe that `target` reads.
    /// The block drops the writer after the export, so the receiver reads an
    /// end of file.
    fn export_piped(
        source: &Repo,
        target: &Repo,
        policy: &StreamPolicy,
        opts: ExportStreamOptions,
    ) -> (ostrya::Result<ReceiveReport>, ostrya::Result<PushStats>) {
        let (mut writer, reader) = pipe(PIPE_CAP);
        block_on(zip(target.receive_stream(reader, policy), async move {
            let stats = source.export_stream(&mut writer, opts).await;
            drop(writer);
            stats
        }))
    }

    /// The bytes of one export.
    fn capture(source: &Repo, opts: ExportStreamOptions) -> Vec<u8> {
        let mut out = Vec::new();
        block_on(source.export_stream(&mut out, opts)).unwrap();
        out
    }

    /// Asserts that `target` holds the commit of `source` and both refs, with
    /// its detached metadata, no staging entry, and an fsck without errors.
    fn assert_committed(source: &Source, target: &Repo, report: &ReceiveReport, tool: bool) {
        let outcome = |name: &str| RefOutcome {
            name: name.into(),
            old: None,
            new: Some(source.commit),
        };
        assert_eq!(
            outcomes(report),
            vec![outcome("main"), outcome("origin:main")]
        );
        let line = format!("{}\n", source.commit).into_bytes();
        assert_eq!(
            file_inventory(target.path(), "refs"),
            vec![
                ("refs/heads/main".to_owned(), line.clone()),
                ("refs/remotes/origin/main".to_owned(), line),
            ]
        );
        assert!(staging_entries(target.path()).is_empty());
        let reopened = block_on(Repo::open(target.path())).unwrap();
        let dict = block_on(reopened.read_commit_detached_metadata(&source.commit))
            .unwrap()
            .expect("the detached metadata is stored");
        assert!(dict.dict_get("k").is_some());
        let setuid = block_on(reopened.load_file(&source.setuid)).unwrap();
        assert_eq!(setuid.mode, 0o104755);
        let capable = block_on(reopened.load_file(&source.capable)).unwrap();
        assert!(
            capable
                .xattrs
                .iter()
                .any(|(name, value)| name == b"security.capability\0" && value == CAPABILITY),
            "{:?}",
            capable.xattrs
        );
        let fsck = block_on(reopened.fsck(&FsckOptions::default())).unwrap();
        assert!(fsck.is_ok(), "{fsck:?}");
        assert_eq!(fsck.commits_partial, 0);
        assert_eq!(fsck.commits_checked, 1);
        if tool {
            tool_fsck(target.path());
        }
    }

    /// An export of the fixture commit lands in a new empty `bare-user`
    /// repository, in each encoding. The export carries a plain ref, a remote
    /// ref, and the detached metadata. The setuid mode and the capability go into the
    /// logical metadata of the objects. The statistics count each object as
    /// offered, needed, and sent.
    #[test]
    fn an_export_commits_into_a_bare_user_repository() {
        let tool = common::ostree_available();
        if !tool {
            eprintln!("skipping the ostree fsck check: ostree is not installed");
        }
        let source = Source::new("one-way-export-source");
        let policy = export_policy();
        for compression in [Compression::None, Compression::Deflate { level: 6 }] {
            let tmp = TmpDir::new("one-way-export-bare-user");
            let target = new_repo(&tmp, RepoMode::BareUser, "");
            let (received, exported) = export_piped(
                &source.repo,
                &target,
                &policy,
                options(source.commit, compression),
            );
            let report = received.unwrap_or_else(|e| panic!("{compression:?}: {e}"));
            let stats = exported.unwrap();
            // The commit, the root dirtree and dirmeta, and four files.
            assert_eq!(stats.objects_total, 7, "{stats:?}");
            assert_eq!(stats.objects_needed, 7);
            assert_eq!(stats.objects_sent, 7);
            assert_committed(&source, &target, &report, tool);
        }
    }

    /// The same export into a new empty `bare` repository with
    /// `[ex-integrity] fsverity=yes` also seals each regular-file object,
    /// and stores the detached metadata. The test runs only as root on a file
    /// system with fs-verity.
    #[cfg(target_os = "linux")]
    #[test]
    fn an_export_into_a_bare_repository_seals_each_object_as_root() {
        if !is_root() {
            eprintln!("skipping the bare export: not running as root");
            return;
        }
        let source = Source::new("one-way-export-verity-source");
        let policy = export_policy();
        let probe = TmpDir::new("one-way-export-verity-probe");
        let repo = new_repo(
            &probe,
            RepoMode::BareUser,
            "[ex-integrity]\nfsverity=maybe\n",
        );
        let (received, _) = export_piped(
            &source.repo,
            &repo,
            &policy,
            options(source.commit, Compression::None),
        );
        received.unwrap();
        if !regular_objects(repo.path()).iter().any(|p| is_sealed(p)) {
            eprintln!("skipping the bare export: the filesystem does not support fs-verity");
            return;
        }
        let tool = common::ostree_available();
        let tmp = TmpDir::new("one-way-export-bare");
        let target = new_repo(&tmp, RepoMode::Bare, "[ex-integrity]\nfsverity=yes\n");
        let (received, exported) = export_piped(
            &source.repo,
            &target,
            &policy,
            options(source.commit, Compression::Deflate { level: 6 }),
        );
        let report = received.unwrap();
        exported.unwrap();
        assert_committed(&source, &target, &report, tool);
        // The repository seals each regular-file object. The check leaves
        // out the `.commitmeta` file, which the repository does not seal.
        let (metas, regulars): (Vec<_>, Vec<_>) = regular_objects(target.path())
            .into_iter()
            .partition(|p| p.extension().is_some_and(|e| e == "commitmeta"));
        assert_eq!(metas.len(), 1, "{metas:?}");
        assert!(!regulars.is_empty());
        for path in regulars {
            assert!(is_sealed(&path), "{}", path.display());
        }
    }

    /// The updates that `Repo::export_updates` returns for a set of refspecs
    /// and a remote go into an export, and the receiver writes each remote
    /// ref.
    #[test]
    fn the_updates_of_a_set_of_refspecs_commit_into_a_repository() {
        let source = Source::new("one-way-export-updates-source");
        block_on(
            source
                .repo
                .set_ref_immediate(&Ref::local("main"), Some(&source.commit)),
        )
        .unwrap();
        let refspecs = ["main".to_owned(), "main:copy".to_owned()];
        let updates = block_on(source.repo.export_updates(&refspecs, Some("origin"))).unwrap();
        assert_eq!(
            updates,
            vec![
                update("origin:main", Expected::Any, Some(source.commit)),
                update("origin:copy", Expected::Any, Some(source.commit)),
            ]
        );
        let tmp = TmpDir::new("one-way-export-updates");
        let target = new_repo(&tmp, RepoMode::BareUser, "");
        let opts = ExportStreamOptions {
            updates,
            compression: Compression::None,
            ..ExportStreamOptions::default()
        };
        let (received, exported) = export_piped(&source.repo, &target, &export_policy(), opts);
        let report = received.unwrap();
        exported.unwrap();
        let outcome = |name: &str| RefOutcome {
            name: name.into(),
            old: None,
            new: Some(source.commit),
        };
        assert_eq!(
            outcomes(&report),
            vec![outcome("origin:main"), outcome("origin:copy")]
        );
        let line = format!("{}\n", source.commit).into_bytes();
        assert_eq!(
            file_inventory(target.path(), "refs"),
            vec![
                ("refs/remotes/origin/copy".to_owned(), line.clone()),
                ("refs/remotes/origin/main".to_owned(), line),
            ]
        );
    }

    /// One part of a captured stream: a frame with its kind, a chunk length,
    /// or the bytes of a chunk.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Part {
        Frame(u8),
        Length,
        Data,
    }

    /// The parts of `bytes`, in order, with their byte ranges.
    fn parts(bytes: &[u8]) -> Vec<(Part, Range<usize>)> {
        let mut out = Vec::new();
        let mut at = 0;
        let mut in_object = false;
        while at < bytes.len() {
            let len = u32::from_be_bytes(bytes[at..at + 4].try_into().unwrap());
            if !in_object {
                let kind = bytes[at + 4];
                out.push((Part::Frame(kind), at..at + 4 + len as usize));
                in_object = kind == OBJECT_HEADER_FRAME;
                at += 4 + len as usize;
                continue;
            }
            out.push((Part::Length, at..at + 4));
            at += 4;
            if len == 0 || len == ABANDON {
                in_object = false;
            } else {
                out.push((Part::Data, at..at + len as usize));
                at += len as usize;
            }
        }
        out
    }

    /// The ranges of the chunk bytes of the object `checksum` in `bytes`.
    fn object_data(bytes: &[u8], checksum: &Checksum) -> Vec<Range<usize>> {
        let parts = parts(bytes);
        let header = parts
            .iter()
            .position(|(part, range)| {
                *part == Part::Frame(OBJECT_HEADER_FRAME)
                    && bytes[range.clone()]
                        .windows(32)
                        .any(|w| w == checksum.as_bytes())
            })
            .expect("the object is in the stream");
        parts[header + 1..]
            .iter()
            .take_while(|(part, _)| !matches!(part, Part::Frame(_)))
            .filter(|(part, _)| *part == Part::Data)
            .map(|(_, range)| range.clone())
            .collect()
    }

    /// The range of the first frame of `kind` in `bytes`.
    fn frame(bytes: &[u8], kind: u8) -> Range<usize> {
        parts(bytes)
            .into_iter()
            .find(|(part, _)| *part == Part::Frame(kind))
            .map(|(_, range)| range)
            .expect("the frame is in the stream")
    }

    /// A captured stream with one changed byte in the payload of the large
    /// file is `checksum-mismatch`, and nothing is published.
    #[test]
    fn a_changed_byte_of_an_export_is_checksum_mismatch() {
        let source = Source::new("one-way-export-corrupt-source");
        let tmp = TmpDir::new("one-way-export-corrupt");
        let (repo, before) = empty_repo(&tmp, "");
        let mut bytes = capture(&source.repo, options(source.commit, Compression::None));
        let data = object_data(&bytes, &source.large);
        // The first chunk is the file header, and the payload follows.
        assert!(data.len() > 10, "{} chunks", data.len());
        let chunk = &data[data.len() / 2];
        bytes[chunk.start + chunk.len() / 2] ^= 0x01;
        let result = receive(&repo, &export_policy(), &bytes);
        assert!(
            matches!(
                result,
                Err(Error::Remote(remote::Error::ChecksumMismatch(_)))
            ),
            "{result:?}"
        );
        assert_nothing_published(&repo, &before);
    }

    /// A captured stream that ends inside a chunk of the large file, right
    /// after `ObjectsEnd`, or inside `Commit` gives an end of file. One extra byte after the stream is `protocol`. No case changes
    /// the repository.
    #[test]
    fn a_cut_or_extended_export_changes_nothing() {
        let source = Source::new("one-way-export-cut-source");
        let tmp = TmpDir::new("one-way-export-cut");
        let (repo, before) = empty_repo(&tmp, "");
        let policy = export_policy();
        let bytes = capture(
            &source.repo,
            options(source.commit, Compression::Deflate { level: 6 }),
        );
        let data = object_data(&bytes, &source.large);
        let chunk = &data[data.len() / 2];
        let commit = frame(&bytes, COMMIT_FRAME);
        assert_eq!(commit.end, bytes.len(), "Commit is the last frame");
        for (case, cut) in [
            ("inside a chunk", chunk.start + chunk.len() / 2),
            ("after ObjectsEnd", frame(&bytes, OBJECTS_END_FRAME).end),
            ("inside Commit", commit.start + commit.len() / 2),
        ] {
            match receive(&repo, &policy, &bytes[..cut]) {
                Err(Error::Io(e)) if e.kind() == io::ErrorKind::UnexpectedEof => {}
                other => panic!("{case}: {other:?}"),
            }
            assert_nothing_published(&repo, &before);
        }
        let mut longer = bytes.clone();
        longer.push(0);
        assert_protocol(receive(&repo, &policy, &longer));
        assert_nothing_published(&repo, &before);
        // The whole stream commits.
        receive(&repo, &policy, &bytes).unwrap();
    }

    /// The error of an export that is refused, and the number of calls it
    /// made on the output: writes, flushes, and closes.
    fn refused(repo: &Repo, opts: ExportStreamOptions) -> (Error, u64) {
        let calls = Arc::new(AtomicU64::new(0));
        let output = Untouchable {
            calls: Arc::clone(&calls),
        };
        let error = block_on(repo.export_stream(output, opts)).expect_err("the export is refused");
        (error, calls.load(Ordering::Relaxed))
    }

    /// `count` updates of names of `len` bytes each, all to `commit`.
    fn many(count: usize, len: usize, commit: Checksum) -> Vec<RefUpdate> {
        (0..count)
            .map(|i| update(&format!("{i:0len$}"), Expected::Any, Some(commit)))
            .collect()
    }

    /// Each refusal of the export comes before the first byte. In these
    /// commits, the file `large` holds the 6 bytes `small\n`.
    #[test]
    fn an_export_refuses_before_it_writes_a_byte() {
        let tmp = TmpDir::new("one-way-export-refuse");
        let repo = &new_repo(&tmp, RepoMode::Archive, "");
        let (commit, _) = commit_tree(repo, None, b"small\n");
        let (other, _) = commit_tree(repo, Some(bound_to(&["other"])), b"small\n");
        let (x, _) = commit_tree(repo, Some(bound_to(&["x"])), b"small\n");
        let with = |updates: Vec<RefUpdate>| ExportStreamOptions {
            updates,
            ..ExportStreamOptions::default()
        };
        let invalid: Vec<(&str, ExportStreamOptions)> = vec![
            (
                "an expected commit",
                with(vec![update("main", Expected::Commit(commit), Some(commit))]),
            ),
            ("a delete", with(vec![update("main", Expected::Any, None)])),
            (
                "a delete of 64 lowercase hex characters",
                with(vec![update(&"a".repeat(64), Expected::Any, None)]),
            ),
            ("empty updates", with(vec![])),
            (
                "a ref named twice",
                with(vec![
                    update("main", Expected::Absent, Some(commit)),
                    update("main", Expected::Any, Some(commit)),
                ]),
            ),
            (
                "level 0",
                options(commit, Compression::Deflate { level: 0 }),
            ),
            (
                "level 10",
                options(commit, Compression::Deflate { level: 10 }),
            ),
            ("a Hello frame over 1 MiB", with(many(30_000, 40, commit))),
            ("a Commit frame over 1 MiB", with(many(20_000, 40, commit))),
        ];
        for (case, opts) in invalid {
            let (error, calls) = refused(repo, opts);
            assert!(
                matches!(error, Error::Remote(remote::Error::InvalidInput(_))),
                "{case}: {error:?}"
            );
            assert_eq!(calls, 0, "{case}");
        }

        let (error, calls) = refused(
            repo,
            with(vec![update("a/../b", Expected::Any, Some(commit))]),
        );
        assert!(matches!(error, Error::InvalidRefspec(_)), "{error:?}");
        assert_eq!(calls, 0);
        for name in ["a b", "a*", "-a", "a/.b", "o:a:b"] {
            let (error, calls) =
                refused(repo, with(vec![update(name, Expected::Any, Some(commit))]));
            assert!(
                matches!(&error, Error::InvalidRefspec(n) if n == name),
                "{name}: {error:?}"
            );
            assert_eq!(calls, 0, "{name}");
        }
        let hex = "a".repeat(64);
        let (error, calls) = refused(repo, with(vec![update(&hex, Expected::Any, Some(commit))]));
        assert!(
            matches!(&error, Error::InvalidRefspec(n) if *n == hex),
            "{error:?}"
        );
        assert_eq!(calls, 0);
        // With a `REMOTE:` part, the name is a remote ref, and the receiver
        // writes it.
        let remote = format!("origin:{hex}");
        let bytes = capture(
            repo,
            with(vec![update(&remote, Expected::Any, Some(commit))]),
        );
        let target_tmp = TmpDir::new("one-way-export-hex-target");
        let (target, _) = empty_repo(&target_tmp, "");
        let report = receive(&target, &export_policy(), &bytes).unwrap();
        assert_eq!(report.refs[0].name.to_string(), remote);
        assert!(
            target
                .path()
                .join("refs/remotes/origin")
                .join(&hex)
                .exists()
        );

        for (bound, name) in [(other, "main"), (x, "origin:main")] {
            let (error, calls) =
                refused(repo, with(vec![update(name, Expected::Any, Some(bound))]));
            assert!(
                matches!(error, Error::Remote(remote::Error::BindingMismatch(_))),
                "{name}: {error:?}"
            );
            assert_eq!(calls, 0, "{name}");
        }
        // A remote ref compares its name without the remote part.
        for name in ["x", "origin:x"] {
            let opts = with(vec![update(name, Expected::Any, Some(x))]);
            assert!(!capture(repo, opts).is_empty(), "{name}");
        }

        mark_partial(repo, &commit);
        let (error, calls) = refused(repo, options(commit, Compression::None));
        assert!(
            matches!(error, Error::Remote(remote::Error::InvalidInput(_))),
            "{error:?}"
        );
        assert_eq!(calls, 0);
    }

    /// The metadata of a commit bound to the collection `id`, if set, and to
    /// the refs `refs`, if set.
    fn bound_in(id: Option<&str>, refs: Option<&[&str]>) -> Value {
        let mut dict = DictBuilder::new();
        if let Some(refs) = refs {
            let refs: Vec<String> = refs.iter().map(|r| (*r).to_owned()).collect();
            dict.insert_strv("ostree.ref-binding", &refs);
        }
        if let Some(id) = id {
            dict.insert_str("ostree.collection-binding", id);
        }
        dict.build()
    }

    /// For a ref `@X:NAME`, the export refuses a commit with no collection
    /// binding and a commit bound to another collection before the first
    /// byte, also with the switch that skips the ref-binding check. The
    /// ref-binding check reads the name part of the ref, refuses an empty
    /// list, and passes a commit with no list. The switch skips it, and a
    /// receiver whose rules do not skip it refuses the stream.
    #[test]
    fn an_export_checks_the_bindings_of_each_collection_ref() {
        let tmp = TmpDir::new("one-way-export-collection");
        let repo = &new_repo(&tmp, RepoMode::Archive, "");
        let x = Some("org.example.X");
        let (unbound, _) = commit_tree(repo, None, b"small\n");
        let (other, _) = commit_tree(
            repo,
            Some(bound_in(Some("org.example.Y"), None)),
            b"small\n",
        );
        let (stable, _) = commit_tree(repo, Some(bound_in(x, Some(&["stable"]))), b"small\n");
        let (empty, _) = commit_tree(repo, Some(bound_in(x, Some(&[]))), b"small\n");
        let (free, _) = commit_tree(repo, Some(bound_in(x, None)), b"small\n");
        let with = |name: &str, commit, skip| ExportStreamOptions {
            updates: vec![update(name, Expected::Any, Some(commit))],
            disable_verify_bindings: skip,
            ..ExportStreamOptions::default()
        };
        for (commit, needle) in [
            (unbound, "has no collection binding"),
            (other, "'org.example.Y', not 'org.example.X'"),
        ] {
            for skip in [false, true] {
                let (error, calls) = refused(repo, with("@org.example.X:a", commit, skip));
                match &error {
                    Error::Remote(remote::Error::BindingMismatch(message)) => {
                        assert!(message.contains(needle), "{message}")
                    }
                    other => panic!("{needle}: {other:?}"),
                }
                assert_eq!(calls, 0, "{needle}");
            }
        }
        for commit in [stable, empty] {
            let (error, calls) = refused(repo, with("@org.example.X:a", commit, false));
            assert!(
                matches!(&error, Error::Remote(remote::Error::BindingMismatch(m)) if m.contains("'a'")),
                "{error:?}"
            );
            assert_eq!(calls, 0);
        }
        assert!(!capture(repo, with("@org.example.X:stable", stable, false)).is_empty());
        assert!(!capture(repo, with("@org.example.X:a", free, false)).is_empty());
        // The export leaves the collection binding of a plain ref to the
        // receiver.
        assert!(!capture(repo, with("main", other, false)).is_empty());

        // A stream that the switch writes is refused by a receiver whose
        // rules check the ref binding, and accepted by one whose rules skip
        // it.
        let bytes = capture(repo, with("@org.example.X:a", stable, true));
        let policy = |skip| StreamPolicy {
            rules: vec![(
                ReceivePattern::parse("@org.example.X:**").unwrap(),
                StreamRule::default(),
            )],
            allow_privileged: true,
            disable_verify_bindings: skip,
            ..StreamPolicy::default()
        };
        let target_tmp = TmpDir::new("one-way-export-collection-target");
        let (target, _) = empty_repo(&target_tmp, "");
        assert!(
            matches!(
                receive(&target, &policy(false), &bytes),
                Err(Error::Remote(remote::Error::BindingMismatch(_)))
            ),
            "the receiver checks the ref binding"
        );
        let report = receive(&target, &policy(true), &bytes).unwrap();
        assert_eq!(report.refs[0].name.to_string(), "@org.example.X:a");
        let file = target.path().join("refs/mirrors/org.example.X/a");
        assert_eq!(
            std::fs::read_to_string(file).unwrap(),
            format!("{stable}\n")
        );

        // The delete of a collection ref is a delete.
        let refspecs = [":@org.example.X:a".to_owned()];
        assert!(
            matches!(
                block_on(repo.export_updates(&refspecs, None)),
                Err(Error::Remote(remote::Error::InvalidInput(m))) if m.contains("is a delete")
            ),
            "a delete"
        );
    }

    /// If the source of an export lacks a file object, the export ends the
    /// stream inside that object with the abandon marker and `Abort`. The
    /// export returns the error of the source. The receiver of that stream
    /// returns `Aborted`, and nothing is published.
    #[test]
    fn a_missing_file_object_aborts_the_stream() {
        let source = Source::new("one-way-export-missing");
        let path = source.repo.path().join("objects").join(ostrya::loose_path(
            &source.large,
            ObjectType::File,
            source.repo.mode(),
        ));
        std::fs::remove_file(path).unwrap();
        let tmp = TmpDir::new("one-way-export-missing-target");
        let (repo, before) = empty_repo(&tmp, "");
        for compression in [Compression::None, Compression::Deflate { level: 6 }] {
            let mut bytes = Vec::new();
            let result = block_on(
                source
                    .repo
                    .export_stream(&mut bytes, options(source.commit, compression)),
            );
            assert!(
                matches!(result, Err(Error::Remote(remote::Error::Source(_)))),
                "{compression:?}: {result:?}"
            );
            let tail = [&ABANDON.to_be_bytes()[..], &[0, 0, 0, 2, 11, 0]].concat();
            assert!(bytes.ends_with(&tail), "{compression:?}");
            let result = receive(&repo, &export_policy(), &bytes);
            assert!(
                matches!(result, Err(Error::Remote(remote::Error::Aborted))),
                "{compression:?}: {result:?}"
            );
            assert_nothing_published(&repo, &before);
        }
    }

    // -----------------------------------------------------------------------
    // Attachments.
    // -----------------------------------------------------------------------

    /// Commits an attachment into `repo`, and a target whose field 2 names it
    /// as `boot/uki`. The file `large` of each commit holds other bytes, so
    /// each commit has its own root dirtree. Returns the target and the
    /// attachment.
    fn attachment_chain(repo: &Repo) -> (Checksum, Checksum) {
        let (att, _) = commit_tree(repo, None, b"dependency\n");
        let (target, _) = commit_tree_related(repo, None, None, b"target\n", &[("boot/uki", att)]);
        (target, att)
    }

    /// An export with an update from absent to the commit of each of
    /// `updates`.
    fn exporting(updates: &[(&str, Checksum)]) -> ExportStreamOptions {
        ExportStreamOptions {
            updates: updates
                .iter()
                .map(|(name, commit)| update(name, Expected::Absent, Some(*commit)))
                .collect(),
            ..ExportStreamOptions::default()
        }
    }

    /// A detached metadata dict with one property.
    fn attachment_dict() -> Value {
        let mut builder = DictBuilder::new();
        builder.insert_str("xa.note", "dependency");
        builder.build()
    }

    /// Asserts that `target` holds `commit` with no marker, and each object
    /// that the tree of `commit` in `source` reaches.
    fn assert_complete(source: &Repo, target: &Repo, commit: &Checksum) {
        assert_eq!(
            block_on(target.commit_state(commit)).unwrap(),
            ostrya::CommitState::Normal,
            "{commit}"
        );
        for name in block_on(source.traverse_commit(commit, 0)).unwrap() {
            assert!(
                block_on(target.has_object(name.ty, &name.checksum)).unwrap(),
                "{commit}: {name:?}"
            );
        }
    }

    /// Returns `true` if `repo` holds the commit object `commit`.
    fn has_commit(repo: &Repo, commit: &Checksum) -> bool {
        block_on(repo.has_object(ObjectType::Commit, commit)).unwrap()
    }

    /// An export sends the attachment of the new commit with its tree and its
    /// `.commitmeta`, and no parent of the attachment. The `Commit` frame
    /// holds no update for the attachment. The two commits share their
    /// dirmeta and three files, and the stream carries each of them one time:
    /// two commits, two root dirtrees, one dirmeta, and five files.
    #[test]
    fn an_export_sends_the_attachments_of_each_new_commit() {
        let tmp = TmpDir::new("one-way-export-dependency-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (old, _) = commit_tree(&source, None, b"old\n");
        let (att, _) = commit_tree_related(&source, Some(old), None, b"dependency\n", &[]);
        block_on(source.write_commit_detached_metadata(&att, Some(&attachment_dict()))).unwrap();
        let (commit, _) =
            commit_tree_related(&source, None, None, b"target\n", &[("boot/uki", att)]);

        let target_tmp = TmpDir::new("one-way-export-dependency");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", commit)]),
        );
        let report = received.unwrap();
        let stats = exported.unwrap();
        assert_eq!(stats.objects_total, 10, "{stats:?}");
        assert_eq!(stats.objects_needed, 10);
        assert_eq!(stats.objects_sent, 10);

        assert_eq!(
            outcomes(&report),
            vec![RefOutcome {
                name: "main".into(),
                old: None,
                new: Some(commit),
            }]
        );
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [("main".to_owned(), commit)]
        );
        assert_complete(&source, &target, &commit);
        assert_complete(&source, &target, &att);
        assert_eq!(
            block_on(target.read_commit_detached_metadata(&att)).unwrap(),
            Some(attachment_dict())
        );
        assert!(!has_commit(&target, &old));
        let fsck = block_on(target.fsck(&FsckOptions::default())).unwrap();
        assert!(fsck.is_ok(), "{fsck:?}");
        assert_eq!(fsck.commits_checked, 2);
    }

    /// The stream carries an attachment one time when two new commits name it,
    /// and when it is also a new commit. The receiver refuses a second dict
    /// for one commit, so each export passes only if it sends the
    /// `.commitmeta` of the attachment one time.
    #[test]
    fn an_export_sends_a_shared_attachment_once() {
        let tmp = TmpDir::new("one-way-export-dependency-once-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&source);
        let (other, _) = commit_tree_related(&source, None, None, b"other\n", &[("boot/uki", att)]);

        // Each case gives the updates and the number of objects: the
        // commits, and per commit a root dirtree and a file `large`, then
        // the shared dirmeta and three shared files.
        for (updates, objects) in [
            (vec![("main", main), ("other", other)], 13),
            (vec![("main", main), ("dep/uki", att)], 10),
            (vec![("dep/uki", att), ("main", main)], 10),
        ] {
            let target_tmp = TmpDir::new("one-way-export-dependency-once");
            let target = new_repo(&target_tmp, RepoMode::BareUser, "");
            let (received, exported) =
                export_piped(&source, &target, &export_policy(), exporting(&updates));
            let report = received.unwrap_or_else(|e| panic!("{updates:?}: {e}"));
            let stats = exported.unwrap();
            assert_eq!(stats.objects_total, objects, "{updates:?}: {stats:?}");
            assert_eq!(report.refs.len(), updates.len(), "{updates:?}");
            assert_complete(&source, &target, &att);
            assert!(
                block_on(target.read_commit_detached_metadata(&att))
                    .unwrap()
                    .is_some(),
                "{updates:?}"
            );
        }
    }

    /// The receiver applies the rule of the ref of a new commit to that
    /// commit alone. The source signs the new commit and not its attachment,
    /// and the stream commits with the whole attachment.
    #[test]
    fn the_receiver_verifies_no_exported_attachment() {
        let tmp = TmpDir::new("one-way-export-dependency-verify-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&source);
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        block_on(source.sign_commit(&main, &signer)).unwrap();
        let policy = StreamPolicy {
            allow_privileged: true,
            ..verify_policy(&[("main", SECRET_B64)])
        };

        let target_tmp = TmpDir::new("one-way-export-dependency-verify");
        let (target, _) = empty_repo(&target_tmp, "");
        let (received, exported) =
            export_piped(&source, &target, &policy, exporting(&[("main", main)]));
        exported.unwrap();
        received.unwrap();
        assert_complete(&source, &target, &att);
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [("main".to_owned(), main)]
        );
    }

    /// Removes the loose commit object of `commit` from the archive
    /// repository `repo`.
    fn remove_commit_object(repo: &Repo, commit: &Checksum) {
        let path = ostrya::loose_path(commit, ObjectType::Commit, RepoMode::Archive);
        std::fs::remove_file(repo.path().join("objects").join(path)).unwrap();
    }

    /// An attachment that the repository marks partial, or does not hold,
    /// refuses the export before it writes a byte.
    #[test]
    fn an_absent_or_partial_attachment_writes_no_byte() {
        let tmp = TmpDir::new("one-way-export-dependency-absent");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&repo);

        mark_partial(&repo, &att);
        let (error, calls) = refused(&repo, exporting(&[("main", main)]));
        assert_eq!(
            attachment_error(error),
            (
                Some(main),
                format!("attachment boot/uki names commit {att}, which is partial")
            )
        );
        assert_eq!(calls, 0);

        remove_commit_object(&repo, &att);
        let (error, calls) = refused(&repo, exporting(&[("main", main)]));
        assert_eq!(
            attachment_error(error),
            (
                Some(main),
                format!(
                    "attachment boot/uki names commit {att}, which the repository does not hold"
                )
            )
        );
        assert_eq!(calls, 0);
    }

    /// The export reads no commit object of an attachment with a partial
    /// marker: a directory at the path of the object gives the partial
    /// refusal.
    #[test]
    fn a_partial_attachment_with_an_unreadable_object_is_refused_as_partial() {
        let tmp = TmpDir::new("one-way-export-dependency-partial-unreadable");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&repo);
        mark_partial(&repo, &att);
        remove_commit_object(&repo, &att);
        let path = ostrya::loose_path(&att, ObjectType::Commit, RepoMode::Archive);
        std::fs::create_dir(repo.path().join("objects").join(path)).unwrap();

        let (error, calls) = refused(&repo, exporting(&[("main", main)]));
        assert_eq!(
            attachment_error(error),
            (
                Some(main),
                format!("attachment boot/uki names commit {att}, which is partial")
            )
        );
        assert_eq!(calls, 0);
    }

    /// A field 2 entry of a new commit with an empty name or with a checksum
    /// that is not 32 bytes refuses the export before it writes a byte.
    #[test]
    fn a_defective_attachment_entry_writes_no_byte() {
        let tmp = TmpDir::new("one-way-export-dependency-defective");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&repo);
        let short: &[u8] = &att.as_bytes()[..31];
        for (entry, reason) in [
            (
                ("boot/uki", short),
                "entry 0 (boot/uki) has a checksum of 31 bytes, not 32",
            ),
            (("", att.as_bytes()), "entry 0 has an empty name"),
        ] {
            let defective = block_on(store_with_field2(&repo, &main, &[entry]));
            let (error, calls) = refused(&repo, exporting(&[("main", defective)]));
            assert_eq!(
                attachment_error(error),
                (Some(defective), reason.to_owned())
            );
            assert_eq!(calls, 0);
        }
    }

    /// Returns the objects of the commits `commits` of `repo` at depth 0, each
    /// once.
    fn objects_of(repo: &Repo, commits: &[Checksum]) -> std::collections::HashSet<ObjectName> {
        commits
            .iter()
            .flat_map(|commit| block_on(repo.traverse_commit(commit, 0)).unwrap())
            .collect()
    }

    /// An export of R sends the full set of its attachments: C, which R
    /// names, and D, which C names. The receiver holds the three complete,
    /// and writes the refs of the updates alone. An update of C as a second
    /// new commit, before or after R, changes nothing: the stream carries each
    /// commit one time.
    #[test]
    fn an_export_sends_the_full_set_of_attachments() {
        let tmp = TmpDir::new("one-way-export-attachment-chain-source");
        let (source, chain) = source_chain(&tmp);
        let objects = objects_of(&source, &[chain.r, chain.c, chain.d]).len() as u64;
        for updates in [
            &[("main", chain.r)][..],
            &[("main", chain.r), ("c", chain.c)],
            &[("c", chain.c), ("main", chain.r)],
        ] {
            let target_tmp = TmpDir::new("one-way-export-attachment-chain");
            let target = new_repo(&target_tmp, RepoMode::BareUser, "");
            let (received, exported) =
                export_piped(&source, &target, &export_policy(), exporting(updates));
            received.unwrap_or_else(|e| panic!("{updates:?}: {e}"));
            let stats = exported.unwrap();
            assert_eq!(stats.objects_total, objects, "{updates:?}: {stats:?}");
            for commit in [chain.r, chain.c, chain.d] {
                assert_complete(&source, &target, &commit);
            }
            let mut expected: Vec<(String, Checksum)> = updates
                .iter()
                .map(|(name, commit)| ((*name).to_owned(), *commit))
                .collect();
            expected.sort();
            assert_eq!(
                block_on(target.list_refs(None)).unwrap(),
                expected,
                "{updates:?}"
            );
        }
    }

    /// In the diamond R -> A, B -> D, the stream carries D one time. D has a
    /// `.commitmeta`, and the receiver refuses a second dict for one commit,
    /// so the export passes only if it sends the dict of D one time.
    #[test]
    fn an_export_sends_an_attachment_of_two_attachments_once() {
        let tmp = TmpDir::new("one-way-export-attachment-diamond-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let diamond = block_on(write_diamond(&source, tmp.path(), "main"));
        block_on(source.write_commit_detached_metadata(&diamond.d, Some(&attachment_dict())))
            .unwrap();

        let target_tmp = TmpDir::new("one-way-export-attachment-diamond");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", diamond.r)]),
        );
        received.unwrap();
        let stats = exported.unwrap();

        let all = [diamond.r, diamond.a, diamond.b, diamond.d];
        assert_eq!(
            stats.objects_total,
            objects_of(&source, &all).len() as u64,
            "{stats:?}"
        );
        for commit in all {
            assert_complete(&source, &target, &commit);
        }
        assert_eq!(
            block_on(target.read_commit_detached_metadata(&diamond.d)).unwrap(),
            Some(attachment_dict())
        );
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [("main".to_owned(), diamond.r)]
        );
    }

    /// An export does not send a supplement: the commit that
    /// `ostrya.related` names. The key goes with the detached metadata of its
    /// commit.
    #[test]
    fn an_export_does_not_send_a_supplement() {
        let tmp = TmpDir::new("one-way-export-build-source-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (main, _att) = attachment_chain(&source);
        let (base, _) = commit_tree(&source, None, b"base\n");
        block_on(source.add_supplement(&main, "layer/base", &base)).unwrap();

        let target_tmp = TmpDir::new("one-way-export-build-source");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", main)]),
        );
        received.unwrap();
        exported.unwrap();

        assert_eq!(
            block_on(target.read_commit_relations(&main))
                .unwrap()
                .supplements,
            [("layer/base".to_owned(), base)]
        );
        assert!(!has_commit(&target, &base));
    }

    /// The bytes of the `.commitmeta` file of `commit` in the bare-user
    /// repository `repo`.
    fn commitmeta_bytes(repo: &Repo, commit: &Checksum) -> Vec<u8> {
        let path = ostrya::loose_path(commit, ObjectType::CommitMeta, RepoMode::BareUser);
        std::fs::read(repo.path().join("objects").join(path)).unwrap()
    }

    /// Two exports into one receiver, of two new commits that name one
    /// attachment with a signed `.commitmeta`, both pass. The second export
    /// sends the attachment again with a changed `.commitmeta`, and the
    /// receiver, which holds the attachment, drops that dict: the held
    /// `.commitmeta` keeps its bytes. A third export of the first new commit
    /// to one more ref also passes: the receiver holds the new commit, and
    /// field 2 of that held commit names the attachment.
    #[test]
    fn a_second_export_of_a_held_attachment_keeps_its_commitmeta() {
        let tmp = TmpDir::new("one-way-export-dependency-held-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&source);
        let (other, _) = commit_tree_related(&source, None, None, b"other\n", &[("boot/uki", att)]);
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        block_on(source.sign_commit(&att, &signer)).unwrap();

        let target_tmp = TmpDir::new("one-way-export-dependency-held");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", main)]),
        );
        exported.unwrap();
        received.unwrap();
        let held = commitmeta_bytes(&target, &att);
        assert_eq!(
            ed25519_signatures(&target, &att).len(),
            1,
            "the first export carries the signature of the attachment"
        );

        let other_signer = Ed25519Signer::from_base64(OTHER_SECRET_B64).unwrap();
        block_on(source.sign_commit(&att, &other_signer)).unwrap();
        for (name, commit) in [("other", other), ("again", main)] {
            let (received, exported) = export_piped(
                &source,
                &target,
                &export_policy(),
                exporting(&[(name, commit)]),
            );
            exported.unwrap();
            let report = received.unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!(
                outcomes(&report),
                vec![RefOutcome {
                    name: name.into(),
                    old: None,
                    new: Some(commit),
                }]
            );
            assert_eq!(commitmeta_bytes(&target, &att), held, "{name}");
        }
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [
                ("again".to_owned(), main),
                ("main".to_owned(), main),
                ("other".to_owned(), other),
            ]
        );
        assert_complete(&source, &target, &other);
    }

    /// A receiver that holds an attachment and marks it partial refuses a
    /// stream whose new commit names it with `missing-objects` and no object
    /// listed, also though the stream carries the whole tree of the
    /// attachment. A stream that also takes the attachment as a new commit
    /// completes it: the receiver removes the marker.
    #[test]
    fn a_receiver_that_holds_a_partial_attachment_refuses_the_stream() {
        let tmp = TmpDir::new("one-way-export-dependency-receiver-partial-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&source);

        let target_tmp = TmpDir::new("one-way-export-dependency-receiver-partial");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("dep", att)]),
        );
        exported.unwrap();
        received.unwrap();
        mark_partial(&target, &att);
        let before = file_inventory(target.path(), "objects");

        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", main)]),
        );
        exported.unwrap();
        match received {
            Err(Error::Remote(remote::Error::MissingObjects { message, missing })) => {
                assert!(missing.is_empty(), "{missing:?}");
                assert_eq!(
                    message,
                    format!(
                        "related commits in field 2 of commit {main}: attachment boot/uki names \
                         commit {att}, which is partial"
                    )
                );
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(file_inventory(target.path(), "objects"), before);
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [("dep".to_owned(), att)]
        );
        assert_eq!(
            block_on(target.commit_state(&att)).unwrap(),
            ostrya::CommitState::Partial
        );

        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("uki", att), ("main", main)]),
        );
        exported.unwrap();
        received.unwrap();
        assert_complete(&source, &target, &att);
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [
                ("dep".to_owned(), att),
                ("main".to_owned(), main),
                ("uki".to_owned(), att),
            ]
        );
    }

    /// An attachment that the repository does not hold, with no partial
    /// marker, refuses the export before it writes a byte.
    #[test]
    fn an_absent_attachment_writes_no_byte() {
        let tmp = TmpDir::new("one-way-export-dependency-gone");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&repo);
        remove_commit_object(&repo, &att);
        let (error, calls) = refused(&repo, exporting(&[("main", main)]));
        assert_eq!(
            attachment_error(error),
            (
                Some(main),
                format!(
                    "attachment boot/uki names commit {att}, which the repository does not hold"
                )
            )
        );
        assert_eq!(calls, 0);
    }

    /// An attachment whose own field 2 holds a defective entry refuses the
    /// export before it writes a byte, also if the export takes that
    /// attachment as a second new commit. The error names the attachment.
    #[test]
    fn an_attachment_with_a_defective_field_2_writes_no_byte() {
        let tmp = TmpDir::new("one-way-export-dependency-defective-nested");
        let repo = new_repo(&tmp, RepoMode::Archive, "");
        let (main, att) = attachment_chain(&repo);
        let (other, _) = commit_tree(&repo, None, b"other\n");
        let defective = block_on(store_with_field2(&repo, &other, &[("", att.as_bytes())]));
        let head = block_on(store_with_field2(
            &repo,
            &main,
            &[("lib/b", defective.as_bytes())],
        ));

        for updates in [
            &[("main", head)][..],
            &[("main", head), ("other", defective)],
            &[("other", defective), ("main", head)],
        ] {
            let (error, calls) = refused(&repo, exporting(updates));
            assert_eq!(
                attachment_error(error),
                (Some(defective), "entry 0 has an empty name".to_owned()),
                "{updates:?}"
            );
            assert_eq!(calls, 0, "{updates:?}");
        }
    }

    /// The export makes no ref-binding check on an attachment: an attachment
    /// bound to a ref that no update names goes in the stream, and the
    /// receiver accepts it.
    #[test]
    fn an_attachment_bound_to_another_ref_is_sent() {
        let tmp = TmpDir::new("one-way-export-dependency-bound-source");
        let source = new_repo(&tmp, RepoMode::Archive, "");
        let (att, _) = commit_tree(&source, Some(bound_to(&["elsewhere"])), b"dependency\n");
        let (main, _) = commit_tree_related(&source, None, None, b"target\n", &[("boot/uki", att)]);

        let target_tmp = TmpDir::new("one-way-export-dependency-bound");
        let target = new_repo(&target_tmp, RepoMode::BareUser, "");
        let (received, exported) = export_piped(
            &source,
            &target,
            &export_policy(),
            exporting(&[("main", main)]),
        );
        exported.unwrap();
        received.unwrap();
        assert_complete(&source, &target, &att);
        assert_eq!(
            block_on(target.list_refs(None)).unwrap(),
            [("main".to_owned(), main)]
        );
    }
}
