//! One push session over a pair of streams: the receive side of the push wire
//! protocol.

use std::io;

use futures_io::{AsyncRead, AsyncWrite};
use futures_lite::io::{BufReader, BufWriter};
use ostrya_core::{Checksum, ObjectName, Ref};

use super::ReceivePolicy;
use super::core::SessionCore;
use crate::error::{Error, Result};
use crate::remote::proto::{CommitRequest, FrameReader, FrameWriter, Hello, Message, ObjectHeader};
use crate::remote::{self, RefOutcome};
use crate::repo::Repo;
use crate::transaction::TransactionStats;

/// The buffer size of each direction of the session stream. A read or a write
/// at least this long passes through to the stream with no copy.
pub(super) const STREAM_BUFFER: usize = 64 * 1024;

/// The result of a push session that committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveReport {
    /// One outcome for each ref update, in the order of the `Commit` message.
    ///
    /// For a server commit, the first outcome is the branch, and one outcome
    /// for each tag follows, in order. The `new` commit of each outcome is the
    /// commit that the server wrote, and a tag has no `old` commit.
    pub refs: Vec<ReceiveRefOutcome>,
    /// The statistics of the session transaction.
    pub stats: TransactionStats,
    /// The steps after the transaction commit that failed.
    ///
    /// These failures do not undo the ref writes, and the session does not
    /// report them to the client.
    pub warnings: Vec<ReceiveWarning>,
    /// The name of the client group of the session, from
    /// [`ReceivePolicy::group`]. A one-way stream has no client group, so
    /// its report has `None`.
    pub group: Option<String>,
}

/// The result of one ref update of a session that committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveRefOutcome {
    /// The ref, in its canonical form.
    ///
    /// A ref of the collection id of the repository is [`Ref::Local`], so
    /// the client text `main` and `@ID:main` give the same value.
    pub name: Ref,
    /// The commit before the write, or `None` if the ref was absent.
    pub old: Option<Checksum>,
    /// The commit after the write, or `None` if the ref is now absent.
    pub new: Option<Checksum>,
}

/// The result of [`ReceiveService::commit`](super::ReceiveService::commit).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveCommit {
    /// The report of the session.
    pub report: ReceiveReport,
    /// The outcomes of the `CommitReply` that the host sends, in the order
    /// of [`ReceiveReport::refs`].
    ///
    /// The name of each outcome is the text that the client sent.
    pub reply: Vec<RefOutcome>,
}

/// A failure of one step after the transaction commit of a session.
///
/// The failure does not undo the transaction commit or the ref writes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReceiveWarning {
    /// The step that failed.
    pub step: ReceiveStep,
    /// A message for a human that states what failed.
    pub message: String,
}

/// The steps after the transaction commit of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiveStep {
    /// The build of a regenerated summary.
    SummaryBuild,
    /// The signing of a regenerated summary with a key of the policy.
    SummarySign,
    /// The write of a regenerated summary, of its signatures, or of its
    /// `.access` file, or the removal of the files of an item with no
    /// summary.
    SummaryWrite,
    /// The removal of the partial marker of one commit of the session.
    ///
    /// Each commit whose marker stays gets one warning. A failure of the open
    /// or of the sync of `state/` gives one warning for the whole removal.
    PartialMarker,
    /// The send of `CommitReply` to the client.
    ReplyNotDelivered,
}

/// How a session failed.
pub(super) enum Failure {
    /// A failure with a wire code. The session sends it to the peer, and the
    /// caller gets it as [`Error::Remote`].
    Wire(remote::Error),
    /// A failure on the server side. The session sends it to the peer as
    /// `internal`, and the caller gets it as it is.
    Internal(Error),
    /// A failure that the session does not report to the peer. It is an error
    /// of the stream, an end of file, or an abort by the client.
    Silent(Error),
}

/// Returns the failure of a codec error of the reader. An error of the
/// stream is silent, and every other error carries its wire code.
pub(super) fn codec(error: remote::Error) -> Failure {
    match error {
        remote::Error::Io(e) => Failure::Silent(Error::Io(e)),
        other => Failure::Wire(other),
    }
}

pub(super) fn aborted() -> Failure {
    Failure::Silent(Error::Remote(remote::Error::Aborted))
}

pub(super) fn out_of_order(msg: &Message) -> Failure {
    Failure::Wire(remote::Error::Protocol(format!(
        "{:?} is out of order",
        msg.kind()
    )))
}

/// Returns the next message of `reader`. An end of file at a frame boundary
/// is silent.
pub(super) async fn next<R: AsyncRead + Unpin>(
    reader: &mut FrameReader<R>,
) -> std::result::Result<Message, Failure> {
    match reader.read_message().await {
        Ok(Some(msg)) => Ok(msg),
        Ok(None) => Err(Failure::Silent(Error::Io(
            io::ErrorKind::UnexpectedEof.into(),
        ))),
        Err(e) => Err(codec(e)),
    }
}

/// Methods that receive a push session.
impl Repo {
    /// Runs one push session that reads `input` and writes the replies to
    /// `output`.
    ///
    /// The session reads `Hello`, then any number of `Have` messages and
    /// object streams, and then `Commit`. A message out of this order is
    /// `protocol`. After the transaction commit, the call returns a
    /// [`ReceiveReport`]. The call does not close `output`.
    ///
    /// The session runs under `policy` in each namespace. The call is
    /// [`receive_selected`](Repo::receive_selected) with a selection that
    /// gives `policy`.
    ///
    /// # Hello
    ///
    /// A `Hello` with `one-way` true is `protocol`. It opens a one-way stream,
    /// which [`Repo::receive_stream`] reads. Then the session runs the checks
    /// of [`check_hello`](super::ReceiveService::check_hello), in the order
    /// that it states. Then it runs the checks of `policy`, which are
    /// `ref-denied`:
    ///
    /// - The policy opens no push session: no allow item of a namespace has
    ///   `w`, `c`, `t`, or `d`.
    /// - A ref of `Hello` is a remote ref `REMOTE:NAME`.
    /// - A ref of `Hello` has no `r` in the
    ///   [rights](super::ReceivePolicy::rights) of the policy in the
    ///   namespace of the ref.
    ///
    /// All these checks run before the transaction opens.
    ///
    /// Each ref of `Hello` is in its own namespace. A plain `NAME` is the
    /// local ref under `refs/heads/`. `@ID:NAME` is the ref of the collection
    /// `ID` under `refs/mirrors/ID/`, or the local ref `NAME` when `ID` is
    /// the collection id of the repository. One session can read and write
    /// refs of more than one namespace. `HelloReply` gives each name as the
    /// client sent it.
    ///
    /// After the checks, the session opens a transaction. The transaction
    /// holds the repository lock shared until the session ends with no
    /// commit, or until the end of the transaction commit. The wait for
    /// the lock stops at `[core] lock-timeout-secs`. A `bare` repository is
    /// `mode-refused` unless the process runs as root, because only root can
    /// store the owner of each file.
    ///
    /// # Objects
    ///
    /// The reply to a `Have` has one bit for each object. The bit is set if
    /// neither the repository nor the session holds the object.
    ///
    /// An object stream stages each object in the transaction. Before the
    /// stage, the session verifies the checksum of the object and checks the
    /// content rules of the repository mode and of `policy`. The session reads
    /// and verifies an object that the repository or the session holds
    /// already, and then drops it.
    ///
    /// The session keeps each detached metadata object until `Commit`. All the
    /// detached metadata of the session has one byte cap,
    /// [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE). The read that takes
    /// the session past the cap is `limit-exceeded`.
    ///
    /// # Commit
    ///
    /// `Commit` runs the checks of the ref updates in this order:
    ///
    /// 1. The name of each ref (`invalid-ref`) and the form of the message
    ///    (`protocol`).
    /// 2. The size of `CommitReply` (`limit-exceeded`).
    /// 3. Each detached metadata object belongs to a commit of the session
    ///    (`protocol`). The session drops the dict of a held commit that
    ///    field 2 of a commit of the session, or of a held attachment below
    ///    it, names at any depth.
    /// 4. The rights of each update (`ref-denied`): an update that writes a
    ///    commit needs `w` or `t`. An update of `ostree-metadata` in the local
    ///    refs of a repository with a collection id is refused.
    /// 5. Each new commit, and the tree of each commit of the session, is
    ///    complete (`missing-objects`). Then the attachments of each staged
    ///    commit, the staged parents of a new commit included, and of each new
    ///    commit that the repository holds with a partial marker: each entry
    ///    of field 2 has a name that is not empty and a 32-byte checksum
    ///    (`protocol`), and each attachment is staged, a new commit, or held
    ///    complete (`missing-objects`). A staged attachment gets these checks
    ///    as a staged commit. For an attachment and a new commit that the
    ///    repository holds complete, the check reads field 2 from its commit
    ///    object, and each attachment that it names gets the same checks, one
    ///    level at a time. A defective entry in field 2 of such a held commit
    ///    is `internal`.
    /// 6. The ref binding and the collection binding of each new commit
    ///    (`binding-mismatch`), for each ref in its namespace. The ref binding
    ///    must hold the name of the ref, without the `@ID:` part. A commit
    ///    with no ref binding passes, and a commit with an empty list fails.
    ///    [`disable_verify_bindings`](super::ReceivePolicy::disable_verify_bindings)
    ///    skips this part. The collection binding must be the collection
    ///    `ID` of a ref `@ID:NAME`, or the collection id of the repository
    ///    for a local ref. A commit with no collection binding passes for a
    ///    local ref, and fails for a ref of another collection.
    /// 7. The signature verification of the policy (`signature-required`).
    ///    The verification applies to each new commit alone. A staged parent
    ///    and an attachment get no verification, unless an update names them.
    ///
    /// [`ReceiveService::commit`](super::ReceiveService::commit) runs the same
    /// checks. The errors section of its doc states the condition of each code.
    /// The first failed check ends the session, and the session publishes
    /// nothing.
    ///
    /// Checks 6 and 7 apply to a commit that the client built. A `Commit` with
    /// a [server commit](crate::remote::proto::ServerCommit) runs the checks of
    /// the section "Server commit" in place of this list.
    ///
    /// The commits of the session are the commits that the session staged and
    /// the new commits of the updates. The session does not stage a commit
    /// that the client sends and that the repository holds already. That commit
    /// is a commit of the session only if an update names it.
    ///
    /// After the checks, the session makes the staged objects durable. At the
    /// same time, it signs each new commit with each server key of the
    /// policy, each key once. A key that already signed the commit makes no
    /// signature. The session signs no other commit, a staged parent and an
    /// attachment included.
    ///
    /// # Under the update lock
    ///
    /// The session takes the update lock and reads the refs again. These cases
    /// are `ref-denied`:
    ///
    /// - A ref that is an alias.
    /// - A ref path that a ref write cannot replace.
    /// - Two updates where one update names a directory of the other.
    ///
    /// The session then checks that each ref is in the state that its update
    /// expects (`ref-mismatch`). An update with `t` and no `w` that writes a
    /// commit to a ref that is present is also `ref-mismatch`. A delete of a
    /// ref that is present needs `d` (`delete-denied`). A new commit must
    /// descend from the commit of the ref (`non-fast-forward`), unless the
    /// client sent `force` and the ref has `w` and `d`.
    ///
    /// The session merges the incoming detached metadata into the stored
    /// dicts. A stored dict can change after the read before the lock. In that
    /// case, the session drops each server signature whose key already signed
    /// the commit in the new merged dict. Then it writes the refs that change
    /// and commits the transaction under the lock.
    ///
    /// The transaction commit is not atomic. A failure in it can leave the
    /// detached metadata and some refs written.
    ///
    /// The policy can regenerate the summary of a repository with a
    /// collection id. If a ref then changes, the transaction also writes the
    /// refreshed anchor commit on `ostree-metadata`.
    ///
    /// # Server commit
    ///
    /// A `Commit` with a server commit holds no update and no `force`. The
    /// session runs these checks in this order:
    ///
    /// 1. The names (`invalid-ref`): the branch and each tag are refs, and a
    ///    local ref is not 64 lowercase hex characters, and each bound name
    ///    passes the refspec rule and has no `:`. Then the form of the message
    ///    (`protocol`): no update, no `force`, the branch and each tag are refs
    ///    of `Hello`, no ref occurs two times among them, the branch and each
    ///    tag are in one namespace, a commit can hold each metadata value
    ///    within the depth limit of 128 levels of containers, and no two
    ///    attachments have one name.
    /// 2. The size of `CommitReply` (`limit-exceeded`).
    /// 3. The session reads the full set of attachments: the attachments that
    ///    field 2 of the server commit names, then the attachments that field
    ///    2 of each of these names, one level at a time. It reads field 2 of a
    ///    staged commit, and of a held commit with no partial marker. A staged
    ///    commit of the set that does not parse, or that has a defective entry
    ///    in field 2, is `protocol`. A defective entry in field 2 of a held
    ///    commit of the set is `internal`. Then each detached metadata dict is
    ///    for a staged or a held commit of the set, and each staged commit is
    ///    in the set (`protocol`). If one of these two checks fails and the
    ///    repository marks a held commit of the set partial, the failure is
    ///    `missing-objects` for that commit, as in check 5.
    /// 4. The rights (`ref-denied`), each in the namespace of its ref: the
    ///    branch needs `c`, and each tag needs `t` or `w`. A branch or a tag
    ///    `ostree-metadata` in the local refs of a repository with a
    ///    collection id is refused.
    /// 5. Each commit of the set is staged or held (`missing-objects`, with
    ///    each absent commit listed in level order), and each held commit of
    ///    the set is complete (`missing-objects`, with no object listed).
    /// 6. The tree of the commit and the tree of each staged commit of the set
    ///    are complete (`missing-objects`).
    ///
    /// The bindings and the signature verification of the policy do not
    /// apply. The session drops the dict of a held commit of the set with no
    /// merge. The dict of a staged commit of the set merges into its stored
    /// dict with no signature, after the rule of `[ex-ostrya]
    /// keep-detached-related`. A merged dict over the size limit is
    /// `limit-exceeded`, before the hook of the host.
    ///
    /// Under the update lock, the session reads the branch and the tags, with
    /// the checks of the ref paths above. `orphan` on a branch that is present
    /// needs `d` (`non-fast-forward`), and a tag that is present is
    /// `ref-mismatch`. Then the session builds the commit. Its parent is the
    /// commit of the branch, or none with `orphan` or for an absent branch.
    /// Field 2 holds the attachments of the client, sorted by name in byte
    /// order. Its timestamp is the value of the client, else the system
    /// clock. The session signs the commit with each server key of the
    /// policy, and signs no attachment. It moves the branch, and creates each
    /// tag, in one transaction commit. A bound name gets no ref.
    /// `docs/en/format/extensions/push-session.md`, "Server commit", states the
    /// metadata of the commit.
    ///
    /// # After the transaction commit
    ///
    /// The session removes the partial marker of each commit of the session.
    /// If the policy regenerates the summary and a ref changed, the session
    /// builds the summary. It signs the built bytes with each summary key, and
    /// writes the summary. These steps run under the update lock.
    ///
    /// The session then releases the update lock, sends `CommitReply` to the
    /// client, and returns the report. If a step after the transaction commit
    /// fails, the session adds a [`ReceiveWarning`] to the report. The session
    /// does not send the warning to the client.
    ///
    /// If the send of `CommitReply` fails, the warning has the step
    /// [`ReceiveStep::ReplyNotDelivered`], and the call returns `Ok`.
    ///
    /// # Detached metadata merge
    ///
    /// The session merges each incoming detached metadata dict into the dict
    /// that the repository holds for the same commit. If `[ex-ostrya]
    /// keep-detached-related` of the repository is `false`, the session drops
    /// `ostrya.related` from the incoming dict before the merge. A value that
    /// the stored dict holds under `ostrya.related` stays. The merged dict
    /// holds the stored keys first, in the stored order. Then it holds each
    /// key that only the incoming dict holds, in the incoming order.
    ///
    /// - Under `ostree.gpgsigs`, `ostree.sign.ed25519`, `ostree.sign.spki`, and
    ///   `ostree.sign.dummy`, the value is the union of the two lists. The
    ///   union holds the stored blobs in the stored order. Then it holds each
    ///   incoming blob that is not byte-equal to a blob already in the list.
    ///   These four keys are the same in each build, whatever the signing
    ///   engines of the build.
    /// - A duplicate blob in the stored list stays. Two byte-equal incoming
    ///   blobs give one blob.
    /// - Under `ostrya.x509.chains` and `ostrya.x509.crls`, the value is the
    ///   union of the two lists by the same rule: the stored chains or CRLs,
    ///   then each incoming element that is not equal to an element already in
    ///   the list. Two chains are equal when they hold the same certificates in
    ///   the same order. A union of more than 16 chains or 16 CRLs fails the
    ///   session as `internal`, before the session publishes an object or
    ///   writes a ref.
    /// - In a session with hooks, a stored value stays under the key of a host
    ///   entry with [`keep_existing`](super::HostEntry::keep_existing) set. If
    ///   the stored dict does not hold that key, the merge adds the host entry
    ///   at the end, as for each other new key.
    /// - Under each other key, the incoming value replaces the stored value, at
    ///   the position of the stored key.
    /// - A key that only the stored dict holds stays.
    ///
    /// The object stream refuses an incoming dict as `protocol` in these
    /// cases:
    ///
    /// - The dict is not an `a{sv}`.
    /// - The dict holds one key twice.
    /// - The dict holds a signature value that is not an `aay`.
    /// - The dict holds `ostrya.x509.chains` as a value that is not an `aaay`,
    ///   or `ostrya.x509.crls` as a value that is not an `aay`.
    /// - The dict holds more than 16 different chains or more than 16
    ///   different CRLs.
    ///
    /// A merged dict whose serialized form is over
    /// [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) is `limit-exceeded`.
    ///
    /// # Errors
    ///
    /// Each error ends the session. The session sends a wire code to the
    /// client as an `Error` message, and the call returns it inside
    /// [`Error::Remote`]. The session sends each other error as `internal`,
    /// except the errors of the stream, which send nothing.
    ///
    /// - [`remote::Error::Protocol`] if a message comes out of order.
    /// - At `Hello`, the errors of
    ///   [`ReceiveService::hello`](super::ReceiveService::hello), other than
    ///   `Error::InvalidInput`. These include [`Error::LockTimeout`] for the
    ///   repository lock.
    /// - [`remote::Error::LimitExceeded`] if a `Have` holds more than
    ///   [`MAX_HAVE`](crate::remote::proto::MAX_HAVE) entries.
    /// - [`remote::Error::ChecksumMismatch`] if the bytes of an object do not
    ///   hash to its checksum.
    /// - [`remote::Error::ModeRefused`] if an object breaks the content rules of
    ///   the repository mode or of `policy`.
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if a content
    ///   object records the xattr `com.apple.provenance`. The kernel sets this
    ///   xattr on each file with its own value. The session sends
    ///   this error to the client as `internal`.
    /// - [`remote::Error::LimitExceeded`] if a metadata object is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE), or if the header of
    ///   a content object is larger than its limit.
    /// - [`remote::Error::LimitExceeded`] if a read passes one of the
    ///   [metadata budgets](super::ReceiveService#metadata-budgets).
    /// - [`remote::Error::Protocol`] if the payload of an object is malformed,
    ///   or if bytes follow the end of an object.
    /// - [`remote::Error::Protocol`] if two detached metadata objects name the
    ///   same commit, or if an incoming detached metadata dict is malformed.
    /// - The wire code of the frame decoder, if it refuses a frame.
    /// - [`remote::Error::Internal`] if the encoder refuses a reply.
    /// - At `Commit`, the errors of
    ///   [`ReceiveService::commit`](super::ReceiveService::commit), other than
    ///   the errors of steps in flight and of hooks. These include
    ///   [`Error::LockTimeout`] for the update lock and the errors of a stored
    ///   detached metadata dict.
    /// - [`remote::Error::Aborted`] if the client sends `Abort` or abandons an
    ///   object. The session sends nothing.
    /// - [`Error::Io`] of kind `UnexpectedEof` if `input` ends at a frame
    ///   boundary before `Commit`. The session sends nothing.
    /// - [`Error::Io`] if a read of `input` or a write to `output` fails before
    ///   `Commit` ends. The session sends nothing.
    /// - An I/O error from the file system, if a step of the transaction
    ///   fails.
    pub async fn receive<R, W>(
        &self,
        input: R,
        output: W,
        policy: &ReceivePolicy,
    ) -> Result<ReceiveReport>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
    {
        self.receive_selected(input, output, || Some(policy)).await
    }

    /// Runs one push session as [`receive`](Repo::receive) does, under the
    /// policy that `select` gives.
    ///
    /// The session calls `select` once, after the checks of
    /// [`check_hello`](super::ReceiveService::check_hello) and before the
    /// checks of the policy. A host selects the policy of the client group of
    /// the client, as
    /// [`ReceivePolicies::select`](super::ReceivePolicies::select) does. The
    /// policy applies to each ref of the session, in the namespace of the
    /// ref.
    ///
    /// # Errors
    ///
    /// - [`remote::Error::RefDenied`] if `select` gives `None`.
    /// - Each error of [`receive`](Repo::receive).
    pub async fn receive_selected<'p, R, W, S>(
        &self,
        input: R,
        output: W,
        select: S,
    ) -> Result<ReceiveReport>
    where
        R: AsyncRead + Unpin + Send,
        W: AsyncWrite + Unpin + Send,
        S: FnOnce() -> Option<&'p ReceivePolicy> + Send,
    {
        let mut session = Session {
            repo: self,
            reader: FrameReader::new(BufReader::with_capacity(STREAM_BUFFER, input)),
            writer: FrameWriter::new(BufWriter::with_capacity(STREAM_BUFFER, output)),
            core: None,
            buf: Vec::new(),
        };
        let failure = match session.run(select).await {
            Ok(report) => return Ok(report),
            Err(failure) => failure,
        };
        let error = match failure {
            Failure::Wire(e) => {
                session.send_error(e.to_message()).await;
                Error::Remote(e)
            }
            Failure::Internal(e) => {
                let msg = remote::Error::Internal(e.to_string()).to_message();
                session.send_error(msg).await;
                e
            }
            Failure::Silent(e) => e,
        };
        // Dropping the transaction removes its staging directory and releases
        // the repository lock.
        drop(session);
        Err(error)
    }
}

struct Session<'a, 'p, R, W> {
    repo: &'a Repo,
    reader: FrameReader<BufReader<R>>,
    writer: FrameWriter<BufWriter<W>>,
    /// The session, open from `Hello` on.
    core: Option<SessionCore<&'p ReceivePolicy>>,
    /// The chunk buffer of the object stream, shared by every object.
    buf: Vec<u8>,
}

impl<'p, R, W> Session<'_, 'p, R, W>
where
    R: AsyncRead + Unpin + Send,
    W: AsyncWrite + Unpin + Send,
{
    /// Runs the session until it commits or fails. `select` gives the policy
    /// of the session.
    async fn run(
        &mut self,
        select: impl FnOnce() -> Option<&'p ReceivePolicy>,
    ) -> std::result::Result<ReceiveReport, Failure> {
        match next(&mut self.reader).await? {
            Message::Hello(hello) => self.hello(hello, select).await?,
            other => return Err(out_of_order(&other)),
        }
        loop {
            match next(&mut self.reader).await? {
                Message::Have(names) => self.have(names).await?,
                Message::ObjectHeader(header) => self.objects(Some(header)).await?,
                Message::ObjectsEnd => self.objects(None).await?,
                Message::Commit(request) => return self.commit(request).await,
                Message::Abort => return Err(aborted()),
                other => return Err(out_of_order(&other)),
            }
        }
    }

    async fn reply(&mut self, msg: &Message) -> std::result::Result<(), Failure> {
        let sent = match self.writer.write_message(msg).await {
            Ok(()) => self.writer.flush().await,
            Err(e) => Err(e),
        };
        sent.map_err(|e| match e {
            remote::Error::Io(e) => Failure::Silent(Error::Io(e)),
            // A reply the codec refuses is a fault of the server, whatever
            // code the codec gives it.
            other => Failure::Wire(remote::Error::Internal(other.to_string())),
        })
    }

    /// Sends an `Error` message. The session ignores a failure to send it,
    /// because the peer can be gone.
    async fn send_error(&mut self, msg: remote::proto::ErrorMessage) {
        if self
            .writer
            .write_message(&Message::Error(msg))
            .await
            .is_ok()
        {
            let _ = self.writer.flush().await;
        }
    }

    fn core(&self) -> &SessionCore<&ReceivePolicy> {
        self.core.as_ref().expect("the session is open after Hello")
    }

    async fn hello(
        &mut self,
        hello: Hello,
        select: impl FnOnce() -> Option<&'p ReceivePolicy>,
    ) -> std::result::Result<(), Failure> {
        let (core, reply) = SessionCore::open(self.repo.clone(), select, None, 1, hello).await?;
        self.core = Some(core);
        self.reply(&Message::HelloReply(reply)).await
    }

    async fn have(&mut self, names: Vec<ObjectName>) -> std::result::Result<(), Failure> {
        let reply = self.core().have(names).await?;
        self.reply(&Message::HaveReply(reply)).await
    }

    /// Reads one object stream and replies `ObjectsReply`. `first` is `None`
    /// for a stream of no object.
    async fn objects(&mut self, first: Option<ObjectHeader>) -> std::result::Result<(), Failure> {
        let Session {
            reader, core, buf, ..
        } = self;
        let core = core.as_ref().expect("the session is open after Hello");
        let reply = core.objects(first, reader, buf).await?;
        self.reply(&Message::ObjectsReply(reply)).await
    }

    /// Commits the session and replies `CommitReply`. A reply that the
    /// session cannot send is a warning of the report.
    async fn commit(
        &mut self,
        request: CommitRequest,
    ) -> std::result::Result<ReceiveReport, Failure> {
        let core = self.core.take().expect("the session is open after Hello");
        let ReceiveCommit { mut report, reply } = core.finish(request).await?;
        let reply = Message::CommitReply(reply);
        let sent = match self.writer.write_message(&reply).await {
            Ok(()) => self.writer.flush().await,
            Err(e) => Err(e),
        };
        if let Err(e) = sent {
            report.warnings.push(ReceiveWarning {
                step: ReceiveStep::ReplyNotDelivered,
                message: e.to_string(),
            });
        }
        Ok(report)
    }
}

/// The future of a session can run on a thread pool.
const _: fn() = || {
    fn assert_send<T: Send>(_: T) {}
    let _ = |repo: &Repo, policy: &ReceivePolicy| {
        assert_send(repo.receive(futures_lite::io::empty(), futures_lite::io::sink(), policy))
    };
    let _ = |repo: &Repo, policy: &ReceivePolicy| {
        let select = move || Some(policy);
        assert_send(repo.receive_selected(
            futures_lite::io::empty(),
            futures_lite::io::sink(),
            select,
        ))
    };
};
