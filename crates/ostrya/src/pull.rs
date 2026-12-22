//! Pulls of refs and their objects from another repository.
//!
//! - [`Repo::pull_local`] reads a local repository directly.
//! - [`Repo::pull`] fetches from an HTTP remote, or over ssh from a remote
//!   with an ssh address. With the `s3` feature, it also fetches from a
//!   bucket repository at an `s3://` address. It reads a remote at a
//!   `file://` address as a local repository: it resolves the names as a
//!   pull from a remote does, and imports the objects as
//!   [`Repo::pull_local`] does.
//! - [`Repo::pull_with_session`] reads through a
//!   [`PullSession`](crate::remote::PullSession) that the caller opened,
//!   under a [`PullTrust`](crate::verify::PullTrust) that the caller gives.
//!   It reads no remote section of the config.
//! - [`Repo::pull_collection`] pulls the refs of a collection from the
//!   remotes that serve it. For each ref, it selects the remote with the
//!   newest commit, and pulls from that remote as [`Repo::pull`] does.
//!
//! The pulls share [`PullOptions`], [`PullFlags`], [`PullStats`], the
//! ref-binding check, and the `.commitpartial` markers. [`PullVerify`] holds
//! the signature policy of each pull other than [`Repo::pull_with_session`].
//!
//! The sections from "Concurrency" to "Absent files" apply to a pull from a
//! remote: [`Repo::pull`], [`Repo::pull_with_session`], and
//! [`Repo::pull_collection`]. They do not apply to a remote at a `file://`
//! address, which has the import rules of [`Repo::pull_local`].
//!
//! # Commit state
//!
//! The pull writes a zero-length `state/<commit>.commitpartial` marker for
//! each commit before it stores the commit object. It removes the marker
//! after the objects of the commit are published. So an interrupted pull
//! leaves the commit marked partial. A local pull writes no marker for a
//! commit that this repository holds complete.
//!
//! Two kinds of pull keep the marker in place, as the `ostree` command
//! does:
//!
//! - a [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull, which did not fetch
//!   the content of the commit.
//! - a pull with [`subpaths`](PullOptions::subpaths), which took part of
//!   the content.
//!
//! A pull of a revision chain operand decides for each commit if the
//! commit becomes complete. It writes the marker of each commit of the path
//! that this repository does not hold complete. The base commit and each
//! commit between the base and the final commit keep their markers, unless
//! another operand of the pull takes the commit complete. The final commit
//! and its attachments lose their markers. Under `COMMIT_ONLY`, each commit
//! of the path keeps its marker. The pull writes no marker for a commit that
//! this repository holds complete before the pull, and such a commit stays
//! complete.
//!
//! The pull does not write over an entry that is present at the name of a
//! marker. So the one-byte state that fsck writes stays after a pull over
//! the commit that it marked. The pull makes `state/` if it is absent. A
//! symlink or an entry that is not a directory at `state` fails the pull
//! with [`Error::InvalidFormat`] before it stages an object of the commit.
//!
//! If a pull returns an error, it removes the marker of each commit that it
//! marked and that this repository does not hold. Two pulls that mark one
//! commit share its marker, and a pull in flight needs the marker of a commit
//! that it did not publish yet. So the pull first makes one attempt to take
//! the repository lock [`Exclusive`](crate::LockKind::Exclusive), after its
//! transaction released the lock, and holds it for the removal. If another
//! holder has the lock, for example another transaction, or if the attempt
//! fails, the markers stay. Such a marker of an absent commit has no effect,
//! and a later [`prune`](Repo::prune) removes it. If `[core] locking` is
//! `false`, the pull removes the markers with no lock, and can then remove a
//! marker that another pull needs.
//!
//! A commit that this repository holds keeps its marker, which the pull found
//! in place over a partial commit.
//!
//! # Marker durability
//!
//! The markers follow the `fsync` rule of the transaction of the pull:
//! `[core] fsync`, or `false` with
//! [`disable_fsync`](PullOptions::disable_fsync). With `fsync`, the pull
//! syncs `state/` after the create of each marker, and syncs `state/` one
//! time after the removal of its markers. It syncs no marker content,
//! because a marker of a pull has no content.
//!
//! The pull writes each marker before [`Transaction::commit`]. So the
//! `syncfs` at the start of publication makes the marker durable before the
//! first object rename, also with no `fsync`. A staged object enters
//! `objects/` in that rename, so no staged object is reachable before the
//! marker that guards it is durable.
//!
//! A local pull writes all its markers before the first import, and so does
//! [`Repo::pull`] of a remote at a `file://` address. Each other pull from a
//! remote writes the marker of each commit in the step that fetched that
//! commit.
//!
//! The removal of the markers is the last operation of the pull. The pull
//! removes all its markers in one pass, also when the removal of one marker
//! fails, and then returns the first error. The removal unlinks a symlink
//! or a FIFO at the name of a marker, and the target of a symlink stays. A
//! directory at the name of a marker gives [`Error::Io`] with `EISDIR`.
//! With no `fsync`, a crash right after a successful pull can leave a marker
//! on a complete commit. This costs availability, and the integrity of the
//! repository stays. Checkout refuses the commit until the next pull of it,
//! or a prune of it, clears the marker.
//!
//! # Concurrency
//!
//! A pull from a remote keeps as many steps in flight as its session admits:
//! [`PullSession::max_outstanding`](crate::remote::PullSession::max_outstanding).
//! [`Repo::pull`] gives the session the limit of
//! [`max_outstanding_fetches`](PullOptions::max_outstanding_fetches). If the
//! value is `None`, an HTTP pull keeps up to
//! [`max_outstanding`](crate::fetch::FetcherOptions::max_outstanding) of its
//! endpoint, and a pull over ssh keeps up to 8. Each step fetches one object
//! and stores it. The pull fills a free step from a plan of three classes, in
//! this order and with the matching fetch priority:
//!
//! - the commits: the requested tips, and their parents under
//!   [`depth`](PullOptions::depth)
//! - the scan: the dirtree and dirmeta objects that the walk waits for
//! - the content: the file objects, which nothing waits for
//!
//! The parts of a static delta drain after the commits and before the
//! scan. This drain order sets the order of the requests of a pull. The
//! fetcher admits as many requests at once as the pull has steps.
//!
//! A step has one fetch outstanding at a time over HTTP, so the admission
//! gate never queues a request of one pull. The walk of a revision chain is
//! the exception. It gets one commit at a time, and sends the requests of the
//! `.commitmeta` and of the commit object together. A fetcher that admits one
//! request at a time then queues the second of the two. If more callers share
//! a [`Fetcher`] than it admits, the priority of a class sets the order.
//!
//! With more than one step, the request order is not fixed: when a step
//! finishes, the free step takes the next queued object. The set of
//! requests and the class order are fixed.
//!
//! # Write permits
//!
//! A content step takes one of three write permits when the response head
//! arrives. It holds the permit for the whole body:
//!
//! - the read of the archive header.
//! - the payload stream into the object store.
//! - the read that finds the end of the stream.
//!
//! So a fast remote puts at most three concurrent writers on the
//! destination file system.
//!
//! The step takes the permit before it reads the body. So a wait for a
//! permit does not count against the progress clock of the fetcher. This
//! clock measures the silence since a read asked for bytes. The header
//! usually arrives in the first frame, so the permit spans that frame, the
//! payload, and the byte that ends the stream.
//!
//! A body that waits for a permit holds the bytes that it received,
//! unread. Over HTTP/2 these bytes are flow-control credit. The fetcher
//! gives a connection one stream window for each request that it admits.
//! So a waiting body holds its own credit, and the metadata stream that a
//! scan waits for receives over its own window.
//!
//! The stream source takes no write permit. Its session streams one body at a
//! time, and the depth of the pipeline bounds the stores that finish after
//! the end of their body.
//!
//! # Memory
//!
//! A content object streams into the object store through the 128 KiB
//! read buffer of its step. The step buffers the header alone, which
//! `MAX_FILE_HEADER_SIZE` caps at 1 MiB. All objects that a step stores
//! share its read buffer, from the remote or from a localcache repository.
//! Each object in flight also allocates the 16 KiB through which the
//! decoder reads its compressed input.
//!
//! The pull reads a metadata object (a commit, a dirtree, a dirmeta, or a
//! `.commitmeta`) whole, under the 128 MiB cap of the format,
//! [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE). The size of the buffer
//! comes from the length that the remote declares. A step holds one such
//! buffer, and the step of a commit holds two: the commit and its
//! `.commitmeta`.
//!
//! The metadata that a pull holds is at most two times that cap times the
//! step count.
//!
//! # Connections
//!
//! After the payload, a content step of an HTTP pull reads its response to
//! the end. One byte is enough, because nothing follows the final DEFLATE
//! block of an object. This read returns the connection to the pool.
//! HTTP/1.1 carries one request at a time, so a pull uses up to one
//! connection for each step.
//!
//! Bytes after the payload fail the pull. The stored form of a symlink has
//! the same rule.
//!
//! # Retries
//!
//! If a request of an HTTP pull fails with a retryable failure, the pull
//! sends it again, up to
//! [`max_retries`](crate::fetch::FetcherOptions::max_retries) times of the
//! endpoint. [`resolve_pull`](crate::endpoint::resolve_pull) sets 5. A body can
//! fail in transit: a cut connection, a silent peer, or a transfer slower
//! than the low-speed rule. Then the pull fetches it again from its first
//! byte. Each refetch spends one repeat of the same count.
//!
//! The bytes of the failed read stage nothing, and the pull removes their
//! temp file before the refetch. The pull does not fetch a body again if
//! it refused the body for its content. An object that spends the count
//! fails its step, and the first failed step ends the pull.
//!
//! # Absent files
//!
//! A pull reads some files of a remote as optional files. If the remote
//! does not serve an optional file, the file is absent, and the pull
//! continues without it. Over HTTP, a 403, a 404, and a 410 mark an
//! optional file absent, by the rule of
//! [`is_absent_status`](crate::remote::session::is_absent_status). A remote
//! that keeps files from a client can answer 403 for a file that it does
//! not hold. The optional files are:
//!
//! - `summary.sig` and `summary`
//! - the ref listing `_ostrya/refs/v1` of an ostrya server
//! - a ref file that the pull reads with no summary verification: of a
//!   remote with no summary, or for a ref that the summary does not list
//! - the delta index of a commit, and a superblock that the pull asks for
//!   by name
//! - the `.commitmeta` of a commit
//! - a parent under [`depth`](PullOptions::depth)
//! - the root of a run of attachments. If no other source holds an absent
//!   root, the pull fails with [`Error::InvalidRelations`].
//! - the commit object of a commit operand in the probe of
//!   [`Repo::pull_collection`]
//!
//! These rules apply to the other files:
//!
//! - A 404 alone marks `config` absent, and the pull then reads the remote
//!   as `archive`. A 403 and a 410 for `config` stop the pull with
//!   [`Error::HttpStatus`]. The pull reads `[core] collection-id` and
//!   `indexed-deltas` from `config`, so a `config` that the pull cannot read
//!   can put an `@ID:NAME` ref at the wrong place.
//! - A commit, a dirtree, a dirmeta, and a content object that the pull
//!   needs are required objects. A 404 for a required object gives
//!   [`Error::ObjectNotFound`]. A 403 and a 410 give [`Error::HttpStatus`],
//!   so the message names the status and the URL. A delta part gives
//!   [`Error::HttpStatus`] for each status.
//! - A 401 and each status that is not in the rule give an error, for each
//!   file.
//!
//! An absent ref file gives [`Error::RefNotFound`]. A policy that needs a
//! file fails when the file is absent, with the message of an absent file.
//! For example, `sign-verify-summary=true` and a 403 for `summary.sig` give
//! [`Error::Signature`] with the text `summary verification is enabled, but
//! no summary.sig is published`.
//!
//! `ostrya serve` answers 403 to a client that it refuses, also for
//! `config`. So [`Repo::pull`] gives one of two errors to such a client:
//!
//! - [`Error::HttpStatus`] 403 at `config`, with no summary policy.
//! - [`Error::Signature`] with the text `summary verification is enabled,
//!   but no summary is published`, under `gpg-verify-summary=true` or
//!   `sign-verify-summary=true`. The pull checks the summary before it reads
//!   `config`. A pull whose operands each name a commit reads no summary,
//!   and gives [`Error::HttpStatus`] 403.
//!
//! [`Repo::pull_collection`], [`Repo::remote_list_collection_refs`], and
//! [`Repo::remote_fetch_summary`] read the ref listing, `summary.sig`, and
//! `summary` of such a remote as absent files.
//!
//! The rule has a cost: a remote can answer 403 for a file that it holds.
//! For example, `ostrya serve` verifies a client certificate that a trusted
//! proxy forwards at each request. If the certificate expires during a
//! pull, each later request gets 403. A parent under
//! [`depth`](PullOptions::depth) that gets such an answer ends the chain. A
//! `.commitmeta` that gets such an answer is absent, and the pull stores no
//! detached metadata for the commit. The pull then succeeds if no policy
//! needs the file.
//!
//! # Bucket repository
//!
//! With the `s3` feature, [`Repo::pull`] reads a bucket repository at an
//! `s3://` address, and [`resolve_pull`](crate::endpoint::resolve_pull)
//! gives its endpoint. The pull is an HTTP pull through a fetcher that signs
//! each request with AWS Signature Version 4. The fetcher has one mirror,
//! the URL of the bucket repository, and follows no redirect.
//!
//! [`Repo::pull`] and [`Repo::remote_fetch_summary`] read `summary.sig`,
//! `summary`, and `config` through the bucket client of `ostrya-remote`,
//! which shares the fetcher of the pull. The bucket client asks for
//! `summary.sig` first. If the fetcher admits two requests at once, the
//! bucket client keeps the requests of `summary.sig` and `summary` in
//! flight together. The bucket client reads the S3 error document of a
//! failed request:
//!
//! - It reads `summary.sig` and `summary` with `Bucket::get_for_pull`. A 404
//!   with the code `NoSuchKey` or with no S3 code, and a 403 with the code
//!   `AccessDenied`, mark the file absent.
//! - It reads `config` with `Bucket::get`, where a 403 is an error.
//! - A 403 with another code is an error. So a wrong secret key gives
//!   [`Error::Remote`] with the S3 code `SignatureDoesNotMatch` at the first
//!   read, and an absent bucket gives an error at the first read.
//!
//! The fetcher reads each other file by the rules of "Absent files". S3
//! answers a 403 `AccessDenied` for an absent key to a caller with no
//! `s3:ListBucket` on the bucket. So the credentials of the pull need the
//! permission `s3:GetObject` alone. A key that holds an object that the
//! credentials cannot read is absent to the pull, and the pull continues
//! without it if no policy needs it.
//!
//! The signed fetcher keeps no body of an error response, so it reads a 403
//! for an optional file as an absent file, whatever its S3 code. A 403 that
//! comes from a change during the pull then marks a file absent that the
//! bucket holds. Examples are `InvalidAccessKeyId` when the access key is
//! removed during the pull, and `RequestTimeTooSkewed` when the clock of the
//! host drifts. For a parent under [`depth`](PullOptions::depth), the chain
//! ends there. For a `.commitmeta`, the pull stores no detached metadata for
//! the commit. The pull then succeeds if no policy needs the file.
//!
//! Credentials that S3 accepts and that cannot read the bucket, for example
//! credentials with no read permission or of another account, get 403
//! `AccessDenied` for each key. [`Repo::pull`] then fails at `config` with
//! [`Error::Remote`], or with the [`Error::Signature`] of an absent summary
//! under a summary policy. [`Repo::remote_fetch_summary`] reads the bucket
//! as a remote with no summary, so `ostrya remote summary` and `ostrya
//! remote refs` report a remote with no summary. [`Repo::pull_collection`]
//! skips the bucket with a
//! [`RemoteSkipped`](crate::CollectionPullEvent::RemoteSkipped) event.
//!
//! A session that the caller opens for [`Repo::pull_with_session`] reads
//! `summary.sig`, `summary`, and `config` through its fetcher. Over an S3
//! session, it reads a 403 for an optional file as an absent file, whatever
//! its S3 code. So a wrong key fails at `config` with [`Error::HttpStatus`]
//! 403. Under a summary policy, it fails before `config`, with
//! [`Error::Signature`] and the text `summary verification is enabled, but
//! no summary is published`.
//!
//! The pull never asks a bucket repository for `_ostrya/refs/v1`.
//! [`Repo::pull_collection`] reads the refs of a remote at an `s3://`
//! address from its `summary` alone, through the bucket client, and skips a
//! bucket repository with no `summary`.
//!
//! [`Fetcher`]: crate::fetch::Fetcher

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use futures_lite::AsyncReadExt;
use ostrya_core::{
    Checksum, Commit, ContentHasher, DirTree, ObjectName, ObjectType, Ref, RepoMode, Value,
};

use crate::config::repo;
use crate::error::{Error, Result, io_error};
use crate::file::FileKind;
use crate::refs::{ref_relpath, refspec_ref};
use crate::related::{self, RelatedRule};
use crate::repo::Repo;
use crate::repo_fs::{FsError, FsResultExt, Publish, RepoDir, RepoLayout, RootFile};
use crate::summary::AdvertisedDelta;
use crate::transaction::Transaction;
use crate::traverse::reaches_at_least;
use crate::verify::Payload;
use crate::write::FileMeta;

mod attachment;
mod chain;
mod collection;
mod delta;
pub(crate) mod drive;
#[doc(hidden)]
pub mod http;
mod local_chain;
mod source;
mod subpath;
mod verify;

pub(crate) use collection::collection_refs;
pub use collection::{
    CollectionPullChain, CollectionPullEvent, CollectionPullOptions, CollectionPullRef,
    CollectionPullStats,
};
use subpath::{Scope, Subpaths};

/// The chunk size of a streamed read of the payload of a content object.
const READ_CHUNK: usize = 128 * 1024;

/// The flags of a pull.
///
/// A bit set of the flag constants. Combine flags with `|`, and test a flag
/// with [`contains`](PullFlags::contains).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PullFlags(u32);

impl PullFlags {
    /// The empty flag set.
    pub const NONE: PullFlags = PullFlags(0);
    /// The verification of the checksum of each imported object against its
    /// name.
    ///
    /// A mismatch fails a local pull with [`Error::ChecksumMismatch`]. The flag
    /// is off by default, as in the `ostree` command: a local source is
    /// trusted, and the pull links its objects without a read.
    /// [`Repo::pull_local`] states the reads that the flag adds.
    /// [`Repo::pull`] and [`Repo::pull_collection`] read the flag for a
    /// remote at a `file://` address, and turn it on if the trust of the
    /// remote checks the signatures of the commits or of the summary. Each
    /// other pull from a remote hashes each object that it stores, and
    /// ignores the flag.
    pub const UNTRUSTED: PullFlags = PullFlags(1 << 0);
    /// The import of the commit objects alone.
    ///
    /// The pull does not walk the trees, and it keeps the `.commitpartial`
    /// marker of each commit. A pull takes no attachment under this flag.
    ///
    /// With a revision chain operand, [`Repo::pull`],
    /// [`Repo::pull_with_session`], and [`Repo::pull_local`] fetch the commit
    /// objects of the path of the revision chain under this flag, and no
    /// other commit. This is a discovery, as [`Repo::pull`] and
    /// [`Repo::pull_local`] state in "Revision chains". Without the flag, the
    /// pull also completes the final commit of the path.
    pub const COMMIT_ONLY: PullFlags = PullFlags(1 << 1);
    /// The refusal of a regular file whose logical mode has bits outside
    /// `0775`.
    ///
    /// The flag refuses a world-writable, setuid, setgid, or sticky file with
    /// [`Error::Pull`]. A symlink is exempt. Each pull applies the check: to a
    /// local import, to a fetched loose object, and to the objects that a
    /// static delta part produces. A `bare-user-only` destination applies a
    /// stricter rule with or without this flag, as [`Repo::pull_local`] states.
    pub const BAREUSERONLY_FILES: PullFlags = PullFlags(1 << 2);
    /// The skip of the `ostree.ref-binding` check.
    ///
    /// Without this flag, the pull checks that the `ostree.ref-binding` list of
    /// each pulled commit names the ref that the pull reads. A commit with no
    /// binding key passes. A commit with a list that does not name the ref
    /// fails the pull with [`Error::Pull`]. The flag does not skip the
    /// collection-binding check of an `@ID:NAME` name in a pull without
    /// [`no_ref_writes`](PullOptions::no_ref_writes) ([`Repo::pull_local`],
    /// [`Repo::pull`]). It does not skip the collection-binding check of a
    /// commit operand of [`Repo::pull`] and of [`Repo::pull_local`].
    /// [`Repo::pull_collection`] refuses this flag, because it always checks
    /// the bindings. To pull a tip with no
    /// collection binding, set
    /// [`CollectionPullOptions::allow_unbound`](crate::CollectionPullOptions::allow_unbound).
    pub const DISABLE_VERIFY_BINDINGS: PullFlags = PullFlags(1 << 3);
    /// A copy of each object, with no hardlink.
    ///
    /// An import from a source on another file system copies each object
    /// without this flag too. The pull copies a content object through its
    /// header, so the object gets the inode policy of this repository.
    pub const FORCE_COPY: PullFlags = PullFlags(1 << 4);
    /// A mirror of a remote: the refs of the remote in their collections,
    /// and a copy of the summary.
    ///
    /// [`Repo::pull`] writes a plain name as a ref of the collection that the
    /// summary of the remote states, and as a local ref under `refs/heads/`
    /// if the summary states no collection id. It writes an `@ID:NAME` name
    /// as without this flag, and a `NAME@CHECKSUM` operand as the local ref
    /// `refs/heads/NAME`. If [`refs`](PullOptions::refs) is empty, the
    /// pull takes each ref that the summary of the remote lists, in field 0
    /// and in its collection map. If the pull takes each such ref, it copies
    /// the `summary` and `summary.sig` bytes of the remote to this
    /// repository. [`Repo::pull`] states the rules in "Refs". The rules
    /// apply to a remote at a `file://` address too.
    ///
    /// [`Repo::pull_local`] ignores this flag. It writes the pulled refs under
    /// the prefix that [`remote`](PullOptions::remote) names, or as local refs
    /// if that is `None`. It writes the ref of an `@ID:NAME` name as the
    /// collection ref of `ID`, whatever `remote` is. An empty
    /// [`refs`](PullOptions::refs) list takes each ref of the source under
    /// `refs/heads`.
    pub const MIRROR: PullFlags = PullFlags(1 << 5);

    /// Returns the empty flag set.
    pub const fn empty() -> PullFlags {
        PullFlags(0)
    }

    /// Returns `true` if each bit of `other` is set in `self`.
    pub const fn contains(self, other: PullFlags) -> bool {
        self.0 & other.0 == other.0
    }

    /// Returns the raw bits.
    pub const fn bits(self) -> u32 {
        self.0
    }
}

impl std::ops::BitOr for PullFlags {
    type Output = PullFlags;

    fn bitor(self, rhs: PullFlags) -> PullFlags {
        PullFlags(self.0 | rhs.0)
    }
}

impl std::ops::BitOrAssign for PullFlags {
    fn bitor_assign(&mut self, rhs: PullFlags) {
        self.0 |= rhs.0;
    }
}

/// The commit that the timestamp of a fetched tip is compared against.
///
/// A pull refuses a tip that moves a ref back in time, so a downgrade cannot
/// arrive as an ordinary update. The pull refuses only a strictly older
/// timestamp: an equal timestamp passes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum TimestampCheck {
    /// No check.
    #[default]
    Off,
    /// The commit that the ref names in this repository now.
    ///
    /// The check reads the ref that the pull writes. Under the
    /// `[core] collection-id` of this repository, a collection pull reads
    /// `refs/heads/<name>`, the path that [`Repo::resolve_ref_tip`] reads.
    ///
    /// A ref that this repository does not hold passes.
    ///
    /// A `CHECKSUM` operand of a pull from a remote has no ref. The pull
    /// refuses it under this check with [`Error::InvalidInput`], before the
    /// first request.
    CurrentRef,
    /// A given commit.
    ///
    /// A pull from a remote that has at least one target reads the commit one
    /// time, so this repository must hold it. This includes [`Repo::pull`] of
    /// a remote at a `file://` address. The pull reads it after the
    /// `summary`, the `config`, and the ref files of the remote, and before it
    /// fetches a delta index, a static delta superblock, a `.commitmeta`, or
    /// an object. If this repository does not hold the commit, the pull fails
    /// with [`Error::ObjectNotFound`] at that point. A pull with no target
    /// reads no commit. The check applies to each target, the commit of a
    /// `CHECKSUM` operand included. [`Repo::pull_local`] makes no timestamp
    /// check and reads no commit.
    Rev(Checksum),
}

/// The signature policy of a pull.
///
/// Each field overrides the remote config key of the same name. If a field is
/// `None`, the pull takes the value from the `[remote "NAME"]` section of the
/// remote:
///
/// - `gpg-verify`, default `true`.
/// - `gpg-verify-summary`, default `false`.
/// - `sign-verify` and `sign-verify-summary`, both default off.
///
/// [`Repo::pull`] applies these defaults also to a remote that the config
/// does not describe. [`Repo::pull_local`] reads the section of the remote
/// that [`PullOptions::remote`] names. If the local pull names no remote, or
/// the config has no section for the remote, a `None` field gives no check.
/// The `pull-local` command of `ostree` reads none of these keys.
///
/// A `Some` field sets the policy whatever the config says, so `Some(false)`
/// turns a configured check off. `Some(true)` on a sign-api field selects
/// each engine of this build, as `sign-verify=true` does.
///
/// The keys come from the config section of a remote. If a pull names no
/// remote and asks for a verification, it fails with [`Error::Pull`] before
/// it fetches anything. With [`PullOptions::trust_group`], a local pull that
/// names no remote takes its commit keys from the trust group, and refuses a
/// summary field `Some(true)` with [`Error::Pull`].
///
/// A remote with the key `trust=NAME` takes its commit policy from the trust
/// group `[ex-ostrya trust "NAME"]`, and each pull reads the key.
/// [`PullOptions::trust_group`] names a trust group for one pull, and wins
/// over the key. With a trust group, the pull refuses `Some(true)` in
/// [`gpg`](PullVerify::gpg) and in [`sign`](PullVerify::sign) with
/// [`Error::InvalidInput`]. `Some(false)` in one of the two fields turns that
/// commit axis of the group off. The two summary fields override the summary
/// keys of the remote, as they do without a trust group.
/// [`PullTrust::from_remote`](crate::verify::PullTrust::from_remote) states
/// the rules of the remote keys beside `trust`.
///
/// # Keys
///
/// - GPG: the trusted set of the remote. The set holds the keyring of the
///   remote and the keyrings that `gpgkeypath` names. The keyring of the
///   remote is the `<remote>.trustedkeys.gpg` of the repository, or, only
///   when that file is absent, the `<remote>.trustedkeys.gpg` of the remotes
///   directory of the handle ([`Repo::remotes_dir`]). The global trusted
///   directory takes part only when neither `<remote>.trustedkeys.gpg`
///   exists. On a file system that does not tell apart names that differ
///   only in letter case or in Unicode normalization, as on macOS, a
///   keyring file whose stored name differs from `<remote>.trustedkeys.gpg`
///   is the keyring of another remote. The GPG check then fails with
///   [`Error::Signature`], which names both entries, and reads no key of
///   that file.
/// - The sign api: a value of `sign-verify` is a boolean or a list of engine
///   names. The keys of an engine are its `verification-<engine>-key` and
///   `verification-<engine>-file` entries and the system key store, less the
///   revoked set of the store.
/// - A trust group: the commit keys are the keys that the group names, and
///   nothing else. The repository keyring `<repo>/<remote>.trustedkeys.gpg`,
///   the keyring of the remotes directory, the global trusted directory, and
///   the system key store do not verify a commit of a remote with `trust`.
///   So the keys that a GPG import for the remote writes to the repository
///   keyring do not apply to its commits. The GPG check of the summary still
///   reads these sources.
///
/// The GPG axis and the sign-api axis are independent. If a policy asks for
/// both, the pull verifies both. In the sign-api axis, one engine that
/// reports a valid signature is sufficient, so `sign-verify=ed25519;spki`
/// accepts a commit signed by either engine. The `ostree` command does the
/// same.
///
/// # When the pull verifies
///
/// The pull verifies the summary when it has the summary and its signature.
/// The verification comes before the pull reads the refs or the deltas of
/// the summary. If the policy covers the summary and the source has no
/// `summary` or no `summary.sig`, the pull fails with [`Error::Signature`].
/// A pull whose names are all commit operands reads no summary, and the
/// policy of the summary does not apply to it. The rule applies to a pull
/// from a remote, to [`Repo::pull_local`], and to each remote of
/// [`Repo::pull_collection`], as it states in "Commit operands".
///
/// The policy belongs to the pull. The pull verifies each target, each
/// parent that a depth pull follows, and each commit of a chain of static
/// deltas, also a commit that this repository already holds. It verifies no
/// attachment, unless the attachment also has one of these roles. The section
/// `# Attachments` of [`Repo::pull`] states the reason. A commit that fails
/// the policy fails the pull with [`Error::Signature`].
///
/// A pull from a remote verifies a commit outside a chain of static deltas in
/// the step that fetched it. The verification comes before the pull stages
/// the bytes and before it requests the tree.
///
/// With a [`static_deltas`](PullOptions::static_deltas) list, discovery
/// verifies each commit of a chain before the transaction opens. It reads the
/// commit from the superblock of its step, so it fetches no `.commit` object.
///
/// - An intermediate commit that no requested ref names gets the signature
///   checks alone. Discovery makes no ref-binding check and no timestamp
///   check on it. So a chain can go through a commit whose ref binding names
///   another ref.
/// - A target commit gets the signature checks. Then it gets the ref-binding
///   check and the timestamp check of each requested ref that names it, in
///   the order of the refs.
/// - If a requested ref names an intermediate commit, discovery also makes
///   the ref-binding check and the timestamp check of that ref.
///
/// [`Repo::pull_local`] makes no timestamp check.
///
/// A commit that discovery refuses costs the superblocks and the
/// `.commitmeta` files that discovery fetched, and the pull fetches no part.
/// The pull does not verify a commit of a chain a second time. If the last
/// plan of discovery drops a commit, the commit gets its checks when the pull
/// fetches it.
///
/// The pull verifies the superblock of the static delta of a target before it
/// fetches a part of the delta. For a chain, discovery verifies the superblock
/// of each step before it verifies the commit of the step. Only the sign-api axis
/// applies to a superblock, because a static delta carries sign-api
/// signatures alone. A superblock with no signature of an engine of the
/// policy passes, and the commit that the delta gives still gets its checks.
/// The removal of a signature from a delta thus gives no gain: the delta map
/// of the summary or of the delta index names the superblock by its digest,
/// the superblock names each object that the delta gives, and the commit gets
/// the checks of its role.
/// If each such signature of a superblock is from a key that is not trusted,
/// the pull fails with [`Error::Signature`].
///
/// The pull verifies no superblock of the static delta of an attachment. The
/// superblock gives the attachment commit, and field 2 names that commit by
/// its checksum. The pull compares the checksum of the commit that the
/// superblock gives with that checksum. An attachment that is also a target,
/// or that a chain of static deltas makes, keeps the checks of that role.
///
/// A local pull verifies the commits and the summary before the transaction
/// opens, so a source that the policy refuses imports nothing.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PullVerify {
    /// A GPG signature on each commit that the pull verifies, from a trusted
    /// keyring of the remote.
    ///
    /// `# When the pull verifies` names these commits.
    pub gpg: Option<bool>,
    /// A GPG signature on the summary of the remote, from the same keyrings.
    ///
    /// The commit of each ref then comes from the checked summary, and the
    /// pull reads no ref file.
    pub gpg_summary: Option<bool>,
    /// A sign-api signature on each commit that the pull verifies, from a
    /// trusted key.
    ///
    /// `# When the pull verifies` names these commits. A trusted key comes
    /// from the config of the remote or from the system key store.
    pub sign: Option<bool>,
    /// A sign-api signature on the summary of the remote, from a trusted key.
    ///
    /// The commit of each ref then comes from the checked summary, and the
    /// pull reads no ref file.
    pub sign_summary: Option<bool>,
}

/// The options of a pull.
///
/// The defaults give the behavior of [`Repo::pull_local`]. Each field that
/// only a pull from a remote reads defaults to the behavior of a local pull.
///
/// # Fields for each kind of pull
///
/// - Each pull reads [`refs`](PullOptions::refs),
///   [`remote`](PullOptions::remote),
///   [`no_ref_writes`](PullOptions::no_ref_writes),
///   [`flags`](PullOptions::flags), [`depth`](PullOptions::depth),
///   [`localcache_repos`](PullOptions::localcache_repos),
///   [`disable_fsync`](PullOptions::disable_fsync),
///   [`per_object_fsync`](PullOptions::per_object_fsync),
///   [`disable_static_deltas`](PullOptions::disable_static_deltas),
///   [`require_static_deltas`](PullOptions::require_static_deltas),
///   [`static_deltas`](PullOptions::static_deltas),
///   [`verify`](PullOptions::verify), and
///   [`trust_group`](PullOptions::trust_group).
/// - [`Repo::pull_collection`] takes the collection id as an argument, and
///   states the fields that it refuses.
/// - A pull from a remote also reads [`subpaths`](PullOptions::subpaths),
///   [`overrides`](PullOptions::overrides),
///   [`max_outstanding_fetches`](PullOptions::max_outstanding_fetches),
///   [`timestamp_check`](PullOptions::timestamp_check), and
///   [`progress`](PullOptions::progress). [`Repo::pull_local`] refuses
///   `subpaths`.
/// - [`Repo::pull`] of a remote at a `file://` address reads `subpaths`,
///   `overrides`, and `timestamp_check`. It does not read
///   `max_outstanding_fetches` and `progress`.
/// - [`Repo::pull_with_session`] refuses an empty `refs`, a `verify` other
///   than the default, a set `trust_group`, `overrides` other than the
///   default, and a set `max_outstanding_fetches`.
/// - [`Repo::pull`], [`Repo::pull_with_report`],
///   [`Repo::pull_with_session`], [`Repo::pull_local`],
///   [`Repo::pull_local_with_report`], and [`Repo::pull_collection`] read
///   [`on_step`](PullOptions::on_step) for a revision chain operand.
/// - [`Repo::pull`], [`Repo::pull_with_report`],
///   [`Repo::pull_with_session`], [`Repo::pull_local`],
///   [`Repo::pull_local_with_report`], and [`Repo::pull_collection`] read
///   [`hold_ref`](PullOptions::hold_ref).
///
/// The options are not [`Clone`], because [`on_step`](PullOptions::on_step)
/// holds a callback. The [`Debug`] text shows a callback that is set as
/// `<callback>`.
#[derive(Default)]
pub struct PullOptions {
    /// The ref names to pull.
    ///
    /// With an empty list, a local pull takes each ref of the source under
    /// `refs/heads`, and reads the commit of each one from the summary of the
    /// source first. [`Repo::pull`] takes each ref that the summary of the
    /// remote lists under [`MIRROR`](PullFlags::MIRROR). Otherwise it takes
    /// the configured `branches` of the remote and the refs of the summary
    /// that the `pull-branches` key of the remote selects, as
    /// [`remote::PullBranches`](crate::config::remote::PullBranches)
    /// states. [`Repo::pull_with_session`] reads neither key,
    /// and refuses an empty list with [`Error::InvalidInput`].
    ///
    /// A local pull reads each name that is not a commit operand as a ref
    /// `NAME` or a collection ref `@ID:NAME`, by the ref read of
    /// [`Repo::pull`] in "Refs", and refuses each other form, `REMOTE:NAME`
    /// and a `^` suffix included, as [`Repo::pull_local`] states. An
    /// abbreviated checksum is a ref name. A local pull also takes the commit
    /// operands `CHECKSUM`, `NAME@CHECKSUM`, `REMOTE:NAME@CHECKSUM`, and
    /// `@ID:NAME@CHECKSUM`.
    /// [`Repo::pull`] and [`Repo::pull_with_session`] read each name as a ref
    /// `NAME`, a collection ref `@ID:NAME`, or a commit operand, and refuse
    /// each other form, as [`Repo::pull`] states in "Refs". [`Repo::pull`]
    /// reads the names of a remote at a `file://` address by the same rules,
    /// as it states in "Local repository". A commit operand
    /// names the commit that the pull fetches: `CHECKSUM`, `NAME@CHECKSUM`,
    /// or `@ID:NAME@CHECKSUM`. [`commit_operand`] makes the text of the
    /// second and the third form. They take a name that occurs two times one
    /// time. [`Repo::pull_collection`] takes the same forms, as it states in
    /// "Commit operands".
    ///
    /// [`Repo::pull`], [`Repo::pull_with_session`], [`Repo::pull_local`],
    /// and [`Repo::pull_collection`] also read a revision chain operand: a
    /// head, then one or more entries, each after a `#`. An example is
    /// `exampleos/stable#role/mp#boot/uki`.
    /// The text splits at the first `#`. The part before it, the head, has
    /// the rules of the forms above for that pull, and each entry must pass
    /// [`is_ref_name`](ostrya_core::is_ref_name). So the head of a local pull
    /// can also be `REMOTE:NAME@CHECKSUM`. The pull fetches the commit
    /// objects of the path of the revision chain, and then the final commit
    /// of the path complete, with its recursive attachments. With
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY), it fetches the commit objects
    /// of the path alone. [`Repo::pull`] states the rules in "Revision
    /// chains", and [`Repo::pull_local`] states the rules of a local pull and
    /// of a remote at a `file://` address in "Revision chains".
    /// [`Repo::pull_collection`] states the rules of a collection pull in
    /// "Revision chains".
    pub refs: Vec<String>,
    /// The remote name under which the pull writes the refs
    /// (`refs/remotes/<remote>/<ref>`).
    ///
    /// For a local pull, the name also selects the `[remote "NAME"]` section
    /// whose verification keys apply (see [`PullVerify`]).
    ///
    /// If the value is `None`, a local pull and [`Repo::pull_with_session`]
    /// write local refs under `refs/heads/`. [`Repo::pull`] then writes the
    /// refs under the name of the remote. A pull from a remote does not read
    /// the value under [`MIRROR`](PullFlags::MIRROR), and writes each plain
    /// name as [`Repo::pull`] states in "Refs". Each
    /// pull writes the ref of an `@ID:NAME` name as the collection ref of
    /// `ID`, whatever the value. Under
    /// [`no_ref_writes`](PullOptions::no_ref_writes) the pull writes no ref
    /// of an operand, and the name still selects the ref that the pull reads.
    ///
    /// [`Repo::pull`] and [`Repo::pull_with_session`] refuse a name that
    /// [`valid_remote_name`](crate::config::valid_remote_name) refuses, with
    /// [`Error::InvalidInput`], before the first request. They refuse it also
    /// under `MIRROR`. [`Repo::pull_local`] refuses such a name with the same
    /// error, before it reads the source repository or a keyring. It refuses
    /// it also under `no_ref_writes`.
    pub remote: Option<String>,
    /// The option to write no ref.
    ///
    /// The pull stores the objects and the detached metadata, and clears the
    /// `.commitpartial` marker of each commit that it completes, as without
    /// the option. The caller writes the refs.
    ///
    /// [`PullStats`] does not report the commits of a pull. A caller pins the
    /// commit of a pull with a commit operand, which names the commit that the
    /// pull fetches, as [`Repo::pull`] states in "Refs" and
    /// [`Repo::pull_local`] states in "Names". Each pull resolves each other
    /// name in [`refs`](PullOptions::refs) through the summary or the ref
    /// file of the source, as [`Repo::pull`] states in "Refs". Under this
    /// option, the pull makes no check that two names write one ref.
    ///
    /// A pull from a remote still reads the ref that it writes without the
    /// option. Delta discovery takes the commit of that ref as the source of a
    /// delta, and [`TimestampCheck::CurrentRef`] compares against it. A local
    /// pull reads that ref only for delta discovery, under
    /// [`require_static_deltas`](PullOptions::require_static_deltas) or with a
    /// list of [`static_deltas`](PullOptions::static_deltas). A name of a
    /// local pull that gives no valid ref takes no source of a delta from a
    /// ref under this option. Under this option, a
    /// [`MIRROR`](PullFlags::MIRROR) pull of each ref copies no `summary` and
    /// no `summary.sig`.
    ///
    /// If a pulled commit has detached metadata, the pull takes the update
    /// lock to write it, as [`Transaction::commit`] does. If the caller holds
    /// an [`UpdateGuard`](crate::UpdateGuard) of the destination during the
    /// pull, the pull waits for that guard until the lock timeout.
    ///
    /// The pull still writes [`hold_ref`](PullOptions::hold_ref).
    pub no_ref_writes: bool,
    /// The hold ref: a ref that the pull writes at the base commit of its one
    /// operand.
    ///
    /// The pull writes the hold ref in its transaction, with the refs of the
    /// operand. It writes the hold ref also under
    /// [`no_ref_writes`](PullOptions::no_ref_writes) and under
    /// [`MIRROR`](PullFlags::MIRROR). The hold ref can be a local ref, a
    /// remote ref, or a collection ref, as for [`Transaction::set_ref`].
    ///
    /// The base commit is the commit that the head of a revision chain
    /// operand names. For an operand with no entry, it is the commit of the
    /// operand. A `CHECKSUM` head and a `CHECKSUM` operand name their
    /// checksum.
    ///
    /// # Stage and handoff
    ///
    /// A caller stages the path of a revision chain in three steps:
    ///
    /// 1. A discovery: a pull of the operand `NAME#ENTRY...` with
    ///    [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY), `no_ref_writes`, and the
    ///    hold ref. The caller checks each step in
    ///    [`on_step`](PullOptions::on_step), or after the pull.
    /// 2. A completion: a pull of the pinned operand
    ///    `NAME@CHECKSUM#ENTRY...` or `CHECKSUM#ENTRY...` with the same hold
    ///    ref, where `CHECKSUM` is the base commit of the discovery.
    /// 3. The handoff: the caller writes its own ref at the final commit, and
    ///    deletes the hold ref. An example is one
    ///    [`UpdateGuard`](crate::UpdateGuard) with two calls of
    ///    [`UpdateGuard::set_ref`](crate::UpdateGuard::set_ref), the second
    ///    with the hold ref and `None`. [`Repo::set_ref_immediate`] also
    ///    deletes a ref.
    ///
    /// If the process stops before the delete, the hold ref stays. So the
    /// caller deletes each hold ref that it does not use, for example when it
    /// starts.
    ///
    /// [`PullReport::chains`] gives the path of the operand, with the ref of
    /// the operand as its base. The caller takes the base commit and the
    /// final commit from the report of
    /// [`Repo::pull_with_report`]. A new handle reads the path again from the
    /// hold ref with [`Repo::resolve_rev_chain`], as stated below.
    ///
    /// # Retention
    ///
    /// The hold ref is a root of each [`Repo::prune`], also with
    /// [`refs_only`](crate::PruneOptions::refs_only). So a prune keeps each
    /// commit of the path, and each object below the final commit that the
    /// pull fetched. After the delete of the hold ref, the next prune with
    /// `refs_only` removes the objects that no other ref reaches.
    ///
    /// A prune whose
    /// [`weak_ref_filter`](crate::PruneOptions::weak_ref_filter) marks the
    /// hold ref weak is the exception. A weak ref is not a root. If no
    /// strong ref reaches the base commit, the prune deletes the hold ref and
    /// removes each object of the path that no strong ref reaches.
    ///
    /// The pull holds the repository lock from the open of its transaction
    /// to its last ref write. A prune holds the same lock exclusive, so a
    /// prune in another handle or another process waits for the pull, and
    /// then reads the hold ref. A pull that fails before the commit of its
    /// transaction writes no hold ref.
    ///
    /// A new handle, also in a new process, reads the path with no request:
    /// [`Repo::resolve_rev_chain`] with
    /// [`RevChain::from_ref`](crate::rev_chain::RevChain::from_ref) of the
    /// hold ref and each entry, or [`Repo::resolve_rev`] with the text
    /// `HOLD#ENTRY...`.
    ///
    /// # Effects
    ///
    /// The hold ref is a ref of the repository, so these effects apply until
    /// the caller deletes it:
    ///
    /// - [`Repo::fsck`] with
    ///   [`verify_bindings`](crate::FsckOptions::verify_bindings) fails for a
    ///   local or a remote hold ref if the base commit has an
    ///   `ostree.ref-binding` that does not hold the name of the ref. For a
    ///   collection hold ref of another collection, it fails if the base
    ///   commit has an `ostree.collection-binding` that is not the collection
    ///   id of the ref. A base commit with no such key passes the check.
    /// - [`Repo::regenerate_summary`] lists a local hold ref and a collection
    ///   hold ref. The commit of such a ref can be partial.
    /// - A pull of `CHECKSUM#ENTRY...` with no hold ref writes no ref, so no
    ///   ref keeps its path.
    ///
    /// # Pulls
    ///
    /// [`Repo::pull`], [`Repo::pull_with_report`],
    /// [`Repo::pull_with_session`], [`Repo::pull_local`],
    /// [`Repo::pull_local_with_report`], and [`Repo::pull_collection`] write
    /// the hold ref, also from a remote at a `file://` address. A collection
    /// pull writes it in the transaction of the remote that it selected for
    /// the one operand.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] with the text of the ref if the hold ref
    ///   fails [`Ref::validate`], before the first request. A local pull
    ///   gives it before it reads the source.
    /// - [`Error::InvalidInput`] if [`refs`](PullOptions::refs) does not hold
    ///   one name, before the first request. A local pull gives it before it
    ///   reads the source. A name that occurs two times counts two times,
    ///   and an empty list is refused too.
    /// - [`Error::RefNotWritable`] if the path of the hold ref names or
    ///   passes through an alias, or if the path of the hold ref and the path
    ///   of the ref of the operand conflict, as [`Transaction::set_ref`]
    ///   states. The commit of the transaction gives the error. The published
    ///   objects stay, and the pull writes no ref.
    pub hold_ref: Option<Ref>,
    /// The flag set.
    pub flags: PullFlags,
    /// The number of parents of each pulled commit that the pull follows.
    ///
    /// `0` takes the named commit alone, and `-1` takes the whole ancestry
    /// that the source holds. The pull follows the chain of each ref to this
    /// depth separately, so the order of the refs does not change the
    /// commits. A value below `-1` is [`Error::InvalidInput`], and the pull
    /// writes no object and no ref.
    ///
    /// A parent that the source does not hold ends the chain, and the pull
    /// does not fail. Over HTTP, a 403, a 404, and a 410 for the commit of a
    /// parent mark it absent.
    ///
    /// A pull takes each attachment at depth 0, whatever this value is. It
    /// follows the attachments of each commit that it takes, the parents
    /// included. [`Repo::pull`] and [`Repo::pull_local`] state the rules in
    /// "Attachments".
    pub depth: i32,
    /// More local repositories that supply an object that the source does not
    /// hold, in order.
    ///
    /// A pull from a remote reads each object from these repositories before
    /// the network, through the import path of a local pull. It verifies the
    /// checksum of each such object.
    ///
    /// A local pull, and [`Repo::pull`] of a remote at a `file://` address,
    /// read an object from these repositories after the source. They hash
    /// such an object as they hash an object of the source: under
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED), or if they write it in another
    /// form.
    pub localcache_repos: Vec<Repo>,
    /// The option to turn off each sync of this pull.
    ///
    /// The option turns off these syncs:
    ///
    /// - the per-object syncs.
    /// - the `syncfs` and the directory syncs of publication.
    /// - the syncs of the detached metadata of each pulled commit, of the ref
    ///   writes, and of the summary that a mirror pull copies.
    ///
    /// `false` leaves `[core] fsync` in control. The option never turns a sync
    /// on, and it changes no byte that the pull writes.
    /// [`Transaction::commit`] states the sync sequence.
    pub disable_fsync: bool,
    /// The option to sync the file of each content object that this pull
    /// stages.
    ///
    /// The pull syncs each file when it stages it, whatever
    /// `[core] per-object-fsync` says, and `false` leaves the key in control.
    /// On Linux the pull does not sync a metadata object or a hardlinked
    /// object separately. On macOS the option has no effect: with fsync on,
    /// the pull syncs each staged file when its write ends, a metadata object
    /// too, and a hardlinked object gets no sync of its own.
    /// If fsync is off, from `[core] fsync` or from
    /// [`disable_fsync`](PullOptions::disable_fsync), the pull syncs nothing.
    /// [`Transaction::commit`] states the sync sequence.
    pub per_object_fsync: bool,
    /// The parts of the tree of each commit that a pull from a remote fetches.
    ///
    /// Each value is an absolute path. An empty list fetches the whole tree.
    /// A path through a directory fetches the dirtree and the dirmeta of that
    /// directory and no sibling of it.
    ///
    /// The pull fetches the whole entry that the last component of the path
    /// names. Several paths fetch the union. The pull always fetches the root
    /// dirtree and dirmeta, and `/` fetches nothing more.
    ///
    /// A pull with subpaths leaves each commit that it marks partial, and a
    /// later pull without subpaths completes it. A pull with subpaths fetches
    /// no attachment. A value that does not start
    /// with `/`, the empty value included, fails the pull with
    /// [`Error::Pull`]. [`Repo::pull_local`] refuses the option with
    /// [`Error::Unsupported`].
    ///
    /// The pull splits each value on `/` after its leading `/`, and keeps each
    /// component, also an empty one. A component `.` or `..`, or an empty
    /// component from a doubled `/`, matches no entry, because no dirtree entry
    /// has such a name. `/sub/` fetches the `sub` dirtree and dirmeta and
    /// nothing in them. A file named by a component that is not the last, and
    /// a name that the dirtree does not hold, end the path there.
    ///
    /// Into an `archive` repository, a subpath pull takes no delta and fetches
    /// the subpaths loose, unless it requires static deltas. Into another
    /// mode, the pull applies a delta that it finds whole, and the walk after
    /// its last part finds the subpaths present.
    ///
    /// [`Repo::pull`] of a remote at a `file://` address and the local
    /// candidate of [`Repo::pull_collection`] import the objects that a fetch
    /// takes, and count them as imported objects. They read a static delta
    /// only under [`require_static_deltas`](PullOptions::require_static_deltas),
    /// as [`Repo::pull_local`] does. Such a pull applies the delta whole, and
    /// the commit keeps its marker.
    pub subpaths: Vec<String>,
    /// The overrides of the endpoint resolution of [`Repo::pull`]: the values
    /// of [`EndpointOverrides`](crate::endpoint::EndpointOverrides).
    ///
    /// [`Repo::pull`] gives them to
    /// [`resolve_pull`](crate::endpoint::resolve_pull) with this repository
    /// and the name of the remote. A value of the caller wins over its remote
    /// key. A relative path of the caller is relative to the working
    /// directory, and a relative path of a remote key is relative to the
    /// repository root or to the remotes directory, as
    /// [`config::remote`](crate::config::remote#paths) states. `resolve_pull` refuses the push fields `push_token_file`
    /// and `push_user` with [`Error::InvalidInput`]. For a remote at a
    /// `file://` address, [`Repo::pull`] does not call `resolve_pull`. It
    /// reads the local repository, and refuses each field that applies to
    /// another transport and each push field with [`Error::InvalidInput`], as
    /// it states in "Local repository". The default value
    /// overrides nothing, and the pull defaults then apply: 5 retries, 8
    /// requests in flight, and a low speed limit of 1000 bytes per second for
    /// 30 seconds.
    ///
    /// [`Repo::pull_with_session`] refuses a value other than the default
    /// with [`Error::InvalidInput`], because its session selects the server.
    pub overrides: crate::endpoint::EndpointOverrides,
    /// The number of fetches that a pull from a remote keeps in flight.
    ///
    /// For an HTTP endpoint and an S3 endpoint, a value replaces
    /// [`max_outstanding`](crate::fetch::FetcherOptions::max_outstanding) of
    /// the endpoint, and `None` keeps the value of the endpoint.
    /// [`resolve_pull`](crate::endpoint::resolve_pull) sets 8. For an ssh
    /// endpoint, the value sets
    /// [`max_outstanding`](crate::remote::StreamSessionOptions::max_outstanding)
    /// of the stream session, and `None` is 8.
    ///
    /// [`Repo::pull_with_session`] refuses a value that is set with
    /// [`Error::InvalidInput`]. The limit of its session applies.
    /// [`Repo::pull`] of a remote at a `file://` address does not read the
    /// value.
    pub max_outstanding_fetches: Option<usize>,
    /// The commit that the timestamp of a fetched tip is compared against.
    ///
    /// [`Repo::pull_local`] makes no timestamp check. Each other pull makes
    /// it, also [`Repo::pull`] of a remote at a `file://` address.
    pub timestamp_check: TimestampCheck,
    /// The option to fetch each object loose and ignore static deltas.
    ///
    /// This option wins over
    /// [`require_static_deltas`](PullOptions::require_static_deltas): a pull
    /// that asks for no delta looks for none, so it finds nothing to require. A
    /// local pull reads a delta only if it requires one or applies a list of
    /// [`static_deltas`](PullOptions::static_deltas). So with this option, a
    /// local pull reads no delta. The option also applies to the delta of
    /// each attachment. [`Repo::pull`] states the static delta rules of a
    /// pull.
    ///
    /// A pull refuses this option together with
    /// [`static_deltas`](PullOptions::static_deltas).
    pub disable_static_deltas: bool,
    /// The option to require a static delta for each commit that the pull
    /// looks up.
    ///
    /// If the source serves no summary, the pull fails with [`Error::Pull`].
    /// A pull whose names are all commit operands reads no summary, and this
    /// rule does not apply to it. That pull fails with [`Error::Pull`] for a
    /// delta that it requests and the source does not serve. A `CHECKSUM`
    /// operand takes no delta. So the pull refuses such an operand with
    /// [`Error::Pull`] before the first request, or before a local pull reads
    /// the source, unless this repository holds its commit complete.
    ///
    /// With a summary, the pull refuses with [`Error::Pull`] a commit that this
    /// repository does not hold complete, in two cases:
    ///
    /// - the delta index and the summary name no delta that the pull can take.
    /// - the superblock of the chosen delta is absent. Over HTTP, a 403, a
    ///   404, and a 410 mark a delta index and a superblock absent.
    ///
    /// The pull leaves a from-scratch delta alone if the ref names a commit
    /// that this repository holds complete, or names the target commit. Such a
    /// delta satisfies the requirement, and that pull fetches its objects
    /// loose. The pull does not look up a commit that this repository holds
    /// complete, so a pull with nothing to fetch is not refused.
    ///
    /// With a list in [`static_deltas`](PullOptions::static_deltas), a pull
    /// needs no summary. It fails with [`Error::Pull`] for a target commit
    /// that no chain of the list reaches. A listed delta from scratch to the
    /// target that the rule above leaves alone counts as found: the pull does
    /// not fail, and fetches that target loose.
    ///
    /// The requirement also applies to each attachment that the pull fetches
    /// and that this repository does not hold complete. An attachment with no
    /// delta fails the pull with [`Error::Pull`], and the pull moves no ref.
    /// The message is `Static deltas required, but none found for <name> of
    /// <ref> to <checksum>`. `<ref>` is the first target whose chain names
    /// the attachment, as the pull names it, and `<name>` is the name of the
    /// entry nearest to the tip of that chain. If no chain of a target names
    /// the attachment, `<ref>` is the first target of the pull. `<name>` then
    /// comes from the commit of the pull with the lowest checksum that names
    /// the attachment, and is the lowest name if that commit has two entries
    /// for it. `<checksum>` is the attachment. A from-scratch delta that the
    /// rules of an attachment leave alone counts as found. With a list, the
    /// pull takes one entry of the list to the attachment, and plans no chain
    /// for it. [`Repo::pull`] states the search, under `# Static deltas`.
    ///
    /// A local pull reads a delta from the source directory only under this
    /// option or with a list. [`Repo::pull_local`] states the static delta
    /// rules of a local pull, and [`Repo::pull`] of a remote at a `file://`
    /// address has the same rules. The fetch counters of [`PullStats`] count
    /// the files that the local pull reads.
    ///
    /// A local pull reads the summary of the source and its signature under
    /// the size cap of a summary, 64 MiB. It refuses a file of the source that
    /// is not a regular file, so no read waits on a FIFO.
    ///
    /// For a revision chain operand of [`Repo::pull`],
    /// [`Repo::pull_with_session`], and [`Repo::pull_local`], the option
    /// applies to the final commit of the path and to its attachments alone.
    /// The base commit and each commit between the base and the final commit
    /// take no delta. The final commit takes the delta from its old final
    /// commit, the final commit of the same entries below the commit that the
    /// ref of the head names here before the pull, or from another commit
    /// held complete here. It never takes the from-scratch delta, so a pull
    /// that finds only that delta for a final commit with no old final commit
    /// held complete fails. With an old final commit held complete, that
    /// delta counts as found, and the pull fetches the final commit loose.
    /// [`Repo::pull`] states the rule under `# Static deltas`. A pull with
    /// [`disable_static_deltas`](PullOptions::disable_static_deltas) takes no
    /// delta of the path, and passes. A pull with
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) takes no delta of the path,
    /// and the rule above of a source that serves no summary still applies
    /// to it.
    pub require_static_deltas: bool,
    /// A list of static deltas that replaces the delta search of the pull.
    ///
    /// `None` keeps the search that [`Repo::pull`] and [`Repo::pull_local`]
    /// state. The list can come from [`Summary::static_deltas`] of a ref
    /// listing. Each entry names the source commit, the target commit, and the
    /// SHA-256 digest of the superblock of one delta. The pull ignores an
    /// entry that is equal to an earlier entry.
    ///
    /// The pull refuses these lists with [`Error::InvalidInput`], before its
    /// first request and before its transaction opens:
    ///
    /// - a list with two entries that have the same source and target and
    ///   different digests.
    /// - a list together with
    ///   [`disable_static_deltas`](PullOptions::disable_static_deltas).
    /// - a list together with a [`subpaths`](PullOptions::subpaths) list that
    ///   is not empty. [`Repo::pull_local`] refuses subpaths with
    ///   [`Error::Unsupported`] before this check.
    ///
    /// Each pull applies the chain with the fewest steps to each target
    /// commit, by the rules of [`Repo::pull`] under `# Static deltas`.
    /// [`Repo::pull_local`] states the rules of a local pull under the same
    /// heading. A [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull ignores the
    /// list.
    ///
    /// [`Summary::static_deltas`]: crate::Summary::static_deltas
    pub static_deltas: Option<Vec<AdvertisedDelta>>,
    /// The signature policy of this pull, over the configured policy of the
    /// remote.
    ///
    /// [`Repo::pull_with_session`] refuses a value other than the default
    /// with [`Error::InvalidInput`]. Its
    /// [`PullTrust`](crate::verify::PullTrust) holds the keys.
    pub verify: PullVerify,
    /// The name of the trust group `[ex-ostrya trust "NAME"]` that supplies
    /// the commit keys of this pull.
    ///
    /// The group sets the commit policy of the pull, as the remote key
    /// [`trust`](crate::config::remote::Trust) does. The field wins over that
    /// key, and the pull then does not read the key. [`Repo::pull`],
    /// [`Repo::pull_collection`], and [`Repo::pull_local`] read the field. A
    /// local pull with the field needs no [`remote`](PullOptions::remote).
    ///
    /// The rules of a trust group apply, as
    /// [`PullTrust::from_remote`](crate::verify::PullTrust::from_remote)
    /// states them for the key:
    ///
    /// - `Some(true)` in [`PullVerify::gpg`] or [`PullVerify::sign`] is
    ///   refused, and `Some(false)` turns that commit axis of the group off.
    /// - The section of the remote of the pull must not turn on a commit check,
    ///   and must not hold a key source that no summary check reads.
    /// - The summary keys of the section of the remote set the summary policy,
    ///   and the summary fields of [`verify`](PullOptions::verify) override
    ///   them.
    ///
    /// A local pull that names no remote checks no summary, because no
    /// section supplies the summary keys. It refuses `Some(true)` in
    /// [`PullVerify::gpg_summary`] and in [`PullVerify::sign_summary`] with
    /// [`Error::Pull`].
    ///
    /// [`Repo::pull_with_session`] refuses a value that is set with
    /// [`Error::InvalidInput`]. Its [`PullTrust`](crate::verify::PullTrust)
    /// holds the keys.
    ///
    /// # Errors
    ///
    /// Each pull that reads the field makes these checks before it reads a
    /// key source, sends a request, or reads the source of a local pull:
    ///
    /// - [`Error::InvalidInput`] if the name is empty or holds a `"` or a
    ///   control character, or if the config has no group of the name.
    /// - [`Error::InvalidFormat`] if the group fails the check of a trust
    ///   group.
    /// - [`Error::InvalidInput`] if [`PullVerify::gpg`] or [`PullVerify::sign`]
    ///   is `Some(true)`.
    /// - [`Error::Pull`] if the pull names no remote, and
    ///   [`PullVerify::gpg_summary`] or [`PullVerify::sign_summary`] is
    ///   `Some(true)`.
    /// - [`Error::InvalidFormat`] if the section of the remote turns on a
    ///   commit check or holds a key source that no summary check reads.
    pub trust_group: Option<String>,
    /// The handle to which a pull from a remote adds its live counters.
    ///
    /// A caller can show the progress of the pull while it runs. `None` keeps
    /// the counts in the counters of the pull alone. A local pull, and
    /// [`Repo::pull`] of a remote at a `file://` address, do not use the
    /// handle.
    pub progress: Option<PullProgress>,
    /// The callback that gets each step of the path of a revision chain
    /// operand, before the pull follows the next entry.
    ///
    /// A step is an entry of a revision chain operand and the commit that
    /// the entry selects. The pull calls the callback one time for each step,
    /// also for the step of the final commit. It gives the operand, the
    /// index and the name of the entry, the commit, the bytes of the commit
    /// object, and the parsed detached metadata as a [`PullStep`].
    ///
    /// - The base commit of the revision chain gets the checks of a tip and
    ///   no call. An attachment of the final commit gets no call.
    /// - The call comes after the hash of the commit object, its parse, and
    ///   the format check of its field 2. It comes before the pull writes
    ///   the `.commitpartial` marker of the commit, stages the commit, and
    ///   requests an object below the commit. A step whose commit is also a
    ///   requested tip is the exception: the base of another operand, or the
    ///   target of an operand with no entry. The run of the targets marks and
    ///   stages such a commit before the walk of the paths.
    /// - A step whose commit this repository holds also gets a call. The
    ///   bytes then come from the store of this repository.
    /// - A step that two operands share gets one call for each operand.
    /// - A step whose commit is also the target of an operand with no entry
    ///   gets its tree in the run of the targets, before the walk of the
    ///   path. So the pull requests the objects below that commit before the
    ///   call for the step.
    /// - The callback is synchronous. It runs on the task of the pull, so it
    ///   must return soon.
    ///
    /// A local pull, and [`Repo::pull`] of a remote at a `file://` address,
    /// walk each path before the transaction opens. Their order differs from
    /// the order above:
    ///
    /// - The base commit of each revision chain operand gets the checks of a
    ///   tip before the walk. A base that fails the signature check fails the
    ///   pull before the first call.
    /// - Each call comes before the pull writes a `.commitpartial` marker,
    ///   stages a commit, or imports an object, also for a step whose commit
    ///   is a requested tip.
    ///
    /// The pull checks no signature and no binding of the commit of a step,
    /// unless the commit is also a requested tip, which gets the checks of a
    /// tip. The callback can check the signatures over the bytes with
    /// [`sign::verify_all`](crate::sign::verify_all). After the pull,
    /// [`Repo::verify_commit`] reads the stored commit.
    ///
    /// An `Err` refuses the step. The pull then fails with
    /// [`Error::RevChainStepRefused`], which names the step and keeps the
    /// error of the callback as its source. The transaction drops, so the
    /// pull publishes no object and moves no ref.
    ///
    /// [`Repo::pull`], [`Repo::pull_with_report`],
    /// [`Repo::pull_with_session`], [`Repo::pull_local`],
    /// [`Repo::pull_local_with_report`], and [`Repo::pull_collection`] call
    /// the callback. A collection pull calls it from the pull of each
    /// selected remote, in the order of the remotes. A remote at a `file://`
    /// address has the order of a local pull. [`Repo::import_media`] takes
    /// its own callback in
    /// [`MediaImportOptions::on_step`](crate::media::MediaImportOptions::on_step),
    /// and has the order of a local pull.
    #[allow(clippy::type_complexity)]
    pub on_step: Option<
        Box<
            dyn FnMut(
                    &PullStep<'_>,
                )
                    -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
                + Send
                + Sync,
        >,
    >,
}

/// The type of the callback in [`PullOptions::on_step`].
pub(crate) type StepFn = dyn FnMut(&PullStep<'_>) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>>
    + Send
    + Sync;

/// The debug text shows a callback that is set as `<callback>`.
impl std::fmt::Debug for PullOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PullOptions")
            .field("refs", &self.refs)
            .field("remote", &self.remote)
            .field("no_ref_writes", &self.no_ref_writes)
            .field("hold_ref", &self.hold_ref)
            .field("flags", &self.flags)
            .field("depth", &self.depth)
            .field("localcache_repos", &self.localcache_repos)
            .field("disable_fsync", &self.disable_fsync)
            .field("per_object_fsync", &self.per_object_fsync)
            .field("subpaths", &self.subpaths)
            .field("overrides", &self.overrides)
            .field("max_outstanding_fetches", &self.max_outstanding_fetches)
            .field("timestamp_check", &self.timestamp_check)
            .field("disable_static_deltas", &self.disable_static_deltas)
            .field("require_static_deltas", &self.require_static_deltas)
            .field("static_deltas", &self.static_deltas)
            .field("verify", &self.verify)
            .field("trust_group", &self.trust_group)
            .field("progress", &self.progress)
            .field("on_step", &self.on_step.as_ref().map(|_| "<callback>"))
            .finish()
    }
}

impl PullOptions {
    /// Returns a copy of the options with no [`on_step`](PullOptions::on_step)
    /// callback.
    pub(crate) fn copy_without_on_step(&self) -> PullOptions {
        let PullOptions {
            refs,
            remote,
            no_ref_writes,
            hold_ref,
            flags,
            depth,
            localcache_repos,
            disable_fsync,
            per_object_fsync,
            subpaths,
            overrides,
            max_outstanding_fetches,
            timestamp_check,
            disable_static_deltas,
            require_static_deltas,
            static_deltas,
            verify,
            trust_group,
            progress,
            on_step: _,
        } = self;
        PullOptions {
            refs: refs.clone(),
            remote: remote.clone(),
            no_ref_writes: *no_ref_writes,
            hold_ref: hold_ref.clone(),
            flags: *flags,
            depth: *depth,
            localcache_repos: localcache_repos.clone(),
            disable_fsync: *disable_fsync,
            per_object_fsync: *per_object_fsync,
            subpaths: subpaths.clone(),
            overrides: overrides.clone(),
            max_outstanding_fetches: *max_outstanding_fetches,
            timestamp_check: timestamp_check.clone(),
            disable_static_deltas: *disable_static_deltas,
            require_static_deltas: *require_static_deltas,
            static_deltas: static_deltas.clone(),
            verify: *verify,
            trust_group: trust_group.clone(),
            progress: progress.clone(),
            on_step: None,
        }
    }
}

/// One step of the path of a revision chain operand, which
/// [`PullOptions::on_step`] gets.
///
/// The fields borrow from the pull for the time of the call. A later
/// release can add a field, so a caller reads the fields by name. The
/// callback of
/// [`MediaImportOptions::on_step`](crate::media::MediaImportOptions::on_step)
/// gets the same type.
#[derive(Debug)]
#[non_exhaustive]
pub struct PullStep<'a> {
    /// The revision chain operand as [`PullOptions::refs`] holds it. In a
    /// media import, it is the text of the revision chain of
    /// [`MediaImportOptions::refs`](crate::media::MediaImportOptions::refs).
    pub chain: &'a str,
    /// The index of the entry in the entries of the operand. The first
    /// entry after the base has the index 0.
    pub step: usize,
    /// The name of the entry.
    pub entry: &'a str,
    /// The commit that the entry selects.
    pub commit: Checksum,
    /// The bytes of the commit object. They hash to
    /// [`commit`](PullStep::commit).
    pub commit_bytes: &'a [u8],
    /// The detached metadata of the commit, parsed as an `a{sv}` dict, or
    /// `None` if the copy below is absent or empty.
    ///
    /// The copy depends on the commit:
    ///
    /// - For a commit that the pull took as a requested tip, or staged before
    ///   the step, the copy that the pull staged, after the rule of
    ///   `[ex-ostrya] keep-detached-related`. If the pull staged no copy, the
    ///   copy of this repository. The pull requests no copy for the step.
    /// - For each other commit that this repository holds complete, the copy
    ///   of this repository. The pull requests no copy.
    /// - For each other commit, the `.commitmeta` as the source serves it: a
    ///   localcache repository first, and else the remote. The rule has not
    ///   run on it.
    ///
    /// A local pull, and [`Repo::pull`] of a remote at a `file://` address,
    /// give these copies:
    ///
    /// - For a commit that the pull also takes as a requested tip, the base
    ///   of another operand or the target of an operand with no entry, the
    ///   copy that the pull imports: the `.commitmeta` of the first source
    ///   that holds one. This applies also if this repository holds the
    ///   commit complete.
    /// - For each other commit that this repository holds complete, the copy
    ///   of this repository.
    /// - For each other commit, the `.commitmeta` of the first source that
    ///   holds one: the source, and then each localcache repository.
    ///
    /// If no source holds a `.commitmeta`, the callback gets the copy of this
    /// repository for a commit whose commit object this repository holds,
    /// and else none. The rule has not run on a copy of a source. If the
    /// copy of the source changes before the pull imports it, the pull fails
    /// with [`Error::Pull`].
    ///
    /// A step that two operands share gives the same copy in each call.
    pub detached: Option<&'a Value>,
}

/// Applies the durability options of a pull to its transaction.
fn apply_durability(txn: &mut Transaction, opts: &PullOptions) {
    if opts.disable_fsync {
        txn.set_fsync(false);
    }
    if opts.per_object_fsync {
        txn.set_per_object_fsync(true);
    }
}

/// The counts of what a pull imported and fetched.
///
/// The import counters and the written counters cover the objects that the
/// pull staged. An object that the destination already held does not count.
/// The plan of a [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull is the commit
/// objects alone, so the pull reports those and no content. The objects of
/// the attachments that a pull takes count as the other objects of the
/// pull.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PullStats {
    /// The number of metadata objects that the pull imported.
    pub metadata_imported: u32,
    /// The number of content objects that the pull imported.
    pub content_imported: u32,
    /// The total on-disk size of the imported content objects.
    ///
    /// The total counts an object whether the pull wrote its bytes or shared
    /// them by reflink or by hardlink. It is the storage that those objects
    /// use, so it can be larger than the space that the pull used.
    pub content_bytes_written: u64,
    /// The total payload size of the regular files that the pull wrote.
    ///
    /// The size is before the compression that the destination mode applies.
    /// A symlink, an object shared by hardlink, and an object that a static
    /// delta produced add nothing. The `ostree` command reports this figure as
    /// the content written.
    pub content_bytes_unpacked: u64,
    /// The number of metadata requests of a pull from a remote.
    ///
    /// The count is the metadata fetched, as the `ostree` command counts it.
    /// The count includes each loose metadata object and `.commitmeta` that
    /// the remote served. It also includes each request for a delta index or a
    /// delta superblock, whatever the remote answered.
    ///
    /// A local pull that
    /// [requires static deltas](PullOptions::require_static_deltas), or that
    /// applies a list of [`static_deltas`](PullOptions::static_deltas), counts
    /// the same files when it reads them from the source. Each other local
    /// pull counts zero. [`Repo::pull`] of a remote at a `file://` address
    /// counts as a local pull.
    pub metadata_fetched: u32,
    /// The number of content objects that a pull fetched loose from the
    /// remote.
    ///
    /// An object from a localcache repository does not count. A local pull
    /// counts as [`metadata_fetched`](PullStats::metadata_fetched) states.
    pub content_fetched: u32,
    /// The number of static delta parts that a pull fetched as files.
    ///
    /// A part that the superblock carries inline does not count. A local pull
    /// counts as [`metadata_fetched`](PullStats::metadata_fetched) states.
    pub delta_parts: u32,
    /// The bytes of the successful response bodies that a pull from a remote
    /// read.
    ///
    /// The count starts after the summary, the config, and the ref files of
    /// the remote, and it includes retried bodies. A local pull that requires
    /// static deltas, or that applies a list of static deltas, counts the
    /// stored size of each file that the other fetch counters count, and of
    /// each part file. Each other local pull counts zero.
    ///
    /// A pull over ssh counts the payload bytes of each body that it reads.
    /// So the HTTP count and the ssh count agree for the same files.
    pub bytes_transferred: u64,
    /// The run time of the pull.
    pub elapsed: Duration,
}

/// One ref that a pull wrote with a new commit.
///
/// The ref is new, or it moved from an old commit to a new commit. A ref that
/// the pull wrote again with the commit that it named before is not a change.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefChange {
    /// The ref, in its canonical form.
    ///
    /// A ref of the `[core] collection-id` of the repository is a
    /// [`Ref::Local`].
    pub name: Ref,
    /// The commit that the ref named before the pull, or `None`.
    ///
    /// The value is `None` for a new ref. It is also `None` if the old ref
    /// file did not parse, was too large, or could not be read.
    pub old: Option<Checksum>,
    /// The commit that the pull wrote to the ref.
    pub new: Checksum,
}

/// The result of [`Repo::pull_with_report`] and
/// [`Repo::pull_local_with_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct PullReport {
    /// The counts of what the pull imported and fetched.
    pub stats: PullStats,
    /// Each ref that the pull changed, in the order in which the pull queued
    /// the refs.
    ///
    /// The list holds one entry for each ref, at the first place of the ref
    /// in the queue. A pull that writes no ref, for
    /// example a pull with [`no_ref_writes`](PullOptions::no_ref_writes) or a
    /// pull of `CHECKSUM` operands alone, gives an empty list. The list holds
    /// the [`hold_ref`](PullOptions::hold_ref) if the pull changed it, also
    /// under `no_ref_writes`.
    pub changed_refs: Vec<RefChange>,
    /// The path of each revision chain operand of the pull, with the operand
    /// as [`PullOptions::refs`] holds it.
    ///
    /// The list is in the order of the operands, and holds each operand text
    /// one time. An operand with no entry is not in the list. Each path holds
    /// the base commit, each step, and the final commit. The state of each
    /// commit is its state after the pull: [`CommitState::Normal`] for a
    /// commit that this repository held complete before the pull, for a
    /// commit that the pull completed, and for a commit that another pull
    /// completed at the same time, else [`CommitState::Partial`]. A pull
    /// without [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) completes the final
    /// commit of each path.
    ///
    /// The base of a path with a named head is the ref that the pull writes
    /// for the head, also under [`no_ref_writes`](PullOptions::no_ref_writes),
    /// as a [`RevChainBase::Ref`]. An example is the ref `origin:REF` for the
    /// operand `REF#ENTRY` from the remote `origin`. The base of a path with
    /// a `CHECKSUM` head is a [`RevChainBase::Checksum`]. A pull with a
    /// [`hold_ref`](PullOptions::hold_ref) gives the same base. A new handle
    /// reads the path again from the hold ref with
    /// [`Repo::resolve_rev_chain`].
    ///
    /// [`CommitState::Normal`]: crate::CommitState::Normal
    /// [`CommitState::Partial`]: crate::CommitState::Partial
    /// [`RevChainBase::Ref`]: crate::rev_chain::RevChainBase::Ref
    /// [`RevChainBase::Checksum`]: crate::rev_chain::RevChainBase::Checksum
    pub chains: Vec<(String, crate::rev_chain::ResolvedRevChain)>,
}

/// The live counters of pulls from a remote.
///
/// A caller reads the counters while the pulls run. The caller sets a clone of
/// the handle in [`PullOptions::progress`], and reads
/// [`snapshot`](PullProgress::snapshot) from another task or thread. A pull
/// adds to the counters of the handle and never sets them to zero. A local
/// pull, and [`Repo::pull`] of a remote at a `file://` address, do not use
/// the handle.
///
/// If several pulls share a handle, or one pull after another uses it, the
/// handle shows the sum of their counters. Its `scanning` state is on while
/// any of the pulls scans. A caller that wants the progress of one pull gives
/// that pull a handle of its own.
///
/// The [`PullStats`] of a pull come from its own counters, whatever the handle
/// holds. Each count is one relaxed atomic add to those counters, and one more
/// to the handle if the pull has one. The pull counts the transferred bytes
/// once for each data frame of a response body.
#[derive(Debug, Clone, Default)]
pub struct PullProgress {
    inner: Arc<ProgressCounters>,
}

/// The counters behind a [`PullProgress`], and the counters of one pull.
#[derive(Debug, Default)]
pub(crate) struct ProgressCounters {
    /// The byte count, shared with the fetcher of the pull, which adds the
    /// bytes of each body.
    transferred: Arc<AtomicU64>,
    metadata_fetched: AtomicU32,
    content_fetched: AtomicU32,
    objects_done: AtomicU32,
    objects_total: AtomicU32,
    /// The number of pulls that scan: 0 or 1 in the counters of one pull.
    scanning: AtomicU32,
    delta_parts_fetched: AtomicU32,
    delta_parts_total: AtomicU32,
    delta_bytes_fetched: AtomicU64,
    delta_bytes_total: AtomicU64,
}

/// The counters of one pull: its own counters, which its [`PullStats`] read,
/// and the handle of the caller, which gets the same additions.
///
/// A local pull has no handle of the caller.
pub(crate) struct PullCounters {
    own: ProgressCounters,
    caller: Option<Arc<ProgressCounters>>,
}

impl PullCounters {
    /// Creates the counters of a pull that starts now in the scanning state.
    ///
    /// The counters also count into `caller` if it is present.
    pub(crate) fn new(caller: Option<&PullProgress>) -> PullCounters {
        let counters = PullCounters {
            own: ProgressCounters::default(),
            caller: caller.map(|progress| Arc::clone(&progress.inner)),
        };
        counters.each(|c| {
            c.scanning.fetch_add(1, Ordering::Relaxed);
        });
        counters
    }

    /// Runs `f` on the own counters of the pull, then on those of the caller.
    fn each(&self, f: impl Fn(&ProgressCounters)) {
        f(&self.own);
        if let Some(caller) = &self.caller {
            f(caller);
        }
    }

    /// Returns the byte counters to which the fetcher of the pull adds the
    /// bytes of each body.
    pub(crate) fn transferred_sinks(&self) -> Vec<Arc<AtomicU64>> {
        let mut sinks = vec![Arc::clone(&self.own.transferred)];
        if let Some(caller) = &self.caller {
            sinks.push(Arc::clone(&caller.transferred));
        }
        sinks
    }

    /// Takes back each byte counted so far from both counter sets, so the
    /// count starts again from zero.
    ///
    /// No request is in flight when a pull calls this function.
    pub(crate) fn restart_transferred(&self) {
        let counted = self.own.transferred.swap(0, Ordering::Relaxed);
        if let Some(caller) = &self.caller {
            caller.transferred.fetch_sub(counted, Ordering::Relaxed);
        }
    }

    /// Counts one metadata request that the `ostree` command counts as
    /// metadata fetched.
    pub(crate) fn metadata_fetched(&self) {
        self.each(|c| {
            c.metadata_fetched.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Counts one content object fetched loose.
    pub(crate) fn content_fetched(&self) {
        self.each(|c| {
            c.content_fetched.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Counts one finished unit of work.
    pub(crate) fn object_done(&self) {
        self.each(|c| {
            c.objects_done.fetch_add(1, Ordering::Relaxed);
        });
    }

    /// Adds `bytes` read from a local source to the transferred count.
    ///
    /// The fetcher of an HTTP pull adds to this count itself.
    pub(crate) fn add_transferred(&self, bytes: u64) {
        self.each(|c| {
            c.transferred.fetch_add(bytes, Ordering::Relaxed);
        });
    }

    /// Counts one delta part fetched as a file, of declared size `size`.
    pub(crate) fn part_fetched(&self, size: u64) {
        self.each(|c| {
            c.delta_parts_fetched.fetch_add(1, Ordering::Relaxed);
            c.delta_bytes_fetched.fetch_add(size, Ordering::Relaxed);
        });
    }

    /// Adds `parts` delta parts of declared sizes `bytes` to the totals.
    pub(crate) fn parts_planned(&self, parts: u32, bytes: u64) {
        self.each(|c| {
            c.delta_parts_total.fetch_add(parts, Ordering::Relaxed);
            c.delta_bytes_total.fetch_add(bytes, Ordering::Relaxed);
        });
    }

    /// Sets the total units of work of the pull to `total` and its scanning
    /// state to `scanning`.
    ///
    /// The sums of the caller move by the same change.
    pub(crate) fn report(&self, total: u32, scanning: bool) {
        let before = self.own.objects_total.swap(total, Ordering::Relaxed);
        let was = self
            .own
            .scanning
            .swap(u32::from(scanning), Ordering::Relaxed);
        if let Some(caller) = &self.caller {
            caller
                .objects_total
                .fetch_add(total.wrapping_sub(before), Ordering::Relaxed);
            match (was, scanning) {
                (0, true) => caller.scanning.fetch_add(1, Ordering::Relaxed),
                (1, false) => caller.scanning.fetch_sub(1, Ordering::Relaxed),
                _ => 0,
            };
        }
    }

    /// Returns the own count of metadata fetched of the pull.
    pub(crate) fn metadata(&self) -> u32 {
        self.own.metadata_fetched.load(Ordering::Relaxed)
    }

    /// Returns the own count of content objects fetched of the pull.
    pub(crate) fn content(&self) -> u32 {
        self.own.content_fetched.load(Ordering::Relaxed)
    }

    /// Returns the own count of delta parts fetched of the pull.
    pub(crate) fn parts(&self) -> u32 {
        self.own.delta_parts_fetched.load(Ordering::Relaxed)
    }

    /// Returns the own count of bytes transferred of the pull.
    pub(crate) fn bytes(&self) -> u64 {
        self.own.transferred.load(Ordering::Relaxed)
    }
}

impl Drop for PullCounters {
    /// Ends the scanning state in the handle of the caller if the pull ends
    /// on an error while it scans.
    fn drop(&mut self) {
        if let Some(caller) = &self.caller
            && self.own.scanning.load(Ordering::Relaxed) != 0
        {
            caller.scanning.fetch_sub(1, Ordering::Relaxed);
        }
    }
}

impl PullProgress {
    /// Creates a handle with all counters at zero.
    pub fn new() -> PullProgress {
        PullProgress::default()
    }

    /// Returns the counters as they are now.
    ///
    /// The method reads each counter separately, so two counters of one
    /// snapshot can differ by the work of one step.
    pub fn snapshot(&self) -> PullProgressSnapshot {
        let c = &self.inner;
        PullProgressSnapshot {
            bytes_transferred: c.transferred.load(Ordering::Relaxed),
            metadata_fetched: c.metadata_fetched.load(Ordering::Relaxed),
            content_fetched: c.content_fetched.load(Ordering::Relaxed),
            objects_done: c.objects_done.load(Ordering::Relaxed),
            objects_total: c.objects_total.load(Ordering::Relaxed),
            scanning: c.scanning.load(Ordering::Relaxed) != 0,
            delta_parts_fetched: c.delta_parts_fetched.load(Ordering::Relaxed),
            delta_parts_total: c.delta_parts_total.load(Ordering::Relaxed),
            delta_bytes_fetched: c.delta_bytes_fetched.load(Ordering::Relaxed),
            delta_bytes_total: c.delta_bytes_total.load(Ordering::Relaxed),
        }
    }
}

/// The counters of a [`PullProgress`] at one point in time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PullProgressSnapshot {
    /// The value of [`PullStats::bytes_transferred`] so far.
    pub bytes_transferred: u64,
    /// The value of [`PullStats::metadata_fetched`] so far.
    pub metadata_fetched: u32,
    /// The value of [`PullStats::content_fetched`] so far.
    pub content_fetched: u32,
    /// The units of work that the pull finished.
    ///
    /// One unit is a commit, an object, or a delta part that the pull handled,
    /// fetched or found present.
    pub objects_done: u32,
    /// The units of work that the pull knows of.
    ///
    /// The count includes the finished units, the units in flight, and the
    /// queued units. It grows as the walk reads each dirtree.
    pub objects_total: u32,
    /// The scanning state: `true` while the total still grows.
    ///
    /// The value is `true` while a pull has not reached its objects yet, or
    /// has a commit or a dirtree in its queue.
    pub scanning: bool,
    /// The value of [`PullStats::delta_parts`] so far.
    pub delta_parts_fetched: u32,
    /// The delta parts that the pull fetches as files, over all deltas that it
    /// takes.
    pub delta_parts_total: u32,
    /// The sum of the declared sizes of the delta parts fetched so far.
    pub delta_bytes_fetched: u64,
    /// The sum of the declared sizes of all delta parts that the pull fetches
    /// as files.
    pub delta_bytes_total: u64,
}

/// Methods that pull from a local repository.
impl Repo {
    /// Pulls refs and their objects from another local repository.
    ///
    /// The pull resolves each requested ref in `src`, and follows its commit
    /// chain to [`depth`](PullOptions::depth) parents. It imports each object
    /// that those commits reach into this repository, in one transaction. If
    /// the pull fails, it publishes no object and writes no ref.
    ///
    /// A parent commit that the source does not hold ends its chain without an
    /// error. So a source with a truncated history pulls what it has. A parent
    /// that a commit of the pull names as an attachment is an attachment too, as
    /// "Attachments" states.
    ///
    /// The pull writes the refs last, after the objects are published. So no
    /// ref of this repository names a commit with objects that are not durable.
    /// Under [`no_ref_writes`](PullOptions::no_ref_writes) the pull writes no
    /// ref. [`pull_local_with_report`](Repo::pull_local_with_report) also
    /// returns the refs that the pull changed.
    ///
    /// [`verify`](PullOptions::verify) selects the signature policy, as
    /// [`PullVerify`] states. The module [`pull`](self) states the rules of
    /// the `.commitpartial` markers.
    ///
    /// # Names
    ///
    /// A name in [`refs`](PullOptions::refs) is a ref `NAME`, a collection
    /// ref `@ID:NAME`, or a commit operand.
    ///
    /// The pull reads the commit of each ref by the ref read of
    /// [`Repo::pull`] in "Refs". It reads the commit from the summary of
    /// `src` first, also if the ref file names a newer commit. If `src` has
    /// no summary, or the summary does not list the ref, the pull reads the
    /// ref file `refs/heads/<NAME>`. For `@ID:NAME`, the pull reads field 0
    /// of the summary if the summary states the collection id `ID`, and else
    /// the collection map of the summary. Else it reads `refs/heads/<NAME>`
    /// if the collection id of `src` is `ID`, and else
    /// `refs/mirrors/<ID>/<NAME>`. The collection id of `src` is its
    /// `[core] collection-id`, else the `ostree.summary.collection-id` of
    /// the summary. The read of a ref file follows an alias. One pull can
    /// take names of more than one collection, and plain names beside them.
    ///
    /// Under the summary policy of [`verify`](PullOptions::verify) and of
    /// the remote section, the checked summary is the list of the refs of
    /// `src`. The pull then reads no ref file, and a ref that the summary
    /// does not list fails the pull with [`Error::RefNotFound`].
    ///
    /// A name holds no revision syntax. The pull refuses `REMOTE:NAME`, a
    /// `^` suffix, and a name that fails the ref-name rule with
    /// [`Error::InvalidRefspec`] before it reads `src`, also under
    /// [`no_ref_writes`](PullOptions::no_ref_writes). The error holds the
    /// name as given. An abbreviated checksum is a ref name.
    ///
    /// With no name, the pull takes each ref under `refs/heads` of `src`,
    /// and reads the commit of each one by the same rule. The pull gets the
    /// names from the entries of `refs/heads`, as [`Repo::list_refs`] lists
    /// them, and opens no ref file to get a name. So under a summary policy,
    /// the pull reads no ref file.
    ///
    /// A commit operand names the commit that the pull takes, and the pull
    /// reads no ref of `src` for it. If `src` does not hold the commit, the
    /// pull fails with [`Error::ObjectNotFound`]. The forms are:
    ///
    /// - `CHECKSUM`, 64 lowercase hex characters: the commit, with no ref.
    ///   The pull writes no ref for it, and makes no ref-binding check and no
    ///   collection-binding check of it, with or without
    ///   [`remote`](PullOptions::remote).
    /// - `REF@CHECKSUM`, where `REF` is `NAME`, `REMOTE:NAME`, or `@ID:NAME`:
    ///   the commit, which the pull checks against `REF`, and the ref that
    ///   `REF` writes. [`commit_operand`] makes the text. The pull splits the
    ///   name at its last `@` after position 0.
    ///
    /// Each other text after that `@`, a part before it that [`Ref`] does not
    /// read, and an uppercase or abbreviated checksum after it fail the pull
    /// with [`Error::InvalidRefspec`] before it reads `src`. The error holds
    /// the name as given.
    ///
    /// The pull writes the ref of each name in this repository:
    ///
    /// - An `@ID:NAME` name gives `refs/mirrors/<ID>/<NAME>`, or
    ///   `refs/heads/<NAME>` if the `[core] collection-id` of this repository
    ///   is `ID`, whatever [`remote`](PullOptions::remote) is.
    /// - Each other name gives `refs/remotes/<remote>/<name>` if `remote` is
    ///   set, and else `refs/heads/<name>`.
    /// - A `REF@CHECKSUM` operand gives the ref of `REF` by these rules, at
    ///   `CHECKSUM`. `REMOTE:NAME@CHECKSUM` gives
    ///   `refs/remotes/<REMOTE>/<NAME>` if `remote` is not set, and no valid
    ///   ref if `remote` is set.
    ///
    /// A name given two times counts one time. Two different names that write
    /// one ref stop the pull before it reads `src`. Examples are `main` and
    /// `@ID:main` with no `remote` into a repository whose
    /// `[core] collection-id` is `ID`, `main` and `main@<C>`, and two
    /// operands `main@<C1>` and `main@<C2>`. The names `<C>` and `<C>@<C>`
    /// give one target, which writes the ref `<C>` and takes the checks of
    /// `REF@CHECKSUM`. A `CHECKSUM` operand writes no ref, so it stops no
    /// other name. Under [`no_ref_writes`](PullOptions::no_ref_writes) the
    /// pull makes no such check, and takes the commit of each name.
    ///
    /// Delta discovery reads the `from` commit of a delta at that ref, with
    /// and without [`no_ref_writes`](PullOptions::no_ref_writes). Under
    /// `no_ref_writes`, a name that gives no valid ref, for example
    /// `REMOTE:NAME@CHECKSUM` with `remote` set, takes no `from` commit from a
    /// ref.
    ///
    /// Without `no_ref_writes`, the pull checks the
    /// `ostree.collection-binding` of the tip commit of each `@ID:NAME` name
    /// and of each `@ID:NAME@CHECKSUM` operand. The pull fails with
    /// [`Error::Pull`] if the key is absent, if its value is not a string, or
    /// if it states an id other than `ID`. This is also true if `ID` is the
    /// `[core] collection-id` of this repository. For a `NAME@CHECKSUM` or a
    /// `REMOTE:NAME@CHECKSUM` operand, the key must state the
    /// `[core] collection-id` of this repository. If this repository has no
    /// collection id, the commit must have no such key. A plain `NAME` gets no
    /// collection-binding check. The pull makes
    /// these checks before it writes an object, a marker, or a ref.
    /// [`DISABLE_VERIFY_BINDINGS`](PullFlags::DISABLE_VERIFY_BINDINGS) skips
    /// the ref-binding check alone, and the collection-binding checks stay
    /// on. With `no_ref_writes`, the pull reads no
    /// `ostree.collection-binding`. The ref-binding check reads the part
    /// after `@ID:` of an `@ID:NAME` name, and each other name whole. For a
    /// `REF@CHECKSUM` operand, it reads `REF` by the same rule.
    ///
    /// The pull makes no timestamp check, so it takes a `CHECKSUM` operand
    /// under [`TimestampCheck::CurrentRef`].
    ///
    /// # Revision chains
    ///
    /// The pull reads a revision chain operand: a head, then one or more
    /// entries, each after a `#`. An example is `exampleos/stable#role/mp`.
    /// The text splits at the first `#`. The head is one of the names of
    /// "Names", and each entry must pass
    /// [`is_ref_name`](ostrya_core::is_ref_name). A head that fails gives
    /// [`Error::InvalidRefspec`] with the whole operand, and an entry that
    /// fails gives [`Error::InvalidRevChain`], before the pull reads `src`.
    /// [`Repo::pull`] of a remote at a `file://` address reads the head as
    /// [`Repo::pull`] states in "Refs", and takes the path by the rules of
    /// this section.
    ///
    /// The commit of the head is the base commit. The pull writes the ref of
    /// the head at the base commit, as "Names" states, and the base commit
    /// gets each check of a tip by the text of the head. Each entry selects
    /// the attachment of that name in field 2 of the commit before it: a
    /// step. The commit of the last entry is the final commit.
    ///
    /// - Operands with one head text share one base commit and one ref. A
    ///   name with no `#` and the same head text takes the base commit
    ///   complete. Two head texts that write one ref stop the pull, as
    ///   "Names" states, and the error names the first operand of each head.
    /// - The base commit of each operand gets the checks of a tip before the
    ///   pull walks a path. So a base commit that fails the signature check
    ///   fails the pull before the first step, also when the pull has a
    ///   defect of the attachments.
    /// - The pull walks the path of each operand before the transaction
    ///   opens. It reads the commit object of a step from this repository if
    ///   this repository holds it, and else from the first source that holds
    ///   it. It hashes the commit object of a step that it reads from a
    ///   source, also without [`UNTRUSTED`](PullFlags::UNTRUSTED), and stores
    ///   the bytes that it hashed. It checks the parse and the format of
    ///   field 2 of each step, and no signature and no binding. It gives each
    ///   step to [`on_step`](PullOptions::on_step).
    /// - The pull takes the base commit and each commit between the base and
    ///   the final commit as commit objects alone. They keep their
    ///   `.commitpartial` markers, and the pull takes no attachment of them,
    ///   also under [`MIRROR`](PullFlags::MIRROR). A commit that another
    ///   operand of the pull takes complete becomes complete.
    /// - Without [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY), the pull completes
    ///   the final commit and its recursive attachments, by the rules of
    ///   "Attachments". With the flag, the pull takes the commit objects of
    ///   the path alone. This is a discovery.
    /// - A source can hold the base commit and each commit between the base
    ///   and the final commit partial. Without `COMMIT_ONLY`, the first
    ///   source that holds the final commit must hold it complete, unless
    ///   this repository holds it complete. Else the pull fails with
    ///   [`Error::InvalidRelations`] when the walk reads the final commit,
    ///   before the call for that step. The error names the commit before the
    ///   final commit and the entry.
    /// - The pull writes the [`hold_ref`](PullOptions::hold_ref) at the base
    ///   commit.
    /// - [`Repo::pull_local_with_report`] gives the path of each operand in
    ///   [`PullReport::chains`].
    /// - A revision chain operand takes the depth 0 alone.
    ///
    /// # Attachments
    ///
    /// Field 2 of a commit names the attachments of the commit.
    /// [`read_commit_relations`](Repo::read_commit_relations) reads them. The pull
    /// takes the full set of attachments of each commit that it walks: each
    /// target, and each parent that [`depth`](PullOptions::depth) takes. It
    /// also takes the full set of attachments of each intermediate commit of a
    /// chain of static deltas. Discovery reads field 2 of such a commit from
    /// the superblock of its step. The full set is the attachments of the
    /// commit, the attachments of each attachment, and so on, level by level,
    /// until a level has no new attachment.
    ///
    /// - The pull takes each attachment at depth 0, so an attachment entry adds
    ///   no parent to the pull. The pull takes an attachment one time, also if
    ///   several commits name it, and the walk of the attachments reads its
    ///   commit object one time.
    /// - The pull reads field 2 of an attachment that this repository holds
    ///   complete from the commit object of this repository, and takes each
    ///   attachment that it names, level by level. It decodes field 2 alone,
    ///   and checks no other field of that commit. A repository that the
    ///   `ostree` command wrote can hold a commit complete with its
    ///   attachments absent. The pull reads each commit at most one time. The
    ///   walk of the attachments reads commit objects alone, and no tree,
    ///   before the transaction opens. The rule applies to each name, also to
    ///   a plain ref, and to the pulls of [`Repo::pull_collection`] from a
    ///   local repository, of the media import, and of the media export.
    /// - The pull writes no ref for an attachment.
    /// - The pull checks no signature of an attachment commit. Field 2 holds
    ///   the checksum of the attachment, and the checksum and the signatures
    ///   of the commit that names it cover field 2. Under
    ///   [`UNTRUSTED`](PullFlags::UNTRUSTED), the import hashes the attachment
    ///   commit and compares the result with that checksum. Without the flag,
    ///   the pull trusts the source for an attachment as for each other
    ///   object. The pull makes no ref-binding check on an attachment.
    /// - A target, a parent that [`depth`](PullOptions::depth) takes, and a
    ///   commit of a chain of static deltas keep the checks of that role,
    ///   also if a field 2 names them.
    /// - The pull reads the commit object of an attachment from the source,
    ///   then from each localcache repository, then from this repository. It
    ///   reads no commit object of an attachment that a chain of static deltas
    ///   makes, so the source can hold that commit in the delta alone. If the
    ///   first repository that holds the attachment is a source or a
    ///   localcache repository that marks it partial, the pull fails. The pull
    ///   completes a partial copy in this repository.
    /// - An attachment is a commit of the pull for each other rule: its
    ///   `.commitpartial` marker, the walk of its tree, and its detached
    ///   metadata. For an attachment that this repository holds complete, the
    ///   pull walks no tree and copies no `.commitmeta`. So the attachment
    ///   does not get the signatures that the source added after this
    ///   repository stored it. A pull that takes the attachment as a target
    ///   copies its `.commitmeta`. An attachment that this repository holds
    ///   partial gets the walk of its whole tree and its `.commitmeta`. An
    ///   attachment that this repository does not hold, below an attachment
    ///   that it holds complete, is a commit of the pull by the same rules.
    /// - A pull that reads static deltas looks for a delta of each attachment
    ///   that it appends and that this repository does not hold complete, as
    ///   "Static deltas" states. The pull imports the objects of an attachment
    ///   with no delta loose, unless a chain of static deltas of the pull
    ///   makes that commit.
    /// - The pull does not follow a supplement: a commit that the detached
    ///   metadata key `ostrya.related` names.
    ///
    /// A [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull takes no attachment. It
    /// also checks the format of the entries of field 2 of each commit that it
    /// walks.
    ///
    /// These cases fail the pull before the transaction opens, and the pull
    /// writes no object and no ref:
    ///
    /// - An entry of field 2 has an empty name or a checksum that is not 32
    ///   bytes, also in an attachment that this repository holds complete.
    /// - Neither a source nor this repository holds an attachment, at any
    ///   level, also below an attachment that this repository holds
    ///   complete. This is also true for a parent that the source does not hold,
    ///   if a commit of the pull names that parent as an attachment.
    /// - The first source or localcache repository that holds an attachment
    ///   marks it partial.
    ///
    /// For an attachment that no repository holds, or that a source marks
    /// partial, the error names the commit that first names the attachment.
    /// The pull reports these defects before a target or a parent that fails
    /// the signature policy, as for each other defect of the walk.
    ///
    /// The pull checks each attachment that the walk found complete in this
    /// repository again after the transaction opens, before it writes a
    /// marker. If this repository no longer holds one of them complete, the
    /// pull fails, and writes no object, no marker, and no ref.
    ///
    /// # Remote config
    ///
    /// The pull reads the verification keys of the `[remote "NAME"]` section
    /// that [`remote`](PullOptions::remote) names, as [`Repo::pull`] does.
    /// Each field of [`verify`](PullOptions::verify) that is set wins over its
    /// key. If the pull names no remote, or the config has no section for the
    /// remote, the pull makes only the checks that the fields ask for. The
    /// `pull-local` command of `ostree` reads none of these keys.
    ///
    /// A section with no `gpg-verify` key turns on the GPG check of the
    /// commits. A build without the feature `verify-gpg`, which is the default
    /// feature set, then refuses the pull with [`Error::Unsupported`] before
    /// it reads `src`. To pull without the check, set `gpg-verify=false` in
    /// the section, or set [`PullVerify::gpg`] to `Some(false)`.
    ///
    /// # Sources
    ///
    /// The pull reads the source repository first, and then each of
    /// [`localcache_repos`](PullOptions::localcache_repos) in turn. It takes an
    /// object from the first source that holds it.
    ///
    /// The pull trusts the objects that this repository holds, and it does not
    /// import them. It takes an object as held if a `stat` of its path finds an
    /// entry. The `stat` does not follow a symlink.
    ///
    /// The walk reads a dirtree from this repository if this repository holds
    /// it, and from the first source that holds it otherwise. So a localcache
    /// repository supplies a subtree that the source lost.
    ///
    /// For each dirtree that it reads, the walk makes one blocking call. The
    /// call makes a `stat` of each name that the walk did not meet before. It
    /// plans the objects that this repository lacks, and no other objects.
    ///
    /// The walk descends into each dirtree that it reads, also into a dirtree
    /// that this repository holds and no source holds. It imports each object
    /// below that dirtree that this repository lacks from the first source that
    /// holds it. If neither this repository nor a source holds an object, the
    /// pull fails when the import gets to it, so a published commit is
    /// complete.
    ///
    /// The pull walks all its commits as one tree, and descends into each
    /// dirtree once. So a deep pull of a chain of near-identical trees reads
    /// each dirtree once. The plan of each commit holds the objects that the
    /// plans of the commits before it did not hold.
    ///
    /// # Damaged dirtrees
    ///
    /// If this repository holds a dirtree that the pull cannot read or parse,
    /// the pull fails, also if a source holds a good copy. The causes are:
    ///
    /// - a file that this process cannot read.
    /// - an entry that is not a regular file.
    /// - a symlink at the dirtree or at its fan-out directory.
    /// - a file larger than [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE).
    /// - bytes that do not parse as a dirtree.
    ///
    /// [`fsck`](Repo::fsck) with [`delete`](crate::FsckOptions::delete) does
    /// not remove such a dirtree. A pull after the removal of the entry from
    /// `objects/` imports that dirtree from the first source that holds it.
    ///
    /// # Complete commits
    ///
    /// A commit is complete in this repository if the commit object is present
    /// and no `.commitpartial` marker names it. The pull does not walk such a
    /// commit: it reads no object of its tree, and imports its detached
    /// metadata alone. For an attachment that is complete here, the pull also
    /// imports no detached metadata, as `# Attachments` states.
    ///
    /// A gap in a complete commit stays until [`fsck`](Repo::fsck) marks the
    /// commit partial. Then a pull walks its tree and fills the gap. `fsck`
    /// marks a commit partial if a content object or a dirmeta object is
    /// missing. At a missing dirtree, `fsck` ends with
    /// [`FsckFailure::MissingDirTree`](crate::FsckFailure::MissingDirTree) and
    /// marks nothing, so no pull repairs that commit.
    ///
    /// # Import paths
    ///
    /// An imported object gets the file system metadata (unix mode, ownership,
    /// and xattrs) that a commit into this repository gives it. Within that
    /// rule, the object shares the bytes and the inode of the source. The path
    /// of an import depends on how much of the object the two repositories
    /// store in the same form.
    ///
    /// - Hardlink: the pull hardlinks an object with one shared form into the
    ///   staging directory of the transaction. Each metadata object has one
    ///   form in each mode. A content object has one form between repositories
    ///   of the same mode. A symlink object has one form between `bare-user`
    ///   and `bare-user-shared`.
    /// - Reflink or copy of a metadata object: if the pull cannot link a
    ///   metadata object, it makes an `fclonefileat` clone on macOS, or a
    ///   `FICLONE` reflink on Linux. If the clone or the reflink fails, it
    ///   makes a byte copy. It also makes a byte copy of an immutable or
    ///   append-only object on macOS, and makes no clone or copy of an empty
    ///   object. The new inode is that of a metadata object written into this
    ///   repository: mode 0644, no xattrs, and the ownership of the writing
    ///   process.
    /// - Write of a metadata object: under
    ///   [`UNTRUSTED`](PullFlags::UNTRUSTED), a metadata object takes neither
    ///   the hardlink nor the reflink or copy. The pull reads it once and
    ///   writes the bytes that it hashes, as `# Trust` states.
    /// - Clone: the pull clones a regular file if the two modes share its
    ///   payload bytes and not its inode metadata, as two modes of the bare
    ///   family do. The clone is an `fclonefileat` clone of the payload on
    ///   macOS, or a `FICLONE` reflink on Linux, or a copy if these fail. An
    ///   immutable or append-only object on macOS gets a copy, and an empty
    ///   object gets an empty file. An `fclonefileat` clone keeps the times
    ///   and the file flags of the source inode. The pull applies the inode
    ///   policy of this repository again from the logical header of the
    ///   object. It reads the header from the metadata of the object, and does
    ///   not read the payload for it.
    /// - Copy of a `.filez`: if the pull cannot link a regular file between
    ///   two `archive` repositories, it writes the stored `.filez` bytes of
    ///   the source unchanged. So the object keeps the DEFLATE level of the
    ///   source, and not the `[archive] zlib-level` of this repository. The
    ///   pull inflates the payload to hash it, and compares the result with
    ///   the name of the object.
    /// - Re-ingest: the pull reads the remaining content objects into their
    ///   logical form (uid, gid, mode, xattrs, and payload). It writes them
    ///   through the ordinary ingest path, in the form that the destination
    ///   mode needs. These objects are a content object across the `archive`
    ///   boundary and a symlink between modes that store it in different
    ///   forms. `archive` stores a framed, deflated form that no other mode
    ///   shares.
    ///
    /// If the pull cannot link a content object, it uses the clone, the
    /// `.filez` copy, or the re-ingest path. These paths give the object the
    /// inode metadata that a commit into this repository writes.
    ///
    /// # Hardlink rules
    ///
    /// A hardlink cannot separate the bytes from the ownership. So the pull
    /// links an object only if the ownership of the source inode is the
    /// ownership that a write into this repository gives.
    ///
    /// In a `bare` destination this is always true for a content object. Its
    /// uid, gid, permission bits, and xattrs come from the header that its
    /// checksum covers. Two `bare` repositories thus agree on such an inode
    /// byte for byte.
    ///
    /// In each other mode, the ownership comes from the writing process and
    /// the staging directory. So the pull compares the uid and the gid of the
    /// source inode with the pair that a new object in this repository gets.
    /// If the owners of the two repositories differ, for example two
    /// group-shared repositories of different groups, the pull does not link.
    /// It writes each object again, with a clone or a reflink of the bytes if
    /// the file system supports it, and a copy if not.
    ///
    /// To compare the owners, the pull links the source object into the
    /// staging directory and reads the status of the link. If the owners
    /// differ, the pull removes the link and then copies the object. The link
    /// and its removal change the ctime of the source object.
    ///
    /// The pull reads only the ownership of the source inode. It trusts that
    /// the permission bits and the xattrs match the header of the object, and
    /// does not check them. In `archive`, `bare-user`, `bare-user-shared`, and
    /// `bare-user-private` the checksum of the object covers neither.
    ///
    /// Out-of-band changes to the inodes of a source thus go into this
    /// repository. Examples are a copy that dropped modes and a `chmod` over
    /// `objects/`. A pull of the `ostree` command does the same.
    ///
    /// The pull does not apply again the attributes from the environment of
    /// this repository. Examples are a default POSIX ACL on its directories
    /// and a security label. An object that the pull writes gets them from the
    /// environment, and a linked object keeps those of the source.
    ///
    /// A link fails in these cases:
    ///
    /// - the two repositories are on different file systems.
    /// - the source inode is at its link limit.
    /// - the protected-hardlink rules of the kernel refuse it.
    ///
    /// [`FORCE_COPY`](PullFlags::FORCE_COPY) turns off each link.
    ///
    /// A repository that seals its objects with fs-verity does not hardlink.
    /// Verity is a property of an inode, so a seal of a shared inode also
    /// seals the copy of the source. An unsealed link breaks the rule of the
    /// destination that each object stored as a regular file is sealed. Such a
    /// destination copies each object and seals each copy.
    ///
    /// A destination with `[ex-integrity] fsverity=maybe` seals its objects
    /// only if the probe of [`seals_objects`](Repo::seals_objects) gives
    /// `true`. On a file system that cannot seal a file, the probe gives
    /// `false`, and the pull hardlinks by the rules above. A linked object
    /// shares the inode of the source, so a later change of that inode in
    /// place is visible in this repository.
    ///
    /// This is a divergence from the `ostree` command, which hardlinks into a
    /// `fsverity=yes` repository and leaves the imported objects unsealed.
    ///
    /// # Bare-user-only destinations
    ///
    /// A `bare-user-only` destination refuses a content object whose logical
    /// header is not the header that it stores. That mode records no ownership
    /// and no xattrs, and it reduces the permission bits of a regular file to
    /// `perm & 0o755`. A commit into it names each object for that canonical
    /// header. An import keeps the name that the object arrives under.
    ///
    /// The pull refuses each of these with [`Error::Pull`]: a non-zero uid or
    /// gid, an xattr, and a regular-file mode with bits outside `0755`. The
    /// destination can hold such an object only under a name that its stored
    /// form does not hash to. This check applies to each pull, and also to
    /// the objects of a static delta part.
    ///
    /// This is a divergence from the `ostree` command, which hardlinks the
    /// object in and leaves a repository that its own fsck reports corrupt.
    /// [`BAREUSERONLY_FILES`](PullFlags::BAREUSERONLY_FILES) adds a rule of
    /// its own for each destination mode.
    ///
    /// # Free space
    ///
    /// The import charges the blocks that it allocates to the `min-free-space`
    /// budget of the transaction. A hardlinked object allocates no block, and
    /// a cloned or reflinked payload shares the extents of the source. So a
    /// pull of objects that the destination shares with the source can run on
    /// a file system with no space for a second copy. A byte-copied or
    /// re-ingested object is charged its full stored size. Under
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED), the pull writes each metadata
    /// object, so each one is charged its full size.
    ///
    /// # Trust
    ///
    /// By default the pull does not verify the checksum of an imported object.
    /// This makes the link path and the clone path possible.
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED) fails the pull if an imported
    /// object does not hash to its name.
    ///
    /// The `.filez` copy and the re-ingest path hash each object as they
    /// stream, and compare the result with the name, whatever the flags say.
    /// So these paths refuse a corrupt source with or without the flag. The
    /// other paths move bytes without a hash. On these paths, the flag reads a
    /// metadata object once, hashes the bytes, and writes the same bytes. The
    /// flag hashes a linked or cloned content object after the link or the
    /// clone. It reads the staged object as this repository stores it, and
    /// makes the hash and the mode checks of the pull on that one read. So a
    /// source that changes during the import cannot pass the hash. The import
    /// hashes each object once.
    ///
    /// The flag also hashes each commit and each attachment that the walk of
    /// the chains reads from a source, and each dirtree that the walk of the
    /// tree reads from a source. It compares each result with the name of the
    /// object before the pull uses the bytes. So the signature check, the
    /// ref-binding check, the timestamp check, and the walk read the objects
    /// that the pull imports.
    ///
    /// A hardlinked object shares its inode with the source. So a later change
    /// of the source file changes the object in this repository.
    ///
    /// A signature covers the commit or the summary alone. A signature check
    /// of this pull does not set the flag. A caller that checks the
    /// signatures of a source that it does not trust also sets
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED).
    ///
    /// # Detached metadata
    ///
    /// The pull stages the detached metadata of a commit in the same
    /// transaction. The transaction writes it at its commit, after the objects
    /// publish and before the ref that names the commit. A verifier that reads
    /// the signatures with the commit needs this order.
    ///
    /// The pull copies the `.commitmeta` of the first source that holds one.
    /// It copies no `.commitmeta` of an attachment that this repository holds
    /// complete, as `# Attachments` states. If
    /// `[ex-ostrya] keep-detached-related` of this repository is `false`
    /// ([`ex_ostrya::KeepDetachedRelated`](crate::config::ex_ostrya::KeepDetachedRelated)),
    /// the pull drops `ostrya.related` from it. A zero-length `.commitmeta` in
    /// a source is the "no metadata" marker, and it replaces the copy of this
    /// repository. If no source holds a `.commitmeta`, the signature
    /// verification reads the copy of this repository.
    ///
    /// If the policy checks the signatures of the commits, the check keeps the
    /// SHA-256 of the `.commitmeta` that it read from a source. If the sources
    /// do not hold the same `.commitmeta` at the import, the pull fails and
    /// stages no `.commitmeta` of the commit. The pull does not compare the
    /// copy of this repository.
    ///
    /// If the pull fails before the ref step of its commit, a
    /// [`LockTimeout`](Error::LockTimeout) at that step included, it leaves no
    /// `.commitmeta` of its own. A failure can occur in the ref step itself,
    /// at the install of a later `.commitmeta` or at a ref write. Then the
    /// `.commitmeta` files that the step installed before it stay.
    ///
    /// # Static deltas
    ///
    /// Under [`require_static_deltas`](PullOptions::require_static_deltas),
    /// the pull reads the summary of the source and the deltas that it
    /// advertises. It refuses a source with no summary, and a source outside
    /// `archive` mode. It finds each delta before it walks the commit chains
    /// and verifies their signatures.
    ///
    /// A pull whose names are all commit operands reads no summary, and does
    /// not refuse a source with no summary. If the `config` of the source
    /// states `[core] indexed-deltas=true`, the pull reads the delta index of
    /// each target commit, and takes no delta that the index does not name.
    /// A `config` with no such key, and a value that is not a boolean, give
    /// one read of a superblock by name, as for a remote with no summary. The
    /// `from` commit of the delta of a `REF@CHECKSUM` operand is the commit of
    /// the ref that the operand writes. Under `require_static_deltas`, a delta
    /// that the pull looks for and does not find fails the pull with
    /// [`Error::Pull`]. A `CHECKSUM` operand takes no delta, and the pull
    /// imports its objects loose. Under `require_static_deltas` without
    /// [`disable_static_deltas`](PullOptions::disable_static_deltas) and
    /// without [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY), the pull refuses such
    /// an operand before it reads `src`, unless this repository holds its
    /// commit complete. The attachments of that commit keep the search of each
    /// attachment.
    ///
    /// The pull applies each delta that it finds into the transaction one part
    /// at a time, and stages the commit from the superblock. The import then
    /// walks each commit and imports what no part produced.
    ///
    /// [`static_deltas`](PullOptions::static_deltas) replaces this search with
    /// a list. The pull then needs no summary for the deltas. For each target
    /// commit, it plans the chain with the fewest steps, by the rules of
    /// [`Repo::pull`] under `# Static deltas`. The pull reads the deltas of
    /// a list only from a source in `archive` mode. A
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull ignores the list.
    ///
    /// Before the transaction opens, the pull reads the superblock of each
    /// step and compares its SHA-256 with the digest in the list. It checks
    /// the signatures of the superblock, by the rules of [`PullVerify`], and
    /// its inline parts. For each commit of a chain, the target included, it
    /// also checks the signatures of the commit, and the ref binding of each
    /// requested ref that names the commit. It checks the collection binding
    /// of the commit too, if the pull makes that check. Then it checks the
    /// format of field 2 of the commit, as "Attachments" states. The walk of
    /// the commit chains does not check the signatures or the bindings of that
    /// commit again. This pull makes no timestamp check. So a target that
    /// the policy or its bindings refuse costs the reads of the superblocks,
    /// and the pull applies no part. The pull reports this refusal before a
    /// defect that the walk of the commit chains finds. A target with no chain
    /// gets its checks in the walk of the commit chains, also before the
    /// transaction opens.
    ///
    /// The pull applies a chain one level at a time, in its one transaction.
    /// The parts, the loose objects, and the tree walk of one level end before
    /// the next level starts. The pull applies one step at a time, in each
    /// level and in the run of the targets. Before it applies a step, it reads
    /// the superblock of the step again from the source and compares it with
    /// the digest in the list again. Each intermediate commit ends complete,
    /// with no `.commitpartial` marker. The pull writes a ref for an
    /// intermediate commit only if a requested ref names it.
    ///
    /// If the source does not hold a superblock of a chain when the pull reads
    /// it before the transaction, the pull plans again without that delta. If
    /// no chain reaches a target, the pull imports its objects loose, or fails
    /// under `require_static_deltas`.
    ///
    /// After the walk of the commit chains, and before the transaction opens,
    /// the pull looks for a delta of each attachment that the walk appends and
    /// that this repository does not hold complete. The search and its `from`
    /// are those of [`Repo::pull`] under `# Static deltas`: the summary and
    /// the delta index of the source, or one entry of the list. A pull that
    /// reads no summary reads the delta index alone, or requests the delta by
    /// name. A target whose name is the full hex form of its commit gives no
    /// paired entry. Under `require_static_deltas`, an attachment with
    /// no delta fails the pull, and the pull writes nothing. The pull applies
    /// the deltas of the attachments after the deltas of the targets, one
    /// part at a time, in the order of the walk. The search keeps no
    /// superblock of an attachment. Before the pull applies the delta of an
    /// attachment, it reads the superblock again from the source and compares
    /// it with the digest that the summary, the delta index, or the list
    /// states. The pull checks no signature of the superblock of an
    /// attachment, as [`Repo::pull`] states.
    ///
    /// For a revision chain operand, the base commit and each commit between
    /// the base and the final commit take no delta, and are not the `from`
    /// commit of a delta. The pull looks for the delta of each final commit
    /// after the search of the attachments of the walk, and before the search
    /// of the attachments of the final commits. The `from` commit is the old
    /// final commit: the final commit of the same entries below the commit
    /// that the ref of the head names here before the pull, as [`Repo::pull`]
    /// states under `# Static deltas`. A `CHECKSUM` head has no old final
    /// commit. Under `require_static_deltas`, a final commit with no delta
    /// fails the pull with [`Error::Pull`], which names the operand and the
    /// final commit. The pull does not refuse a `CHECKSUM` head before it
    /// reads `src`. Each attachment that a final commit names takes the
    /// attachment of the same name of the old final commit as its `from`
    /// commit. A deeper attachment of a final commit gets the search of each
    /// other attachment of the walk.
    ///
    /// # Errors
    ///
    /// - [`Error::Unsupported`] if [`subpaths`](PullOptions::subpaths) is not
    ///   empty, before the pull reads `src`. Also if the pull requires static
    ///   deltas or applies a [`static_deltas`](PullOptions::static_deltas)
    ///   list, and `src` is not an `archive` repository.
    /// - [`Error::InvalidInput`] if [`depth`](PullOptions::depth) is below
    ///   `-1`, before the pull reads `src`.
    /// - [`Error::InvalidInput`] if
    ///   [`valid_remote_name`](crate::config::valid_remote_name) refuses
    ///   [`remote`](PullOptions::remote), before the pull reads `src` or a
    ///   keyring of the remote.
    /// - [`Error::InvalidInput`] if
    ///   [`static_deltas`](PullOptions::static_deltas) holds two digests for
    ///   one delta, or is set together with
    ///   [`disable_static_deltas`](PullOptions::disable_static_deltas), before
    ///   the pull reads `src`.
    /// - [`Error::InvalidRevChain`] if an entry of a revision chain operand
    ///   is not valid, before the pull reads `src`.
    /// - [`Error::InvalidInput`] if a revision chain operand comes with a
    ///   [`depth`](PullOptions::depth) other than 0, before the pull reads
    ///   `src`.
    /// - The errors of [`hold_ref`](PullOptions::hold_ref), before the pull
    ///   reads `src`.
    /// - [`Error::Core`] if `[ex-ostrya] keep-detached-related` of this
    ///   repository is not a boolean, before the pull reads `src`.
    /// - [`Error::InvalidRefspec`] if a name that is not a commit operand is
    ///   not a ref `NAME` or `@ID:NAME` that [`Ref`] reads, for example
    ///   `REMOTE:NAME` or a name with a `^` suffix, before the pull reads
    ///   `src`, also under [`no_ref_writes`](PullOptions::no_ref_writes). The
    ///   error holds the name. For the head of a revision chain operand, it
    ///   holds the whole operand.
    /// - [`Error::InvalidRefspec`] if the part of a name after its last `@`
    ///   after position 0 is not 64 lowercase hex characters, or if [`Ref`]
    ///   does not read the part before it, before the pull reads `src`, also
    ///   under [`no_ref_writes`](PullOptions::no_ref_writes). The error holds
    ///   the name.
    /// - [`Error::InvalidRefspec`] if, without
    ///   [`no_ref_writes`](PullOptions::no_ref_writes), a name gives no valid
    ///   ref to write, for example `REMOTE:NAME@CHECKSUM` with
    ///   [`remote`](PullOptions::remote) set, before the pull reads `src`.
    /// - [`Error::Pull`] if, without
    ///   [`no_ref_writes`](PullOptions::no_ref_writes), two different names
    ///   write one ref, before the pull reads `src`. The error names both
    ///   names as given and the path of the ref.
    /// - [`Error::Pull`] if the pull requires static deltas, and this
    ///   repository does not hold the commit of a `CHECKSUM` operand complete,
    ///   before the pull reads `src`. The error names the commit.
    /// - [`Error::Pull`] if the options ask for a signature verification and
    ///   name no [`remote`](PullOptions::remote). With
    ///   [`trust_group`](PullOptions::trust_group), only a summary check needs
    ///   a remote.
    /// - The errors of [`trust_group`](PullOptions::trust_group), before the
    ///   pull reads `src`.
    /// - [`Error::InvalidFormat`] if the remote section holds a `trust` value
    ///   that is malformed or names no trust group, if the group fails the
    ///   check of a trust group, or if the section turns on a commit check or
    ///   holds a key source that no summary check reads beside `trust`
    ///   ([`PullTrust::from_remote`](crate::verify::PullTrust::from_remote)).
    ///   The pull makes these checks before it reads `src`.
    /// - [`Error::InvalidInput`] if the remote section holds `trust` and
    ///   [`verify`](PullOptions::verify) sets `gpg` or `sign` to `Some(true)`,
    ///   before the pull reads `src`.
    /// - [`Error::Unsupported`] if the policy asks for GPG verification and
    ///   the build has no `verify-gpg` feature, or if `sign-verify` or
    ///   `sign-verify-summary` names an engine that this build does not
    ///   verify with. The pull makes these checks before it reads `src`.
    /// - [`Error::Core`] if a verification key of the remote section is
    ///   malformed: `gpg-verify` or `gpg-verify-summary` is not a boolean,
    ///   or a sign-api key is not valid base64.
    /// - [`Error::Signature`] if the policy selects a sign-api engine that has
    ///   no trusted key, or if a keyring or a key file of the remote cannot
    ///   be read.
    /// - [`Error::Pull`] if the pull requires static deltas and `src` has no
    ///   summary, or no delta for a commit or for an attachment that this
    ///   repository does not hold complete. A pull whose names are all commit
    ///   operands needs no summary. With a `static_deltas` list, the
    ///   pull needs no summary, and fails if no chain of the list reaches a
    ///   target commit. A listed delta from scratch to the target that the
    ///   rule of [`require_static_deltas`](PullOptions::require_static_deltas)
    ///   leaves alone counts as found: the pull does not fail, and imports
    ///   that target loose. The walk reads the commit of each attachment
    ///   before the search for its delta. So an attachment that no source
    ///   holds gives [`Error::InvalidRelations`] before this error.
    /// - [`Error::Pull`] if a superblock of the list produces another commit,
    ///   or from another commit, than its entry of the list.
    /// - [`Error::Pull`] if the policy checks the signatures of the commits and
    ///   the `.commitmeta` of a commit in the sources at the import is not the
    ///   `.commitmeta` that the signature check read. Also if the
    ///   `.commitmeta` of a step in the sources at the import is not the
    ///   `.commitmeta` that the callback got, and if the walk of a path reads
    ///   another `.commitmeta` of a tip than its signature check, before the
    ///   transaction opens. The error names the commit.
    /// - [`Error::Pull`] under
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) if the
    ///   source has no delta for the final commit of a revision chain
    ///   operand. The error names the operand and the final commit.
    /// - [`Error::RevChainEntryNotFound`] or
    ///   [`Error::RevChainDuplicateEntry`] if a commit of a path does not name
    ///   an entry one time, and [`Error::RevChainStepRefused`] if
    ///   [`on_step`](PullOptions::on_step) refuses a step, before the
    ///   transaction opens. The error holds the operand.
    /// - [`Error::InvalidRelations`] if the first source that holds the final
    ///   commit of a revision chain operand marks it partial, without
    ///   [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY), before the transaction
    ///   opens.
    /// - [`Error::Pull`] if the ref binding of a commit does not name its ref.
    ///   Also, without [`no_ref_writes`](PullOptions::no_ref_writes), if the
    ///   `ostree.collection-binding` of the tip commit of an `@ID:NAME` name
    ///   is absent, is not a string, or states an id other than `ID`, or if
    ///   the commit of a `NAME@CHECKSUM` or a `REMOTE:NAME@CHECKSUM` operand
    ///   fails the check against the `[core] collection-id` of this
    ///   repository, before the pull writes an object.
    /// - [`Error::Pull`] if an object fails the
    ///   [`BAREUSERONLY_FILES`](PullFlags::BAREUSERONLY_FILES) check or the
    ///   check of a `bare-user-only` destination.
    /// - [`Error::InvalidRelations`] if an entry of field 2 of a commit has an
    ///   empty name or a checksum that is not 32 bytes. Also, at each level of
    ///   the attachments, if neither a source nor this repository holds an
    ///   attachment, or if the first source that holds it marks it partial.
    ///   The pull reports it before a failed signature check of the walk, and
    ///   before a `.commitmeta` of the walk that does not parse. Also if an
    ///   attachment that the walk found complete in this repository is no
    ///   longer complete when the transaction opens, or if its commit object
    ///   is absent when the walk reads its field 2.
    /// - [`Error::Signature`] if a commit or the summary fails the signature
    ///   policy, each commit of a chain included. Also if the signatures of the
    ///   superblock of a target or of a step fail the policy, or if the policy
    ///   covers the summary and `src` has no `summary` or no `summary.sig`.
    /// - [`Error::RefNotFound`] if `src` does not hold a requested ref, or if
    ///   under a summary policy the checked summary does not list a requested
    ///   ref or a ref under `refs/heads` of a pull with no name. A ref path
    ///   that passes through a file holds no ref. For a collection ref, the
    ///   error holds `@ID:NAME`.
    /// - [`Error::ObjectNotFound`] if `src` does not hold the commit of a
    ///   commit operand, also under
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) and
    ///   with a [`static_deltas`](PullOptions::static_deltas) list, before the
    ///   pull looks for a delta. Also if neither this repository nor a source holds an
    ///   object that a pulled commit reaches, or if a dirtree that this
    ///   repository holds is a symlink that points to no file. Also if neither
    ///   this repository nor a source holds the commit of a step of a
    ///   revision chain operand.
    /// - [`Error::ChecksumMismatch`] if the commit object of a step of a
    ///   revision chain operand that the pull reads from a source does not
    ///   hash to its name.
    /// - [`Error::ChecksumMismatch`] if an imported object does not hash to its
    ///   name, under [`UNTRUSTED`](PullFlags::UNTRUSTED) or on the `.filez`
    ///   copy and the re-ingest path. Also under
    ///   [`UNTRUSTED`](PullFlags::UNTRUSTED), if a commit or an attachment that
    ///   the walk of the chains reads from a source, or a dirtree that the walk
    ///   of the tree reads from a source, does not hash to its name. Also if a
    ///   delta superblock does not match its advertised digest or its digest
    ///   in the list.
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if a content
    ///   object records the xattr `com.apple.provenance`. The kernel sets this
    ///   xattr on each file with its own value. The pull stores no such
    ///   object.
    /// - [`Error::InsufficientFreeSpace`] if an imported object needs more
    ///   space than the free-space budget of the transaction holds.
    /// - [`Error::LockTimeout`] if the wait for the repository lock or the
    ///   update lock passes `[core] lock-timeout-secs`.
    /// - [`Error::Core`] if a commit, a dirtree, or detached metadata does not
    ///   parse. If the signature policy verifies commits, the pull parses the
    ///   `.commitmeta` of each commit that it verifies: the copy that it reads
    ///   from `src` or a localcache repository, or the copy in this repository
    ///   if no source holds one. It verifies no attachment. If
    ///   `[ex-ostrya] keep-detached-related` of this repository is `false`, the
    ///   pull parses each `.commitmeta` that it stores.
    /// - [`Error::Core`] or [`Error::InvalidFormat`] if the `summary` of `src`
    ///   does not parse, by the errors of
    ///   [`Summary::parse`](crate::summary::Summary::parse), unless each name
    ///   is a commit operand.
    /// - The errors of the read of a ref file of `src`, by the read rules of
    ///   [`Repo::resolve_ref_tip`]. [`Error::InvalidFormat`] with the path of
    ///   the ref file under `src` if the ref file is larger than 4096 bytes,
    ///   or if a symlink is on its path. [`Error::NotARef`] with the same path
    ///   if the entry at the path is not a regular file, for example a
    ///   directory or a FIFO, or if it is an alias that breaks the alias rule.
    ///   [`Error::InvalidFormat`] if the ref file is not UTF-8, and
    ///   [`Error::Core`] if it holds no checksum. These two errors do not name
    ///   the path.
    /// - [`Error::InvalidFormat`] if the `summary` or `summary.sig` of `src` is
    ///   larger than 64 MiB or is not a regular file. Also if a static delta of
    ///   `src` is malformed, or if `src` does not hold a superblock of a chain
    ///   or of an attachment when the pull applies its delta. Also if a
    ///   `.filez` that the pull copies has bytes after its payload, or a
    ///   payload that does not inflate to the size that its header declares.
    /// - [`Error::InvalidFormat`] for a held dirtree that is not a regular
    ///   file, that is larger than
    ///   [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE), or that has a
    ///   symlink on its path.
    /// - [`Error::InvalidFormat`] if `state` is a symlink or is not a
    ///   directory. The pull fails at the write of its first marker, before
    ///   it imports an object.
    /// - [`Error::Io`] with `EISDIR` if a directory is at the name of a
    ///   marker that the pull removes after its transaction commits.
    /// - [`Error::Io`] for an I/O failure of the file system. Also for a held
    ///   dirtree that the pull cannot read. Also if the read of a ref file of
    ///   `src` fails, for example with `EACCES`, before the pull writes an
    ///   object.
    /// - [`Error::Io`] if the load of a content object of `src`, or of a
    ///   metadata object of `src` under [`PullFlags::UNTRUSTED`], fails with
    ///   an error of the operating system, for example `EACCES`. The error
    ///   keeps the kind of that error, and its text is
    ///   `<path of src>/objects/<xx>/<rest>: <reason>`.
    pub async fn pull_local(&self, src: &Repo, opts: PullOptions) -> Result<PullStats> {
        self.pull_local_named(src, opts, false)
            .await
            .map(|report| report.stats)
    }

    /// Pulls refs and their objects from another local repository as
    /// [`pull_local`](Repo::pull_local) does, and returns the statistics,
    /// the refs that the pull changed, and the path of each revision chain
    /// operand.
    ///
    /// [`PullReport::changed_refs`] holds each ref that is new and each ref
    /// that moved. A ref that the pull wrote again with the commit that it
    /// named before is not in the list. [`PullReport::chains`] holds the path
    /// of each revision chain operand. A pull that fails returns the error
    /// and no list.
    ///
    /// # Errors
    ///
    /// The errors of [`pull_local`](Repo::pull_local).
    pub async fn pull_local_with_report(
        &self,
        src: &Repo,
        opts: PullOptions,
    ) -> Result<PullReport> {
        self.pull_local_named(src, opts, true).await
    }

    /// Runs the pull of [`pull_local`](Repo::pull_local) from the local
    /// repository `src`.
    ///
    /// If `record` is `true`, the pull reads the old commit of each ref that
    /// it writes, and the report holds each ref that the pull changed. Else
    /// the pull reads no old commit, and the list of the report is empty.
    async fn pull_local_named(
        &self,
        src: &Repo,
        mut opts: PullOptions,
        record: bool,
    ) -> Result<PullReport> {
        let started = Instant::now();
        // The `ostree pull-local` command takes no subpath, so a local pull
        // takes none either.
        if !opts.subpaths.is_empty() {
            return Err(Error::Unsupported("a local pull takes no subpath".into()));
        }
        check_depth(opts.depth)?;
        check_remote_option(&opts)?;
        check_static_deltas(&opts)?;
        let related = RelatedRule::of(self.config())?;
        // The pull reads the names one time. The list of the parsed names
        // takes the place of `opts.refs` for the rest of the pull.
        let refs = std::mem::take(&mut opts.refs);
        let operands = local_operands(&refs)?;
        check_rev_chain_operands(&refs, &opts)?;
        check_hold_ref(&refs, &opts)?;
        check_local_places(self, &opts, &operands)?;
        // A revision chain operand takes no part in the rule: the final
        // commit of its path can take a static delta.
        check_commit_operand_deltas(
            self,
            &opts,
            operands
                .heads
                .iter()
                .filter(|head| head.whole)
                .filter_map(|head| match head.operand {
                    Operand::Commit(commit) => Some(commit),
                    _ => None,
                }),
        )
        .await?;
        let edges = take_static_deltas(&mut opts).await?;
        // The pull builds the signature policy before it reads the source. So
        // a check that the options ask for with no remote to take keys from
        // fails here, before the walk of a chain.
        let trust = crate::verify::PullTrust::resolve(
            self,
            opts.remote.as_deref(),
            &opts.verify,
            opts.trust_group
                .as_deref()
                .map(crate::verify::trust::FieldGroup::new)
                .as_mut(),
            crate::verify::Defaults::Section,
            false,
        )
        .await?;
        let mut on_step = opts.on_step.take();
        self.pull_local_from(
            src,
            trust,
            related,
            opts,
            None,
            LocalWanted::Named(&operands),
            edges,
            on_step.as_deref_mut(),
            started,
            record,
        )
        .await
    }

    /// Pulls the refs `wanted` from the local repository `src` under `trust`,
    /// as [`Repo::pull_local`] does.
    ///
    /// The caller made each check of `opts` that applies to its entry, and
    /// took the list of static deltas out of `opts` as the index `edges`.
    /// `on_step` is the callback of the steps of the revision chain
    /// operands, which the caller took out of `opts`.
    /// With [`LocalWanted::Pinned`], the refs of the pull are at the place of
    /// the [`Pinned`]. With [`LocalWanted::Named`] and
    /// [`LocalWanted::Config`], they are at [`RefPlace::Operands`] of
    /// [`remote`](PullOptions::remote) and of the `[core] collection-id` of
    /// this repository. Under [`MIRROR`](PullFlags::MIRROR),
    /// [`LocalWanted::Config`] reads no [`remote`](PullOptions::remote), and
    /// a pull of every ref that writes refs copies the `summary` and the
    /// `summary.sig` of the source. `subpaths` holds the parsed
    /// [`subpaths`](PullOptions::subpaths) of `opts`. With subpaths, the walk
    /// of each tree keeps to them and follows no attachment. `started` is the
    /// start of [`PullStats::elapsed`]. If `record` is `true`, the report
    /// holds each ref that the commit of the transaction changed, else no
    /// ref.
    #[allow(clippy::too_many_arguments)]
    async fn pull_local_from(
        &self,
        src: &Repo,
        trust: crate::verify::PullTrust,
        related: RelatedRule,
        opts: PullOptions,
        subpaths: Option<Subpaths>,
        wanted: LocalWanted<'_>,
        edges: Option<chain::Edges>,
        on_step: Option<&mut StepFn>,
        started: Instant,
        record: bool,
    ) -> Result<PullReport> {
        let verification = verify::Verification::from_trust(trust).caching_crls(self);
        // A pull that requires static deltas reads the source as a fetch
        // reads a remote: the summary, then the deltas that it advertises. A
        // pull with a list of static deltas reads the deltas of the list and
        // needs no summary. The counts of both pulls are those of a fetch.
        // These steps come before the walk of the commit chains, in the order
        // of the refusals of the `ostree` command:
        //
        // - the summary verification.
        // - the refusal of a source with no summary or outside archive mode.
        // - the search for each delta.
        //
        // `read_checked_local_summary` states the read of the summary and its
        // signature.
        let fetching = opts.require_static_deltas && !opts.disable_static_deltas;
        // A commit-only pull ignores the list.
        let list_applies = edges.is_some() && !opts.flags.contains(PullFlags::COMMIT_ONLY);
        let reads_deltas = fetching || list_applies;
        // A commit operand names its commit, so the pull takes no ref of it
        // from the summary. If each operand names its commit, the pull reads
        // no summary of the source and makes no check of it. It requests the
        // delta index of a target if the `config` of the source states
        // `[core] indexed-deltas=true`, and else a superblock by name.
        let commits_alone = match wanted {
            LocalWanted::Named(operands) => {
                !operands.heads.is_empty()
                    && !operands
                        .heads
                        .iter()
                        .any(|head| matches!(head.operand, Operand::Name(_)))
            }
            LocalWanted::Config { .. } => commit_operands_alone(&opts.refs),
            LocalWanted::Pinned(pinned) => pinned.commits_alone,
        };
        // A pull that reads refs reads the summary of the source for the
        // commits of the refs, as a pull from a remote reads the summary of
        // the remote. A mirror pull of every ref that writes refs copies the
        // `summary` and the `summary.sig` of the source.
        let by_config = matches!(wanted, LocalWanted::Config { .. });
        let reads_refs = !matches!(wanted, LocalWanted::Pinned(_));
        let mirror = by_config && opts.flags.contains(PullFlags::MIRROR);
        let copies_summary = mirror && opts.refs.is_empty() && !opts.no_ref_writes;
        let needs_summary = fetching && edges.is_none() && !commits_alone;
        // The probe of a local candidate of a collection pull read and
        // checked the summary under the trust of this pull, so the pull does
        // not read or check it again.
        let probed = match wanted {
            LocalWanted::Pinned(pinned) => {
                if let Some(dict) = &pinned.summary_dict {
                    verification.keep_summary_dict(Arc::clone(dict));
                }
                pinned
                    .summary
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take()
            }
            _ => None,
        };
        let (summary, signature) = if commits_alone {
            (None, None)
        } else if probed.is_some() {
            (probed, None)
        } else {
            read_checked_local_summary(
                src,
                &verification,
                needs_summary || reads_refs,
                copies_summary,
            )
            .await?
        };
        if needs_summary && summary.is_none() {
            return Err(delta::no_summary_error());
        }
        if reads_deltas && !src.mode().is_archive() {
            return Err(Error::Unsupported(format!(
                "can't pull from a repository in mode {}: a local pull that reads static \
                 deltas reads an archive repository",
                src.mode().as_mode_str()
            )));
        }
        // Discovery reads two values of the parsed summary alone, and a pull
        // that reads refs reads its refs. A summary can be as large as
        // `SUMMARY_READ_CAP`, so the parse runs on the blocking pool, and the
        // rest of the parse drops there. A pull that reads refs keeps the
        // parse and the index of its refs, which the same job builds with the
        // targets of the pick of the remote, and the bytes come back only for
        // the copy of a mirror pull. The check is done, so the job holds the
        // one `Arc` of the bytes, and the unwrap makes no copy.
        let (parsed, picked, mut advert, summary) =
            match summary.filter(|_| needs_summary || reads_refs) {
                Some(bytes) if reads_refs => {
                    let pick = match wanted {
                        LocalWanted::Config {
                            remote,
                            commit_collection,
                        } => http::SummaryPick::of(
                            self,
                            http::Wanted::Config {
                                remote,
                                commit_collection,
                            },
                            &opts,
                        ),
                        _ => None,
                    };
                    let (parsed, bytes) = ostrya_rt::unblock(move || {
                        let parsed = crate::summary::Summary::parse(&bytes).map(|summary| {
                            let picked = pick.map(|pick| pick.targets(&summary));
                            (http::IndexedSummary::new(summary), picked)
                        });
                        (parsed, copies_summary.then(|| Arc::unwrap_or_clone(bytes)))
                    })
                    .await;
                    let (parsed, picked) = parsed?;
                    (Some(parsed), picked, None, bytes)
                }
                Some(bytes) => {
                    let advert = ostrya_rt::unblock(move || {
                        crate::summary::Summary::parse(&bytes).map(delta::DeltaAdvert::from_summary)
                    })
                    .await?;
                    (None, None, Some(advert), None)
                }
                None => (None, None, None, None),
            };
        let by_name = fetching && edges.is_none() && commits_alone;
        // A mirror pull writes a plain name as a local ref. Its targets name
        // the ref of a collection as `@ID:NAME`.
        let place = match wanted {
            LocalWanted::Pinned(pinned) => pinned.place,
            _ => RefPlace::Operands {
                remote: opts.remote.as_deref().filter(|_| !mirror),
                own: self.config().collection_id(),
            },
        };

        // Under the summary verification, the checked summary is the list of
        // the refs of the source, and the pull reads no ref file.
        let ref_files = (!verification.checks_summary()).then_some(http::RefFiles::Local(src));
        let resolved;
        // The targets that come from a commit operand.
        let mut by_checksum;
        // The revision chain operands of the pull.
        let mut paths;
        let (targets, pinned) = match wanted {
            LocalWanted::Named(operands) => {
                let read = resolve_targets(src, operands, parsed.as_ref(), ref_files).await;
                (resolved, by_checksum, paths) = match read {
                    Ok(read) => read,
                    Err(err) => return Err(http::drop_unblocked(parsed, err).await),
                };
                (resolved.as_slice(), None)
            }
            LocalWanted::Config {
                remote,
                commit_collection,
            } => {
                let read = self
                    .remote_targets(
                        http::Wanted::Config {
                            remote,
                            commit_collection,
                        },
                        &opts,
                        place,
                        parsed.as_ref(),
                        picked,
                        src.config().collection_id(),
                        ref_files,
                    )
                    .await;
                let operand_paths;
                (resolved, by_checksum, operand_paths) = match read {
                    Ok(read) => read,
                    Err(err) => return Err(http::drop_unblocked(parsed, err).await),
                };
                paths = local_chain::Paths::of_operands(&resolved, operand_paths);
                (resolved.as_slice(), None)
            }
            LocalWanted::Pinned(pinned) => {
                by_checksum = ChecksumTargets {
                    bare: pinned.bare.clone(),
                    ..ChecksumTargets::default()
                };
                paths = local_chain::Paths::of_operands(&pinned.targets, pinned.paths.clone());
                (pinned.targets.as_slice(), Some(pinned))
            }
        };
        // A commit-only pull takes each commit as a commit object alone, so
        // it marks no base commit alone.
        if opts.flags.contains(PullFlags::COMMIT_ONLY) {
            paths.alone.clear();
        }
        by_checksum.all = commits_alone;
        // After the read of the refs, the pull keeps two values of the parsed
        // summary for the deltas alone, and drops the rest on the blocking
        // pool.
        if let Some(parsed) = parsed {
            advert = ostrya_rt::unblock(move || {
                needs_summary.then(|| delta::DeltaAdvert::from_summary(parsed.into_summary()))
            })
            .await;
        }
        let advert = match advert {
            Some(advert) => Some(advert),
            None if by_name
                && matches!(
                    src.config().file_value::<repo::IndexedDeltas>(),
                    Ok(Some(true))
                ) =>
            {
                Some(delta::DeltaAdvert::index_alone())
            }
            None => None,
        };
        let flags = opts.flags;
        // A pull of collection refs from a local candidate reads and writes
        // the refs of its collection, and checks the collection binding of
        // each tip. `Repo::pull_local` reads and writes the ref that each name
        // gives, and checks the collection binding of each `@ID:NAME` name
        // and of each `REF@CHECKSUM` operand, unless it writes no ref. A pull
        // of the names of a remote has the checks of `Repo::pull`.
        let collection = pinned.map(|pinned| (pinned.collection, pinned.allow_unbound));
        // `Repo::pull_local` makes no timestamp check. A pull of collection
        // refs from a local candidate and a pull of the names of a remote
        // make the check of the options. The check reads a commit that it
        // names one time, before discovery. A pull of the names of a remote
        // with no target checks no timestamp, so it reads no commit.
        let timestamp = if pinned.is_some() || (by_config && !targets.is_empty()) {
            TimestampBase::resolve(self, &opts.timestamp_check).await?
        } else {
            TimestampBase::Off
        };
        // A commit operand with no ref gets no ref-binding check and writes no
        // ref. `Repo::pull_local` makes no collection-binding check of it. A
        // `NAME@CHECKSUM` operand, and a `REMOTE:NAME@CHECKSUM` operand of
        // `Repo::pull_local`, gets the check of the collection id of this
        // repository, unless the pull writes no ref.
        let tip_checks = TipChecks {
            collection: collection.map(|(id, _)| id),
            allow_unbound: collection.is_some_and(|(_, allow_unbound)| allow_unbound),
            operand_collections: pinned.is_none() && !opts.no_ref_writes,
            listed: pinned.map(|pinned| &pinned.listed),
            by_checksum: Some(&by_checksum),
            ..TipChecks::new(flags, timestamp, place)
        };

        // The pull finds the deltas before the transaction opens, so a refusal
        // writes no object, no ref, and no marker. With a list, discovery also
        // checks each commit of a chain: the signatures, and the ref binding of
        // each requested ref that names it. A pull whose operands each name a
        // commit reads no summary, and requests each delta by name or through
        // the delta index.
        //
        // A commit operand gives its commit with no read of the source. So
        // before discovery, the pull checks that the source holds the commit
        // object of each target. A commit that the source does not hold fails
        // the pull with the error of the read of the commit, and discovery
        // reads no delta for it.
        //
        // A static delta delivers the tree of its target, so the pull looks
        // for no delta of a base commit that it takes alone.
        let counters = PullCounters::new(None);
        let deltas = if advert.is_some() || edges.is_some() || by_name {
            let delta_targets: std::borrow::Cow<'_, [(String, Checksum)]> =
                if paths.alone.is_empty() {
                    std::borrow::Cow::Borrowed(targets)
                } else {
                    std::borrow::Cow::Owned(
                        targets
                            .iter()
                            .filter(|(_, commit)| !paths.alone.contains(commit))
                            .cloned()
                            .collect(),
                    )
                };
            check_source_commits(src, &delta_targets).await?;
            delta::discover(
                self,
                &delta::DeltaSource::Local(src),
                advert.as_ref(),
                &delta_targets,
                &opts,
                tip_checks,
                edges,
                &verification,
                related,
                &counters,
            )
            .await?
        } else {
            delta::DeltaPlan::default()
        };
        let mut deltas = deltas;
        // The search for the deltas of the attachments reads the summary
        // values or the list of static deltas, after the walk of the chains.
        let edges = deltas.take_edges();
        // The intermediate commits of the chains. The run of the levels
        // imports each of them, and the commit loop skips them.
        let mut done: HashSet<Checksum> = deltas.levels().iter().flatten().copied().collect();
        // Discovery read field 2 of each intermediate commit of the chains.
        let mut level_attachments = deltas.take_attachments();

        let sources: Vec<&Repo> = std::iter::once(src)
            .chain(opts.localcache_repos.iter())
            .collect();

        // The pull checks each commit of the chain before the transaction
        // opens, so a source with signatures that fail the policy imports
        // nothing. The walk of the chain checks each commit over the bytes that
        // it read to find the parent. Under `UNTRUSTED`, the walk hashes these
        // bytes and compares the result with the name of the commit before it
        // uses them. The import reads and hashes the commit again. The walk
        // also keeps the root dirtree and dirmeta of each commit, so the plan
        // of the tree reads no source commit again.
        //
        // The import loop reads the `.commitmeta` a second time, where it
        // copies the bytes. The check keeps the SHA-256 of the bytes that it
        // read, and the import fails on other bytes. A concurrent sign of the
        // source commit replaces its `.commitmeta` in place, and so fails the
        // pull. A carry of the verified metadata to the import needs one
        // entry for each commit of the chain. A `depth=-1` pull puts no bound
        // on that count, so the pull keeps one digest for each commit.
        //
        // Discovery checked each commit of a chain, so the walk does not check
        // it again.
        //
        // The attachments of the commits are commits of the pull too, with
        // the attachments of each attachment, level by level. The walk
        // appends each one after the chains, at depth 0. It appends no
        // attachment that this repository holds complete, and reads field 2 of
        // such an attachment from the commit object of this repository: a
        // repository that the `ostree` command wrote can hold a commit complete
        // with its attachments absent. It checks no signature of an appended
        // attachment: field 2 of the commit that names it holds its checksum,
        // and the signatures of that commit cover field 2. A pull that reads
        // static deltas then looks for the delta of each attachment that it
        // appended, before the transaction opens. The search checks no
        // signature of the superblock of such a delta.
        let mut check = verification.checks_commits().then(|| ChainCheck {
            repo: self,
            sources: &sources,
            verification: &verification,
            plan: &deltas,
            failed: None,
        });

        // A commit-only pull and a pull with subpaths follow no attachment.
        // They also check the format of field 2 of each commit that they walk.
        // A pull that reads no static delta pairs no attachment with a target,
        // so it keeps no entry of field 2 and no parent.
        let follows = !flags.contains(PullFlags::COMMIT_ONLY) && subpaths.is_none();
        let mut atts = follows.then(|| ChainAttachments {
            inner: attachment::Attachments::new(!reads_deltas),
            parents: HashMap::new(),
        });
        // The attachments that the walk skipped because this repository held
        // them complete.
        let mut skipped: Vec<SkippedAttachment> = Vec::new();
        // The commit chains, in the order of the refs, each commit once.
        let mut commits: Vec<ChainCommit> = Vec::new();
        let mut seen: HashMap<Checksum, i32> = HashMap::new();
        // The commits of the paths of the revision chain operands that the
        // pull takes as commit objects alone, each with its position in
        // `commits`. `seen` does not hold them, so the walk of the
        // attachments reads such a commit if a commit names it, and the pull
        // then completes it.
        let mut alone: HashMap<Checksum, usize> = HashMap::new();
        // The checked entries of field 2 of each base commit of a path, for
        // the walk of the paths.
        let mut bases: HashMap<Checksum, Arc<Vec<(String, Checksum)>>> = HashMap::new();
        let path_bases: HashSet<Checksum> = paths.paths.iter().map(|path| path.base).collect();
        // The refs of each tip, in the order of the first ref that names the
        // tip. The loop reads each tip one time, and makes the checks of each
        // ref that names it.
        let mut tips: Vec<(Checksum, Vec<&str>)> = Vec::new();
        let mut slots: HashMap<Checksum, usize> = HashMap::new();
        for (ref_name, tip) in targets {
            let slot = *slots.entry(*tip).or_insert_with(|| {
                tips.push((*tip, Vec::new()));
                tips.len() - 1
            });
            tips[slot].1.push(ref_name.as_str());
        }
        let untrusted = flags.contains(PullFlags::UNTRUSTED);
        for (tip, refs) in &tips {
            let loaded = load_commit(src, tip, untrusted).await?;
            // Discovery made the binding checks of each ref that names a
            // commit of a chain.
            if !deltas.checked(tip) {
                check_tip_refs(self, tip_checks, tip, &loaded.commit, refs).await?;
            }
            // A base commit that the pull takes alone gets the checks of a
            // tip, and the format check of its field 2. The pull follows no
            // parent and no attachment of it.
            if paths.alone.contains(tip) {
                bases.insert(*tip, Arc::new(loaded.attachments?));
                let detached = match check.as_mut() {
                    Some(check) => check.check(tip, &loaded.bytes).await,
                    None => CheckedDetached::Unchecked,
                };
                alone.insert(*tip, commits.len());
                commits.push(ChainCommit {
                    checksum: *tip,
                    root_dirtree: loaded.commit.root_dirtree,
                    root_dirmeta: loaded.commit.root_dirmeta,
                    held: false,
                    attachment: false,
                    alone: true,
                    detached,
                });
                continue;
            }
            // The walk of the attachments takes the entries of a base commit
            // that the pull completes, so the walk of the paths gets a copy.
            // The walk of the chain fails the pull on a defective entry.
            if path_bases.contains(tip)
                && let Ok(entries) = &loaded.attachments
            {
                bases.insert(*tip, Arc::new(entries.clone()));
            }
            collect_chain(
                src,
                *tip,
                loaded,
                opts.depth,
                untrusted,
                &mut commits,
                &mut seen,
                check.as_mut(),
                atts.as_mut(),
            )
            .await?;
        }
        // A pull with a revision chain operand stops at a failed check of a
        // tip before the walk of the paths, so the callback gets no step of a
        // base commit that fails the policy.
        if !paths.paths.is_empty()
            && let Some(err) = check.as_mut().and_then(|check| check.failed.take())
        {
            return Err(err);
        }
        // The walk of the paths. The pull stages the commit object of each
        // step that a source gives, as the walk hashed it.
        let mut chains: Vec<(String, crate::rev_chain::ResolvedRevChain)> = Vec::new();
        let mut finals: Vec<Checksum> = Vec::new();
        let mut from_sources: Vec<(Checksum, usize)> = Vec::new();
        // The commit object of each step that a source gave, and of each
        // final commit.
        let mut path_commits: HashMap<Checksum, Arc<Vec<u8>>> = HashMap::new();
        if !paths.paths.is_empty() {
            // The import takes the `.commitmeta` of the sources for each
            // requested tip, so the callback gets that copy for a step that is
            // also a tip.
            let taken: HashSet<Checksum> = if on_step.is_some() {
                seen.keys().chain(alone.keys()).copied().collect()
            } else {
                HashSet::new()
            };
            let walk = local_chain::walk(
                self,
                &sources,
                &paths.paths,
                place,
                &bases,
                taken,
                follows,
                on_step,
            )
            .await?;
            drop(bases);
            for step in walk.steps {
                let staged = step.source.is_some() && !done.contains(&step.commit);
                if let Some(at) = step.source
                    && staged
                {
                    from_sources.push((step.commit, at));
                }
                // A step that is also a requested tip keeps the commit of the
                // tip, which imports the copy of the `.commitmeta` that the
                // callback got.
                let tip = match alone.get(&step.commit) {
                    Some(at) => Some(*at),
                    None if seen.contains_key(&step.commit) => commits
                        .iter()
                        .position(|commit| commit.checksum == step.commit),
                    None => None,
                };
                if let Some(at) = tip {
                    commits[at].detached =
                        commits[at].detached.walked(&step.commit, step.detached)?;
                } else if !done.contains(&step.commit) {
                    alone.insert(step.commit, commits.len());
                    commits.push(ChainCommit {
                        checksum: step.commit,
                        root_dirtree: step.root_dirtree,
                        root_dirmeta: step.root_dirmeta,
                        held: step.held_complete,
                        attachment: true,
                        alone: true,
                        detached: step.detached,
                    });
                }
                if staged || walk.finals.contains(&step.commit) {
                    path_commits.insert(step.commit, step.bytes);
                }
            }
            chains = walk.chains;
            finals = walk.finals;
        }
        let mut appended: Vec<Checksum> = Vec::new();
        if let Some(atts) = atts.as_mut() {
            // The run of the levels imports the intermediate commits of the
            // chains, so the walk reads none of them again.
            for commit in deltas.levels().iter().flatten() {
                if let Some(entries) = level_attachments.remove(commit) {
                    atts.inner.record(*commit, entries);
                }
            }
            (appended, skipped) = collect_attachments(
                self,
                &sources,
                atts,
                0,
                &mut done,
                untrusted,
                &mut commits,
                &mut seen,
            )
            .await?;
            complete_path_commits(&mut commits, &mut alone, &appended);
        }
        // The pull reports a defect that the walk finds before a failed check.
        if let Some(ChainCheck {
            failed: Some(err), ..
        }) = check
        {
            return Err(err);
        }
        // The search keeps the source commit and the digest of each delta of an
        // attachment alone. The pull reads each superblock again just before
        // it applies the delta. The maps of the walk drop here, before the
        // transaction opens.
        //
        // A pull of a revision chain operand looks for the deltas in the
        // order of a pull from a remote: the attachments of the commits of
        // the pull, then each final commit that no attachment walk reached,
        // then the attachments of these final commits.
        let mut attachment_deltas: Vec<delta::AttachmentDeltas> = Vec::new();
        // The final commits that no attachment walk reached. The pull
        // completes each of them, and then walks its attachments.
        finals.retain(|commit| !seen.contains_key(commit) && !done.contains(commit));
        let named = match atts.as_ref() {
            Some(atts) if reads_deltas && !appended.is_empty() => {
                // The walk found each appended attachment not complete here,
                // so the lookups check none of them again.
                let checked: HashMap<Checksum, bool> =
                    appended.iter().map(|checksum| (*checksum, false)).collect();
                let named = attachment::pair_targets(
                    targets,
                    opts.depth,
                    &atts.parents,
                    atts.inner.naming(),
                    &attachment::Level::First,
                    appended,
                );
                Some((named, checked))
            }
            _ => None,
        };
        // With no final commit to complete, the maps of the walk drop before
        // the search.
        if finals.is_empty() {
            atts = None;
        }
        if let Some((named, checked)) = named {
            let (lookups, known) =
                attachment::lookups(self, targets, place, named, checked).await?;
            attachment_deltas.push(
                delta::discover_attachments(
                    self,
                    &delta::DeltaSource::Local(src),
                    advert.as_ref(),
                    edges.as_ref(),
                    lookups,
                    &known,
                    &opts,
                    &counters,
                )
                .await?,
            );
        }
        if let Some(atts) = atts.as_mut()
            && !finals.is_empty()
        {
            let mut above: Vec<(Checksum, Option<Checksum>)> = Vec::new();
            if reads_deltas {
                let final_paths: Vec<attachment::FinalPath<'_>> = paths
                    .paths
                    .iter()
                    .zip(&chains)
                    .map(|(path, (_, chain))| attachment::FinalPath {
                        operand: &path.operand,
                        target: (!path.bare).then_some(path.target.as_str()),
                        base: chain.base_commit,
                        steps: &chain.steps,
                        commit: chain.commit,
                    })
                    .collect();
                let (olds, known) =
                    attachment::old_finals(self, place, &final_paths, &finals).await?;
                let taken: HashMap<Checksum, bool> = chain::check_complete(self, &finals)
                    .await?
                    .into_iter()
                    .collect();
                attachment_deltas.push(
                    self.final_deltas(
                        &delta::DeltaSource::Local(src),
                        advert.as_ref(),
                        edges.as_ref(),
                        &finals,
                        &taken,
                        &olds,
                        &known,
                        &opts,
                        &counters,
                    )
                    .await?,
                );
                above = finals
                    .iter()
                    .map(|commit| (*commit, olds.get(commit).and_then(|old| old.pair)))
                    .collect();
            }
            // Each final commit is a commit of a step or a base commit, so
            // the walk of the paths or the loop of the tips read it.
            let start = atts.inner.order().len();
            for commit in &finals {
                if let Some(at) = alone.remove(commit) {
                    commits[at].alone = false;
                }
                seen.insert(*commit, 0);
                let bytes = Arc::clone(&path_commits[commit]);
                let key = *commit;
                let entries = ostrya_rt::unblock(move || parse_loaded(key, bytes))
                    .await?
                    .attachments?;
                atts.inner.record(*commit, entries);
            }
            let (more, more_skipped) = collect_attachments(
                self,
                &sources,
                atts,
                start,
                &mut done,
                untrusted,
                &mut commits,
                &mut seen,
            )
            .await?;
            complete_path_commits(&mut commits, &mut alone, &more);
            skipped.extend(more_skipped);
            if reads_deltas && !more.is_empty() {
                // The attachments of a final commit pair with field 2 of its
                // old final commit. A deeper attachment pairs as an
                // attachment of the first level.
                let direct: HashSet<Checksum> = finals
                    .iter()
                    .filter_map(|commit| atts.inner.naming().get(commit))
                    .flatten()
                    .map(|(_, attachment)| *attachment)
                    .collect();
                let checked: HashMap<Checksum, bool> =
                    more.iter().map(|checksum| (*checksum, false)).collect();
                let (named_direct, deeper): (Vec<Checksum>, Vec<Checksum>) = more
                    .into_iter()
                    .partition(|checksum| direct.contains(checksum));
                let mut named = attachment::pair_targets(
                    targets,
                    opts.depth,
                    &atts.parents,
                    atts.inner.naming(),
                    &attachment::Level::Later(&above),
                    named_direct,
                );
                named.extend(attachment::pair_targets(
                    targets,
                    opts.depth,
                    &atts.parents,
                    atts.inner.naming(),
                    &attachment::Level::First,
                    deeper,
                ));
                let (lookups, known) =
                    attachment::lookups(self, targets, place, named, checked).await?;
                attachment_deltas.push(
                    delta::discover_attachments(
                        self,
                        &delta::DeltaSource::Local(src),
                        advert.as_ref(),
                        edges.as_ref(),
                        lookups,
                        &known,
                        &opts,
                        &counters,
                    )
                    .await?,
                );
            }
        }
        drop(atts);
        // The pull stages the commit object of each step that a source gave.
        let staged_steps: Vec<(Checksum, Vec<u8>, usize)> = from_sources
            .into_iter()
            .filter_map(|(commit, at)| {
                path_commits
                    .remove(&commit)
                    .map(|bytes| (commit, Arc::unwrap_or_clone(bytes), at))
            })
            .collect();
        drop(path_commits);
        drop(advert);
        drop(edges);

        let mut txn = self.transaction().await?;
        // Mark each commit partial before the import of its objects. Skip a
        // commit that this repository already holds complete: an unrelated
        // failure must not demote a complete commit. The plan of the tree
        // reads the same answer and plans nothing for a complete commit. The
        // intermediate commits of the chains come first, with one batched
        // check and one batched write.
        //
        // Another process can remove an attachment that the walk skipped, or
        // mark it partial, before the transaction opens. The check of the
        // intermediate commits checks each such attachment again, so the pull
        // writes nothing if one of them is no longer complete.
        let level_commits: Vec<Checksum> = deltas.levels().iter().flatten().copied().collect();
        let checks: Vec<Checksum> = level_commits
            .iter()
            .copied()
            .chain(skipped.iter().map(|skip| skip.checksum))
            .collect();
        let mut states = chain::check_complete(self, &checks).await?;
        let skipped_states = states.split_off(level_commits.len());
        if let Some((skip, _)) = skipped
            .iter()
            .zip(skipped_states)
            .find(|(_, (_, complete))| !complete)
        {
            return Err(skip.no_longer_complete());
        }
        let mut held_levels: HashSet<Checksum> = HashSet::new();
        let mut level_marks = Vec::new();
        for (commit, held) in states {
            if held {
                held_levels.insert(commit);
            } else {
                level_marks.push(commit);
            }
        }
        apply_durability(&mut txn, &opts);
        // The markers follow the `fsync` rule of the transaction.
        let marker_fsync = txn.fsync_flags().0;

        // The markers that the pull writes. The list is outside the span that
        // writes them, so a failure in that span clears the markers that it
        // left.
        let mut marked: Vec<Checksum> = Vec::new();
        let published = async {
            // `marked` takes each commit before the write of its marker, so
            // the cleanup also sees a marker that a failed write created.
            marked.extend_from_slice(&level_marks);
            self.create_partial_markers(level_marks, marker_fsync)
                .await?;
            // The other commits follow, with one batched check.
            let walked: Vec<Checksum> = commits
                .iter()
                .map(|commit| commit.checksum)
                .filter(|checksum| !done.contains(checksum))
                .collect();
            let states = chain::check_complete(self, &walked).await?;
            let walked = commits
                .iter_mut()
                .filter(|commit| !done.contains(&commit.checksum));
            let mut to_mark = Vec::new();
            for (commit, (_, held)) in walked.zip(states) {
                commit.held = held;
                if !held {
                    to_mark.push(commit.checksum);
                }
            }
            marked.extend_from_slice(&to_mark);
            self.create_partial_markers(to_mark, marker_fsync).await?;

            let checks = ModeChecks::new(flags, self.mode());
            let delta_source = delta::DeltaSource::Local(src);
            // A fetch counts each object that the pull reads from the source.
            let count = reads_deltas.then_some(&counters);
            let mut plan = PlanState::new(subpaths);
            // The read buffer of an untrusted verification. The pull uses it
            // again for each object and sizes it on its first use, so a pull
            // that verifies nothing allocates nothing.
            let mut verify_buf: Vec<u8> = Vec::new();

            // A part of a later step of a chain can patch against an object
            // that an earlier step wrote. So the parts, the loose objects, and
            // the walk of each level of intermediate commits end before the
            // next level starts. The pull parses the job of one step at a
            // time, and drops it after its parts.
            for level in deltas.levels() {
                let mut made: Vec<ChainCommit> = Vec::with_capacity(level.len());
                for commit in level {
                    let job = deltas
                        .parse_record(self, &delta_source, commit)
                        .await?
                        .ok_or_else(|| {
                            Error::InvalidFormat(format!(
                                "static delta to {commit}: the plan holds no step for the commit"
                            ))
                        })?;
                    let held = held_levels.contains(commit);
                    if !held {
                        for index in 0..job.parts() {
                            delta::apply_job_part(
                                &txn,
                                &delta_source,
                                &job,
                                index,
                                checks,
                                &counters,
                            )
                            .await?;
                        }
                        txn.write_metadata(ObjectType::Commit, Some(commit), &job.commit_bytes)
                            .await?;
                    }
                    // A commit object can be as large as `MAX_METADATA_SIZE`,
                    // so the parse runs on the blocking pool.
                    let bytes = Arc::clone(&job.commit_bytes);
                    let parsed = ostrya_rt::unblock(move || Commit::parse(&bytes)).await?;
                    made.push(ChainCommit {
                        checksum: *commit,
                        root_dirtree: parsed.root_dirtree,
                        root_dirmeta: parsed.root_dirmeta,
                        held,
                        attachment: false,
                        alone: false,
                        detached: deltas.checked_detached(commit),
                    });
                }
                // Discovery counted the `.commitmeta` of each intermediate
                // commit.
                for chain_commit in &made {
                    self.import_planned(
                        &txn,
                        &sources,
                        chain_commit,
                        flags,
                        &mut plan,
                        &mut verify_buf,
                        count,
                    )
                    .await?;
                    self.import_detached_metadata(
                        &txn,
                        &sources,
                        &chain_commit.checksum,
                        chain_commit.detached,
                        related,
                        None,
                    )
                    .await?;
                }
            }

            // Apply each delta to a target whole, one part at a time, and then
            // stage its commit from the superblock. The import then walks each
            // commit and imports what no part produced. The pull takes or
            // parses the job of one target at a time, and drops it after its
            // parts. A target that a level made has its commit already.
            for (_, tip) in targets {
                if done.contains(tip) || txn.is_staged(tip, ObjectType::Commit) {
                    continue;
                }
                let job = match deltas.jobs.remove(tip) {
                    Some(job) => job,
                    None => match deltas.parse_record(self, &delta_source, tip).await? {
                        Some(job) => job,
                        None => continue,
                    },
                };
                for index in 0..job.parts() {
                    delta::apply_job_part(&txn, &delta_source, &job, index, checks, &counters)
                        .await?;
                }
                txn.write_metadata(ObjectType::Commit, Some(tip), &job.commit_bytes)
                    .await?;
            }
            // The deltas of the attachments follow, in the order of the walk,
            // as the deltas of the targets. The deltas of the final commits of
            // the paths are in the same order. The pull parses the job of one
            // attachment at a time, and drops it after its parts.
            for chain_commit in &commits {
                if attachment_deltas
                    .iter()
                    .all(delta::AttachmentDeltas::is_empty)
                {
                    break;
                }
                let attachment = &chain_commit.checksum;
                let mut job = None;
                for found in &mut attachment_deltas {
                    job = found.take_job(self, &delta_source, attachment).await?;
                    if job.is_some() {
                        break;
                    }
                }
                let Some(job) = job else {
                    continue;
                };
                for index in 0..job.parts() {
                    delta::apply_job_part(&txn, &delta_source, &job, index, checks, &counters)
                        .await?;
                }
                txn.write_metadata(ObjectType::Commit, Some(attachment), &job.commit_bytes)
                    .await?;
            }
            // The pull is done with the deltas, the inline part bodies of the
            // jobs that no target took included.
            drop(std::mem::take(&mut deltas));

            // The commit object of each step of a path that a source gave is
            // the copy that the walk hashed and gave to the callback. A delta
            // that staged the commit object first keeps its copy.
            for (commit, bytes, at) in staged_steps {
                if txn.is_staged(&commit, ObjectType::Commit) {
                    continue;
                }
                let len = bytes.len() as u64;
                txn.stage_metadata(commit, ObjectType::Commit, bytes)
                    .await?;
                if at == 0
                    && let Some(counters) = count
                {
                    count_fetched(counters, ObjectType::Commit, len);
                }
            }

            for chain_commit in &commits {
                let commit = &chain_commit.checksum;
                if done.contains(commit) {
                    continue;
                }
                self.import_planned(
                    &txn,
                    &sources,
                    chain_commit,
                    flags,
                    &mut plan,
                    &mut verify_buf,
                    count,
                )
                .await?;
                // An attachment or a step of a path that this repository holds
                // complete keeps the detached metadata of this repository.
                if !(chain_commit.attachment && chain_commit.held) {
                    self.import_detached_metadata(
                        &txn,
                        &sources,
                        commit,
                        chain_commit.detached,
                        related,
                        count,
                    )
                    .await?;
                }
            }
            if !opts.no_ref_writes {
                for (ref_name, tip) in targets {
                    // A commit operand with no ref writes no ref.
                    if !tip_checks.is_bare(ref_name, tip) {
                        place.queue(&txn, ref_name, tip);
                    }
                }
            }
            // The hold ref names the commit of the one target, which is the
            // base commit of the one operand, also under `no_ref_writes` and
            // `MIRROR`.
            if let Some(hold) = &opts.hold_ref
                && let Some((_, base)) = targets.first()
            {
                txn.set_ref(hold, Some(base));
            }
            txn.commit_reporting(record).await
        }
        .await;
        let (stats, changed_refs) = match published {
            Ok(published) => published,
            Err(e) => {
                // The transaction ended with the span above, so the pull holds
                // no repository lock here.
                self.clear_markers_for_absent_commits(marked, marker_fsync)
                    .await;
                return Err(e);
            }
        };

        // The commits that the pull marked and did not complete keep their
        // markers: each commit of a path that the pull took as a commit
        // object alone. A pull with no revision chain operand keeps the set
        // empty.
        let kept: HashSet<Checksum> = if chains.is_empty() {
            HashSet::new()
        } else {
            marked
                .iter()
                .filter(|commit| alone.contains_key(*commit))
                .copied()
                .collect()
        };
        let completes = completes_marked(&opts);
        if !chains.is_empty() {
            let marked: HashSet<Checksum> = marked.iter().copied().collect();
            let state = |commit: &Checksum| {
                if marked.contains(commit) && (!completes || kept.contains(commit)) {
                    crate::read::CommitState::Partial
                } else {
                    crate::read::CommitState::Normal
                }
            };
            for (_, chain) in &mut chains {
                chain.base_state = state(&chain.base_commit);
                for step in &mut chain.steps {
                    step.state = state(&step.commit);
                }
            }
        }

        // The content that a marker guarded is published. A commit-only pull
        // keeps its markers, because it did not walk the trees. A pull of a
        // revision chain operand keeps the marker of each commit of a path
        // that it took as a commit object alone.
        if completes {
            if !kept.is_empty() {
                marked.retain(|commit| !kept.contains(commit));
            }
            self.clear_markers(std::mem::take(&mut marked), marker_fsync)
                .await?;
        }
        // Another pull can complete a commit of a path while this pull runs.
        collection::refresh_states(self, chains.iter_mut().map(|(_, path)| path)).await?;

        if let Some(bytes) = summary {
            self.write_mirror_summary(bytes, signature, &opts).await?;
        }

        Ok(PullReport {
            stats: PullStats {
                metadata_imported: stats.metadata_written,
                content_imported: stats.content_written,
                content_bytes_written: stats.content_bytes_written,
                content_bytes_unpacked: stats.content_bytes_unpacked,
                metadata_fetched: counters.metadata(),
                content_fetched: counters.content(),
                delta_parts: counters.parts(),
                bytes_transferred: counters.bytes(),
                elapsed: started.elapsed(),
            },
            changed_refs,
            chains,
        })
    }

    /// Writes the `summary` bytes `summary` of the source of a mirror pull of
    /// every ref to this repository, and the `summary.sig` bytes `signature`
    /// if the source holds the file.
    ///
    /// A mirror pull of every ref holds all that the source publishes, so the
    /// summary of the source also describes this repository. The pull copies
    /// it byte for byte. A mirror pull of named refs holds part of it and
    /// writes no summary. A pull that writes no ref writes no summary,
    /// because the summary lists refs that the pull did not write.
    ///
    /// The call writes both files under one hold of the update lock, after
    /// the commit of the transaction of the pull. The `fsync` rule is
    /// `[core] fsync`, or `false` with
    /// [`disable_fsync`](PullOptions::disable_fsync).
    ///
    /// # Errors
    ///
    /// - [`Error::LockTimeout`] if the wait for a lock passes
    ///   `[core] lock-timeout-secs`. The pull then fails with the refs and
    ///   the `.commitmeta` files of its transaction in place and the summary
    ///   as it was.
    /// - [`Error::Io`] if a write fails.
    async fn write_mirror_summary(
        &self,
        summary: Vec<u8>,
        signature: Option<Vec<u8>>,
        opts: &PullOptions,
    ) -> Result<()> {
        // The early read before the first request checked the value.
        let fsync = self.config().get::<repo::Fsync>()? && !opts.disable_fsync;
        // The pull takes the lock after the transaction commit released its
        // own hold, so no other writer of the summary lands between the files.
        self.write_locked(move |repo| {
            let root = repo.root_dir();
            let temp = root.stage_root_file(&RootFile::Summary, &summary, fsync)?;
            temp.publish(root, RootFile::Summary.name(), Publish::Replace, false)?;
            // The signature covers those bytes, so the pull copies it with
            // them. A client that pulls from this repository with
            // `gpg-verify-summary=true` reads the pair. If the source holds no
            // `summary.sig`, the file of this repository stays as it is. The
            // mirror pull of the `ostree` command does the same, over HTTP
            // and over `file://`.
            if let Some(sig) = signature {
                let temp = root.stage_root_file(&RootFile::SummarySig, &sig, fsync)?;
                temp.publish(root, RootFile::SummarySig.name(), Publish::Replace, false)?;
            }
            // One sync of the root directory makes both renames durable. On
            // macOS a full fsync of the drive after it makes the syncs
            // durable.
            if fsync {
                root.sync()?;
                root.flush_drive()?;
            }
            Ok(())
        })
        .await
    }

    /// Plans the objects of `commit` with [`plan_commit`] and imports each
    /// one with [`import_object`](Repo::import_object).
    ///
    /// If `count` is set, the call counts each object that it read from the
    /// source, the first of `sources`, as a fetch counts it. An object from a
    /// localcache repository does not count. An object that a delta part
    /// staged is not planned, so it does not count either.
    #[allow(clippy::too_many_arguments)]
    async fn import_planned(
        &self,
        txn: &Transaction,
        sources: &[&Repo],
        commit: &ChainCommit,
        flags: PullFlags,
        plan: &mut PlanState,
        verify_buf: &mut Vec<u8>,
        count: Option<&PullCounters>,
    ) -> Result<()> {
        let names = plan_commit(txn, sources, commit, flags, plan).await?;
        #[cfg(test)]
        import_seam::run(self.repo_fd());
        for name in names {
            let imported = self
                .import_object(txn, sources, name, flags, verify_buf)
                .await?;
            if let Some(counters) = count
                && let Some((0, size)) = imported
            {
                count_fetched(counters, name.ty, size);
            }
        }
        Ok(())
    }

    /// Imports one object from the first source repository that holds it.
    ///
    /// Returns the position of that source in `sources` and the stored size of
    /// the object in that source. Returns `None` for an object that this
    /// repository already holds or has staged.
    ///
    /// `verify_buf` is the buffer of an untrusted verification for the payload
    /// of the object. The import loop keeps it, so the pull holds one buffer.
    async fn import_object(
        &self,
        txn: &Transaction,
        sources: &[&Repo],
        name: ObjectName,
        flags: PullFlags,
        verify_buf: &mut Vec<u8>,
    ) -> Result<Option<(usize, u64)>> {
        if txn.is_staged(&name.checksum, name.ty)
            || self.has_object(name.ty, &name.checksum).await?
        {
            return Ok(None);
        }
        for (position, src) in sources.iter().enumerate() {
            if let Some(size) = src.held_object_size(name.ty, &name.checksum).await? {
                self.import_from(txn, src, name, flags, verify_buf).await?;
                return Ok(Some((position, size)));
            }
        }
        Err(Error::ObjectNotFound {
            checksum: name.checksum,
            ty: name.ty,
        })
    }

    /// Imports one object that is present in `src`.
    async fn import_from(
        &self,
        txn: &Transaction,
        src: &Repo,
        name: ObjectName,
        flags: PullFlags,
        verify_buf: &mut Vec<u8>,
    ) -> Result<()> {
        if name.ty != ObjectType::File {
            // A metadata object is a plain file of its serialized bytes in each
            // mode, so the two repositories always store it in the same form.
            // An untrusted import reads the object once and writes the bytes
            // that it hashes, so a source that changes after the read cannot
            // pass the hash. The write charges each object in full.
            if flags.contains(PullFlags::UNTRUSTED) {
                let bytes = src
                    .load_object_bytes(name.ty, &name.checksum)
                    .await
                    .map_err(|e| source_object_error(src, name, e))?;
                #[cfg(test)]
                import_seam::run(self.repo_fd());
                txn.write_metadata_owned(name.ty, Some(&name.checksum), bytes)
                    .await?;
                return Ok(());
            }
            link_import(txn, src, name, flags).await?;
            return Ok(());
        }

        let same_mode = src.mode() == self.mode();
        let checks = ModeChecks::new(flags, self.mode());
        let untrusted = flags.contains(PullFlags::UNTRUSTED);

        // The mode checks read the logical form of the object, before each
        // import path. The link and the clone move bytes without a hash, so an
        // untrusted pull checks and hashes the staged object after them, as
        // `verify_staged_content` states. A `.filez` copy and a re-ingest hash
        // the object as they write it and compare the result with its name.
        // A second verification of them reads the payload twice, so the pull
        // makes none.
        let loaded = if checks.any() {
            let file = src
                .load_file(&name.checksum)
                .await
                .map_err(|e| source_object_error(src, name, e))?;
            checks.check(&name.checksum, &file.meta())?;
            Some(file)
        } else {
            None
        };

        // Two repositories of one mode store a content object in the same form,
        // inode included, so the import shares the source inode.
        // A linked object is the inode of the source object, so an error of
        // its read names the source object.
        if same_mode && link_import(txn, src, name, flags).await? {
            if untrusted {
                verify_staged_content(txn, name, checks, verify_buf)
                    .await
                    .map_err(|e| source_object_error(src, name, e))?;
            }
            return Ok(());
        }

        // The logical form of the object. The clone applies the inode policy
        // of the destination from its header, a `.filez` copy reads the
        // stored file of the source again, and a re-ingest streams its
        // payload. A refused link also gets here, at the cost of one
        // metadata read.
        let file = match loaded {
            Some(file) => file,
            None => src
                .load_file(&name.checksum)
                .await
                .map_err(|e| source_object_error(src, name, e))?,
        };
        let meta = file.meta();
        match &file.kind {
            FileKind::Symlink { target } => {
                if symlink_shared(src.mode(), self.mode())
                    && link_import(txn, src, name, flags).await?
                {
                    if untrusted {
                        verify_staged_content(txn, name, checks, verify_buf)
                            .await
                            .map_err(|e| source_object_error(src, name, e))?;
                    }
                    return Ok(());
                }
                // The identity of a symlink is its header alone. `write_symlink`
                // hashes it and compares the result with the name that it gets,
                // so this path verifies the object whatever the flags say.
                txn.write_symlink(target, &meta, Some(&name.checksum))
                    .await?;
            }
            FileKind::Regular { size } => {
                if payload_shared(src.mode(), self.mode()) {
                    txn.stage_clone_content(src, name.checksum, meta.regular_header(), *size)
                        .await?;
                    if untrusted {
                        verify_staged_content(txn, name, checks, verify_buf).await?;
                    }
                    return Ok(());
                }
                if src.mode().is_archive() && self.mode().is_archive() {
                    return import_filez(txn, src, name, &meta, verify_buf).await;
                }
                let reader = file.reader().await?;
                txn.write_content(Some(&name.checksum), &meta, reader)
                    .await?;
            }
        }
        Ok(())
    }

    /// Stages the detached metadata of a commit in `txn`, from the first
    /// source that holds it, through `rule`.
    ///
    /// If the rule keeps each property, the stored bytes are the bytes of the
    /// source unchanged. They get to `objects/` when `txn` commits. A source
    /// with no `.commitmeta`, and a dict of which the rule keeps no property,
    /// each leave the copy of the destination unchanged.
    ///
    /// If `count` is set, the call counts the `.commitmeta` as a fetch counts
    /// it when the bytes come from the source, the first of `sources`. The
    /// count is the length of the bytes that the call read, before the rule.
    /// A rule that fails counts the bytes first.
    ///
    /// `checked` is what the signature check of the commit, or the walk of a
    /// path for its callback, read of the `.commitmeta`. If the sources do not
    /// hold the same `.commitmeta` now, the call stages nothing and fails.
    ///
    /// The read, the compare, and the rule run in one call on the blocking
    /// pool.
    ///
    /// # Errors
    ///
    /// [`Error::Pull`] if the `.commitmeta` that the sources hold is not the
    /// `.commitmeta` that `checked` gives.
    async fn import_detached_metadata(
        &self,
        txn: &Transaction,
        sources: &[&Repo],
        commit: &Checksum,
        checked: CheckedDetached,
        rule: RelatedRule,
        count: Option<&PullCounters>,
    ) -> Result<()> {
        let owned: Vec<Repo> = sources.iter().map(|src| (*src).clone()).collect();
        let key = *commit;
        let read = ostrya_rt::unblock(move || -> Result<_> {
            let held = detached_bytes_from_blocking(&owned, &key)?;
            if !checked.matches(held.as_ref().map(|(_, bytes)| bytes.as_slice())) {
                return Err(detached_changed(&key));
            }
            let Some((at, bytes)) = held else {
                return Ok(None);
            };
            let len = bytes.len() as u64;
            Ok(Some((at, len, rule.apply(&key, bytes))))
        })
        .await?;
        let Some((at, len, kept)) = read else {
            return Ok(());
        };
        if at == 0
            && let Some(counters) = count
        {
            count_fetched(counters, ObjectType::CommitMeta, len);
        }
        if let Some(bytes) = kept? {
            txn.stage_commit_detached_bytes(commit, bytes).await?;
        }
        Ok(())
    }

    /// Creates the zero-length `state/<commit>.commitpartial` marker of each
    /// of `commits` in one trip to the blocking pool. A pull keeps the markers
    /// while the objects of the commits are in flight.
    ///
    /// An empty list does nothing. The call opens `state/` one time, and makes
    /// it if it is absent. It creates each marker with `O_EXCL`. With
    /// `fsync`, it syncs `state/` after the create of each marker. A marker
    /// has no content to sync.
    ///
    /// The call does not write over an entry that is present at the name of
    /// a marker, of any type, so the one-byte state that fsck writes stays.
    /// The `ostree` command does the same: its `pull-local` opens a marker
    /// that is present read-only, and creates a marker with `O_EXCL`.
    ///
    /// The module [`pull`](self) states the durability of the markers and the
    /// errors. The call stops at the first error.
    pub(crate) async fn create_partial_markers(
        &self,
        commits: Vec<Checksum>,
        fsync: bool,
    ) -> Result<()> {
        if commits.is_empty() {
            return Ok(());
        }
        let repo = self.clone();
        ostrya_rt::unblock(move || {
            let state = repo.root_dir().ensure_layout(RepoLayout::State, fsync)?;
            for commit in &commits {
                create_partial_marker(&state, commit, fsync)?;
            }
            Ok(())
        })
        .await
    }

    /// Starts the create of the zero-length marker of `commit` on the
    /// blocking pool, as
    /// [`create_partial_markers`](Repo::create_partial_markers) creates one,
    /// and returns the handle of the job.
    ///
    /// The job continues if the handle drops. A pull from a remote gives the
    /// handle to its transaction, so that a failed run waits for the job
    /// before its cleanup.
    ///
    /// A pull from a remote checks that a commit is not complete here, and
    /// starts this job after network requests and a callback of the caller.
    /// Another pull can complete the commit between the two. So the job reads
    /// the state of the commit again just before the create, and writes no
    /// marker for a commit that this repository now holds complete. The pull
    /// keeps such a commit in its list of marked commits: the removal of an
    /// absent marker is a success, the cleanup of a failed pull skips a commit
    /// that this repository holds, and the pull reads the state of each commit
    /// of a path again for its report.
    ///
    /// A small window stays between that read and the create. If another pull
    /// completes the commit in the window, the commit is complete and marked
    /// partial. A later full pull of the commit removes the marker. The job
    /// does not remove a marker after the create: the marker can be the one
    /// that a partial pull of the same commit needs.
    fn partial_marker_job(
        &self,
        commit: &Checksum,
        fsync: bool,
    ) -> ostrya_rt::JoinHandle<Result<()>> {
        let commit = *commit;
        let repo = self.clone();
        #[cfg(test)]
        let gate =
            crate::jobs::job_gate::key(self.repo_fd(), format!("marker {}", commit.to_hex()));
        ostrya_rt::unblock_task(move || {
            #[cfg(test)]
            let _gate = crate::jobs::job_gate::pass(&gate, repo.repo_fd())?;
            if repo.has_object_blocking(ObjectType::Commit, &commit)?
                && repo.commit_state_blocking(&commit)? == crate::read::CommitState::Normal
            {
                return Ok(());
            }
            let state = repo.root_dir().ensure_layout(RepoLayout::State, fsync)?;
            create_partial_marker(&state, &commit, fsync)
        })
    }

    /// Removes the `.commitpartial` marker of each of `commits` in one trip to
    /// the blocking pool.
    ///
    /// An empty list does nothing. An absent marker and an absent `state/` are
    /// a success. The call
    /// unlinks a symlink at the name of a marker, and its target stays. A
    /// directory at the name of a marker gives `EISDIR` for that commit. With
    /// `fsync`, the call syncs `state/` one time after the last unlink, if
    /// it unlinked an entry.
    ///
    /// The removal is the last operation of a pull, and no barrier follows it
    /// other than this sync. If a crash occurs before the unlink gets to the
    /// disk, the marker stays on a complete commit. The next pull of that
    /// commit, or a prune of it, clears it.
    ///
    /// Returns each commit whose marker stays, with the error, in the order of
    /// `commits`. The call tries each commit. The open of `state/` and its
    /// sync give the outer error.
    pub(crate) async fn remove_partial_markers(
        &self,
        commits: Vec<Checksum>,
        fsync: bool,
    ) -> Result<Vec<(Checksum, Error)>> {
        if commits.is_empty() {
            return Ok(Vec::new());
        }
        let repo = self.clone();
        ostrya_rt::unblock(move || repo.remove_partial_markers_blocking(commits, fsync)).await
    }

    /// Removes the marker of each of `commits`, as
    /// [`remove_partial_markers`](Repo::remove_partial_markers) states, on
    /// the calling thread.
    fn remove_partial_markers_blocking(
        &self,
        commits: Vec<Checksum>,
        fsync: bool,
    ) -> Result<Vec<(Checksum, Error)>> {
        let Some(state) = self.root_dir().open_layout(RepoLayout::State).optional()? else {
            return Ok(Vec::new());
        };
        let mut removed = false;
        let mut failed = Vec::new();
        for commit in commits {
            match state.remove_file(&partial_name(&commit), false) {
                Ok(unlinked) => removed |= unlinked,
                Err(e) => failed.push((commit, Error::from(e))),
            }
        }
        if removed && fsync {
            state.sync()?;
        }
        Ok(failed)
    }

    /// Removes the markers of `marked` after the transaction of a pull
    /// published, and gives the outer error, or else the first error of a
    /// commit after the call tries each commit.
    async fn clear_markers(&self, marked: Vec<Checksum>, fsync: bool) -> Result<()> {
        let failed = self.remove_partial_markers(marked, fsync).await?;
        match failed.into_iter().next() {
            Some((_, e)) => Err(e),
            None => Ok(()),
        }
    }

    /// Removes the markers that a failed pull left for commits that this
    /// repository does not hold, if no other transaction is open.
    ///
    /// `marked` is the list of commits that the pull marked. If it is empty,
    /// the function does nothing and takes no lock. A commit that this
    /// repository holds keeps its marker. The pull found that commit partial
    /// and kept the marker, so the state byte that fsck writes is in it.
    ///
    /// Another pull can mark the same commit, and it needs the marker until it
    /// publishes the commit. Each pull holds the repository lock shared from
    /// before its first marker until its transaction ends. So the function
    /// makes one attempt to take the lock exclusive, and holds it for the
    /// check of the commits and the removal. If the attempt does not get the
    /// lock, or gives an error, each marker stays. The caller must end its own
    /// transaction before the call, because the shared hold of that
    /// transaction excludes the attempt. Under `[core] locking=false`, the
    /// function removes the markers with no lock.
    ///
    /// The attempt, the check, and the removal run in one job on the blocking
    /// pool, which owns the lock. A caller that drops the future of the pull
    /// thus cannot release the lock while the removal runs.
    ///
    /// This function runs on the error path. It removes the markers as
    /// [`remove_partial_markers`](Repo::remove_partial_markers) does, with
    /// `fsync`. It leaves a marker that it cannot remove, so the pull reports
    /// the error that ended it.
    async fn clear_markers_for_absent_commits(&self, marked: Vec<Checksum>, fsync: bool) {
        if !marked.is_empty() {
            let repo = self.clone();
            ostrya_rt::unblock(move || {
                let Ok(Some(_lock)) = repo.try_lock_repo_exclusive_blocking() else {
                    return;
                };
                let absent = marked
                    .into_iter()
                    .filter(|commit| {
                        matches!(
                            repo.has_object_blocking(ObjectType::Commit, commit),
                            Ok(false)
                        )
                    })
                    .collect();
                let _ = repo.remove_partial_markers_blocking(absent, fsync);
            })
            .await;
        }
        #[cfg(test)]
        crate::jobs::job_gate::release(self.repo_fd());
    }
}

/// Returns `true` if a pull with `opts` completes each commit that it marks
/// partial.
///
/// A commit-only pull fetches no tree, and a pull with subpaths fetches part
/// of each tree, so both keep their markers. Each other pull removes its
/// markers after the commit of its transaction. A pull of a revision chain
/// operand keeps the marker of each commit of a path that it did not
/// complete.
pub(crate) fn completes_marked(opts: &PullOptions) -> bool {
    !opts.flags.contains(PullFlags::COMMIT_ONLY) && opts.subpaths.is_empty()
}

/// Returns the `state/` path of the partial marker of a commit, relative to
/// the repository directory.
pub(crate) fn partial_path(commit: &Checksum) -> String {
    format!("state/{}.commitpartial", commit.to_hex())
}

/// Returns the name of the partial marker of a commit in `state/`.
pub(crate) fn partial_name(commit: &Checksum) -> String {
    format!("{}.commitpartial", commit.to_hex())
}

/// Creates the zero-length marker of `commit` in `state` with `O_EXCL`. An
/// entry that is present at the name of the marker stays as it is, and the
/// call gives `Ok`. With `fsync`, the create syncs `state/`.
fn create_partial_marker(state: &RepoDir, commit: &Checksum, fsync: bool) -> Result<()> {
    match state.create_exclusive(&partial_name(commit), fsync) {
        Ok(_) | Err(FsError::Exists) => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// The place of the refs of a pull.
///
/// The pull writes each pulled ref at this place. Delta discovery, the
/// search for the delta of an attachment, and the timestamp check read the
/// current commit of a ref at the same place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RefPlace<'a> {
    /// The local refs, `refs/heads/<name>`.
    Heads,
    /// The refs of a collection, `refs/mirrors/<id>/<name>`.
    Collection(&'a str),
    /// The refs that the names of a pull give, as [`Repo::pull_local`] and
    /// [`Repo::pull`] state. An `@ID:NAME` name is the collection ref of
    /// `ID`, or the local ref `NAME` if `ID` is `own`, the
    /// `[core] collection-id` of the repository. Each other name is a ref
    /// of the remote `remote`, or a refspec if `remote` is `None`.
    Operands {
        /// The remote of a name that is not an `@ID:NAME` name.
        remote: Option<&'a str>,
        /// The `[core] collection-id` of the repository.
        own: Option<&'a str>,
    },
}

impl<'a> RefPlace<'a> {
    /// Returns the refs of the collection `id` in `repo`: the local refs if
    /// `id` is the `[core] collection-id` of `repo`, else the collection refs.
    pub(crate) fn of_collection(repo: &Repo, id: &'a str) -> RefPlace<'a> {
        if repo.config().collection_id() == Some(id) {
            RefPlace::Heads
        } else {
            RefPlace::Collection(id)
        }
    }

    /// Returns the path under the repository of the ref `name` at this place.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRefspec`] if the place and the name give no valid ref
    /// path.
    pub(crate) fn ref_path(self, name: &str) -> Result<String> {
        ref_relpath(None, &self.named(name))
    }

    /// Queues the write of the ref `name` at this place, to the commit `tip`,
    /// in `txn`.
    pub(crate) fn queue(self, txn: &Transaction, name: &str, tip: &Checksum) {
        txn.set_ref(&self.named(name), Some(tip));
    }

    /// Returns the ref `name` at this place. At [`RefPlace::Heads`], `name`
    /// is a refspec. The call does not check the ref.
    pub(crate) fn named(self, name: &str) -> Ref {
        match self {
            RefPlace::Heads => refspec_ref(name),
            RefPlace::Collection(id) => Ref::collection(id, name),
            RefPlace::Operands { remote, own } => match operand_collection(name) {
                Some((id, name)) => Ref::collection(id, name).canonical(own),
                None => match remote {
                    Some(remote) => Ref::remote(remote, name),
                    None => refspec_ref(name),
                },
            },
        }
    }
}

/// Resolves the refs to pull against the source: the requested names, or
/// each ref under `refs/heads` of the source if no name is given.
///
/// A commit operand gives its commit with no read of `src`. The target of
/// `REF@CHECKSUM` is `REF` as given, and the target of `CHECKSUM` is the hex
/// form of the commit. The second value of the result holds these targets.
/// The operands `<C>` and `<C>@<C>` give one target: the name `<C>`, which
/// writes the ref and takes the checks of `REF@CHECKSUM`. [`local_operands`]
/// read each name, and gave each name one time.
///
/// Each other name is a ref name `NAME` or `@ID:NAME`, and the target keeps
/// the name as given. The function reads its commit by [`http::resolve_tips`]:
/// from `summary` first, and else from the ref file of `src` through `refs`.
/// The collection id of `src` is its `[core] collection-id`, else the
/// `ostree.summary.collection-id` of `summary`. With no name, the function
/// lists the names of the refs under `refs/heads` of `src` on the blocking
/// pool, with no read of a ref file ([`Repo::list_head_names`]). It then
/// reads the commit of each one by `resolve_tips`, as for a plain name.
///
/// `refs` is `None` under the summary verification. A name that `summary`
/// does not list then fails the call, and the call reads no ref file.
///
/// The function reads the commit of each head of `operands` one time. The
/// third value of the result holds the path of each revision chain operand,
/// in the order of the operands: the target and the commit of its head, and
/// its entries. A `<C>` head and a `<C>@<C>` head have one target. The
/// result also holds the base commits that the pull takes as commit objects
/// alone: the commit of each head of a revision chain operand, unless a
/// name with no `#` gives the same commit.
async fn resolve_targets(
    src: &Repo,
    operands: &LocalOperands<'_>,
    summary: Option<&http::IndexedSummary>,
    refs: Option<http::RefFiles<'_>>,
) -> Result<(Vec<(String, Checksum)>, ChecksumTargets, local_chain::Paths)> {
    let mut by_checksum = ChecksumTargets::default();
    if operands.heads.is_empty() {
        let wanted = src
            .list_head_names()
            .await?
            .into_iter()
            .map(|name| (name.clone(), name, http::Resolved::Lookup(None)))
            .collect();
        let out = http::resolve_tips(wanted, summary, src.config().collection_id(), refs).await?;
        return Ok((out, by_checksum, local_chain::Paths::default()));
    }
    // The commit of each `REF@CHECKSUM` operand whose `REF` is the hex form
    // of that commit.
    let mut own_name = HashSet::new();
    let mut wanted = Vec::with_capacity(operands.heads.len());
    for head in &operands.heads {
        let (target, resolved) = match head.operand {
            Operand::Commit(commit) => {
                by_checksum.bare.insert(commit);
                (commit.to_hex(), http::Resolved::Bare(commit))
            }
            Operand::NameAt { name: r, commit } => {
                if operand_collection(r).is_none() {
                    by_checksum.named.insert(r.to_owned());
                }
                if Checksum::from_hex_lower(r) == Ok(commit) {
                    own_name.insert(commit);
                }
                (r.to_owned(), http::Resolved::At(commit))
            }
            Operand::Name(r) => {
                let operand = operand_collection(r)
                    .map(|(id, ref_name)| (id.to_owned(), ref_name.to_owned()));
                (r.to_owned(), http::Resolved::Lookup(operand))
            }
        };
        wanted.push((head.head.to_owned(), target, resolved));
    }
    let mut out = http::resolve_tips(wanted, summary, src.config().collection_id(), refs).await?;
    // `resolve_tips` gives one target for each head, in order.
    let mut paths = local_chain::Paths::default();
    if !operands.chains.is_empty() {
        let at: HashMap<&str, usize> = operands
            .heads
            .iter()
            .enumerate()
            .map(|(index, head)| (head.head, index))
            .collect();
        for chain in &operands.chains {
            let index = at[chain.head];
            let (target, base) = &out[index];
            paths.paths.push(local_chain::LocalPath {
                operand: chain.operand.to_owned(),
                target: target.clone(),
                base: *base,
                bare: matches!(operands.heads[index].operand, Operand::Commit(_)),
                entries: chain.entries.clone(),
            });
        }
        let whole: HashSet<Checksum> = operands
            .heads
            .iter()
            .zip(&out)
            .filter(|(head, _)| head.whole)
            .map(|(_, (_, commit))| *commit)
            .collect();
        paths.alone = paths
            .paths
            .iter()
            .map(|path| path.base)
            .filter(|base| !whole.contains(base))
            .collect();
    }
    // The bare target and the target of `<C>@<C>` are the same pair, so the
    // pull keeps one of them.
    if !own_name.is_empty() {
        by_checksum.bare.retain(|commit| !own_name.contains(commit));
        let mut kept = HashSet::new();
        out.retain(|(name, commit)| {
            !own_name.contains(commit) || kept.insert((name.clone(), *commit))
        });
    }
    Ok((out, by_checksum, paths))
}

/// Returns the collection id and the rest of an `@ID:NAME` name of a pull,
/// or `None` if the name does not start with `@`. [`local_operands`] and
/// [`check_remote_operands`] checked each name that starts with `@`, and a
/// mirror pull makes each other such name from a [`Ref`], so it holds a `:`.
fn operand_collection(name: &str) -> Option<(&str, &str)> {
    ostrya_core::split_collection(name)
}

/// Follows the parents of a commit in the source, and appends each commit
/// that is not collected yet.
///
/// `depth` is the number of parents to follow, `-1` for all of them. A parent
/// that the source does not hold ends the chain.
///
/// `seen` records, for each commit, the number of parents left to follow when
/// the walk got to it. If a chain gets to a commit with more parents left than
/// an earlier chain had, the walk continues from that commit. So the commits
/// of a pull do not depend on the order of the refs. The walk appends a commit
/// the first time that it gets to it, and not again.
///
/// `tip_commit` holds the bytes of the tip, the commit parsed from them, and
/// the format check of its field 2. The walk reads each parent from `src`.
/// If `untrusted` is set, the walk hashes each parent and compares the result
/// with the name of the parent before the parse. If `check` is present, it
/// runs on each commit when the walk appends it, over the bytes that the walk
/// read. The walk appends each commit with the root of its tree and with
/// what the check read of its `.commitmeta`, so the plan of the tree does not
/// read the commit object again.
///
/// The walk takes the format check of field 2 of each commit when it appends
/// the commit, also if `atts` is `None`. If `atts` is present, the walk
/// records the attachments of each commit that it appends there. Unless
/// `atts` keeps the commits alone, the walk also records the parent of each
/// commit that it gets to.
///
/// # Errors
///
/// - [`Error::InvalidRelations`] if field 2 of a commit of the chain has an
///   entry with an empty name or with a checksum that is not 32 bytes.
/// - [`Error::ChecksumMismatch`] if `untrusted` is set and a parent does not
///   hash to its name.
#[allow(clippy::too_many_arguments)]
async fn collect_chain(
    src: &Repo,
    tip: Checksum,
    tip_commit: LoadedCommit,
    depth: i32,
    untrusted: bool,
    out: &mut Vec<ChainCommit>,
    seen: &mut HashMap<Checksum, i32>,
    mut check: Option<&mut ChainCheck<'_>>,
    mut atts: Option<&mut ChainAttachments>,
) -> Result<()> {
    let mut current = Some((tip, tip_commit));
    let mut remaining = depth;
    while let Some((
        checksum,
        LoadedCommit {
            bytes,
            commit,
            attachments,
        },
    )) = current
    {
        if let Some(atts) = atts.as_deref_mut()
            && !atts.inner.keys_only()
        {
            atts.parents.insert(checksum, commit.parent);
        }
        if let Some(&prev) = seen.get(&checksum)
            && reaches_at_least(prev, remaining)
        {
            return Ok(());
        }
        if seen.insert(checksum, remaining).is_none() {
            let attachments = attachments?;
            let detached = match check.as_deref_mut() {
                Some(check) => check.check(&checksum, &bytes).await,
                None => CheckedDetached::Unchecked,
            };
            out.push(ChainCommit {
                checksum,
                root_dirtree: commit.root_dirtree,
                root_dirmeta: commit.root_dirmeta,
                held: false,
                attachment: false,
                alone: false,
                detached,
            });
            if let Some(atts) = atts.as_deref_mut() {
                atts.inner.record(checksum, attachments);
            }
        }
        drop(bytes);
        if remaining == 0 {
            return Ok(());
        }
        let Some(parent) = commit.parent else {
            return Ok(());
        };
        current = try_load_commit(src, &parent, untrusted)
            .await?
            .map(|parent_commit| (parent, parent_commit));
        if remaining > 0 {
            remaining -= 1;
        }
    }
    Ok(())
}

/// A commit that the walk of the chain collected, with the root of its tree
/// from the commit object that the walk read.
struct ChainCommit {
    checksum: Checksum,
    root_dirtree: Checksum,
    root_dirmeta: Checksum,
    /// The completeness state: `true` if this repository holds the commit
    /// object and no `.commitpartial` marker for it.
    ///
    /// The pull sets it when the transaction is open, where it writes the
    /// markers.
    held: bool,
    /// `true` for an attachment that the walk appended after the chains, and
    /// for a commit of a step of the path of a revision chain operand that
    /// no other role takes. Field 2 of another commit names such a commit: a
    /// target, a parent, and a commit of a chain are not appended. This
    /// repository keeps the detached metadata of such a commit if it holds
    /// the commit complete.
    attachment: bool,
    /// `true` for a commit that the pull takes as a commit object alone: a
    /// commit of the path of a revision chain operand that the pull does not
    /// complete.
    alone: bool,
    /// What the signature check of the commit read of its `.commitmeta`. For
    /// a step of a revision chain, what the walk of the path read of it for
    /// the callback.
    detached: CheckedDetached,
}

/// What the signature check of a commit of a local pull read of its
/// `.commitmeta` in the sources.
///
/// The check keeps the SHA-256 of the bytes alone, so the import can find
/// other bytes with no copy of the verified bytes.
#[derive(Clone, Copy)]
enum CheckedDetached {
    /// The pull checked no signature of the commit.
    Unchecked,
    /// No source held a `.commitmeta` of the commit.
    Absent,
    /// The source at position `at` held a `.commitmeta` of `len` bytes with
    /// the SHA-256 `digest`.
    Read {
        at: usize,
        len: u64,
        digest: Checksum,
    },
}

impl CheckedDetached {
    /// Returns `true` if `held`, the `.commitmeta` bytes that the sources
    /// hold now, are the bytes that the check read. A commit with no check
    /// matches each value.
    fn matches(&self, held: Option<&[u8]>) -> bool {
        match (self, held) {
            (CheckedDetached::Unchecked, _) => true,
            (CheckedDetached::Absent, held) => held.is_none(),
            (CheckedDetached::Read { digest, .. }, Some(bytes)) => {
                Checksum::sha256(bytes) == *digest
            }
            (CheckedDetached::Read { .. }, None) => false,
        }
    }

    /// Returns the guard of the tip `key`, whose `.commitmeta` the signature
    /// check of the tip read as `self`, and the walk of a path read as
    /// `walked` for the callback of a step.
    ///
    /// The import of the tip then stores the copy that the callback got. A
    /// tip with no signature check takes the guard of the walk.
    ///
    /// # Errors
    ///
    /// [`Error::Pull`] if the check and the walk read different copies. The
    /// error names the commit.
    fn walked(self, key: &Checksum, walked: CheckedDetached) -> Result<CheckedDetached> {
        match (self, walked) {
            (_, CheckedDetached::Unchecked) => Ok(self),
            (CheckedDetached::Unchecked, _) => Ok(walked),
            (CheckedDetached::Absent, CheckedDetached::Absent) => Ok(self),
            (
                CheckedDetached::Read { digest, .. },
                CheckedDetached::Read {
                    digest: walked_digest,
                    ..
                },
            ) if digest == walked_digest => Ok(self),
            _ => Err(detached_changed(key)),
        }
    }
}

/// Returns the error of a `.commitmeta` of the commit `key` in the sources
/// that changed after the pull read it.
fn detached_changed(key: &Checksum) -> Error {
    Error::Pull(format!(
        "the .commitmeta of commit {key} changed after the pull read it"
    ))
}

/// The attachments that the walk of the chains of a local pull met, and the
/// commits that it checks them against.
struct ChainAttachments {
    /// The attachments, in the order in which the pull first recorded them,
    /// and the commits that name them. The pull records the attachments of
    /// the commits of the walk first, then the attachments of the
    /// intermediate commits of the delta levels, then the attachments of
    /// each attachment that the walk of the attachments reads.
    inner: attachment::Attachments,
    /// The parent that each commit of the chains named. Under
    /// [`keys_only`](attachment::Attachments::keys_only), the map stays
    /// empty: a pull that reads no static delta pairs no attachment with a
    /// target, so it reads no parent.
    parents: HashMap<Checksum, Option<Checksum>>,
}

/// An attachment that this repository held complete when the walk of the
/// attachments of a local pull got to it, and the entry that first named it.
struct SkippedAttachment {
    /// The attachment.
    checksum: Checksum,
    /// The commit that first named the attachment.
    commit: Checksum,
    /// The name of the entry of `commit` that names the attachment.
    name: String,
}

impl SkippedAttachment {
    /// Returns the error for an attachment that this repository no longer
    /// holds complete. The error names the commit that first named the
    /// attachment.
    fn no_longer_complete(&self) -> Error {
        Error::InvalidRelations {
            commit: Some(self.commit),
            field: related::RelationField::Attachments,
            reason: related::attachment_reason(
                &self.name,
                &self.checksum,
                related::NO_LONGER_COMPLETE_REASON,
            ),
        }
    }
}

/// Appends the full set of attachments of the commits of `atts` that the
/// walk did not collect to `out`, at depth 0, in the order of the walk of
/// the attachments. Returns each appended attachment in the same order, and
/// each attachment that the call skipped because `repo` holds it complete.
///
/// The call walks the attachments level by level. Level 1 is the
/// attachments that `atts` holds when the call starts, from the position
/// `start` of its order: an earlier call walked the attachments before it. The call records
/// field 2 of each attachment that it reads in `atts`, so the attachments
/// that field 2 names are the next level. The walk ends at the first level
/// that has no new attachment. `atts` records each attachment one time, so
/// the call reads an attachment that two commits name one time.
///
/// An attachment that `seen` holds, or that `made` holds, needs no read: the
/// walk of the chains collected it, or a chain of static deltas makes it.
/// `atts` holds field 2 of each such commit. `made` holds the intermediate
/// commits of the chains. The call does not append an attachment that `repo`
/// holds complete. It reads field 2 of such an attachment from the commit
/// object of `repo`, so the next level takes each attachment that it names:
/// a repository that the `ostree` command wrote can hold a commit complete
/// with its attachments absent. The call reads each other attachment from
/// the first repository of `sources` that holds it, else from `repo`. It
/// follows no parent of an attachment, and reads no tree.
///
/// The call reads the attachments in one call on the blocking pool. It reads
/// one commit object at a time, and keeps the root of the tree of the
/// commit alone. If `untrusted` is set, it hashes each attachment that it
/// reads from a source. If no attachment needs a read, the function makes
/// no call. The call stops at the first failure. If the caller drops the
/// future, the blocking call continues to the end of the walk or to the
/// first failure.
///
/// The call checks no signature of an attachment. Field 2 of the commit that
/// names the attachment holds its checksum, and the checksum and the
/// signatures of that commit cover field 2. An attachment that the walk
/// collected, or that a chain makes, keeps the check of that role.
///
/// # Errors
///
/// - [`Error::InvalidRelations`] if neither a source nor `repo` holds an
///   attachment, or if the first source that holds an attachment marks it
///   partial. The error names the commit that first named the attachment.
/// - [`Error::InvalidRelations`] if `repo` holds an attachment complete, and
///   its commit object is absent at the read, with the error of
///   [`SkippedAttachment::no_longer_complete`].
/// - [`Error::InvalidRelations`] if field 2 of an attachment that the call reads
///   has an entry with an empty name or with a checksum that is not 32 bytes,
///   also for an attachment that `repo` holds complete. The error names the
///   attachment.
/// - [`Error::ChecksumMismatch`] if `untrusted` is set and an attachment that
///   the call reads from a source does not hash to its name.
/// - [`Error::Core`] if the commit object of an attachment does not parse.
/// - [`Error::InvalidFormat`] if the commit object of an attachment is larger
///   than [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE) or is not a regular
///   file, or if a symlink is on its path.
/// - [`Error::Io`] if a file system operation fails.
#[allow(clippy::too_many_arguments)]
async fn collect_attachments(
    repo: &Repo,
    sources: &[&Repo],
    atts: &mut ChainAttachments,
    start: usize,
    made: &mut HashSet<Checksum>,
    untrusted: bool,
    out: &mut Vec<ChainCommit>,
    seen: &mut HashMap<Checksum, i32>,
) -> Result<(Vec<Checksum>, Vec<SkippedAttachment>)> {
    if atts.inner.order()[start..]
        .iter()
        .all(|attachment| seen.contains_key(attachment) || made.contains(attachment))
    {
        return Ok((Vec::new(), Vec::new()));
    }
    let holders: Vec<Repo> = sources
        .iter()
        .map(|src| (*src).clone())
        .chain(std::iter::once(repo.clone()))
        .collect();
    // The blocking call owns the record, the walked commits, and the made
    // commits, and gives them back with its result.
    let mut inner = std::mem::take(&mut atts.inner);
    let walked = std::mem::take(seen);
    let made_here = std::mem::take(made);
    let (inner, walked, made_here, walk) = ostrya_rt::unblock(move || {
        let walk =
            walk_attachments_blocking(&holders, &mut inner, start, &walked, &made_here, untrusted);
        (inner, walked, made_here, walk)
    })
    .await;
    atts.inner = inner;
    *seen = walked;
    *made = made_here;
    let AttachmentWalk { loaded, skipped } = walk?;
    let skipped = skipped
        .into_iter()
        .map(|checksum| {
            let (commit, name) = atts
                .inner
                .named(&checksum)
                .expect("a commit names each attachment of the walk");
            SkippedAttachment {
                checksum,
                commit,
                name: name.to_owned(),
            }
        })
        .collect();
    let mut appended = Vec::with_capacity(loaded.len());
    for (checksum, attachment) in loaded {
        seen.insert(checksum, 0);
        appended.push(checksum);
        out.push(ChainCommit {
            checksum,
            root_dirtree: attachment.root_dirtree,
            root_dirmeta: attachment.root_dirmeta,
            held: false,
            attachment: true,
            alone: false,
            detached: CheckedDetached::Unchecked,
        });
    }
    Ok((appended, skipped))
}

/// Completes each commit of `appended` that the pull took as a commit
/// object alone: a commit of the path of a revision chain operand that the
/// walk of the attachments reached.
///
/// `appended` holds the attachments that the walk appended at the end of
/// `commits`, in order. `alone` holds the position in `commits` of each
/// commit that the pull takes alone. Such a commit keeps its position and
/// what the pull read of its `.commitmeta`, and the copy that the walk
/// appended leaves `commits`.
fn complete_path_commits(
    commits: &mut Vec<ChainCommit>,
    alone: &mut HashMap<Checksum, usize>,
    appended: &[Checksum],
) {
    let mut completed = HashSet::new();
    for checksum in appended {
        if let Some(at) = alone.remove(checksum) {
            commits[at].alone = false;
            completed.insert(*checksum);
        }
    }
    if completed.is_empty() {
        return;
    }
    let tail = commits.len() - appended.len();
    let mut index = 0;
    commits.retain(|commit| {
        let keep = index < tail || !completed.contains(&commit.checksum);
        index += 1;
        keep
    });
}

/// The signature verification that a local pull runs on each commit of the
/// chain during the walk of the chain.
struct ChainCheck<'a> {
    /// The repository that the pull writes into. If no source holds a
    /// `.commitmeta`, the check reads the detached metadata of this repository.
    repo: &'a Repo,
    /// The source and the localcache repositories, in the order of the reads.
    sources: &'a [&'a Repo],
    verification: &'a verify::Verification,
    /// The deltas that discovery found. The check skips each commit whose
    /// signatures discovery checked.
    plan: &'a delta::DeltaPlan,
    /// The first check that failed.
    ///
    /// The commits after it get no check, and the walk continues, so the pull
    /// reports a defect that the walk finds before this failure.
    failed: Option<Error>,
}

impl ChainCheck<'_> {
    /// Checks `commit`, whose object holds `bytes`, unless a check failed
    /// before, and records a failure.
    ///
    /// Returns what the check read of the `.commitmeta`, or
    /// [`CheckedDetached::Unchecked`] after a failure.
    async fn check(&mut self, commit: &Checksum, bytes: &Arc<Vec<u8>>) -> CheckedDetached {
        if self.failed.is_some() {
            return CheckedDetached::Unchecked;
        }
        match self.check_one(commit, bytes).await {
            Ok(detached) => detached,
            Err(err) => {
                self.failed = Some(err);
                CheckedDetached::Unchecked
            }
        }
    }

    /// Checks `commit`, whose object holds `bytes`, against the commit policy.
    ///
    /// A commit that discovery checked passes with no read, with what
    /// discovery read of its `.commitmeta`.
    async fn check_one(&self, commit: &Checksum, bytes: &Arc<Vec<u8>>) -> Result<CheckedDetached> {
        if self.plan.checked(commit) {
            return Ok(self.plan.checked_detached(commit));
        }
        // The verification reads the detached metadata as the source holds
        // it. That is the `.commitmeta` of the first source that holds one,
        // else that of this repository. The rule of `[ex-ostrya]
        // keep-detached-related` can make the stored metadata smaller, so a
        // later verification of the stored commit reads what the rule kept.
        let sources: Vec<Repo> = self.sources.iter().map(|src| (*src).clone()).collect();
        check_local_commit_signatures(self.repo, self.verification, sources, commit, bytes.into())
            .await
    }
}

/// Checks the signatures of `commit`, whose object holds `bytes`, against the
/// commit policy of `verification`, and gives back `detached`.
///
/// `detached` is the `.commitmeta` that the pull puts in place. If it is
/// `None`, the check reads the detached metadata of `repo`. A policy that does
/// not apply to commits passes each commit and reads nothing.
///
/// The parse of the detached metadata runs on the blocking pool, because the
/// bytes can be as large as
/// [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE).
async fn check_commit_signatures(
    repo: &Repo,
    verification: &verify::Verification,
    commit: &Checksum,
    bytes: Payload<'_>,
    detached: Option<Vec<u8>>,
) -> Result<Option<Vec<u8>>> {
    if !verification.checks_commits() {
        return Ok(detached);
    }
    let (dict, detached) = match detached {
        Some(detached) => {
            let (dict, detached) = parse_detached(detached).await;
            (dict?, Some(detached))
        }
        None => match repo
            .held_object_bytes(ObjectType::CommitMeta, commit)
            .await?
        {
            Some(held) => (parse_detached(held).await.0?, None),
            None => (None, None),
        },
    };
    verification
        .check_commit(commit, bytes, dict.as_ref())
        .await?;
    Ok(detached)
}

/// Checks the signatures of `commit`, whose object holds `bytes`, against the
/// commit policy of `verification`, for a pull from local sources.
///
/// The check reads the `.commitmeta` of the first repository of `sources` that
/// holds one, as [`detached_bytes_from_blocking`] does. If no source holds
/// one, it reads the `.commitmeta` of `repo`, this repository. The reads and
/// the parse run in one call on the blocking pool, because the bytes can be as
/// large as [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE). The errors are
/// the errors of [`check_commit_signatures`] over the bytes of the sources, in
/// the same order.
///
/// Returns what the check read of the `.commitmeta` in the sources: the
/// position in `sources`, the length, and the SHA-256 of the bytes, or
/// [`CheckedDetached::Absent`] if no source holds one. The caller makes sure
/// that the policy checks commits.
async fn check_local_commit_signatures(
    repo: &Repo,
    verification: &verify::Verification,
    sources: Vec<Repo>,
    commit: &Checksum,
    bytes: Payload<'_>,
) -> Result<CheckedDetached> {
    let repo = repo.clone();
    let key = *commit;
    let (read, dict) = ostrya_rt::unblock(move || -> Result<_> {
        if let Some((at, held)) = detached_bytes_from_blocking(&sources, &key)? {
            let dict = crate::summary::parse_signature_dict(&held)?;
            let read = CheckedDetached::Read {
                at,
                len: held.len() as u64,
                digest: Checksum::sha256(&held),
            };
            return Ok((read, dict));
        }
        let dict = match repo.held_object_bytes_blocking(ObjectType::CommitMeta, &key)? {
            Some(held) => crate::summary::parse_signature_dict(&held)?,
            None => None,
        };
        Ok((CheckedDetached::Absent, dict))
    })
    .await?;
    verification
        .check_commit(commit, bytes, dict.as_ref())
        .await?;
    Ok(read)
}

/// The `.commitmeta` that the pull puts in place for a commit, after the
/// signature check of the commit.
enum CheckedMeta {
    /// The bytes as the source holds them. The rule did not run.
    Source(Vec<u8>),
    /// The result of the rule: the bytes to stage, or `None` if the pull
    /// stages nothing.
    Filtered(Option<Vec<u8>>),
}

impl CheckedMeta {
    /// Gives the bytes that the pull stages, or `None` if it stages nothing.
    ///
    /// [`CheckedMeta::Source`] goes through
    /// [`apply_on_pool`](RelatedRule::apply_on_pool).
    async fn filtered(self, rule: RelatedRule, commit: &Checksum) -> Result<Option<Vec<u8>>> {
        match self {
            CheckedMeta::Source(bytes) => rule.apply_on_pool(commit, bytes).await,
            CheckedMeta::Filtered(kept) => Ok(kept),
        }
    }
}

/// Checks the signatures of `commit` as [`check_commit_signatures`] does, and
/// runs `rule` over `detached` if the check parses it.
///
/// If the policy checks commits, `rule` drops `ostrya.related`, and `detached`
/// is `Some`, the rule reads the dict that the check parsed. The rule runs on
/// the blocking pool after the check, so the call parses `detached` one time
/// and gives [`CheckedMeta::Filtered`]. Else the call gives the bytes that
/// [`check_commit_signatures`] gives back, as [`CheckedMeta::Source`].
async fn check_commit_signatures_filtered(
    repo: &Repo,
    verification: &verify::Verification,
    rule: RelatedRule,
    commit: &Checksum,
    bytes: Payload<'_>,
    detached: Option<Vec<u8>>,
) -> Result<Option<CheckedMeta>> {
    match detached {
        Some(detached) if verification.checks_commits() && rule.drop_related => {
            let (dict, detached) = parse_detached(detached).await;
            let dict = dict?;
            verification
                .check_commit(commit, bytes, dict.as_ref())
                .await?;
            // The zero-length marker parses to `None`, and `apply` gives it
            // back unchanged.
            let Some(dict) = dict else {
                return Ok(Some(CheckedMeta::Filtered(Some(detached))));
            };
            let commit = *commit;
            let kept =
                ostrya_rt::unblock(move || rule.apply_parsed(&commit, detached, dict)).await?;
            Ok(Some(CheckedMeta::Filtered(kept)))
        }
        detached => Ok(
            check_commit_signatures(repo, verification, commit, bytes, detached)
                .await?
                .map(CheckedMeta::Source),
        ),
    }
}

/// Parses the `.commitmeta` bytes `bytes` on the blocking pool, and gives
/// back the bytes with the result.
///
/// A zero-length file reads as `None`, as
/// [`Repo::read_commit_detached_metadata`] states.
async fn parse_detached(bytes: Vec<u8>) -> (Result<Option<Value>>, Vec<u8>) {
    ostrya_rt::unblock(move || {
        let dict = crate::summary::parse_signature_dict(&bytes);
        (dict, bytes)
    })
    .await
}

/// The object names that the plans of a pull met so far, planned or found
/// present, and the subpaths of the walk.
///
/// The commit loop keeps it, so the walk reads the trees of the chain as one
/// tree.
struct PlanState {
    seen: HashSet<ObjectName>,
    /// The subpaths of the walk. `None` walks every tree whole.
    subpaths: Option<Subpaths>,
    /// The scope of the walk of the root dirtree of each commit.
    root: Scope,
    /// The dirtrees met under a scope smaller than the whole tree. Each entry
    /// holds the scope of the walk, and a flag that tells if the walk read the
    /// dirtree under that scope.
    partial: HashMap<Checksum, PartialTree>,
}

/// A dirtree that the walk met under a scope smaller than the whole tree.
struct PartialTree {
    scope: Scope,
    walked: bool,
}

/// A name that a walk met: the name, its held state, and for a dirtree, a
/// flag that tells if the walk reads the dirtree again under a wider scope
/// and plans no import of it.
struct Met {
    name: ObjectName,
    held: bool,
    again: bool,
}

impl PlanState {
    /// Creates the state of a walk that keeps to `subpaths`.
    fn new(subpaths: Option<Subpaths>) -> PlanState {
        PlanState {
            seen: HashSet::new(),
            root: subpaths.as_ref().map(Subpaths::root).unwrap_or_default(),
            subpaths,
            partial: HashMap::new(),
        }
    }

    /// Adds a name to `out` unless a walk met it before. The walk of a
    /// dirtree uses `scope`.
    ///
    /// If a walk met the dirtree before under a scope that does not cover
    /// `scope`, the call widens the scope of the dirtree. If the walk read
    /// the dirtree already, the call adds it to `out` again, to be read under
    /// the wider scope. The held state of the name starts as `false`, and
    /// [`plan_absent`] sets it.
    fn meet(&mut self, name: ObjectName, scope: Scope, out: &mut Vec<Met>) {
        if self.seen.insert(name) {
            if name.ty == ObjectType::DirTree && scope != Scope::All {
                self.partial.insert(
                    name.checksum,
                    PartialTree {
                        scope,
                        walked: false,
                    },
                );
            }
            out.push(Met {
                name,
                held: false,
                again: false,
            });
            return;
        }
        if name.ty != ObjectType::DirTree {
            return;
        }
        // A dirtree with no entry here was met whole.
        let Some(tree) = self.partial.get_mut(&name.checksum) else {
            return;
        };
        if tree.scope.covers(&scope) {
            return;
        }
        tree.scope.widen(&scope);
        if tree.walked {
            tree.walked = false;
            out.push(Met {
                name,
                held: false,
                again: true,
            });
        }
    }

    /// Meets each object that `dirtree` references and that the walk of the
    /// dirtree `checksum` reads, each with the scope of its own walk, and adds
    /// it to `out` as [`meet`](PlanState::meet) does.
    fn meet_children(&mut self, checksum: &Checksum, dirtree: &DirTree, out: &mut Vec<Met>) {
        if let Some(subpaths) = &self.subpaths {
            let scope = match self.partial.get_mut(checksum) {
                Some(tree) => {
                    tree.walked = true;
                    tree.scope.clone()
                }
                None => Scope::All,
            };
            // A walk under `Scope::All` meets each child with the loop below,
            // and builds no list of the children.
            if let Scope::Along(_) = scope {
                for (name, scope) in subpaths.children(dirtree, &scope) {
                    self.meet(name, scope, out);
                }
                return;
            }
        }
        for (_, file) in &dirtree.files {
            self.meet(ObjectName::new(*file, ObjectType::File), Scope::All, out);
        }
        for (_, subtree, submeta) in &dirtree.dirs {
            self.meet(
                ObjectName::new(*submeta, ObjectType::DirMeta),
                Scope::All,
                out,
            );
            self.meet(
                ObjectName::new(*subtree, ObjectType::DirTree),
                Scope::All,
                out,
            );
        }
    }
}

/// Returns the objects of one commit, in import order.
///
/// The metadata and the content of the tree come first, and the commit object
/// last. So a partly imported transaction never holds a commit before the
/// objects that it refers to. Under [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY),
/// and for a commit that the pull takes as a commit object alone, the walk
/// skips the tree, and the commit object is the whole plan. A commit
/// that this repository holds complete gives no object: the objects that it
/// refers to are present, and the walk reads nothing.
///
/// The root of the tree comes from the commit object that the walk of the
/// chain read. Under [`UNTRUSTED`](PullFlags::UNTRUSTED), the walk hashes each
/// dirtree that it reads from a source before the parse, as
/// [`load_dirtree_from`] states. [`plan_absent`] finds the objects that this
/// repository lacks: first the root dirtree and dirmeta, then the children of
/// each dirtree. It makes one blocking call for each dirtree.
/// [`pull_local`](Repo::pull_local) states the rules of the walk. A dirtree
/// that `txn` staged from a delta part counts as held. A dirtree that neither
/// this repository nor a source holds gives its own name and nothing below it.
///
/// `state` holds what the commits before this one met. So the walk descends
/// into a dirtree that the chain shares once, and checks each object once.
/// With subpaths, `state` also gives the scope of each dirtree, and the walk
/// reads the children that [`Subpaths::children`] gives for that scope. The
/// walk reads a dirtree again when a later position widens its scope.
async fn plan_commit(
    txn: &Transaction,
    sources: &[&Repo],
    commit: &ChainCommit,
    flags: PullFlags,
    state: &mut PlanState,
) -> Result<Vec<ObjectName>> {
    if commit.held {
        return Ok(Vec::new());
    }
    let commit_name = ObjectName::new(commit.checksum, ObjectType::Commit);
    if commit.alone || flags.contains(PullFlags::COMMIT_ONLY) {
        return Ok(vec![commit_name]);
    }
    // The own tree of this commit. The walk of the chain supplies the parents.
    let mut names: Vec<ObjectName> = Vec::new();
    // The dirtrees left to read, each with its held state in this repository.
    let mut stack: Vec<(Checksum, bool)> = Vec::new();
    let mut met: Vec<Met> = Vec::new();
    state.meet(
        ObjectName::new(commit.root_dirmeta, ObjectType::DirMeta),
        Scope::All,
        &mut met,
    );
    let root = state.root.clone();
    state.meet(
        ObjectName::new(commit.root_dirtree, ObjectType::DirTree),
        root,
        &mut met,
    );
    plan_absent(txn, met, &mut names, &mut stack).await?;
    while let Some((checksum, here)) = stack.pop() {
        let dirtree = if here {
            txn.load_dirtree_staged_first(&checksum).await?
        } else {
            match load_dirtree_from(sources, &checksum, flags.contains(PullFlags::UNTRUSTED))
                .await?
            {
                Some(dirtree) => dirtree,
                None => continue,
            }
        };
        let mut met: Vec<Met> = Vec::new();
        state.meet_children(&checksum, &dirtree, &mut met);
        plan_absent(txn, met, &mut names, &mut stack).await?;
    }
    // `Checksum` sorts by its raw bytes, which gives the ASCII order of the hex
    // names, so the key needs no formatting.
    names.sort_by_key(|name| (name.ty.as_u32(), name.checksum));
    names.push(commit_name);
    Ok(names)
}

/// Adds each name of `met` that this repository lacks to `names`, and pushes
/// each dirtree of `met` on `stack` with its held state.
///
/// A name that `txn` staged is held. Each other name is held if
/// [`Repo::has_object`] finds it: a `stat` that does not follow a symlink, the
/// same check as the import. One blocking call checks the names that `txn`
/// did not stage. If `met` holds no such name, the function makes no call. A
/// dirtree that the walk reads again goes on `stack` alone: an earlier walk
/// planned it.
async fn plan_absent(
    txn: &Transaction,
    mut met: Vec<Met>,
    names: &mut Vec<ObjectName>,
    stack: &mut Vec<(Checksum, bool)>,
) -> Result<()> {
    let mut unstaged = false;
    for entry in &mut met {
        entry.held = txn.is_staged(&entry.name.checksum, entry.name.ty);
        unstaged |= !entry.held;
    }
    if unstaged {
        let repo = txn.repo().clone();
        met = ostrya_rt::unblock(move || -> Result<Vec<Met>> {
            for entry in &mut met {
                if !entry.held {
                    entry.held = repo.has_object_blocking(entry.name.ty, &entry.name.checksum)?;
                }
            }
            Ok(met)
        })
        .await?;
    }
    for Met { name, held, again } in met {
        if name.ty == ObjectType::DirTree {
            stack.push((name.checksum, held));
        }
        if !held && !again {
            names.push(name);
        }
    }
    Ok(())
}

/// Counts one object that a local pull read from its source, as a fetch counts
/// it.
///
/// The count is one metadata or content object fetched, and `size`, the stored
/// size in the source, transferred.
fn count_fetched(counters: &PullCounters, ty: ObjectType, size: u64) {
    match ty {
        ObjectType::File => counters.content_fetched(),
        _ => counters.metadata_fetched(),
    }
    counters.add_transferred(size);
}

/// A commit that a local pull read: its bytes, the commit parsed from them,
/// and the result of the format check of field 2.
struct LoadedCommit {
    /// The bytes of the commit. The signature check gives them to the
    /// blocking pool in this `Arc`, with no copy.
    bytes: Arc<Vec<u8>>,
    /// The parsed commit. Its field 2 is empty: the entries are in
    /// `attachments`.
    commit: Commit,
    /// The entries of field 2 as names and checksums, in the stored order, or
    /// the [`Error::InvalidRelations`] of the first defective entry. The caller
    /// takes the result at its own point, so it sets the order of the errors.
    attachments: Result<Vec<(String, Checksum)>>,
}

/// What a local pull keeps of an attachment that it read: the root of its
/// tree.
struct LoadedAttachment {
    root_dirtree: Checksum,
    root_dirmeta: Checksum,
}

/// Parses the bytes of the commit `checksum` and checks the format of its
/// field 2. The entries of field 2 move out of the parse.
///
/// The call runs on the calling thread. A caller on the executor calls it on
/// the blocking pool.
fn parse_loaded(checksum: Checksum, bytes: Arc<Vec<u8>>) -> Result<LoadedCommit> {
    let mut commit = Commit::parse(&bytes)?;
    let related = std::mem::take(&mut commit.related);
    Ok(LoadedCommit {
        bytes,
        commit,
        attachments: related::checked_attachments(&checksum, related),
    })
}

/// Loads a commit from a repository: its bytes, the commit parsed from them,
/// and the format check of its field 2.
///
/// If `hash` is set, the call hashes the bytes and compares the result with
/// `checksum` before the parse.
///
/// A commit object can be as large as [`MAX_METADATA_SIZE`](crate::MAX_METADATA_SIZE),
/// so the read, the hash, the parse, and the check run in one call on the
/// blocking pool.
///
/// # Errors
///
/// [`Error::ChecksumMismatch`] if `hash` is set and the bytes do not hash to
/// `checksum`.
async fn load_commit(repo: &Repo, checksum: &Checksum, hash: bool) -> Result<LoadedCommit> {
    let repo = repo.clone();
    let checksum = *checksum;
    ostrya_rt::unblock(move || {
        let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &checksum)?;
        if hash {
            check_hash(&checksum, &bytes)?;
        }
        parse_loaded(checksum, Arc::new(bytes))
    })
    .await
}

/// Checks that `src` holds the commit object of each target of `targets`.
///
/// The check reads no object. It runs in one call on the blocking pool, and
/// checks each commit one time.
///
/// # Errors
///
/// [`Error::ObjectNotFound`] for the first commit of `targets` that `src`
/// does not hold, as [`load_commit`] gives it.
async fn check_source_commits(src: &Repo, targets: &[(String, Checksum)]) -> Result<()> {
    let mut seen = HashSet::new();
    let commits: Vec<Checksum> = targets
        .iter()
        .map(|(_, commit)| *commit)
        .filter(|commit| seen.insert(*commit))
        .collect();
    let src = src.clone();
    ostrya_rt::unblock(move || {
        for checksum in commits {
            if !src.has_object_blocking(ObjectType::Commit, &checksum)? {
                return Err(Error::ObjectNotFound {
                    checksum,
                    ty: ObjectType::Commit,
                });
            }
        }
        Ok(())
    })
    .await
}

/// Loads a commit as [`load_commit`] does, or returns `None` for an absent
/// object.
async fn try_load_commit(
    repo: &Repo,
    checksum: &Checksum,
    hash: bool,
) -> Result<Option<LoadedCommit>> {
    match load_commit(repo, checksum, hash).await {
        Ok(loaded) => Ok(Some(loaded)),
        Err(Error::ObjectNotFound { .. }) => Ok(None),
        Err(e) => Err(e),
    }
}

/// What the walk of the attachments of a local pull gives back.
#[derive(Default)]
struct AttachmentWalk {
    /// Each attachment that the walk read, in the order of the walk, with the
    /// root of its tree.
    loaded: Vec<(Checksum, LoadedAttachment)>,
    /// Each attachment that the walk did not append because this repository
    /// holds it complete, in the order of the walk. The walk read field 2 of
    /// each of them from this repository.
    skipped: Vec<Checksum>,
}

/// Walks the attachments of `atts` from the position `start` of its order,
/// level by level, and reads each one that needs a read from the first
/// repository of `holders` that holds it. `holders` holds the sources, in the
/// order of the reads, and this repository last.
///
/// The walk takes the attachments in the order of `atts`, and records field
/// 2 of each attachment that it reads in `atts`. So the walk reads each level
/// before the level below it, and ends when no attachment is left. It skips
/// an attachment that `seen` or `made` holds, as [`collect_attachments`]
/// states. For an attachment that this repository holds complete, it reads
/// the commit object of this repository, decodes field 2 alone, checks its
/// format, and records it in `atts`, with no hash. It checks no other field
/// of that commit. For each other attachment, the call refuses a source that
/// marks the attachment partial. If `untrusted` is set, it hashes a commit
/// that it read from a source, and compares the result with the checksum of
/// the attachment. Then it parses the commit and checks the format of its
/// field 2. It keeps the root of the tree of the commit alone, and drops the
/// bytes before it reads the next attachment. It stops at the first failure.
///
/// The function reads on the calling thread. A caller on the executor calls
/// it in one call on the blocking pool for the whole walk.
///
/// # Errors
///
/// - [`Error::InvalidRelations`] if no repository of `holders` holds an
///   attachment, or if the first repository that holds it is a source that
///   marks it partial. The error names the commit that first named the
///   attachment.
/// - [`Error::ChecksumMismatch`] if `untrusted` is set and a commit that the
///   call hashes does not hash to the checksum of its attachment.
/// - [`Error::InvalidRelations`] if this repository holds an attachment
///   complete, and its commit object is absent at the read. The error is the
///   error of an attachment that this repository no longer holds complete,
///   and names the commit that first named the attachment.
/// - [`Error::InvalidRelations`] if field 2 of an attachment has an entry with
///   an empty name or with a checksum that is not 32 bytes. The error names
///   the attachment.
/// - [`Error::Core`] if the commit tuple of an attachment that this
///   repository holds complete does not frame, or if its field 2 does not
///   decode.
/// - The errors of [`parse_loaded`], and the errors of the read of a commit
///   object other than an absent object.
fn walk_attachments_blocking(
    holders: &[Repo],
    atts: &mut attachment::Attachments,
    start: usize,
    seen: &HashMap<Checksum, i32>,
    made: &HashSet<Checksum>,
    untrusted: bool,
) -> Result<AttachmentWalk> {
    let (repo, sources) = holders
        .split_last()
        .expect("the holders end with this repository");
    let mut walk = AttachmentWalk::default();
    let mut next = start;
    while let Some(&checksum) = atts.order().get(next) {
        next += 1;
        if seen.contains_key(&checksum) || made.contains(&checksum) {
            continue;
        }
        // A repository that the `ostree` command wrote can hold a commit
        // complete with its attachments absent. So the walk reads field 2 of
        // an attachment that this repository holds complete from its commit
        // object here, and the next level takes each attachment that it
        // names. The walk reads no tree of it and imports nothing of it.
        // The walk decodes field 2 alone, and checks no other field. Another
        // process can remove the commit object after the check of its state.
        // The pull then fails as the check after the open of the transaction
        // fails for an attachment that is no longer complete.
        if delta::complete_here_blocking(repo, &checksum)? {
            walk.skipped.push(checksum);
            let Some(bytes) = repo.held_object_bytes_blocking(ObjectType::Commit, &checksum)?
            else {
                return Err(atts
                    .named_error(&checksum, related::NO_LONGER_COMPLETE_REASON)
                    .expect("a commit names each attachment of the walk"));
            };
            let entries = related::parse_attachments(&bytes)?;
            atts.record(
                checksum,
                related::checked_entries(
                    related::RelationField::Attachments,
                    Some(checksum),
                    entries,
                )?,
            );
            continue;
        }
        let error = |end: &str| {
            atts.named_error(&checksum, end)
                .expect("a commit names each attachment of the walk")
        };
        let mut bytes = None;
        for (position, held) in holders.iter().enumerate() {
            if let Some(read) = held.held_object_bytes_blocking(ObjectType::Commit, &checksum)? {
                if position < sources.len() {
                    if held.commit_state_blocking(&checksum)? == crate::read::CommitState::Partial {
                        return Err(error(related::PARTIAL_REASON));
                    }
                    if untrusted {
                        check_hash(&checksum, &read)?;
                    }
                }
                bytes = Some(read);
                break;
            }
        }
        let Some(bytes) = bytes else {
            return Err(error(related::UNHELD_REASON));
        };
        let LoadedCommit {
            commit,
            attachments,
            ..
        } = parse_loaded(checksum, Arc::new(bytes))?;
        atts.record(checksum, attachments?);
        walk.loaded.push((
            checksum,
            LoadedAttachment {
                root_dirtree: commit.root_dirtree,
                root_dirmeta: commit.root_dirmeta,
            },
        ));
    }
    Ok(walk)
}

/// Reads the `.commitmeta` bytes of a commit from the first source that holds
/// that object, or returns `None` if no source holds one.
///
/// The result holds the position of that source in `sources` and the bytes.
///
/// This function alone selects the detached metadata of a local pull. The
/// signature verification reads these bytes and keeps their SHA-256.
/// [`Repo::import_detached_metadata`] reads them again, compares their
/// SHA-256, and writes them, so the verified metadata and the stored metadata
/// agree. A
/// zero-length file counts as a source that holds one. It is the "no metadata"
/// marker, and it replaces the copy of the destination.
///
/// The function reads on the calling thread. A caller on the executor calls
/// it in one call on the blocking pool for all sources.
fn detached_bytes_from_blocking(
    sources: &[Repo],
    commit: &Checksum,
) -> Result<Option<(usize, Vec<u8>)>> {
    for (at, src) in sources.iter().enumerate() {
        if let Some(bytes) = src.held_object_bytes_blocking(ObjectType::CommitMeta, commit)? {
            return Ok(Some((at, bytes)));
        }
    }
    Ok(None)
}

/// Hashes `bytes` and compares the result with `expected`, the checksum of
/// the object that the bytes are read as.
///
/// # Errors
///
/// [`Error::ChecksumMismatch`] if the bytes do not hash to `expected`.
fn check_hash(expected: &Checksum, bytes: &[u8]) -> Result<()> {
    let actual = Checksum::sha256(bytes);
    if actual != *expected {
        return Err(Error::ChecksumMismatch {
            expected: *expected,
            actual,
        });
    }
    Ok(())
}

/// Loads a dirtree from the first source that holds it, or returns `None` if
/// no source holds it.
///
/// If `untrusted` is set, the call hashes the bytes and compares the result
/// with `checksum` before the parse. The read, the hash, and the parse then
/// run in one call on the blocking pool.
///
/// # Errors
///
/// [`Error::ChecksumMismatch`] if `untrusted` is set and the bytes do not
/// hash to `checksum`.
async fn load_dirtree_from(
    sources: &[&Repo],
    checksum: &Checksum,
    untrusted: bool,
) -> Result<Option<DirTree>> {
    for src in sources {
        let loaded = if untrusted {
            let src = (*src).clone();
            let checksum = *checksum;
            ostrya_rt::unblock(move || {
                let bytes = src.load_object_bytes_blocking(ObjectType::DirTree, &checksum)?;
                check_hash(&checksum, &bytes)?;
                Ok(DirTree::parse(&bytes)?)
            })
            .await
        } else {
            src.load_dirtree(checksum).await
        };
        match loaded {
            Ok(dirtree) => return Ok(Some(dirtree)),
            Err(Error::ObjectNotFound { .. }) => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(None)
}

/// The refs of a collection pull from one candidate, and the checks of their
/// commits.
///
/// The pull from a remote and the pull from a local candidate read it.
struct Pinned<'a> {
    /// Each ref name, and the commit that the pull selected for it. A commit
    /// of `bare` is a target too, under the hex form of its checksum.
    targets: Vec<(String, Checksum)>,
    /// The commit and the timestamp that the candidate listed for each ref of
    /// `targets` that the pull selected from its listed refs. The timestamp
    /// of that commit must equal the listed timestamp. The target of a commit
    /// operand has no entry.
    listed: HashMap<String, (Checksum, u64)>,
    /// The commit of each target that comes from a commit operand with no
    /// ref. The pull writes no ref for it.
    bare: HashSet<Checksum>,
    /// `true` if each operand of the collection pull names its commit. The
    /// pull then reads no summary of the candidate.
    commits_alone: bool,
    /// The collection id that the `ostree.collection-binding` of each tip
    /// must state.
    collection: &'a str,
    /// `true` if a tip with no `ostree.collection-binding` key passes the
    /// collection-binding check.
    allow_unbound: bool,
    /// The place of the written refs.
    place: RefPlace<'a>,
    /// The `summary` of the candidate, if the probe read the refs from it.
    /// The probe checked it under the trust of this pull, so the pull from
    /// the candidate reads these bytes in place of the `summary` and the
    /// `summary.sig`, and does not check them again. The pull takes them out
    /// before the parse. The probe of a local candidate reads the refs from
    /// the summary under a summary policy alone.
    summary: Mutex<Option<Arc<Vec<u8>>>>,
    /// The dict of the `summary.sig` of [`summary`](Pinned::summary), if
    /// the probe checked it. The pull from the candidate keeps it as the
    /// dict of its summary check, so each commit check and delta check gets
    /// it as a context dict.
    summary_dict: Option<Arc<Value>>,
    /// The path of each revision chain operand whose base is a target of
    /// this candidate, in the order of the operands. Each path holds the
    /// position of its base in [`targets`](Pinned::targets).
    paths: Vec<http::OperandPath>,
}

/// One ref of [`Repo::pull_local_pinned`], at its commit.
pub(crate) struct PinnedTarget {
    /// The name of the ref.
    pub(crate) name: String,
    /// The commit of the ref.
    pub(crate) commit: Checksum,
    /// The timestamp that the source lists for the ref. `None` for no check.
    pub(crate) timestamp: Option<u64>,
    /// `true` if the pull takes the commit complete.
    pub(crate) whole: bool,
    /// Each revision chain whose base is the ref.
    pub(crate) chains: Vec<PinnedChain>,
}

/// One revision chain of a [`PinnedTarget`].
pub(crate) struct PinnedChain {
    /// The revision chain as text.
    pub(crate) operand: String,
    /// The entries of the revision chain, in the order of the path.
    pub(crate) entries: Vec<String>,
}

/// The refs of a local pull.
enum LocalWanted<'a> {
    /// The names of [`refs`](PullOptions::refs) as [`local_operands`] read
    /// them, or each ref under `refs/heads` of the source if the list is
    /// empty. The pull reads the commit of each ref by the ref read of a
    /// pull: from the summary of the source first, and else from the ref
    /// file of the source ([`resolve_targets`]). The pull reads no name from
    /// [`refs`](PullOptions::refs) of its options.
    Named(&'a LocalOperands<'a>),
    /// The names of [`refs`](PullOptions::refs), read as [`Repo::pull`]
    /// reads the names of a remote: the operands, else the refs of the keys
    /// `branches` and `pull-branches` of the remote `remote`, or under
    /// [`MIRROR`](PullFlags::MIRROR) each ref of the summary of the source.
    /// The pull reads the commit of a ref from the summary of the source
    /// first, and else, with no summary verification, from the ref file of
    /// the source. It makes the
    /// timestamp check of the options, and checks the collection binding of
    /// a `CHECKSUM` operand against `commit_collection`.
    Config {
        /// The name of the remote.
        remote: &'a str,
        /// The key `collection-id` of the remote section, for the
        /// collection-binding check of a commit that an operand names with
        /// no ref. `None` for a section with no such key, and for a pull
        /// with no such operand.
        commit_collection: Option<&'a str>,
    },
    /// The refs of a collection pull from a local candidate, each at the
    /// commit that the probe of the candidate selected, and the paths of the
    /// revision chain operands whose bases are among them.
    ///
    /// The pull reads no ref of the source, and does not read
    /// [`refs`](PullOptions::refs). It reads each tip commit from the source,
    /// and checks it against [`listed`](Pinned::listed), as the pull from a
    /// remote does. If the probe read the summary, the pull takes
    /// [`summary`](Pinned::summary) in place of the `summary` and the
    /// `summary.sig` of the source, as the pull from a remote does.
    Pinned(&'a Pinned<'a>),
}

impl Repo {
    /// Pulls the refs `targets` of the collection `collection` from the local
    /// repository `src`, each at its commit, under the trust `trust` and the
    /// timestamp check `timestamp_check`.
    ///
    /// The pull is the pull of a local candidate of [`Repo::pull_collection`]
    /// at depth 0, with no static delta. For a target with
    /// [`whole`](PinnedTarget::whole) set, it takes the `.commitmeta` and the
    /// attachments of field 2 of the commit. For each revision chain of a
    /// target, it takes the path as the pull of a revision chain operand
    /// does, and `on_step` gets each step. It writes each ref at
    /// [`RefPlace::of_collection`]. The `ostree.collection-binding` of each
    /// tip must state `collection`, and the ref-binding check applies. If a
    /// target holds a timestamp, the timestamp of its tip must equal it. If
    /// `trust` checks signatures, the pull adds
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED) to its flags.
    ///
    /// The report holds no changed ref. Its paths are in the order of the
    /// targets, and then of the revision chains of each target.
    pub(crate) async fn pull_local_pinned(
        &self,
        src: &Repo,
        collection: &str,
        targets: Vec<PinnedTarget>,
        trust: crate::verify::PullTrust,
        timestamp_check: TimestampCheck,
        on_step: Option<&mut StepFn>,
    ) -> Result<PullReport> {
        let mut names = Vec::with_capacity(targets.len());
        let mut listed = HashMap::new();
        let mut paths = Vec::new();
        for (tip, target) in targets.into_iter().enumerate() {
            if let Some(timestamp) = target.timestamp {
                listed.insert(target.name.clone(), (target.commit, timestamp));
            }
            for chain in target.chains {
                paths.push(http::OperandPath {
                    operand: chain.operand,
                    target: target.name.clone(),
                    tip,
                    bare: false,
                    alone: !target.whole,
                    entries: chain.entries,
                });
            }
            names.push((target.name, target.commit));
        }
        let pinned = Pinned {
            targets: names,
            listed,
            bare: HashSet::new(),
            commits_alone: false,
            collection,
            allow_unbound: false,
            place: RefPlace::of_collection(self, collection),
            summary: Mutex::new(None),
            summary_dict: None,
            paths,
        };
        let flags = if trust.checks_signatures() {
            PullFlags::UNTRUSTED
        } else {
            PullFlags::default()
        };
        let opts = PullOptions {
            disable_static_deltas: true,
            flags,
            timestamp_check,
            ..PullOptions::default()
        };
        self.pull_local_from(
            src,
            trust,
            RelatedRule::of(self.config())?,
            opts,
            None,
            LocalWanted::Pinned(&pinned),
            None,
            on_step,
            Instant::now(),
            false,
        )
        .await
    }
}

/// The names of a local pull, as [`local_operands`] read them.
#[derive(Debug, PartialEq, Eq)]
struct LocalOperands<'a> {
    /// Each head, one time for each head text, in the order of the first
    /// name with that head. The head of a name with no `#` is the name.
    heads: Vec<LocalHead<'a>>,
    /// Each revision chain operand, one time for each operand text, in the
    /// order of the names.
    chains: Vec<LocalChain<'a>>,
}

/// One head of the names of a local pull.
#[derive(Debug, PartialEq, Eq)]
struct LocalHead<'a> {
    /// The first name with this head, as given. An error names it.
    name: &'a str,
    /// The text of the head.
    head: &'a str,
    /// The head, read as an operand.
    operand: Operand<'a>,
    /// `true` if a name with no `#` has this head. The pull then takes the
    /// commit of the head complete.
    whole: bool,
}

/// One revision chain operand of a local pull.
#[derive(Debug, PartialEq, Eq)]
struct LocalChain<'a> {
    /// The operand as given.
    operand: &'a str,
    /// The text of its head.
    head: &'a str,
    /// The entries of the operand, in the order of the path.
    entries: Vec<String>,
}

/// Reads the names `refs` of a local pull, and checks each name.
///
/// A name with a `#` is a revision chain operand: its head is the text
/// before the first `#`, and each part after a `#` is an entry. The head of
/// each other name is the name. [`Operand`] must read each head. A commit
/// operand `CHECKSUM` passes. The ref part of a commit operand
/// `REF@CHECKSUM` must be a ref that [`Ref`] reads: `NAME`, `REMOTE:NAME`, or
/// `@ID:NAME`. Each other head must be a ref `NAME` or `@ID:NAME` that [`Ref`]
/// reads, so the function refuses `REMOTE:NAME`, a `^` suffix, and a head
/// that fails the ref-name rule. An abbreviated checksum is a ref name. Then
/// [`parse_entries`](crate::rev_chain::parse_entries) reads the entries. The
/// function checks the names in order, and refuses the first name that
/// fails. The check reads nothing.
///
/// Names with one head text share one head. A name given two times is in
/// the result one time.
///
/// # Errors
///
/// - [`Error::InvalidRefspec`] for a head that fails the check. The error
///   holds the whole name as given.
/// - [`Error::InvalidRevChain`] for an entry that fails its check.
fn local_operands(refs: &[String]) -> Result<LocalOperands<'_>> {
    let mut heads: Vec<LocalHead<'_>> = Vec::new();
    let mut by_head: HashMap<&str, usize> = HashMap::new();
    let mut chains: Vec<LocalChain<'_>> = Vec::new();
    let mut seen = HashSet::new();
    for name in refs {
        let (head, rest) = match name.split_once('#') {
            Some((head, rest)) => (head, Some(rest)),
            None => (name.as_str(), None),
        };
        let operand = Operand::parse(head).map_err(|_| Error::InvalidRefspec(name.clone()))?;
        let valid = match operand {
            Operand::Commit(_) => true,
            Operand::NameAt { name: r, .. } => r.parse::<Ref>().is_ok(),
            Operand::Name(r) => matches!(
                r.parse::<Ref>(),
                Ok(Ref::Local { .. } | Ref::Collection { .. })
            ),
        };
        if !valid {
            return Err(Error::InvalidRefspec(name.clone()));
        }
        let entries = rest
            .map(|rest| crate::rev_chain::parse_entries(name, rest))
            .transpose()?;
        match by_head.get(head) {
            Some(at) => heads[*at].whole |= entries.is_none(),
            None => {
                by_head.insert(head, heads.len());
                heads.push(LocalHead {
                    name,
                    head,
                    operand,
                    whole: entries.is_none(),
                });
            }
        }
        if let Some(entries) = entries
            && seen.insert(name.as_str())
        {
            chains.push(LocalChain {
                operand: name,
                head,
                entries,
            });
        }
    }
    Ok(LocalOperands { heads, chains })
}

/// Refuses two different heads of the names of a local pull that write one
/// ref.
///
/// Each head of `operands` writes its ref at [`RefPlace::Operands`] of
/// [`remote`](PullOptions::remote) and of the `[core] collection-id` of
/// `repo`. A commit operand `REF@CHECKSUM` writes the ref of `REF`, and a
/// commit operand `CHECKSUM` writes no ref. Under
/// [`no_ref_writes`](PullOptions::no_ref_writes) the pull writes no ref, and
/// the function checks nothing. The check reads nothing. [`local_operands`]
/// read each name, and gave each head one time.
///
/// # Errors
///
/// The errors of [`check_one_place`]. The error of two heads that write one
/// ref names the first name of each head as given.
fn check_local_places(repo: &Repo, opts: &PullOptions, operands: &LocalOperands<'_>) -> Result<()> {
    if opts.no_ref_writes {
        return Ok(());
    }
    let place = RefPlace::Operands {
        remote: opts.remote.as_deref(),
        own: repo.config().collection_id(),
    };
    check_one_place(
        place,
        operands.heads.iter().filter_map(|head| match head.operand {
            Operand::Commit(_) => None,
            Operand::NameAt { name: r, .. } | Operand::Name(r) => Some((head.name, r)),
        }),
    )
}

/// Refuses two refs of a pull that write one ref at `place`.
///
/// Each item is a name of the pull and its target. No two items have the
/// same name.
///
/// # Errors
///
/// - [`Error::InvalidRefspec`] if a target gives no valid ref path.
/// - [`Error::Pull`] if two targets write one ref. The error names both
///   names and the ref path.
fn check_one_place<'a>(
    place: RefPlace<'_>,
    refs: impl Iterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    let mut paths: HashMap<String, &str> = HashMap::new();
    for (name, target) in refs {
        let path = place.ref_path(target)?;
        if let Some(first) = paths.get(path.as_str()) {
            return Err(Error::Pull(format!(
                "the refs {first} and {name} write one ref {path}"
            )));
        }
        paths.insert(path, name);
    }
    Ok(())
}

/// One operand of a pull, as [`refs`](PullOptions::refs) holds it.
///
/// A commit operand names its commit by the checksum: [`Operand::NameAt`]
/// and [`Operand::Commit`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operand<'a> {
    /// A ref, and each other text with no checksum part. The pull resolves
    /// the commit of the ref.
    Name(&'a str),
    /// `REF@CHECKSUM`: the ref `name`, and the commit that the pull fetches
    /// for it.
    NameAt {
        /// The text before the last `@`.
        name: &'a str,
        /// The commit.
        commit: Checksum,
    },
    /// `CHECKSUM`: a commit with no ref.
    Commit(Checksum),
}

impl<'a> Operand<'a> {
    /// Reads the operand `text`.
    ///
    /// The checksum part starts after the last `@` of `text` that is not at
    /// position 0. It must be 64 lowercase hex characters. A text with no
    /// such `@` is [`Operand::Commit`] if it is 64 lowercase hex characters,
    /// and else [`Operand::Name`]. The call does not check the ref part.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRefspec`] with `text` if the part after the `@` is not
    /// 64 lowercase hex characters.
    pub(crate) fn parse(text: &'a str) -> Result<Operand<'a>> {
        match text.rfind('@').filter(|at| *at > 0) {
            Some(at) => match Checksum::from_hex_lower(&text[at + 1..]) {
                Ok(commit) => Ok(Operand::NameAt {
                    name: &text[..at],
                    commit,
                }),
                Err(_) => Err(Error::InvalidRefspec(text.to_owned())),
            },
            None => match Checksum::from_hex_lower(text) {
                Ok(commit) => Ok(Operand::Commit(commit)),
                Err(_) => Ok(Operand::Name(text)),
            },
        }
    }
}

/// Returns `true` if `refs` holds at least one name, and each name is a
/// commit operand: a name that [`Operand`] reads as [`Operand::NameAt`] or
/// [`Operand::Commit`]. The function reads the head of a revision chain
/// operand, as [`operand_head`] gives it. A pull with such names reads no
/// summary.
pub(crate) fn commit_operands_alone(refs: &[String]) -> bool {
    !refs.is_empty()
        && !refs
            .iter()
            .any(|name| matches!(Operand::parse(operand_head(name)), Ok(Operand::Name(_))))
}

/// Returns the head of the pull operand `text`: the text before its first
/// `#`, or the whole text if it holds no `#`.
///
/// An operand with a `#` is a revision chain operand. Its head is a name
/// that [`Operand`] reads, and each part after a `#` is an entry.
pub(crate) fn operand_head(text: &str) -> &str {
    text.split_once('#').map_or(text, |(head, _)| head)
}

/// Returns the commit operand of a pull that names the ref `r` and the commit
/// `commit`: the text `REF@CHECKSUM`.
///
/// [`PullOptions::refs`] takes the result. The pull fetches `commit`, checks
/// it against `r`, and writes `r` to it. The operand that names a commit and
/// no ref is the hex form of the checksum, [`Checksum::to_hex`].
///
/// A [`Ref::Local`] gives `NAME@CHECKSUM`, and a [`Ref::Collection`] gives
/// `@ID:NAME@CHECKSUM`. A [`Ref::Remote`] gives `REMOTE:NAME@CHECKSUM`, which
/// [`Repo::pull_local`] alone takes.
///
/// # Examples
///
/// ```
/// use ostrya::{Checksum, Ref, commit_operand};
///
/// let commit = Checksum::from_bytes([0x5a; 32]);
/// let operand = commit_operand(&Ref::local("exampleos/stable"), &commit);
/// assert_eq!(operand, format!("exampleos/stable@{}", commit.to_hex()));
/// ```
pub fn commit_operand(r: &Ref, commit: &Checksum) -> String {
    format!("{r}@{commit}")
}

/// The targets of a pull that come from its commit operands.
#[derive(Default)]
pub(crate) struct ChecksumTargets {
    /// The commit of each target with no ref. The name of such a target is
    /// the hex form of its commit.
    bare: HashSet<Checksum>,
    /// The name of each target of a `REF@CHECKSUM` operand whose ref has no
    /// `@ID:` part.
    named: HashSet<String>,
    /// The collection id that the `ostree.collection-binding` of each target
    /// with no ref must state, or `None` for no such check.
    bare_collection: Option<String>,
    /// `true` if each operand of the pull names its commit, so the pull read
    /// no summary.
    all: bool,
}

impl ChecksumTargets {
    /// Returns `true` if the target `name` at `commit` has no ref.
    ///
    /// A name of 64 lowercase hex characters is also a valid ref name. So a
    /// target has no ref only if its name is the hex form of its own commit.
    pub(crate) fn is_bare(&self, name: &str, commit: &Checksum) -> bool {
        self.bare.contains(commit)
            && Checksum::from_hex_lower(name).is_ok_and(|named| named == *commit)
    }
}

/// Checks each name of a pull from a remote.
///
/// Each name must be a ref `NAME`, a collection ref `@ID:NAME`, or a commit
/// operand that [`Operand`] reads: `CHECKSUM`, `NAME@CHECKSUM`, or
/// `@ID:NAME@CHECKSUM`. [`Ref`] must read the ref part. The function refuses
/// each other name with [`Error::InvalidRefspec`], which holds the name as
/// given: a remote ref `REMOTE:NAME`, a `^` suffix, a part that fails its
/// rule, and a part after the last `@` that is not 64 lowercase hex
/// characters. The check reads nothing.
///
/// A revision chain operand is a name of these forms, its head, then one or
/// more entries, each after a `#`. The function checks the head by the rules
/// above, and then each entry. A head that fails gives
/// [`Error::InvalidRefspec`] with the whole operand. An entry that is empty,
/// that has `^` after it, or that fails [`is_ref_name`](ostrya_core::is_ref_name)
/// gives [`Error::InvalidRevChain`].
fn check_remote_operands(opts: &PullOptions) -> Result<()> {
    for name in &opts.refs {
        let (head, entries) = match name.split_once('#') {
            Some((head, rest)) => (head, Some(rest)),
            None => (name.as_str(), None),
        };
        let r = match Operand::parse(head).map_err(|_| Error::InvalidRefspec(name.clone()))? {
            Operand::Commit(_) => None,
            Operand::Name(r) | Operand::NameAt { name: r, .. } => Some(r),
        };
        if let Some(r) = r {
            match r.parse::<Ref>() {
                Ok(Ref::Local { .. } | Ref::Collection { .. }) => {}
                _ => return Err(Error::InvalidRefspec(name.clone())),
            }
        }
        if let Some(rest) = entries {
            crate::rev_chain::parse_entries(name, rest)?;
        }
    }
    Ok(())
}

/// Refuses the options that a pull of a revision chain operand cannot take.
///
/// `refs` holds the names of the pull. A pull whose names hold no revision
/// chain operand passes. Else the function refuses, in this order:
///
/// - a [`depth`](PullOptions::depth) other than 0, with
///   [`Error::InvalidInput`].
/// - a [`subpaths`](PullOptions::subpaths) list that is not empty, with
///   [`Error::InvalidInput`].
///
/// Each error names the first revision chain operand. The check reads
/// `refs` and `opts` alone, so a refusal sends no request. The caller
/// checked each name.
fn check_rev_chain_operands(refs: &[String], opts: &PullOptions) -> Result<()> {
    let Some(chain) = refs.iter().find(|name| name.contains('#')) else {
        return Ok(());
    };
    if opts.depth != 0 {
        return Err(Error::InvalidInput(format!(
            "a pull of the revision chain {chain} takes the depth 0 alone, and the depth is {}",
            opts.depth
        )));
    }
    if !opts.subpaths.is_empty() {
        return Err(Error::InvalidInput(format!(
            "a pull of the revision chain {chain} takes no subpath"
        )));
    }
    Ok(())
}

/// Refuses a [`hold_ref`](PullOptions::hold_ref) that the pull cannot write.
///
/// A pull with no hold ref passes. Else the function refuses, in this order:
///
/// - a hold ref that fails [`Ref::validate`], with [`Error::InvalidRefspec`]
///   and the text of the ref.
/// - a number of names in `refs`, the names of the pull, other than one,
///   with [`Error::InvalidInput`]. A name that occurs two times counts two
///   times.
///
/// The check reads `refs` and `opts` alone, so a refusal sends no request.
fn check_hold_ref(refs: &[String], opts: &PullOptions) -> Result<()> {
    let Some(hold) = &opts.hold_ref else {
        return Ok(());
    };
    hold.validate()
        .map_err(|_| Error::InvalidRefspec(hold.to_string()))?;
    if refs.len() != 1 {
        return Err(Error::InvalidInput(format!(
            "a pull with the hold ref {hold} takes one operand, and the pull has {}",
            refs.len()
        )));
    }
    Ok(())
}

/// Refuses a commit operand with no ref that a pull from a remote cannot
/// take with its other options.
///
/// - Under [`TimestampCheck::CurrentRef`], such an operand has no ref to
///   compare with.
/// - Under [`require_static_deltas`](PullOptions::require_static_deltas),
///   such an operand takes no delta. The pull refuses it unless `repo` holds
///   the commit complete. The rule does not apply with
///   [`disable_static_deltas`](PullOptions::disable_static_deltas) or under
///   [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY).
///
/// A revision chain operand whose head is a `CHECKSUM` is such an operand
/// for the first rule. The second rule does not apply to it: the final
/// commit of its path can take a static delta, and the pull checks the
/// requirement when it looks for that delta.
///
/// The check reads this repository alone, so a refusal sends no request.
/// [`check_remote_operands`] checked each name.
///
/// # Errors
///
/// - [`Error::InvalidInput`] for the first rule.
/// - [`Error::Pull`] for the second rule. The error names the commit.
async fn check_commit_operands(repo: &Repo, opts: &PullOptions) -> Result<()> {
    let bare = |chains: bool| {
        opts.refs
            .iter()
            .filter(move |name| chains || !name.contains('#'))
            .filter_map(|name| match Operand::parse(operand_head(name)) {
                Ok(Operand::Commit(commit)) => Some(commit),
                _ => None,
            })
    };
    if opts.timestamp_check == TimestampCheck::CurrentRef
        && let Some(commit) = bare(true).next()
    {
        return Err(Error::InvalidInput(format!(
            "the timestamp check against the current ref takes no commit named by its checksum \
             with no ref: {commit}"
        )));
    }
    check_commit_operand_deltas(repo, opts, bare(false)).await
}

/// Refuses a commit operand with no ref under
/// [`require_static_deltas`](PullOptions::require_static_deltas).
///
/// `bare` holds the commit of each such operand, in the order of the
/// operands. Such an operand takes no delta. The function refuses it unless
/// `repo` holds the commit complete. The rule does not apply with
/// [`disable_static_deltas`](PullOptions::disable_static_deltas) or under
/// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY). The check reads this repository
/// alone, so a refusal reads no source. It checks each commit one time, in
/// one batched check.
///
/// # Errors
///
/// [`Error::Pull`] for the first commit of `bare` that the rule refuses. The
/// error names the commit.
async fn check_commit_operand_deltas(
    repo: &Repo,
    opts: &PullOptions,
    bare: impl IntoIterator<Item = Checksum>,
) -> Result<()> {
    if !opts.require_static_deltas
        || opts.disable_static_deltas
        || opts.flags.contains(PullFlags::COMMIT_ONLY)
    {
        return Ok(());
    }
    let mut seen = HashSet::new();
    let commits: Vec<Checksum> = bare
        .into_iter()
        .filter(|commit| seen.insert(*commit))
        .collect();
    if let Some((commit, _)) = chain::check_complete(repo, &commits)
        .await?
        .into_iter()
        .find(|(_, complete)| !complete)
    {
        return Err(Error::Pull(format!(
            "Static deltas required, but a commit named by its checksum takes none: {commit}"
        )));
    }
    Ok(())
}

/// Refuses a [`remote`](PullOptions::remote) that
/// [`valid_remote_name`](crate::config::valid_remote_name) refuses.
///
/// The name is the prefix of the written refs. A pull from a remote makes this
/// check before its first request, also under [`MIRROR`](PullFlags::MIRROR). A
/// local pull makes this check before it reads the source or a keyring.
fn check_remote_option(opts: &PullOptions) -> Result<()> {
    match opts.remote.as_deref() {
        Some(name) if !crate::config::valid_remote_name(name) => {
            Err(Error::InvalidInput(format!("invalid remote name: {name}")))
        }
        _ => Ok(()),
    }
}

/// Refuses a depth below -1.
fn check_depth(depth: i32) -> Result<()> {
    if depth < -1 {
        return Err(Error::InvalidInput(format!("depth {depth} is below -1")));
    }
    Ok(())
}

/// Refuses a list of static deltas that a pull cannot take with its other
/// options.
///
/// The check reads `opts` alone, so a refusal sends no request and opens no
/// transaction. A pull with no list passes.
fn check_static_deltas(opts: &PullOptions) -> Result<()> {
    if opts.static_deltas.is_none() {
        return Ok(());
    }
    if opts.disable_static_deltas {
        return Err(Error::InvalidInput(
            "a pull with static_deltas takes no disable_static_deltas option".into(),
        ));
    }
    if !opts.subpaths.is_empty() {
        return Err(Error::InvalidInput(
            "a pull with static_deltas takes no subpath".into(),
        ));
    }
    Ok(())
}

/// Takes the list of static deltas out of `opts` as the index of its deltas.
///
/// The index sorts the list on the blocking pool. The entry points call this
/// function after their other checks, because the sort of a long list costs
/// time. A pull with no list gets `None`. After the call,
/// `opts.static_deltas` is `None`, and the pull reads the list from the index
/// alone.
///
/// # Errors
///
/// [`Error::InvalidInput`] if two entries have the same source and target
/// and different digests.
async fn take_static_deltas(opts: &mut PullOptions) -> Result<Option<chain::Edges>> {
    let Some(list) = opts.static_deltas.take() else {
        return Ok(None);
    };
    ostrya_rt::unblock(move || chain::Edges::new(list))
        .await
        .map(Some)
}

/// Reads the `summary` of the local repository `src`, and checks it if
/// `verification` checks the summary.
///
/// The function reads `summary` if `verification` checks the summary or if
/// `needed` is `true`. It reads `summary.sig` only if `summary` exists, and
/// `verification` checks the summary or `keep_signature` is `true`. It reads
/// each file under
/// [`SUMMARY_READ_CAP`](crate::summary::SUMMARY_READ_CAP) with one `openat2`
/// that follows no symlink, and refuses a file that is not a regular file. A
/// FIFO does not block the open. If `verification` checks the summary, the
/// function gives the two files to
/// [`Verification::check_summary`](verify::Verification::check_summary).
///
/// Under the summary verification, with no `summary` the call does not read
/// `summary.sig`, and a missing file stops the call before the check. So
/// under the summary verification, a call that succeeds returns `Some`.
///
/// Without the summary verification, returns `None` if `src` has no
/// `summary`, or if the function does not read it.
///
/// The second value is the bytes of `summary.sig` if `keep_signature` is
/// `true` and the function read the file, and else `None`.
///
/// # Errors
///
/// - [`Error::Signature`] if `verification` checks the summary and `src` has
///   no `summary` or no `summary.sig`, or if the summary fails the policy.
/// - [`Error::InvalidFormat`] if a file that the function reads is a symlink
///   or is not a regular file, or is longer than the cap.
/// - [`Error::Io`] if a file cannot be opened or read.
/// - The other errors of
///   [`Verification::check_summary`](verify::Verification::check_summary).
async fn read_checked_local_summary(
    src: &Repo,
    verification: &verify::Verification,
    needed: bool,
    keep_signature: bool,
) -> Result<(Option<Arc<Vec<u8>>>, Option<Vec<u8>>)> {
    let checks_summary = verification.checks_summary();
    let root = src.root_dir().clone();
    let (summary, signature) = ostrya_rt::unblock(move || {
        let summary = if checks_summary || needed {
            crate::summary::read_root_file_blocking(&root, RootFile::Summary.name())?
        } else {
            None
        };
        let signature = if (checks_summary || keep_signature) && summary.is_some() {
            crate::summary::read_root_file_blocking(&root, RootFile::SummarySig.name())?
        } else {
            None
        };
        Ok::<_, Error>((summary, signature))
    })
    .await?;
    verification.check_summary_files(summary.is_some(), signature.is_some())?;
    let summary = summary.map(Arc::new);
    let signature = if checks_summary {
        verification
            .check_summary(summary.as_ref(), signature)
            .await?
    } else {
        signature
    };
    Ok((summary, signature.filter(|_| keep_signature)))
}

/// Checks that the `ostree.ref-binding` of a commit names the ref that the pull
/// reads.
///
/// A commit with no binding key is older than the convention and passes. A
/// commit with a binding list that does not name the ref fails.
pub(crate) fn check_ref_binding(
    checksum: &Checksum,
    commit: &Commit,
    ref_name: &str,
) -> Result<()> {
    if commit.metadata_value("ostree.ref-binding").is_none() {
        return Ok(());
    }
    let bindings = commit.ref_bindings();
    if bindings.contains(&ref_name) {
        return Ok(());
    }
    let listed = if bindings.is_empty() {
        "no refs".to_owned()
    } else {
        bindings.join(", ")
    };
    Err(Error::Pull(format!(
        "commit {checksum}: no requested ref '{ref_name}' in ref binding metadata ({listed})"
    )))
}

/// The commit that the timestamp check of a pull compares against, as the
/// pull resolves it before discovery.
#[derive(Debug, Clone, Copy)]
enum TimestampBase {
    /// No check.
    Off,
    /// The commit that the ref names in this repository, read for each ref.
    CurrentRef,
    /// The commit of [`TimestampCheck::Rev`] and its timestamp, read one time
    /// for each pull.
    Rev {
        /// The checksum of the commit.
        commit: Checksum,
        /// The timestamp of the commit.
        timestamp: u64,
    },
}

impl TimestampBase {
    /// Resolves `check` against this repository.
    ///
    /// For [`TimestampCheck::Rev`], the call reads the timestamp of the
    /// commit. If this repository does not hold the commit, the call fails
    /// with [`Error::ObjectNotFound`].
    async fn resolve(repo: &Repo, check: &TimestampCheck) -> Result<TimestampBase> {
        Ok(match check {
            TimestampCheck::Off => TimestampBase::Off,
            TimestampCheck::CurrentRef => TimestampBase::CurrentRef,
            TimestampCheck::Rev(commit) => TimestampBase::Rev {
                commit: *commit,
                timestamp: commit_timestamp(repo, commit).await?,
            },
        })
    }
}

/// Reads the timestamp of the commit `commit` of this repository.
///
/// The read and the decode run in one call on the blocking pool. The decode
/// reads the timestamp alone, with the checks of [`Commit::parse_timestamp`].
async fn commit_timestamp(repo: &Repo, commit: &Checksum) -> Result<u64> {
    let repo = repo.clone();
    let commit = *commit;
    ostrya_rt::unblock(move || {
        let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &commit)?;
        Ok(Commit::parse_timestamp(&bytes)?)
    })
    .await
}

/// Reads the commit that the ref at `relpath` of this repository names, and
/// the timestamp of that commit. Returns `None` if this repository holds no
/// such ref.
///
/// The ref, the read of the commit, and the decode run in one call on the
/// blocking pool. The errors come in this order: the read and the parse of
/// the ref, then the read and the decode of the commit, as
/// [`commit_timestamp`] states.
async fn current_ref_timestamp(repo: &Repo, relpath: String) -> Result<Option<(Checksum, u64)>> {
    let repo = repo.clone();
    ostrya_rt::unblock(move || {
        let Some(current) = repo.resolve_relpath_tip_blocking(&relpath)? else {
            return Ok(None);
        };
        let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &current)?;
        Ok(Some((current, Commit::parse_timestamp(&bytes)?)))
    })
    .await
}

/// The checks that a pull makes for each requested ref that names a tip
/// commit.
#[derive(Clone, Copy)]
struct TipChecks<'a> {
    /// `true` if the pull makes the ref-binding check.
    bindings: bool,
    /// The timestamp check of the pull.
    timestamp: TimestampBase,
    /// The place of the pulled refs. The timestamp check resolves the current
    /// tip of a ref there, by the rule of [`RefPlace::ref_path`].
    place: RefPlace<'a>,
    /// The collection id that the `ostree.collection-binding` of each tip
    /// must state, or `None` for no collection-binding check of each ref.
    collection: Option<&'a str>,
    /// `true` if the `ostree.collection-binding` of the tip of an `@ID:NAME`
    /// name must state `ID`, as [`Repo::pull_local`] and [`Repo::pull`]
    /// state.
    operand_collections: bool,
    /// `true` if a tip with no `ostree.collection-binding` key passes the
    /// collection-binding check.
    allow_unbound: bool,
    /// The commit and the timestamp that the remote listed for each requested
    /// ref. The timestamp of a tip that is the listed commit of its ref must
    /// equal the listed timestamp. `None` for no such check.
    listed: Option<&'a HashMap<String, (Checksum, u64)>>,
    /// The targets that come from the commit operands of the pull, or `None`
    /// for a pull that takes no commit operand.
    by_checksum: Option<&'a ChecksumTargets>,
}

impl<'a> TipChecks<'a> {
    /// Returns the checks of a pull with the flags `flags`, the timestamp
    /// check `timestamp`, and its refs at `place`. The ref-binding check is on
    /// unless `flags` holds
    /// [`DISABLE_VERIFY_BINDINGS`](PullFlags::DISABLE_VERIFY_BINDINGS). The
    /// checks have no collection-binding check, no listed timestamps, and no
    /// target of a commit operand.
    fn new(flags: PullFlags, timestamp: TimestampBase, place: RefPlace<'a>) -> TipChecks<'a> {
        TipChecks {
            bindings: !flags.contains(PullFlags::DISABLE_VERIFY_BINDINGS),
            timestamp,
            place,
            collection: None,
            operand_collections: false,
            allow_unbound: false,
            listed: None,
            by_checksum: None,
        }
    }

    /// Returns `true` if the target `name` at `commit` comes from a commit
    /// operand with no ref.
    fn is_bare(&self, name: &str, commit: &Checksum) -> bool {
        self.by_checksum
            .is_some_and(|targets| targets.is_bare(name, commit))
    }
}

/// Makes the checks of each ref of `refs`, in order, for the tip commit
/// `tip`, which parses to `commit`: the ref-binding check, the
/// collection-binding check, the check of the listed timestamp, and the
/// timestamp check.
///
/// The ref-binding check of an `@ID:NAME` name reads the part after `@ID:`.
/// The first check that fails stops the call.
///
/// A target of a commit operand with no ref has no ref-binding check and no
/// check of a listed timestamp. Its `ostree.collection-binding` must state
/// the collection id of the checks, else the id that [`ChecksumTargets`]
/// holds for such targets. With neither id, it has no collection-binding
/// check. Its timestamp check is the check against a given commit alone.
///
/// The target of a `NAME@CHECKSUM` operand, whose ref has no `@ID:` part,
/// also gets [`check_own_collection_binding`], if the pull checks the
/// collection of its `@ID:NAME` names and its place is
/// [`RefPlace::Operands`].
async fn check_tip_refs(
    repo: &Repo,
    checks: TipChecks<'_>,
    tip: &Checksum,
    commit: &Commit,
    refs: &[&str],
) -> Result<()> {
    for ref_name in refs {
        if let Some(targets) = checks
            .by_checksum
            .filter(|targets| targets.is_bare(ref_name, tip))
        {
            if let Some(id) = checks.collection.or(targets.bare_collection.as_deref()) {
                check_collection_binding(tip, commit, id, checks.allow_unbound)?;
            }
            if matches!(checks.timestamp, TimestampBase::Rev { .. }) {
                check_timestamp(repo, checks.timestamp, checks.place, ref_name, tip, commit)
                    .await?;
            }
            continue;
        }
        let operand = operand_collection(ref_name);
        if checks.bindings {
            let bound = operand.map_or(*ref_name, |(_, name)| name);
            check_ref_binding(tip, commit, bound)?;
        }
        let operand_id = operand
            .filter(|_| checks.operand_collections)
            .map(|(id, _)| id);
        if let Some(id) = checks.collection.or(operand_id) {
            check_collection_binding(tip, commit, id, checks.allow_unbound)?;
        }
        if operand.is_none()
            && checks.operand_collections
            && checks
                .by_checksum
                .is_some_and(|targets| targets.named.contains(*ref_name))
            && let RefPlace::Operands { own, .. } = checks.place
        {
            check_own_collection_binding(tip, commit, own)?;
        }
        if let Some((_, listed)) = checks
            .listed
            .and_then(|listed| listed.get(*ref_name))
            .filter(|(listed, _)| listed == tip)
        {
            check_listed_timestamp(tip, commit, ref_name, *listed)?;
        }
        check_timestamp(repo, checks.timestamp, checks.place, ref_name, tip, commit).await?;
    }
    Ok(())
}

/// Checks that the `ostree.collection-binding` of a commit states the
/// collection id `id`.
///
/// A commit with no binding key fails, unless `allow_unbound` is `true`. A
/// commit whose binding is not a string fails with either value.
pub(crate) fn check_collection_binding(
    checksum: &Checksum,
    commit: &Commit,
    id: &str,
    allow_unbound: bool,
) -> Result<()> {
    match commit.collection_binding() {
        Some(bound) if bound == id => Ok(()),
        Some(bound) => Err(Error::Pull(format!(
            "commit {checksum}: collection binding '{bound}' is not the requested collection \
             '{id}'"
        ))),
        None => match commit.metadata_value("ostree.collection-binding") {
            Some(_) => Err(Error::Pull(format!(
                "commit {checksum}: collection binding metadata is not a string"
            ))),
            None if allow_unbound => Ok(()),
            None => Err(Error::Pull(format!(
                "commit {checksum}: no collection binding metadata for the requested \
                 collection '{id}'"
            ))),
        },
    }
}

/// Checks the `ostree.collection-binding` of the commit of a `NAME@CHECKSUM`
/// operand, whose ref has no `@ID:` part, against `own`, the
/// `[core] collection-id` of the repository that writes the ref.
///
/// With an id, the binding must state it, as [`check_collection_binding`]
/// states for a commit that must have a binding. With no id, the commit must
/// have no `ostree.collection-binding` key.
///
/// # Errors
///
/// [`Error::Pull`] if the check fails. The error names the commit.
pub(crate) fn check_own_collection_binding(
    checksum: &Checksum,
    commit: &Commit,
    own: Option<&str>,
) -> Result<()> {
    match own {
        Some(id) => check_collection_binding(checksum, commit, id, false),
        None if commit.metadata_value("ostree.collection-binding").is_none() => Ok(()),
        None => Err(Error::Pull(format!(
            "commit {checksum}: collection binding metadata for a ref of a repository with no \
             collection id"
        ))),
    }
}

/// Checks that the timestamp of a commit equals the timestamp `listed` that
/// the remote listed for the ref `ref_name`.
fn check_listed_timestamp(
    checksum: &Checksum,
    commit: &Commit,
    ref_name: &str,
    listed: u64,
) -> Result<()> {
    if commit.timestamp == listed {
        return Ok(());
    }
    Err(Error::Pull(format!(
        "commit {checksum} (timestamp {}) of ref '{ref_name}' does not have the timestamp \
         that the remote listed ({listed})",
        commit.timestamp
    )))
}

/// Refuses a fetched tip that is older than the commit of the check.
///
/// Under [`TimestampBase::CurrentRef`], the call reads the ref at `place` and
/// the timestamp of its commit in one call on the blocking pool, through
/// [`current_ref_timestamp`].
async fn check_timestamp(
    repo: &Repo,
    check: TimestampBase,
    place: RefPlace<'_>,
    ref_name: &str,
    tip: &Checksum,
    fetched: &Commit,
) -> Result<()> {
    let (against, timestamp) = match check {
        TimestampBase::Off => return Ok(()),
        TimestampBase::CurrentRef => {
            // A ref that this repository does not hold has nothing to be
            // older than.
            let Some(current) = current_ref_timestamp(repo, place.ref_path(ref_name)?).await?
            else {
                return Ok(());
            };
            current
        }
        TimestampBase::Rev { commit, timestamp } => (commit, timestamp),
    };
    if fetched.timestamp >= timestamp {
        return Ok(());
    }
    Err(Error::Pull(format!(
        "commit {tip} (timestamp {}) is chronologically older than \
         {against} (timestamp {})",
        fetched.timestamp, timestamp
    )))
}

/// Imports an object that the two repositories store in the same form, inode
/// included, with a hardlink into the staging directory of the transaction.
///
/// Returns `true` if the object is staged. `false` is a content object with a
/// refused link, which the caller imports through the header of the object.
/// The link is refused in these cases:
///
/// - the destination seals its objects with fs-verity.
/// - the repositories are on different file systems.
/// - the source inode is at its link limit.
/// - the protected-hardlink rules of the kernel refuse it.
/// - [`FORCE_COPY`](PullFlags::FORCE_COPY) is set.
///
/// A metadata object has no header. The function copies it if its link is
/// refused, so it is always staged.
///
/// The link and the copy follow the rules of the source paths of
/// [`stage_import_blocking`](crate::write::stage_import_blocking), in each
/// open mode of `src`.
async fn link_import(
    txn: &Transaction,
    src: &Repo,
    name: ObjectName,
    flags: PullFlags,
) -> Result<bool> {
    txn.stage_import(
        src,
        name.checksum,
        name.ty,
        flags.contains(PullFlags::FORCE_COPY),
    )
    .await
}

/// Returns `err` with the path of the loose object `name` of `src` in its
/// text, if `err` is an [`Error::Io`] that carries an OS error. The error
/// keeps its kind. Each other error comes back unchanged.
fn source_object_error(src: &Repo, name: ObjectName, err: Error) -> Error {
    match err {
        Error::Io(e) if e.raw_os_error().is_some() => io_error(
            &src.path().join("objects").join(name.loose_path(src.mode())),
            e,
        ),
        other => other,
    }
}

/// Stores the regular-file content object `name` of the `archive` repository
/// `src` in the `archive` repository of `txn`, from the stored `.filez` file
/// of the source.
///
/// The staged file holds the bytes of the source unchanged, so the object
/// keeps the DEFLATE level of the source. The write inflates the payload in
/// bounded chunks to feed the digest. It refuses an object that does not hash
/// to its name, and a payload that does not inflate to the size that its
/// header declares. `meta` is the logical metadata of the object.
///
/// The open of the `.filez` file follows no symlink at any component of its
/// path below `objects/`, and refuses a file that is not a regular file.
async fn import_filez(
    txn: &Transaction,
    src: &Repo,
    name: ObjectName,
    meta: &FileMeta,
    buf: &mut Vec<u8>,
) -> Result<()> {
    let path = name.loose_path(src.mode());
    let repo = src.clone();
    let opened = ostrya_rt::unblock(move || {
        repo.objects()
            .open_regular(&path)
            .map_err(|e| e.into_object_error(&name.checksum, ObjectType::File))
    })
    .await?;
    let (header, declared, framed, body) = http::read_archive_header(
        ostrya_rt::FileReader::with_len_hint(opened.file, opened.stat.size),
    )
    .await?;
    http::store_filez_payload(
        txn,
        &name.checksum,
        &header,
        meta,
        declared,
        &framed,
        body,
        buf,
    )
    .await
}

/// Returns `true` if the two modes store the payload bytes of a regular file in
/// the same form.
///
/// The bare family stores the raw payload, so each pair of its modes
/// qualifies. `archive` stores a framed, deflated form that shares bytes with
/// no other mode.
fn payload_shared(src: RepoMode, dest: RepoMode) -> bool {
    !src.is_archive() && !dest.is_archive()
}

/// Returns `true` if the two modes store a symlink object in the same form,
/// inode included.
///
/// `bare-user` and `bare-user-shared` both store it as a 0644 regular file
/// that holds the target and a NUL, with the logical metadata in
/// `user.ostreemeta`. So the two modes can share the object.
fn symlink_shared(src: RepoMode, dest: RepoMode) -> bool {
    matches!(
        (src, dest),
        (RepoMode::BareUser, RepoMode::BareUserShared)
            | (RepoMode::BareUserShared, RepoMode::BareUser)
    )
}

/// The mode checks of a content object before the write.
///
/// Two rules apply to a content object from each source.
/// [`BAREUSERONLY_FILES`](PullFlags::BAREUSERONLY_FILES) limits the logical
/// mode of a regular file. A `bare-user-only` destination takes only an object
/// whose logical form is the form that it stores. Both rules read the logical
/// metadata alone, so one value holds them. Each path into the object store
/// makes the same checks: a local import, a fetched loose object, and the
/// objects of a static delta part.
#[derive(Clone, Copy)]
pub(crate) struct ModeChecks {
    /// The request of [`BAREUSERONLY_FILES`](PullFlags::BAREUSERONLY_FILES).
    bareuseronly_files: bool,
    /// The state of a `bare-user-only` destination.
    canonical: bool,
}

impl ModeChecks {
    /// Creates the checks of an import under `flags` into a repository of mode
    /// `dest`.
    ///
    /// A path with no pull flags of its own, the offline application of a
    /// static delta, passes [`PullFlags::empty()`]. The rule of the destination
    /// then stays alone.
    pub(crate) fn new(flags: PullFlags, dest: RepoMode) -> ModeChecks {
        ModeChecks {
            bareuseronly_files: flags.contains(PullFlags::BAREUSERONLY_FILES),
            canonical: dest == RepoMode::BareUserOnly,
        }
    }

    /// Returns `true` if a check applies.
    ///
    /// A path that does not read the logical metadata of an object for another
    /// purpose reads it only if this function returns `true`.
    pub(crate) fn any(&self) -> bool {
        self.bareuseronly_files || self.canonical
    }

    /// Refuses a content object whose logical metadata fails a check that
    /// applies.
    ///
    /// The caller calls it before the write of the bytes of the object, so a
    /// refused object leaves nothing. An untrusted local import also calls it
    /// on the object that a link or a clone staged, as
    /// [`verify_staged_content`] states. A refusal there fails the pull.
    pub(crate) fn check(&self, checksum: &Checksum, meta: &FileMeta) -> Result<()> {
        if self.bareuseronly_files {
            check_bareuseronly(checksum, meta)?;
        }
        if self.canonical {
            check_canonical(checksum, meta)?;
        }
        Ok(())
    }
}

/// Refuses a content object whose logical metadata is not the metadata that a
/// `bare-user-only` destination stores.
///
/// That mode records no ownership and no xattrs, and it reduces the permission
/// bits of a regular file to `perm & 0o755`. So a write into it makes the
/// header canonical and names the object for the result. An import keeps the
/// name that the object arrives under. This is possible only if that name
/// covers the canonical header. Another object gets a name that its stored
/// form does not hash to. The object model fixes the mode of a symlink, so a
/// symlink is exempt.
pub(crate) fn check_canonical(checksum: &Checksum, meta: &FileMeta) -> Result<()> {
    let extra = if meta.is_symlink() {
        0
    } else {
        // S_IFREG and the permission bits that the mode keeps.
        meta.mode & !0o100755
    };
    if extra == 0 && meta.uid == 0 && meta.gid == 0 && meta.xattrs.is_empty() {
        return Ok(());
    }
    Err(Error::Pull(format!(
        "content object {checksum}: a bare-user-only repository stores neither \
         ownership nor xattrs and reduces the mode to 0755, so this object -- uid \
         {}, gid {}, mode 0{:o}, {} xattr(s) -- cannot be imported under its own name",
        meta.uid,
        meta.gid,
        meta.mode,
        meta.xattrs.len()
    )))
}

/// Refuses a regular-file content object whose logical mode has bits outside
/// `0775`.
///
/// A symlink has a fixed mode and is exempt.
fn check_bareuseronly(checksum: &Checksum, meta: &FileMeta) -> Result<()> {
    if meta.is_symlink() {
        return Ok(());
    }
    let extra = meta.mode & !0o100775;
    if extra == 0 {
        return Ok(());
    }
    Err(Error::Pull(format!(
        "content object {checksum}: invalid mode 0{:o} with bits 0{:o}",
        meta.mode, extra
    )))
}

/// Verifies that the content object `name`, which a link or a clone staged in
/// `txn`, passes `checks` and hashes to its name.
///
/// The function loads the object as the destination stores it, and makes the
/// mode checks and the hash on that one load. So the checks and the hash
/// cover the object that the transaction publishes, and a source that changes
/// during the import cannot pass them. `buf` is the read buffer of
/// [`verify_content`].
async fn verify_staged_content(
    txn: &Transaction,
    name: ObjectName,
    checks: ModeChecks,
    buf: &mut Vec<u8>,
) -> Result<()> {
    #[cfg(test)]
    import_seam::run(txn.repo().repo_fd());
    let file = txn.load_file_staged_first(&name.checksum).await?;
    if checks.any() {
        checks.check(&name.checksum, &file.meta())?;
    }
    verify_content(&name.checksum, &file, buf).await
}

/// Verifies that the framed header and the streamed payload of a content
/// object hash to its name.
///
/// `buf` is the read buffer of the caller. The function grows it to
/// [`READ_CHUNK`] on its first use, and uses it again for each later object.
async fn verify_content(
    checksum: &Checksum,
    file: &crate::file::FileObject,
    buf: &mut Vec<u8>,
) -> Result<()> {
    let mut hasher = ContentHasher::new(&file.header())?;
    let mut reader = file.reader().await?;
    if buf.len() < READ_CHUNK {
        buf.resize(READ_CHUNK, 0);
    }
    loop {
        match reader.read(buf).await? {
            0 => break,
            n => hasher.update(&buf[..n]),
        }
    }
    let actual = hasher.finish();
    if actual != *checksum {
        return Err(Error::ChecksumMismatch {
            expected: *checksum,
            actual,
        });
    }
    Ok(())
}

/// A compile-time check that the pull options and the timestamp check are
/// `Send` and `Sync`.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<PullOptions>();
    assert_send_sync::<TimestampCheck>();
};

/// A seam for the unit tests in the local import.
///
/// A test arms an action for one destination repository root. An untrusted
/// import runs the action once, where a change of the source object can come
/// between the bytes that the import stages and the bytes that it hashes:
/// after the read of a metadata object and before its write, and after the
/// link or the clone of a content object and before its hash. A local pull
/// also runs it after the plan of the tree of a commit and before the import
/// of its objects, and a pull from a remote after the read of a commit from a
/// localcache repository and before the checks of the commit. The action
/// runs at the first of these points that the pull gets to. The calls
/// compile out of a build that is not a test build.
#[cfg(test)]
pub(crate) mod import_seam {
    use std::os::fd::BorrowedFd;
    use std::sync::{Mutex, PoisonError};

    /// A repository root, by device and inode.
    type Root = (u64, u64);

    type Action = Box<dyn FnOnce() + Send>;

    static ACTIONS: Mutex<Vec<(Root, Action)>> = Mutex::new(Vec::new());

    /// Arms `f` for the next import into the repository at `root`.
    pub(crate) fn arm(root: &std::path::Path, f: impl FnOnce() + Send + 'static) {
        let stat = rustix::fs::stat(root).unwrap();
        ACTIONS
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((
                (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino),
                Box::new(f),
            ));
    }

    /// Runs the action armed for the repository whose root is open at
    /// `repo_fd`, if one is armed.
    pub(crate) fn run(repo_fd: BorrowedFd<'_>) {
        let stat = rustix::fs::fstat(repo_fd).unwrap();
        let root = (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino);
        let action = {
            let mut actions = ACTIONS.lock().unwrap_or_else(PoisonError::into_inner);
            actions
                .iter()
                .position(|(at, _)| *at == root)
                .map(|at| actions.remove(at).1)
        };
        if let Some(action) = action {
            action();
        }
    }

    /// Removes the action armed for the repository at `root`, if one is
    /// armed. Returns `true` if one was armed.
    ///
    /// A test calls it after the pull, so that an action that did not run
    /// does not run in a later test whose repository root gets the same
    /// inode.
    pub(crate) fn disarm(root: &std::path::Path) -> bool {
        let stat = rustix::fs::stat(root).unwrap();
        let root = (crate::raw_stat::dev_u64(stat.st_dev), stat.st_ino);
        let mut actions = ACTIONS.lock().unwrap_or_else(PoisonError::into_inner);
        let before = actions.len();
        actions.retain(|(at, _)| *at != root);
        actions.len() != before
    }
}

#[cfg(test)]
mod tests {
    use rustix::fs::{AtFlags, Mode, OFlags};

    use super::*;

    /// The checksum part of an operand starts after the last `@` that is not
    /// at position 0, and must be 64 lowercase hex characters. A text with no
    /// such `@` is a commit if it is 64 lowercase hex characters, and else a
    /// name.
    #[test]
    fn an_operand_names_a_ref_a_commit_or_both() {
        let hex = "5a".repeat(32);
        let commit = Checksum::from_hex(&hex).unwrap();
        let upper = hex.to_uppercase();
        let at = |name: &str| format!("{name}@{hex}");
        for (text, expected) in [
            ("os/stable".to_owned(), Operand::Name("os/stable")),
            (
                "@org.example.Os:os/stable".to_owned(),
                Operand::Name("@org.example.Os:os/stable"),
            ),
            ("os/stable^".to_owned(), Operand::Name("os/stable^")),
            (upper.clone(), Operand::Name(&upper)),
            (hex[..63].to_owned(), Operand::Name(&hex[..63])),
            (format!("@{hex}"), Operand::Name(&format!("@{hex}"))),
            (hex.clone(), Operand::Commit(commit)),
            (
                at("os/stable"),
                Operand::NameAt {
                    name: "os/stable",
                    commit,
                },
            ),
            (
                at("@org.example.Os:os/stable"),
                Operand::NameAt {
                    name: "@org.example.Os:os/stable",
                    commit,
                },
            ),
            (
                at("origin:os/stable"),
                Operand::NameAt {
                    name: "origin:os/stable",
                    commit,
                },
            ),
            (at(&hex), Operand::NameAt { name: &hex, commit }),
            (
                at("a@b"),
                Operand::NameAt {
                    name: "a@b",
                    commit,
                },
            ),
        ] {
            assert_eq!(Operand::parse(&text).unwrap(), expected, "{text}");
        }
        for text in [
            "os/stable@".to_owned(),
            format!("os/stable@{}", &hex[..10]),
            format!("os/stable@{}", &hex[..63]),
            format!("os/stable@{upper}"),
            format!("os/stable@{hex}^"),
            format!("os/stable@{hex}x"),
            format!("os/stable@{hex}0"),
            format!("os/stable@{hex}@"),
        ] {
            match Operand::parse(&text) {
                Err(Error::InvalidRefspec(given)) => assert_eq!(given, text),
                other => panic!("{text}: {other:?}"),
            }
        }
    }

    /// The check of the names of a pull from a remote takes each ref and
    /// each commit operand, and refuses each other name with the name as
    /// given.
    #[test]
    fn a_pull_from_a_remote_checks_each_operand() {
        let hex = "5a".repeat(32);
        let upper = hex.to_uppercase();
        let check = |name: &str| {
            check_remote_operands(&PullOptions {
                refs: vec![name.to_owned()],
                ..PullOptions::default()
            })
        };
        for name in [
            "os/stable".to_owned(),
            "@org.example.Os:os/stable".to_owned(),
            hex.clone(),
            upper.clone(),
            format!("os/stable@{hex}"),
            format!("@org.example.Os:os/stable@{hex}"),
            format!("{hex}@{hex}"),
        ] {
            check(&name).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
        for name in [
            "os/stable@".to_owned(),
            format!("@{hex}"),
            format!("os/stable@{}", &hex[..10]),
            format!("os/stable@{}", &hex[..63]),
            format!("os/stable@{upper}"),
            format!("a@b@{hex}"),
            format!("os/stable@{hex}^"),
            format!("os/stable@{hex}x"),
            format!("os/stable@{hex}0"),
            format!("origin:os/stable@{hex}"),
            format!("@:os/stable@{hex}"),
            format!("@org.example.Os:@{hex}"),
            "origin:os/stable".to_owned(),
            "os/stable^".to_owned(),
        ] {
            match check(&name) {
                Err(Error::InvalidRefspec(given)) => assert_eq!(given, name),
                other => panic!("{name}: {other:?}"),
            }
        }
    }

    /// The check of the hold ref passes a pull with no hold ref and a pull of
    /// one operand. It refuses a hold ref that fails its rule with the text of
    /// the ref, before the count of the operands, and then each other count
    /// of the operands, one name two times included.
    #[test]
    fn a_hold_ref_takes_one_operand() {
        let check = |hold: Option<Ref>, refs: &[&str]| {
            let refs: Vec<String> = refs.iter().map(|name| (*name).to_owned()).collect();
            check_hold_ref(
                &refs,
                &PullOptions {
                    hold_ref: hold,
                    ..PullOptions::default()
                },
            )
        };
        let hold = Ref::local("staged/stable");
        check(None, &[]).unwrap();
        check(None, &["a", "b"]).unwrap();
        for refs in [&["a"][..], &["a#x#y"], &[&"5a".repeat(32)]] {
            check(Some(hold.clone()), refs).unwrap_or_else(|e| panic!("{refs:?}: {e:?}"));
        }
        for (refs, count) in [(&[][..], 0), (&["a", "b"], 2), (&["a#x", "a#x"], 2)] {
            match check(Some(hold.clone()), refs) {
                Err(Error::InvalidInput(text)) => assert_eq!(
                    text,
                    format!(
                        "a pull with the hold ref staged/stable takes one operand, and the \
                         pull has {count}"
                    )
                ),
                other => panic!("{refs:?}: {other:?}"),
            }
        }
        for (bad, text) in [
            (Ref::local("bad^"), "bad^"),
            (Ref::remote("o:x", "a"), "o:x:a"),
            (Ref::collection("not an id", "a"), "@not an id:a"),
        ] {
            for refs in [&["a"][..], &["a", "b"]] {
                match check(Some(bad.clone()), refs) {
                    Err(Error::InvalidRefspec(given)) => assert_eq!(given, text),
                    other => panic!("{text}: {other:?}"),
                }
            }
        }
    }

    /// The check of the names of a local pull takes each ref name `NAME` and
    /// `@ID:NAME`, an abbreviated checksum as a ref name, each commit operand
    /// whose ref part is a `NAME`, a `REMOTE:NAME`, or an `@ID:NAME`, and a
    /// `CHECKSUM` operand. It refuses `REMOTE:NAME`, a `^` suffix, a name
    /// outside the ref-name rule, each malformed commit operand, and each
    /// malformed `@ID:NAME` name with the name as given. It gives a name that
    /// occurs again one time, and refuses the first name that fails, in the
    /// given order.
    ///
    /// A revision chain operand takes each of these heads, then its entries.
    /// A head that fails gives the whole operand, and an entry that fails
    /// gives `Error::InvalidRevChain`. Names with one head text share one
    /// head, and the head is whole if a name with no `#` has it.
    #[test]
    fn a_local_pull_checks_each_operand() {
        let hex = "5a".repeat(32);
        let upper = hex.to_uppercase();
        let check = |name: &str| local_operands(&[name.to_owned()]).map(|_| ());
        let commit = Checksum::from_hex_lower(&hex).unwrap();
        let named = format!("main@{hex}");
        let refs = [
            "main".to_owned(),
            hex.clone(),
            "main".to_owned(),
            named.clone(),
            hex.clone(),
        ];
        let head = |name, text, operand, whole| LocalHead {
            name,
            head: text,
            operand,
            whole,
        };
        assert_eq!(
            local_operands(&refs).unwrap(),
            LocalOperands {
                heads: vec![
                    head("main", "main", Operand::Name("main"), true),
                    head(&hex, &hex, Operand::Commit(commit), true),
                    head(
                        &named,
                        &named,
                        Operand::NameAt {
                            name: "main",
                            commit
                        },
                        true
                    ),
                ],
                chains: Vec::new(),
            }
        );
        let chain = format!("{hex}#a#b");
        let refs = [
            "main#a".to_owned(),
            chain.clone(),
            "main#a".to_owned(),
            "main".to_owned(),
            "main#c".to_owned(),
        ];
        assert_eq!(
            local_operands(&refs).unwrap(),
            LocalOperands {
                heads: vec![
                    head("main#a", "main", Operand::Name("main"), true),
                    head(&chain, &hex, Operand::Commit(commit), false),
                ],
                chains: vec![
                    LocalChain {
                        operand: "main#a",
                        head: "main",
                        entries: vec!["a".to_owned()],
                    },
                    LocalChain {
                        operand: &chain,
                        head: &hex,
                        entries: vec!["a".to_owned(), "b".to_owned()],
                    },
                    LocalChain {
                        operand: "main#c",
                        head: "main",
                        entries: vec!["c".to_owned()],
                    },
                ],
            }
        );
        let refs = ["@bad".to_owned(), "main@zz".to_owned()];
        match local_operands(&refs) {
            Err(Error::InvalidRefspec(given)) => assert_eq!(given, "@bad"),
            other => panic!("{other:?}"),
        }
        for name in [
            "os/stable".to_owned(),
            "@org.example.Os:os/stable".to_owned(),
            hex[..10].to_owned(),
            hex.clone(),
            upper.clone(),
            format!("os/stable@{hex}"),
            format!("origin:os/stable@{hex}"),
            format!("@org.example.Os:os/stable@{hex}"),
            format!("{hex}@{hex}"),
            "os/stable#a".to_owned(),
            "@org.example.Os:os/stable#a/b#c".to_owned(),
            format!("{hex}#a"),
            format!("os/stable@{hex}#a"),
            format!("origin:os/stable@{hex}#a"),
            format!("{hex}@{hex}#a"),
        ] {
            check(&name).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        }
        for name in [
            "os/stable^".to_owned(),
            "origin:os/stable".to_owned(),
            "@org.example.Os:os/stable^".to_owned(),
            "os stable".to_owned(),
            "os/stable@".to_owned(),
            format!("@{hex}"),
            format!("os/stable@{}", &hex[..10]),
            format!("os/stable@{upper}"),
            format!("a@b@{hex}"),
            format!("os/stable@{hex}^"),
            format!("os/stable^@{hex}"),
            format!("@:os/stable@{hex}"),
            format!("@org.example.Os:@{hex}"),
            "@org.example.Os".to_owned(),
            "os/stable^#a".to_owned(),
            "origin:os/stable#a".to_owned(),
            "os/stable@zz#a".to_owned(),
            "#a".to_owned(),
            "origin:os/stable#a^".to_owned(),
        ] {
            match check(&name) {
                Err(Error::InvalidRefspec(given)) => assert_eq!(given, name),
                other => panic!("{name}: {other:?}"),
            }
        }
        for name in ["os/stable#", "os/stable##a", "os/stable#a^", "os/stable#a#"] {
            match check(name) {
                Err(Error::InvalidRevChain { chain, .. }) => assert_eq!(chain, name),
                other => panic!("{name}: {other:?}"),
            }
        }
    }

    /// The check of the refs of a local pull reads the ref part of a commit
    /// operand, and skips a `CHECKSUM` operand. Under `no_ref_writes`, it
    /// makes no check.
    #[test]
    fn a_local_pull_checks_the_ref_of_each_commit_operand() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-pull-local-places-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let hex = "5a".repeat(32);
        let at = |name: &str| format!("{name}@{hex}");
        ostrya_rt::block_on(async {
            let opts =
                crate::CreateOptions::new(crate::RepoMode::Archive).collection_id("org.example.Os");
            let repo = Repo::create(&dir.join("repo"), opts).await.unwrap();
            let check = |refs: &[&str], no_ref_writes: bool| {
                let refs: Vec<String> = refs.iter().map(|name| (*name).to_owned()).collect();
                check_local_places(
                    &repo,
                    &PullOptions {
                        no_ref_writes,
                        ..PullOptions::default()
                    },
                    &local_operands(&refs)?,
                )
            };
            for refs in [
                vec![hex.clone(), at(&hex)],
                vec![hex.clone(), at("main")],
                vec![at("main"), at("main")],
                vec![at("main"), at("origin:main")],
            ] {
                let refs: Vec<&str> = refs.iter().map(String::as_str).collect();
                check(&refs, false).unwrap_or_else(|e| panic!("{refs:?}: {e:?}"));
            }
            // Names with one head text share one head, so they pass. The
            // error of two heads names the first name of each head.
            check(&["main#a", "main", "main#b"], false).unwrap();
            check(&[&format!("{}#a", at("main")), &at("main")], false).unwrap();
            for (first, second) in [
                ("main".to_owned(), at("main")),
                (at("main"), at("@org.example.Os:main")),
                ("main".to_owned(), at("@org.example.Os:main")),
                ("main#a".to_owned(), format!("{}#b", at("main"))),
            ] {
                let refs = [first.as_str(), second.as_str()];
                match check(&refs, false) {
                    Err(Error::Pull(message)) => assert_eq!(
                        message,
                        format!("the refs {first} and {second} write one ref refs/heads/main")
                    ),
                    other => panic!("{refs:?}: {other:?}"),
                }
                check(&refs, true).unwrap();
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The helper writes the ref, an `@`, and the hex form of the commit, and
    /// the parser reads the result back.
    #[test]
    fn commit_operand_writes_what_the_parser_reads() {
        let commit = Checksum::from_bytes([0x5a; 32]);
        for (r, name) in [
            (Ref::local("os/stable"), "os/stable"),
            (
                Ref::collection("org.example.Os", "os/stable"),
                "@org.example.Os:os/stable",
            ),
            (Ref::remote("origin", "os/stable"), "origin:os/stable"),
        ] {
            let text = commit_operand(&r, &commit);
            assert_eq!(text, format!("{name}@{}", commit.to_hex()));
            assert_eq!(
                Operand::parse(&text).unwrap(),
                Operand::NameAt { name, commit }
            );
        }
    }

    #[test]
    fn a_ref_place_gives_the_path_of_its_refs() {
        assert_eq!(
            RefPlace::Heads.ref_path("os/stable").unwrap(),
            "refs/heads/os/stable"
        );
        assert_eq!(
            RefPlace::Collection("org.example.Os")
                .ref_path("os/stable")
                .unwrap(),
            "refs/mirrors/org.example.Os/os/stable"
        );
        // The names of a pull from the remote `origin` into a repository
        // whose own id is `org.example.Own`.
        let operands = RefPlace::Operands {
            remote: Some("origin"),
            own: Some("org.example.Own"),
        };
        for (name, path) in [
            ("os/stable", "refs/remotes/origin/os/stable"),
            (
                "@org.example.Os:os/stable",
                "refs/mirrors/org.example.Os/os/stable",
            ),
            ("@org.example.Own:os/stable", "refs/heads/os/stable"),
        ] {
            assert_eq!(operands.ref_path(name).unwrap(), path, "{name}");
        }
        for name in ["../x", "origin:x"] {
            assert!(
                matches!(
                    RefPlace::Collection("org.example.Os").ref_path(name),
                    Err(Error::InvalidRefspec(_))
                ),
                "{name}"
            );
        }
    }

    /// A collection id is the place of the local refs in a repository whose
    /// `[core] collection-id` is that id, and the place of the collection
    /// refs in each other repository.
    #[test]
    fn a_collection_place_follows_the_collection_id_of_the_repository() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-pull-place-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        ostrya_rt::block_on(async {
            for (name, own, place) in [
                ("own", Some("org.example.Os"), RefPlace::Heads),
                (
                    "other",
                    Some("org.example.Other"),
                    RefPlace::Collection("org.example.Os"),
                ),
                ("none", None, RefPlace::Collection("org.example.Os")),
            ] {
                let mut opts = crate::CreateOptions::new(crate::RepoMode::Archive);
                if let Some(id) = own {
                    opts = opts.collection_id(id);
                }
                let repo = Repo::create(&dir.join(name), opts).await.unwrap();
                assert_eq!(
                    RefPlace::of_collection(&repo, "org.example.Os"),
                    place,
                    "{name}"
                );
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Returns a commit with the metadata `entries`, each a key and a value
    /// of type `ty`.
    fn commit_with(entries: &[(&str, &str, Value)]) -> Commit {
        let metadata = Value::Array(
            entries
                .iter()
                .map(|(key, ty, value)| {
                    Value::Tuple(vec![
                        Value::Str((*key).to_owned()),
                        Value::Variant(Box::new((
                            ostrya_core::Type::parse(ty).unwrap(),
                            value.clone(),
                        ))),
                    ])
                })
                .collect(),
        );
        Commit {
            metadata,
            parent: None,
            related: Vec::new(),
            subject: String::new(),
            body: String::new(),
            timestamp: 7,
            root_dirtree: Checksum::from_bytes([1; 32]),
            root_dirmeta: Checksum::from_bytes([2; 32]),
        }
    }

    #[test]
    fn the_collection_binding_must_state_the_collection() {
        let tip = Checksum::from_bytes([3; 32]);
        let id = "org.example.Os";
        let bound = commit_with(&[("ostree.collection-binding", "s", Value::Str(id.into()))]);
        check_collection_binding(&tip, &bound, id, false).unwrap();
        let other = commit_with(&[(
            "ostree.collection-binding",
            "s",
            Value::Str("org.example.Other".into()),
        )]);
        for allow_unbound in [false, true] {
            let err = check_collection_binding(&tip, &other, id, allow_unbound).unwrap_err();
            assert!(
                matches!(&err, Error::Pull(m) if m.contains("org.example.Other") && m.contains(id)),
                "{err:?}"
            );
        }
        let none = commit_with(&[]);
        assert!(matches!(
            check_collection_binding(&tip, &none, id, false),
            Err(Error::Pull(_))
        ));
        check_collection_binding(&tip, &none, id, true).unwrap();
        // A binding key whose value is not a string is a binding, and fails
        // with either value of the switch.
        let malformed = commit_with(&[(
            "ostree.collection-binding",
            "as",
            Value::Array(vec![Value::Str(id.into())]),
        )]);
        for allow_unbound in [false, true] {
            let err = check_collection_binding(&tip, &malformed, id, allow_unbound).unwrap_err();
            assert!(
                matches!(&err, Error::Pull(m) if m.contains("collection binding metadata is not a string")),
                "{allow_unbound}: {err:?}"
            );
        }
        assert!(check_listed_timestamp(&tip, &none, "os/stable", 7).is_ok());
        assert!(matches!(
            check_listed_timestamp(&tip, &none, "os/stable", 8),
            Err(Error::Pull(_))
        ));
    }

    #[test]
    fn flags_combine_and_test() {
        let flags = PullFlags::UNTRUSTED | PullFlags::COMMIT_ONLY;
        assert!(flags.contains(PullFlags::UNTRUSTED));
        assert!(flags.contains(PullFlags::COMMIT_ONLY));
        assert!(!flags.contains(PullFlags::FORCE_COPY));
        assert!(PullFlags::empty().contains(PullFlags::NONE));
    }

    /// Creates the repositories `src` of `src_mode` and `dst` of `dst_mode` in
    /// a new directory. Stores a regular file object, a dirmeta object, and a
    /// symlink object in `src`, and loads the regular file through a handle of
    /// `src` in the strict open mode. Returns the directory, the strict
    /// handle, the names of the three objects in this order, the metadata of
    /// the regular file, and `dst`.
    fn strict_fixture(
        tag: &str,
        src_mode: RepoMode,
        dst_mode: RepoMode,
    ) -> (std::path::PathBuf, Repo, [ObjectName; 3], FileMeta, Repo) {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-pull-{tag}-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        ostrya_rt::block_on(async {
            let src = Repo::create(&dir.join("src"), crate::CreateOptions::new(src_mode))
                .await
                .unwrap();
            let txn = src.transaction().await.unwrap();
            let file = txn
                .write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), b"inside\n")
                .await
                .unwrap();
            let dirmeta = txn
                .write_dirmeta(&ostrya_core::DirMeta {
                    uid: 0,
                    gid: 0,
                    mode: 0o40755,
                    xattrs: Default::default(),
                })
                .await
                .unwrap();
            let symlink = txn
                .write_symlink("target", &FileMeta::regular(0, 0, 0o777), None)
                .await
                .unwrap();
            txn.commit().await.unwrap();
            let parent = std::fs::File::open(&dir).unwrap();
            let strict = Repo::open_at_strict(
                std::os::fd::AsFd::as_fd(&parent),
                std::path::Path::new("src"),
            )
            .await
            .unwrap();
            let meta = strict.load_file(&file).await.unwrap().meta();
            let dst = Repo::create(&dir.join("dst"), crate::CreateOptions::new(dst_mode))
                .await
                .unwrap();
            let names = [
                (file, ObjectType::File),
                (dirmeta, ObjectType::DirMeta),
                (symlink, ObjectType::File),
            ]
            .map(|(checksum, ty)| ObjectName { checksum, ty });
            (dir, strict, names, meta, dst)
        })
    }

    /// Moves `path` to `moved`, and puts a symlink to `moved` at `path`.
    fn swap_in_symlink(path: &std::path::Path, moved: &std::path::Path) {
        std::fs::rename(path, moved).unwrap();
        std::os::unix::fs::symlink(moved, path).unwrap();
    }

    /// Replaces the file at `path` with a FIFO.
    fn swap_in_fifo(path: &std::path::Path) {
        std::fs::remove_file(path).unwrap();
        crate::test_support::mkfifo(path);
    }

    /// The `.filez` copy follows no symlink at the fan-out directory
    /// `objects/<xx>`, from a handle of each open mode. A symlink that
    /// replaces `objects/<xx>` after the load fails the copy.
    #[test]
    fn a_filez_copy_refuses_a_fanout_symlinked_after_the_load() {
        let (dir, strict, [name, ..], meta, dst) =
            strict_fixture("filez-fanout", RepoMode::Archive, RepoMode::Archive);
        let plain = ostrya_rt::block_on(Repo::open(&dir.join("src"))).unwrap();
        let hex = name.checksum.to_hex();
        let fanout = dir.join("src/objects").join(&hex[..2]);
        let moved = dir.join("moved");
        std::fs::rename(&fanout, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &fanout).unwrap();

        let results = ostrya_rt::block_on(async {
            let txn = dst.transaction().await.unwrap();
            [
                import_filez(&txn, &strict, name, &meta, &mut Vec::new()).await,
                import_filez(&txn, &plain, name, &meta, &mut Vec::new()).await,
            ]
        });
        let _ = std::fs::remove_dir_all(&dir);
        let expected = format!(
            "objects/{} passes through a symlink; ostrya refuses a symlink in the repository",
            name.loose_path(RepoMode::Archive)
        );
        for result in results {
            match result {
                Err(Error::InvalidFormat(m)) => assert_eq!(m, expected),
                other => panic!("{other:?}"),
            }
        }
    }

    /// The `.filez` copy refuses a FIFO that replaces the `.filez` file after
    /// the load, and does not wait for a writer.
    #[test]
    fn a_filez_copy_refuses_a_fifo_swapped_in_after_the_load() {
        let (dir, strict, [name, ..], meta, dst) =
            strict_fixture("filez-fifo", RepoMode::Archive, RepoMode::Archive);
        let filez = dir
            .join("src/objects")
            .join(name.loose_path(RepoMode::Archive));
        std::fs::remove_file(&filez).unwrap();
        crate::test_support::mkfifo(&filez);

        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let result = ostrya_rt::block_on(async {
                let txn = dst.transaction().await.unwrap();
                import_filez(&txn, &strict, name, &meta, &mut Vec::new()).await
            });
            let _ = tx.send(result);
        });
        let result = match rx.recv_timeout(Duration::from_secs(10)) {
            Ok(result) => result,
            Err(_) => {
                // A writer releases the blocked open, so the thread ends.
                let _ = rustix::fs::open(
                    &filez,
                    OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                    Mode::empty(),
                );
                let _ = rx.recv_timeout(Duration::from_secs(10));
                let _ = std::fs::remove_dir_all(&dir);
                panic!("the copy waits on the FIFO");
            }
        };
        let _ = std::fs::remove_dir_all(&dir);
        match result {
            Err(Error::InvalidFormat(m)) => {
                assert!(m.ends_with(".filez is not a regular file"), "{m}");
            }
            other => panic!("{other:?}"),
        }
    }

    /// Returns a handle of the source repository of `dir` in the default open
    /// mode, beside the handle `strict` of the strict open mode.
    fn both_modes(dir: &std::path::Path, strict: &Repo) -> [Repo; 2] {
        let plain = ostrya_rt::block_on(Repo::open(&dir.join("src"))).unwrap();
        [strict.clone(), plain]
    }

    /// Returns the text of the refusal of a symlink at the path of the
    /// source object `name` of a repository of mode `mode`.
    fn symlink_refusal(name: ObjectName, mode: RepoMode) -> String {
        format!(
            "objects/{} passes through a symlink; ostrya refuses a symlink in the repository",
            name.loose_path(mode)
        )
    }

    /// Returns the message of `result`, which must be
    /// [`Error::InvalidFormat`].
    fn invalid_format<T: std::fmt::Debug>(result: Result<T>) -> String {
        match result {
            Err(Error::InvalidFormat(m)) => m,
            other => panic!("{other:?}"),
        }
    }

    /// The link and the metadata copy follow no symlink at the fan-out
    /// directory `objects/<xx>`, from a handle of each open mode. A symlink
    /// that replaces `objects/<xx>` after the load fails the import.
    #[test]
    fn a_link_refuses_a_fanout_symlinked_after_the_load() {
        for (index, flags) in [
            (0, PullFlags::empty()),
            (1, PullFlags::empty()),
            (1, PullFlags::FORCE_COPY),
        ] {
            let (dir, strict, names, _, dst) =
                strict_fixture("link-fanout", RepoMode::Archive, RepoMode::Archive);
            let name = names[index];
            let object = dir
                .join("src/objects")
                .join(name.loose_path(RepoMode::Archive));
            swap_in_symlink(object.parent().unwrap(), &dir.join("moved"));

            let results = both_modes(&dir, &strict).map(|src| {
                ostrya_rt::block_on(async {
                    let txn = dst.transaction().await.unwrap();
                    link_import(&txn, &src, name, flags).await
                })
            });
            let _ = std::fs::remove_dir_all(&dir);
            for result in results {
                assert_eq!(
                    invalid_format(result),
                    symlink_refusal(name, RepoMode::Archive),
                    "{:?} {flags:?}",
                    name.ty
                );
            }
        }
    }

    /// The payload clone follows no symlink at `objects/<xx>`, from a handle
    /// of each open mode. A symlink that replaces `objects/<xx>` after the
    /// load fails the clone.
    #[test]
    fn a_payload_clone_refuses_a_fanout_symlinked_after_the_load() {
        let (dir, strict, [name, ..], meta, dst) =
            strict_fixture("clone-fanout", RepoMode::BareUser, RepoMode::BareUserOnly);
        let object = dir
            .join("src/objects")
            .join(name.loose_path(RepoMode::BareUser));
        swap_in_symlink(object.parent().unwrap(), &dir.join("moved"));

        let results = both_modes(&dir, &strict).map(|src| {
            ostrya_rt::block_on(async {
                let txn = dst.transaction().await.unwrap();
                txn.stage_clone_content(&src, name.checksum, meta.regular_header(), 0)
                    .await
            })
        });
        let _ = std::fs::remove_dir_all(&dir);
        for result in results {
            assert_eq!(
                invalid_format(result),
                symlink_refusal(name, RepoMode::BareUser)
            );
        }
    }

    /// The metadata copy and the payload clone refuse a FIFO that replaces
    /// the object after the load, from a handle of each open mode, and do not
    /// wait for a writer.
    #[test]
    fn a_copy_refuses_a_fifo_swapped_in_after_the_load() {
        for (clone, plain) in [(false, false), (false, true), (true, false), (true, true)] {
            let (dir, strict, [file, dirmeta, _], meta, dst) =
                strict_fixture("copy-fifo", RepoMode::BareUser, RepoMode::BareUserOnly);
            let [strict, plain_src] = both_modes(&dir, &strict);
            let src = if plain { plain_src } else { strict };
            let name = if clone { file } else { dirmeta };
            let object = dir
                .join("src/objects")
                .join(name.loose_path(RepoMode::BareUser));
            swap_in_fifo(&object);

            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let result = ostrya_rt::block_on(async {
                    let txn = dst.transaction().await.unwrap();
                    if clone {
                        txn.stage_clone_content(&src, name.checksum, meta.regular_header(), 0)
                            .await
                    } else {
                        link_import(&txn, &src, name, PullFlags::FORCE_COPY)
                            .await
                            .map(drop)
                    }
                });
                let _ = tx.send(result);
            });
            let result = match rx.recv_timeout(Duration::from_secs(10)) {
                Ok(result) => result,
                Err(_) => {
                    // A writer releases the blocked open, so the thread ends.
                    let _ = rustix::fs::open(
                        &object,
                        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::CLOEXEC,
                        Mode::empty(),
                    );
                    let _ = rx.recv_timeout(Duration::from_secs(10));
                    let _ = std::fs::remove_dir_all(&dir);
                    panic!("{:?}: the copy waits on the FIFO", name.ty);
                }
            };
            let _ = std::fs::remove_dir_all(&dir);
            let expected = format!(
                "objects/{} is not a regular file",
                name.loose_path(RepoMode::BareUser)
            );
            assert_eq!(invalid_format(result), expected, "{:?} {plain}", name.ty);
        }
    }

    /// Links `name` from `src` into a transaction of `dst`. Returns the
    /// result of the link, and `true` if the staging directory holds the
    /// object after it.
    fn link_and_probe(src: &Repo, dst: &Repo, name: ObjectName) -> (Result<bool>, bool) {
        ostrya_rt::block_on(async {
            let txn = dst.transaction().await.unwrap();
            let result = link_import(&txn, src, name, PullFlags::empty()).await;
            let staging = crate::write::flat_name(&name.checksum, name.ty, dst.mode());
            let staged = rustix::fs::statat(
                txn.staging_dir(),
                staging.as_str(),
                AtFlags::SYMLINK_NOFOLLOW,
            )
            .is_ok();
            (result, staged)
        })
    }

    /// The link from a handle of each open mode refuses a symlink that
    /// replaces the object after the load, and stages nothing.
    #[test]
    fn a_link_refuses_an_object_symlinked_after_the_load() {
        for index in [0, 1] {
            let (dir, strict, names, _, dst) =
                strict_fixture("link-object", RepoMode::Archive, RepoMode::Archive);
            let name = names[index];
            let object = dir
                .join("src/objects")
                .join(name.loose_path(RepoMode::Archive));
            swap_in_symlink(&object, &dir.join("moved"));

            let results = both_modes(&dir, &strict).map(|src| link_and_probe(&src, &dst, name));
            let _ = std::fs::remove_dir_all(&dir);
            for (result, staged) in results {
                assert_eq!(
                    invalid_format(result),
                    symlink_refusal(name, RepoMode::Archive),
                    "{:?}",
                    name.ty
                );
                assert!(!staged, "{:?}", name.ty);
            }
        }
    }

    /// The link from a handle of each open mode refuses a FIFO that replaces
    /// the object after the load, and stages nothing.
    #[test]
    fn a_link_refuses_a_fifo_swapped_in_after_the_load() {
        for index in [0, 1] {
            let (dir, strict, names, _, dst) =
                strict_fixture("link-fifo", RepoMode::Archive, RepoMode::Archive);
            let name = names[index];
            swap_in_fifo(
                &dir.join("src/objects")
                    .join(name.loose_path(RepoMode::Archive)),
            );

            let results = both_modes(&dir, &strict).map(|src| link_and_probe(&src, &dst, name));
            let _ = std::fs::remove_dir_all(&dir);
            let expected = format!(
                "objects/{} is not a regular file",
                name.loose_path(RepoMode::Archive)
            );
            for (result, staged) in results {
                assert_eq!(invalid_format(result), expected, "{:?}", name.ty);
                assert!(!staged, "{:?}", name.ty);
            }
        }
    }

    /// A `bare-user-only` repository stores a symlink content object as a
    /// symlink. The link from a handle of each open mode stages it.
    #[test]
    fn a_link_keeps_a_symlink_object_of_bare_user_only() {
        let (dir, strict, [_, _, symlink], _, dst) = strict_fixture(
            "link-symlink",
            RepoMode::BareUserOnly,
            RepoMode::BareUserOnly,
        );
        let results = both_modes(&dir, &strict).map(|src| link_and_probe(&src, &dst, symlink));
        let _ = std::fs::remove_dir_all(&dir);
        for (result, staged) in results {
            assert!(matches!(result, Ok(true)), "{result:?}");
            assert!(staged);
        }
    }

    /// An untrusted import stages the bytes that it hashes. The seam replaces
    /// the source object between the read that the import hashes and the read
    /// that it stages. A good object that goes bad there is staged from the
    /// good bytes. A bad object that comes good there is refused.
    #[test]
    fn an_untrusted_import_stages_only_the_bytes_that_it_hashes() {
        let (untrusted, copy) = (
            PullFlags::UNTRUSTED,
            PullFlags::UNTRUSTED | PullFlags::FORCE_COPY,
        );
        for (src_mode, dst_mode, flags, index) in [
            (RepoMode::Archive, RepoMode::Archive, untrusted, 0),
            (RepoMode::Archive, RepoMode::Archive, untrusted, 1),
            (RepoMode::BareUser, RepoMode::BareUserOnly, untrusted, 0),
            (RepoMode::BareUser, RepoMode::BareUser, copy, 0),
            (RepoMode::BareUser, RepoMode::BareUser, untrusted, 0),
            (RepoMode::BareUser, RepoMode::BareUserShared, untrusted, 2),
            (
                RepoMode::BareUserPrivate,
                RepoMode::BareUserPrivate,
                untrusted,
                0,
            ),
            (
                RepoMode::BareUserPrivate,
                RepoMode::BareUserPrivate,
                untrusted,
                2,
            ),
            (RepoMode::BareUser, RepoMode::BareUserPrivate, untrusted, 0),
        ] {
            for goes_bad in [true, false] {
                let (dir, strict, names, _, dst) = strict_fixture("untrusted", src_mode, dst_mode);
                let name = names[index];
                // The bad object is another valid object of the same type.
                let other = ostrya_rt::block_on(async {
                    let src = Repo::open(&dir.join("src")).await.unwrap();
                    let txn = src.transaction().await.unwrap();
                    let other = match index {
                        0 => {
                            let meta = FileMeta::regular(0, 0, 0o644);
                            txn.write_regfile_inline(None, &meta, b"outside\n").await
                        }
                        1 => {
                            txn.write_dirmeta(&ostrya_core::DirMeta {
                                uid: 0,
                                gid: 0,
                                mode: 0o40700,
                                xattrs: Default::default(),
                            })
                            .await
                        }
                        _ => {
                            let meta = FileMeta::regular(0, 0, 0o777);
                            txn.write_symlink("outside", &meta, None).await
                        }
                    };
                    txn.commit().await.unwrap();
                    other.unwrap()
                });
                let objects = dir.join("src/objects");
                let object = objects.join(name.loose_path(src_mode));
                let other = ObjectName {
                    checksum: other,
                    ty: name.ty,
                };
                let other = objects.join(other.loose_path(src_mode));
                let good = std::fs::read(&object).unwrap();
                let (tmp, aside) = (dir.join("tmp"), dir.join("aside"));
                let at = object.clone();
                let put_bad = move || {
                    std::fs::hard_link(&other, &tmp).unwrap();
                    std::fs::rename(&tmp, &at).unwrap();
                };
                if goes_bad {
                    import_seam::arm(&dir.join("dst"), put_bad);
                } else {
                    std::fs::rename(&object, &aside).unwrap();
                    put_bad();
                    let at = object.clone();
                    import_seam::arm(&dir.join("dst"), move || {
                        std::fs::rename(&aside, &at).unwrap()
                    });
                }

                let (result, staged) = ostrya_rt::block_on(async {
                    let txn = dst.transaction().await.unwrap();
                    let result = dst
                        .import_from(&txn, &strict, name, flags, &mut Vec::new())
                        .await;
                    let staged = crate::write::flat_name(&name.checksum, name.ty, dst_mode);
                    let staged = rustix::fs::openat(
                        txn.staging_dir(),
                        staged.as_str(),
                        OFlags::RDONLY | OFlags::CLOEXEC,
                        Mode::empty(),
                    )
                    .ok()
                    .map(|fd| {
                        let mut bytes = Vec::new();
                        std::io::Read::read_to_end(&mut std::fs::File::from(fd), &mut bytes)
                            .unwrap();
                        bytes
                    });
                    (result, staged)
                });
                let ran = (std::fs::read(&object).unwrap() == good) != goes_bad;
                let _ = std::fs::remove_dir_all(&dir);
                let row = format!("{src_mode:?} -> {dst_mode:?} {flags:?} goes_bad={goes_bad}");
                assert!(ran, "{row}: the seam did not run");
                if goes_bad {
                    assert!(result.is_ok(), "{row}: {result:?}");
                    assert!(
                        staged.as_deref() == Some(&good[..]),
                        "{row}: bad bytes staged"
                    );
                } else {
                    match result {
                        Err(Error::ChecksumMismatch { expected, .. }) => {
                            assert_eq!(expected, name.checksum, "{row}")
                        }
                        other => panic!("{row}: {other:?}"),
                    }
                }
            }
        }
    }

    /// An untrusted import makes the mode checks on the object that it hashes.
    /// A `bare-user-only` destination refuses a setuid object. The source path
    /// holds a 0755 inode at the mode check of the source, and the seam sets
    /// the setuid bit on the linked inode before the hash.
    #[test]
    fn an_untrusted_link_checks_the_modes_of_the_staged_object() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, strict, _, _, dst) = strict_fixture(
            "staged-modes",
            RepoMode::BareUserOnly,
            RepoMode::BareUserOnly,
        );
        let payload = b"setuid\n";
        let plain = ostrya_rt::block_on(async {
            let src = Repo::open(&dir.join("src")).await.unwrap();
            let txn = src.transaction().await.unwrap();
            let plain = txn
                .write_regfile_inline(None, &FileMeta::regular(0, 0, 0o755), payload)
                .await
                .unwrap();
            txn.commit().await.unwrap();
            ObjectName {
                checksum: plain,
                ty: ObjectType::File,
            }
        });
        let mut hasher =
            ContentHasher::new(&FileMeta::regular(0, 0, 0o4755).regular_header()).unwrap();
        hasher.update(payload);
        let name = ObjectName {
            checksum: hasher.finish(),
            ty: ObjectType::File,
        };
        let objects = dir.join("src/objects");
        let object = objects.join(name.loose_path(RepoMode::BareUserOnly));
        std::fs::create_dir_all(object.parent().unwrap()).unwrap();
        std::fs::hard_link(
            objects.join(plain.loose_path(RepoMode::BareUserOnly)),
            &object,
        )
        .unwrap();
        let at = object.clone();
        import_seam::arm(&dir.join("dst"), move || {
            std::fs::set_permissions(&at, std::fs::Permissions::from_mode(0o4755)).unwrap()
        });

        let result = ostrya_rt::block_on(async {
            let txn = dst.transaction().await.unwrap();
            dst.import_from(&txn, &strict, name, PullFlags::UNTRUSTED, &mut Vec::new())
                .await
        });
        let mode = std::fs::metadata(&object).unwrap().permissions().mode();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(mode & 0o7777, 0o4755, "the seam did not run");
        match result {
            Err(Error::Pull(message)) => {
                assert!(message.contains("cannot be imported"), "{message}")
            }
            other => panic!("{other:?}"),
        }
    }
}
