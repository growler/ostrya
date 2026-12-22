//! The pull from a remote, over HTTP or over ssh.
//!
//! [`Repo::pull`] of a remote at a `file://` address resolves the names with
//! the logic of this module, through a reader of the ref files of the local
//! repository, and imports the objects with the local import of the module
//! `pull`.
//!
//! [`Repo::pull`], [`Repo::pull_with_session`],
//! [`Repo::remote_fetch_summary`], and [`Repo::remote_fetch_summary_with`]
//! are the entry points. [`Repo::pull`] holds
//! the rules of the pull. [`Repo::pull`] and [`Repo::pull_with_session`] run
//! one engine.
//!
//! The loop that drives the steps owns the plan, so the plan needs no lock.
//! The pull spawns no task: the step futures borrow the repository, the
//! transaction, and the fetcher. The walk of a subpath pull obeys the rules in
//! `subpath`.
//!
//! The plan walks a dirtree when it applies the step of the dirtree, under
//! each position that reached the dirtree by then. If a later position widens
//! that scope, the plan walks the dirtree again from the transaction.
//!
//! With a list of static deltas, the loop runs the plan one time for each
//! level of intermediate commits, and then one time for the targets, in one
//! transaction. Each run starts from the objects that the earlier runs
//! queued.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};
use std::time::Instant;

use async_compression::futures::bufread::DeflateDecoder;
use futures_io::AsyncRead;
use futures_lite::{AsyncReadExt, AsyncWriteExt};
use ostrya_core::{
    Checksum, Commit, DirTree, FileHeader, ObjectName, ObjectType, Ref, RepoMode, Value, loose_path,
};

use crate::config::{self, RepoConfig, repo};
use crate::delta::IO_CHUNK;
use crate::endpoint::{EndpointOverrides, Origin, resolve_origin};
use crate::error::{Error, Result};
use crate::fetch::gate::Gate;
use crate::fetch::{FetchRequest, Fetched, Fetcher, Priority};
use crate::inflate::BufSource;
use crate::object::{MAX_FILE_HEADER_SIZE, MAX_METADATA_SIZE};
use crate::read::CommitState;
use crate::refs::{HEADS_DIR, MIRRORS_DIR};
use crate::related::{self, RelatedRule};
use crate::remote::session::is_absent_status;
use crate::remote::{Endpoint, PullSession, StreamSessionOptions};
use crate::repo::Repo;
use crate::repo_fs::{RepoDir, RootFile};
use crate::rev_chain::{self, ResolvedRevChain, RevChainBase, RevChainStep};
use crate::summary::{COLLECTION_ID_KEY, Summary, collection_map_refs};
use crate::transaction::Transaction;
use crate::traverse::reaches_at_least;
use crate::verify::PullTrust;
use crate::verify::trust::FieldGroup;
use crate::write::FileMeta;

use super::attachment;
use super::chain::Edges;
use super::collection::refresh_states;
use super::delta::{
    self, AttachmentDeltas, AttachmentLookup, CommitCheck, DeltaAdvert, DeltaJob, DeltaPlan,
    DeltaSource, PART_CAP,
};
use super::drive::Slots;
use super::source::{Connection, RemoteSource, RootFiles, Transfer, http_error, session_error};
use super::subpath::{Scope, Subpaths};
use super::verify::Verification;
use super::{
    CheckedMeta, ChecksumTargets, ModeChecks, Operand, Pinned, PullCounters, PullFlags,
    PullOptions, PullReport, PullStats, PullStep, PullVerify, READ_CHUNK, RefPlace, StepFn,
    TimestampBase, TipChecks, apply_durability, check_commit_operands,
    check_commit_signatures_filtered, check_depth, check_hold_ref, check_one_place,
    check_remote_operands, check_remote_option, check_rev_chain_operands, check_static_deltas,
    check_tip_refs, commit_operands_alone, completes_marked, operand_collection, operand_head,
    take_static_deltas,
};

/// The number of fetched content objects that stream into the object store at
/// once.
const WRITE_THROTTLE: usize = 3;

/// The cap on the repository-root files that a pull fetches (`summary`,
/// `summary.sig`, `config`). The local summary reader applies the same cap.
pub(super) const MAX_ROOT_FILE: u64 = 64 * 1024 * 1024;
/// The cap on a fetched ref file of a remote, which holds 64 hex characters
/// and a newline.
const MAX_REF_FILE: u64 = 1024;

/// The name of the config file at the repository root.
pub(super) const CONFIG_FILE: &str = "config";

/// Methods that pull from a remote over HTTP or ssh.
impl Repo {
    /// Pulls refs and their objects from a remote over HTTP, over ssh, or
    /// from a local repository.
    ///
    /// `remote` names a `[remote "<name>"]` section of the config of this
    /// repository. The section gives the signature policy and the keys
    /// `pull-branches` and `branches`. By default, the name gives the prefix
    /// of the written refs.
    /// [`remote`](PullOptions::remote) and [`MIRROR`](PullFlags::MIRROR)
    /// change this. The section also gives the address, the TLS material, and
    /// the proxy, and [`overrides`](PullOptions::overrides) changes them. The
    /// pull fetches the objects into one transaction, publishes them, and then
    /// writes the refs. It returns the statistics of the pull.
    /// [`pull_with_report`](Repo::pull_with_report) also returns the refs that
    /// the pull changed.
    ///
    /// The module [`pull`](mod@crate::pull) states the rules of the
    /// `.commitpartial` markers. It also states the concurrency, the write
    /// permits, the memory, the connections, and the retries of this pull.
    ///
    /// [`pull_local`](Repo::pull_local) states the write order of the detached
    /// metadata and the mode checks of a content object. These rules apply to
    /// this pull too.
    ///
    /// [`PullOptions`] states which fields each pull reads, and
    /// [`PullVerify`] holds the signature policy.
    ///
    /// # Address
    ///
    /// The pull calls [`resolve_pull`](crate::endpoint::resolve_pull) with
    /// [`overrides`](PullOptions::overrides), and reads the remote at the
    /// endpoint that it returns. `resolve_pull` reads the address from
    /// [`EndpointOverrides::url`], or else from the remote key `pull-url` or
    /// `url`, and states the rules of the address.
    ///
    /// A remote at a valid `file://` address is a local repository, and the
    /// pull does not call `resolve_pull` for it. `# Local repository` states
    /// the pull of such a remote.
    ///
    /// An [`Endpoint::Http`] gives an HTTP pull through the fetcher, and an
    /// [`Endpoint::Ssh`] gives a pull over ssh. The fetcher gets each mirror
    /// as written, and it refuses a scheme other than `http` and `https`.
    /// With the `s3` feature, an `Endpoint::S3` gives an HTTP pull through a
    /// fetcher that signs each request. The module [`pull`](mod@crate::pull)
    /// states its rules in "Bucket repository".
    ///
    /// The pull reads the trust of the remote with
    /// [`PullTrust::from_remote`] before it opens the session, with the trust
    /// group of [`trust_group`](PullOptions::trust_group) if the field is set.
    /// So a refused policy starts no fetcher and no ssh client, and opens no
    /// local repository. Then the pull runs as
    /// [`pull_with_session`](Repo::pull_with_session) with that session and
    /// that trust, with the keys `pull-branches` and `branches` and the
    /// summary copy of this method.
    ///
    /// # Refs
    ///
    /// The pull resolves each requested ref against the summary of the remote.
    /// If the summary does not list the ref, or the remote serves no summary,
    /// the pull reads `refs/heads/<ref>` of the remote.
    /// [`refs`](PullOptions::refs) states what an empty list takes.
    ///
    /// Under the summary policy (`gpg-verify-summary` or
    /// `sign-verify-summary`, from the remote or from
    /// [`verify`](PullOptions::verify)), the checked summary is the list of
    /// the refs of the remote. The pull then reads no ref file, and a ref that
    /// the summary does not list fails the pull with [`Error::RefNotFound`].
    /// This is also true for a name of `branches`, for an `@ID:NAME` ref, and
    /// for a remote at a `file://` address.
    ///
    /// If [`refs`](PullOptions::refs) is empty and
    /// [`MIRROR`](PullFlags::MIRROR) is not set, the pull reads the key
    /// `pull-branches` of the section with
    /// [`remote::PullBranches`](crate::config::remote::PullBranches) and
    /// the key `branches` of the section. The pull takes each ref of
    /// `branches` and each ref of the summary that `pull-branches` selects.
    /// [`remote::PullBranches`](crate::config::remote::PullBranches) states
    /// the rules of the two keys together. The own id of the
    /// match is the `ostree.summary.collection-id` of the summary. A ref
    /// `NAME` of field 0 of the summary is written as a requested ref
    /// `NAME` is. A ref `NAME` of the entry of `ID` in
    /// `ostree.summary.collection-map` is the ref `@ID:NAME`, and the pull
    /// writes it and checks its tip as a requested `@ID:NAME` ref. The pull
    /// parses the keys `pull-branches` and `branches` before it resolves the
    /// endpoint, and checks each name of `branches` with the ref-name rule.
    /// So a malformed value of either key stops the pull before its first
    /// request. The pull matches the refs of the summary after it reads the
    /// summary and the `config` of the remote, and before it reads a ref file
    /// or an object.
    ///
    /// [`remote`](PullOptions::remote) and [`MIRROR`](PullFlags::MIRROR)
    /// select the prefix of the written refs.
    /// [`no_ref_writes`](PullOptions::no_ref_writes) turns off the writes of
    /// the refs of the operands. The pull still writes
    /// [`hold_ref`](PullOptions::hold_ref).
    ///
    /// A requested ref is a ref `NAME` or a collection ref `@ID:NAME`. One
    /// pull takes both forms, and the refs of more than one collection. The
    /// pull refuses a remote ref `REMOTE:NAME` and a `^` suffix. For an
    /// `@ID:NAME` ref:
    ///
    /// - The pull reads field 0 of the summary if the
    ///   `ostree.summary.collection-id` of the summary is `ID`, and else the
    ///   entry of `ID` of `ostree.summary.collection-map`.
    /// - With no summary policy, if the summary does not list the ref, or the
    ///   remote serves no summary, the pull reads `refs/heads/<NAME>` of the
    ///   remote if the
    ///   collection id of the remote is `ID`, and else
    ///   `refs/mirrors/<ID>/<NAME>`. The collection id of the remote is the
    ///   `[core] collection-id` of the `config` of the remote. If the remote
    ///   serves no config, or the config has no collection id, it is the
    ///   `ostree.summary.collection-id` of the summary.
    /// - The pull writes the collection ref `refs/mirrors/<ID>/<NAME>`, or
    ///   the local ref `refs/heads/<NAME>` if `ID` is the
    ///   `[core] collection-id` of this repository, whatever
    ///   [`remote`](PullOptions::remote) holds.
    /// - The `ostree.collection-binding` of the tip must state `ID`. A tip
    ///   with another binding, with no binding, or with a binding that is not
    ///   a string fails the pull with [`Error::Pull`].
    ///   [`DISABLE_VERIFY_BINDINGS`](PullFlags::DISABLE_VERIFY_BINDINGS) does
    ///   not turn this check off. Under
    ///   [`no_ref_writes`](PullOptions::no_ref_writes), the pull does not
    ///   make it.
    /// - The ref-binding check reads `NAME`.
    ///
    /// A commit operand names its commit by the checksum, 64 lowercase hex
    /// characters. The pull fetches that commit. It reads no entry of the
    /// summary and no ref file of the remote for the operand, so its ref need
    /// not be a ref of the remote. [`commit_operand`](crate::commit_operand)
    /// makes the text of the second and the third form:
    ///
    /// - `CHECKSUM` writes no ref, and the pull makes no ref-binding check of
    ///   the commit. If the section of the remote in the config of this
    ///   repository states the key `collection-id`, the
    ///   `ostree.collection-binding` of the commit must state that id, also
    ///   under [`no_ref_writes`](PullOptions::no_ref_writes). With no such
    ///   key, the pull makes no collection-binding check. The pull reads the
    ///   key for this operand form alone, before it connects. Under
    ///   [`TimestampCheck::Rev`](crate::TimestampCheck::Rev), the pull
    ///   compares the commit with the commit of the check. The pull refuses
    ///   the operand under
    ///   [`TimestampCheck::CurrentRef`](crate::TimestampCheck::CurrentRef).
    /// - `NAME@CHECKSUM` writes the ref that `NAME` writes, to the commit.
    ///   The ref-binding check reads `NAME`, and the timestamp check reads
    ///   the ref that the pull writes. The `ostree.collection-binding` of the
    ///   commit must state the `[core] collection-id` of this repository. If
    ///   this repository has no collection id, the commit must have no
    ///   `ostree.collection-binding` key.
    ///   [`DISABLE_VERIFY_BINDINGS`](PullFlags::DISABLE_VERIFY_BINDINGS) does
    ///   not turn this check off. Under
    ///   [`no_ref_writes`](PullOptions::no_ref_writes), the pull does not
    ///   make it.
    /// - `@ID:NAME@CHECKSUM` writes the ref of `@ID:NAME` to the commit, and
    ///   has the checks of an `@ID:NAME` ref.
    ///
    /// The checksum part of an operand starts after the last `@` that is not
    /// the first character. The pull refuses an operand whose checksum part
    /// is not 64 lowercase hex characters. A name of 64 hex characters that
    /// holds an uppercase character is a ref name. The `NAME` part of
    /// `NAME@CHECKSUM` can be 64 lowercase hex characters, and is then the
    /// name of the ref. If [`refs`](PullOptions::refs) holds a `CHECKSUM`
    /// operand and the operand `CHECKSUM@CHECKSUM` of the same checksum, the
    /// pull takes the second alone: it writes the ref and makes the checks of
    /// `NAME@CHECKSUM`.
    /// [`depth`](PullOptions::depth),
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY),
    /// [`subpaths`](PullOptions::subpaths), the attachments, and the
    /// signature checks apply to the commit of a commit operand as to the tip
    /// of a ref.
    ///
    /// If each name of [`refs`](PullOptions::refs) is a commit operand, the
    /// pull requests no `summary` and no `summary.sig`, and the summary
    /// policy of [`PullVerify`] does not apply. A pull with at least one
    /// other name reads and verifies the summary, and a commit operand takes
    /// no ref from it.
    ///
    /// Under [`MIRROR`](PullFlags::MIRROR), a plain ref `NAME` of a remote
    /// whose summary states the `ostree.summary.collection-id` `ID` is the
    /// ref `@ID:NAME`. The pull reads it as the plain ref `NAME`: from field
    /// 0 of the summary, and else, with no summary policy, from
    /// `refs/heads/<NAME>` of the remote. It
    /// writes the ref and checks the bindings of its tip as for an `@ID:NAME`
    /// ref. A plain ref of a remote with no summary, or with a summary that
    /// states no collection id, is the local ref `refs/heads/<NAME>`. A
    /// mirror pull of every ref takes each ref of field 0 by the same rule,
    /// and each ref `NAME` of the entry of `ID` of
    /// `ostree.summary.collection-map` as the ref `@ID:NAME`. Under `MIRROR`,
    /// a `NAME@CHECKSUM` operand writes the local ref `refs/heads/<NAME>`,
    /// whatever the summary states.
    ///
    /// A name that occurs two times counts one time. Two other names that
    /// write one ref stop the pull with [`Error::Pull`], which states both
    /// names as given and the path of the ref. An example is `NAME` and
    /// `NAME@CHECKSUM`. Examples under `MIRROR` are `NAME` and `@ID:NAME`
    /// from a remote whose summary states the collection id `ID`, and `NAME`
    /// and `@OWN:NAME`, where `OWN` is the `[core] collection-id` of this
    /// repository, from a remote whose summary states no collection id. A
    /// `CHECKSUM` operand writes no ref and has no part in this check. The
    /// pull makes this check after it reads the summary and the `config` of
    /// the remote, and before it reads a ref file or an object. Under
    /// [`no_ref_writes`](PullOptions::no_ref_writes), a pull of the names in
    /// [`refs`](PullOptions::refs) does not make this check, and fetches the
    /// commit of each name.
    ///
    /// # Revision chains
    ///
    /// A revision chain operand is a ref `NAME`, a collection ref `@ID:NAME`,
    /// or a commit operand, then one or more entries, each after a `#`:
    ///
    /// ```text
    /// PULL  = HEAD 1*( "#" ENTRY )
    /// HEAD  = NAME | "@" ID ":" NAME | CHECKSUM | NAME "@" CHECKSUM
    ///         | "@" ID ":" NAME "@" CHECKSUM
    /// ENTRY = an attachment name that passes is_ref_name
    /// ```
    ///
    /// The text splits at the first `#`. The head has the rules of the forms
    /// in `# Refs`, and an entry can be 64 hex characters. Each entry is the
    /// name of an attachment in field 2 of the commit before it. The path of
    /// the operand is the base commit, which the head names, and the commit
    /// of each entry. The [`rev_chain`](mod@crate::rev_chain) module states the
    /// lookup of an entry.
    ///
    /// A pull of a revision chain operand with
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) is a discovery: it fetches the
    /// commit objects of the path alone. A pull without `COMMIT_ONLY` is a
    /// completion: it fetches the commit objects of the path, and then the
    /// final commit complete, with its recursive attachments. The pull
    /// decides for each commit if the commit becomes complete.
    ///
    /// - The base commit is a requested tip. It gets its `.commitmeta`, each
    ///   signature check, the ref-binding check, the collection-binding
    ///   checks, and the timestamp check of a tip. The pull writes the ref of
    ///   the head at the base commit, as for the head alone.
    /// - After the run of the tips, the pull walks the path of each operand,
    ///   one operand after the other, in the order of the operands. It reads
    ///   field 2 of the base commit from its transaction. For each entry, it
    ///   gets the commit that field 2 of the commit before it names, by the
    ///   checksum.
    /// - The pull hashes the commit object of each step, parses it, and
    ///   checks the format of its field 2, also of the final commit. It
    ///   checks no signature, no binding, and no timestamp of a step. The
    ///   callback [`on_step`](PullOptions::on_step) gets each step after
    ///   these checks. A step whose commit is also the base of another
    ///   operand, or the target of an operand with no entry, gets the checks
    ///   of a tip in the run of the targets.
    /// - The pull requests the `.commitmeta` and the commit object of a step
    ///   that this repository does not hold, from a localcache repository
    ///   first. It sends the two requests to the remote together, so the
    ///   server can get them in either order. With a limit of one fetch in
    ///   flight, the `.commitmeta` comes first over HTTP. The pull requests
    ///   the `.commitmeta` alone of a step that this repository holds
    ///   partial. It requests nothing for a step that this repository holds
    ///   complete. A step that is also a requested tip, or that the pull
    ///   staged before the step, costs no request of its own. A step that
    ///   two operands share costs one read.
    /// - For the base commit and each commit between the base and the final
    ///   commit, the pull requests no tree, no content object, no static
    ///   delta, and no sibling commit. A commit that the pull takes complete
    ///   for another operand is the exception, as the list of a completion
    ///   below states.
    /// - The pull writes the `.commitpartial` marker of each commit of the
    ///   path that this repository does not hold complete. It reads the state
    ///   of the commit again just before the write, after the callback. So a
    ///   commit that another pull completed in the meantime gets no marker.
    /// - A discovery keeps the marker of each commit of the path. A
    ///   completion removes the marker of the final commit, of its
    ///   attachments, and of each commit of the path that it takes complete
    ///   for another operand. It keeps the marker of each other commit of the
    ///   path. Such a commit stays partial until a pull completes it, for
    ///   example a pull of the ref with no entry. A commit that this
    ///   repository holds complete before the pull stays complete.
    /// - [`PullReport::chains`] holds the path of each operand. After
    ///   [`pull`](Repo::pull), a caller reads the path with
    ///   [`resolve_rev_chain`](Repo::resolve_rev_chain) on the written ref
    ///   with the same entries, for example `origin:NAME#ENTRY`. A pull under
    ///   [`no_ref_writes`](PullOptions::no_ref_writes), and a pull of a
    ///   `CHECKSUM` head, write no ref of the operand. A pull of one operand
    ///   then keeps the path with [`hold_ref`](PullOptions::hold_ref): the
    ///   pull writes the hold ref at the base commit, and a prune keeps the
    ///   path until the caller deletes the hold ref. With no hold ref, no ref
    ///   keeps the path.
    ///
    /// A completion fetches the final commit of each path after the walk of
    /// the paths:
    ///
    /// - The final commit and its attachments follow the rules of an
    ///   attachment of a full pull, as `# Attachments` states. The pull
    ///   checks no signature of the final commit, and requests no commit
    ///   object of the path again. The final commit takes the static delta
    ///   from its old final commit, and its attachments pair below the old
    ///   final commit, as `# Static deltas` states.
    /// - A final commit with one more role in the pull gets the rules of
    ///   that role. A final commit that is also the base of another operand,
    ///   or the target of an operand with no entry, gets the checks of a tip.
    ///   If it is the target of an operand with no entry, its tree comes in
    ///   the run of the targets, and can come by the static delta of a
    ///   target. A final commit that is also a
    ///   recursive attachment of a commit that the pull takes complete comes
    ///   in the run of the attachments of its level, and can come by the
    ///   static delta of that attachment.
    /// - A final commit that this repository holds complete needs no tree.
    ///   The pull takes the attachments that its field 2 names, as for an
    ///   attachment that this repository holds complete.
    /// - A commit of a path that is also a commit that the pull takes
    ///   complete becomes complete: a target of an operand with no entry,
    ///   the final commit of a path, and a recursive attachment of such a
    ///   commit. A target of an operand with no entry gets the checks of a
    ///   tip and its tree in the run of the targets, before the walk of the
    ///   paths, and can come by the static delta of a target. The pull
    ///   completes each other such commit from the commit object that it
    ///   took for the path, with no second request of the commit object, no
    ///   signature check, and no new marker.
    /// - The pinned forms `NAME@CHECKSUM#ENTRY...`,
    ///   `@ID:NAME@CHECKSUM#ENTRY...`, and `CHECKSUM#ENTRY...` complete an
    ///   earlier discovery at the same base with no read of the ref of the
    ///   remote. If the remote does not hold an object of the pinned path,
    ///   the pull fails and moves no ref. A later discovery then reads the
    ///   new path.
    /// - Under [`MIRROR`](PullFlags::MIRROR), the pull writes the mirrored
    ///   ref at the base commit, and the base commit stays partial.
    /// - A source that holds the base commit and the commits between the
    ///   base and the final commit partial serves them as steps. The final
    ///   commit and its attachments must be complete in the source.
    ///
    /// A repository after a completion holds the base commit and the commits
    /// between the base and the final commit partial, unless it held such a
    /// commit complete before the pull, or the pull took it complete for
    /// another operand. `Repo::push`,
    /// [`Repo::export_media`], and a full pull from this repository fail for
    /// such a commit, as they fail for each partial commit.
    ///
    /// Operands whose heads are the same text are one name: the pull fetches
    /// the base one time, writes its ref one time, and walks the path of
    /// each operand. The operands `<C>#...` and `<C>@<C>#...` also share one
    /// base. An operand with no entry and the same head, for example `NAME`
    /// with `NAME#ENTRY`, takes the base commit complete, as a pull of
    /// `NAME` alone does. Two operands with other heads that write one ref
    /// stop the pull with [`Error::Pull`], as `# Refs` states. The error
    /// names the first operand of each head, as given. An example is
    /// `NAME#a` with `NAME@CHECKSUM#b`.
    ///
    /// The pull refuses these operands and options before its first request,
    /// as `# Errors` states: a head or an entry that the grammar refuses, a
    /// [`depth`](PullOptions::depth) other than 0, and a
    /// [`subpaths`](PullOptions::subpaths) list that is not empty. A remote
    /// at a `file://` address takes a revision chain operand by the rules of
    /// [`pull_local`](Repo::pull_local) in "Revision chains", as `# Local
    /// repository` states.
    ///
    /// The errors of a step, and of an object below the final commit, fail
    /// the pull. The pull publishes no object and moves no ref. If no other
    /// transaction is open, it removes each marker that it wrote for a commit
    /// that this repository does not hold. The module
    /// [`pull`](mod@crate::pull) states when such a marker stays.
    /// The errors of an object below the final commit are the errors of an
    /// attachment of a full pull. The errors of a step are:
    ///
    /// - [`Error::RevChainEntryNotFound`] if a commit of the path has no
    ///   attachment with the name of the next entry, and
    ///   [`Error::RevChainDuplicateEntry`] if it has two or more. The error
    ///   holds the operand as given.
    /// - [`Error::ObjectNotFound`] if the remote does not hold the commit
    ///   object of a step.
    /// - [`Error::ChecksumMismatch`] if the bytes of a step do not hash to
    ///   the checksum in field 2 of the commit before it.
    /// - [`Error::InvalidRelations`] if an entry of field 2 of a commit of
    ///   the path has an empty name or a checksum that is not 32 bytes.
    /// - [`Error::RevChainStepRefused`] if [`on_step`](PullOptions::on_step)
    ///   refuses a step.
    ///
    /// # Local repository
    ///
    /// A remote at a valid `file://` address is a local repository at the
    /// path of the address. [`EndpointOverrides::url`], else the key
    /// `pull-url`, else the key `url` gives the address, and
    /// [`resolve_pull`](crate::endpoint::resolve_pull) states the rules of a
    /// `file:` address. The pull ignores the TLS keys, the key `proxy`, and
    /// the ssh keys of the remote. Before it opens the repository, it refuses
    /// each push field and each field of another transport in
    /// [`overrides`](PullOptions::overrides).
    ///
    /// The pull opens the repository in the strict open mode: the open reads
    /// `config` and opens `objects` as [`Repo::open`] does, and reads no
    /// `[ex-ostrya] remotes-config-dir` key and no remotes directory of the
    /// repository. The repository can have each mode.
    ///
    /// The names, the keys `pull-branches` and `branches`,
    /// [`MIRROR`](PullFlags::MIRROR), the written refs, the ref-binding check,
    /// the collection-binding checks, and the timestamp check are those of a
    /// remote over HTTP, as `# Refs` states. The pull reads these files of
    /// the repository in place of the files of a remote:
    ///
    /// - `summary` at its root, unless each name is a commit operand, and
    ///   `summary.sig` for the summary policy of the trust of the remote,
    ///   which the pull reads as `# Address` states, and for the copy of a
    ///   `MIRROR` pull of every ref. The read of each file follows
    ///   no symlink, does not block on a FIFO, and has the cap of 64 MiB.
    /// - with no summary policy, the ref file of a ref that the summary does
    ///   not list, or of each ref if the repository has no summary:
    ///   `refs/heads/<ref>`, or
    ///   `refs/mirrors/<ID>/<ref>` for an `@ID:NAME` ref, by the rules of
    ///   `# Refs`. The read has the rules of [`Repo::resolve_ref_tip`]: it
    ///   follows an alias, and the pull writes the ref under the name of the
    ///   alias, as a regular file.
    /// - the `[core] collection-id` and `[core] indexed-deltas` of its
    ///   `config`, in place of the `config` of a remote.
    ///
    /// The collection-binding check of a `CHECKSUM` operand reads the key
    /// `collection-id` of the section of the remote, as over HTTP. The check
    /// does not read the `[core] collection-id` of the repository.
    ///
    /// The pull imports the objects as [`pull_local`](Repo::pull_local) does:
    /// it links, clones, or copies each object, and follows
    /// [`depth`](PullOptions::depth) and the attachments. With
    /// [`subpaths`](PullOptions::subpaths), it imports the objects that a
    /// fetch of the subpaths takes, follows no attachment, and keeps the
    /// `.commitpartial` marker of each commit that it marks, as a pull over
    /// HTTP does. The static delta
    /// rules and the rules of
    /// [`localcache_repos`](PullOptions::localcache_repos) are the rules of
    /// [`pull_local`](Repo::pull_local). A revision chain operand and the
    /// [`hold_ref`](PullOptions::hold_ref) have the rules of
    /// [`pull_local`](Repo::pull_local), with the names and the refs of
    /// this section. The objects count in the imported
    /// fields of [`PullStats`], and the fetch fields count as for
    /// [`pull_local`](Repo::pull_local). The pull writes its
    /// `.commitpartial` markers before the first import. It does not read
    /// [`progress`](PullOptions::progress) and
    /// [`max_outstanding_fetches`](PullOptions::max_outstanding_fetches).
    ///
    /// A signature covers a commit or the summary, and not the objects of a
    /// tree. So if the trust of the remote checks the signatures of the
    /// commits or of the summary, the pull adds
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED) to its flags, and hashes each
    /// object that it imports, as [`pull_local`](Repo::pull_local) states.
    ///
    /// # Proxy
    ///
    /// An HTTP pull connects through the proxy of the endpoint.
    /// [`resolve_pull`](crate::endpoint::resolve_pull) reads it from the
    /// remote key `proxy`. With the `http://`, `socks5://`, or `socks5h://`
    /// proxy URL of that key, the pull connects through the proxy for every origin, and
    /// ignores `no_proxy`. If
    /// the key is absent or empty, the pull reads the proxy environment
    /// variables.
    ///
    /// # Pull over ssh
    ///
    /// For an ssh endpoint, the pull runs the ssh client after it resolves the
    /// signature policy. The [`SshOptions`](crate::remote::SshOptions) of the
    /// endpoint give the commands of the client, by the rules of
    /// [`StreamSession::connect`](crate::remote::StreamSession::connect).
    ///
    /// `resolve_pull` reads no remote key that applies to HTTP alone for an
    /// ssh address: `contenturl`, `metalink`, `proxy`, and the `tls-*` keys.
    /// For an HTTP address, it reads neither `ssh-command` nor
    /// `send-command`.
    ///
    /// The pull reads the remote through a source: the HTTP source over the
    /// fetcher, or the stream source over a stream session.
    /// [`PullSession::over_stream`] opens a stream session over a pair of
    /// streams, for [`pull_with_session`](Repo::pull_with_session). The two
    /// sources serve the same paths under the same caps. Each rule of this
    /// method applies to both sources, with these differences:
    ///
    /// - The stream source requests a ref by its name as written, with no
    ///   percent-encoding.
    /// - The stream source never sends a request again. A failure ends its
    ///   session and the pull.
    /// - The stream source keeps the requests of `summary.sig`, `summary`,
    ///   and `config` in flight together, in the order of the HTTP source.
    ///   It does the same for a `.commitmeta` and its commit, so a parent
    ///   commit costs one round trip. The HTTP source does so for a step of
    ///   a revision chain alone. The stream source also does the same for
    ///   the superblock of a step of a
    ///   [`static_deltas`](PullOptions::static_deltas) chain and the
    ///   `.commitmeta` of the commit of the step, the superblock first, as
    ///   `# Static deltas` states. The HTTP source sends the other requests
    ///   one at a time, except `summary.sig` and `summary` of a bucket
    ///   repository. The module [`pull`](mod@crate::pull) states that
    ///   exception in "Bucket repository".
    /// - The stream source ends its session before the transaction commits.
    ///   It closes the input of the server and, over ssh, waits for the ssh
    ///   client.
    ///
    /// # Requests
    ///
    /// The pull first requests `summary.sig`, `summary`, and `config`, in this
    /// order, and then the objects. A remote with no summary answers 404. A
    /// pull whose names are all commit operands requests `config` alone of
    /// these three files. A revision chain operand counts as a commit
    /// operand if its head is one. The
    /// HTTP source percent-encodes each byte of a ref name outside the
    /// unreserved set of RFC 3986, except `/`.
    ///
    /// The module [`pull`](mod@crate::pull) states in "Absent files" which
    /// statuses mark a file of the remote absent. In short, a 403, a 404, and
    /// a 410 mark an optional file absent: `summary.sig`, `summary`, a ref
    /// file, the delta index, a superblock, a `.commitmeta`, and a parent
    /// under [`depth`](PullOptions::depth). A 404 alone marks `config` and a
    /// required object absent.
    ///
    /// The remote must be an `archive` repository. The pull requests each
    /// content object as `objects/<..>.filez`, whatever the remote stores on
    /// its disk. That is the one form of a content object that an HTTP client
    /// can read: the framed, deflated payload behind its header.
    ///
    /// The pull reads `config` before the first object request. If `config`
    /// states a different mode, the pull fails. If the remote answers 404 for
    /// `config`, the pull reads the remote as `archive`. A 403 and a 410 for
    /// `config` stop the pull with [`Error::HttpStatus`], because the pull
    /// reads `[core] collection-id` and `indexed-deltas` from it. So a client
    /// that `ostrya serve` refuses gets [`Error::HttpStatus`] 403 from the
    /// pull. Under `gpg-verify-summary=true` or `sign-verify-summary=true`,
    /// the pull checks the summary before it reads `config`. Such a client
    /// then gets [`Error::Signature`] with the text `summary verification is
    /// enabled, but no summary is published`.
    ///
    /// # Commits
    ///
    /// The pull fetches a commit object before the objects that it references,
    /// because its tree is unknown until it arrives. The pull stages the commit
    /// when it arrives, so the verification of its name fails a wrong commit
    /// before the request of its tree. Nothing of the commit stays in memory
    /// after the step.
    ///
    /// The step that fetches a commit writes its `.commitpartial` marker. The
    /// module [`pull`](mod@crate::pull) states the rules of the markers.
    ///
    /// The pull fetches each object once, also if several commits reach it.
    /// The step that fetches a commit makes the ref-binding check and the
    /// timestamp check of each requested ref that names the commit. So two
    /// refs at one commit get both checks. For a commit of a chain of a
    /// [`static_deltas`](PullOptions::static_deltas) list, discovery makes
    /// these checks before the transaction opens, as `# Static deltas`
    /// states.
    ///
    /// The pull queues no object of the tree of a commit that this repository
    /// holds complete. It follows the parent of that commit all the same, so a
    /// pull extends the history that a shallower pull left.
    ///
    /// The commits of the path of a revision chain operand after the base
    /// commit are not tips. `# Revision chains` states their requests and
    /// their checks.
    ///
    /// # Attachments
    ///
    /// Field 2 of a commit names the attachments of the commit.
    /// [`read_commit_relations`](Repo::read_commit_relations) reads them. The pull
    /// takes the full set of attachments of each commit that it reads: each
    /// target, and each parent that [`depth`](PullOptions::depth) takes. It
    /// also takes the full set of attachments of a target or a parent that
    /// this repository holds complete. The full set is the attachments of the
    /// commit, the attachments of each attachment, and so on, level by level,
    /// until a level has no new attachment.
    ///
    /// - The pull fetches each attachment at depth 0, so an attachment entry
    ///   adds no parent to the pull. The pull fetches an attachment one time,
    ///   also if several commits name it.
    /// - The pull fetches the attachments one level at a time. A level holds
    ///   the attachments that the commits of the level above name and that the
    ///   pull did not reach. The first level holds the attachments of the
    ///   targets, of the parents, and of the commits of the chains of static
    ///   deltas.
    /// - The pull reads field 2 of an attachment that this repository holds
    ///   complete from the commit object of this repository, and takes each
    ///   attachment that it names, level by level. A repository that the
    ///   `ostree` command wrote can hold a commit complete with its
    ///   attachments absent. The pull reads each commit at most one time.
    /// - The pull writes no ref for an attachment.
    /// - The pull checks no signature of an attachment commit. Field 2 holds the
    ///   checksum of the attachment, and the checksum and the signatures of
    ///   the commit that names it cover field 2. The pull hashes the
    ///   attachment commit that it stores and compares the result with that
    ///   checksum. The pull makes no ref-binding check, no
    ///   collection-binding check, and no timestamp check on an attachment.
    /// - A target, a parent that [`depth`](PullOptions::depth) takes, and a
    ///   commit of a chain of static deltas keep the checks of that role,
    ///   also if a field 2 names them.
    /// - An attachment is a commit of the pull for each other rule. A
    ///   localcache repository can supply it. The pull stores the
    ///   `.commitmeta` of an attachment that it fetches, under the rule of
    ///   `[ex-ostrya] keep-detached-related`.
    /// - For an attachment that this repository holds complete, the pull
    ///   requests no `.commitmeta` and no object of its tree. So the
    ///   attachment does not get the signatures that the remote added after
    ///   this repository stored it. A pull that takes the attachment as a
    ///   target requests its `.commitmeta`. An attachment that this repository
    ///   holds partial gets its whole tree and its `.commitmeta`.
    /// - The pull fetches the attachments after the commits that name them.
    ///   It looks for a static delta of each attachment of a level after the
    ///   run of the level above, as `# Static deltas` states. An attachment
    ///   with no delta comes as loose objects.
    /// - The pull does not follow a supplement: a commit that the detached
    ///   metadata key `ostrya.related` names.
    ///
    /// A [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull and a pull with
    /// [`subpaths`](PullOptions::subpaths) fetch no attachment. They check the
    /// format of the entries of field 2 of each commit that they read all the
    /// same. A completion of a revision chain operand takes the full set of
    /// attachments of the final commit of the path alone, as
    /// `# Revision chains` states. A final commit that a level reaches as an
    /// attachment is an attachment of that level. Each other final commit
    /// comes after the last level, and the levels go on with its
    /// attachments.
    ///
    /// These cases fail the pull, and the pull writes no object and no ref:
    ///
    /// - An entry of field 2 has an empty name or a checksum that is not 32
    ///   bytes.
    /// - Neither this repository, a localcache repository, nor the remote
    ///   holds an attachment, at any level. This is also true for a parent
    ///   that none of them holds, if a commit of the pull names that parent as
    ///   an attachment.
    ///
    /// The error of an attachment that no source holds names one commit that
    /// names the attachment. Of the commits that name it, the pull takes those
    /// of the lowest level, and of these the commit with the lowest checksum.
    /// The targets, the parents, and the commits of the chains of static
    /// deltas are level 0, and the attachments of the first level are level 1.
    /// The entry name is the name of the first entry of that commit that names
    /// the attachment. The pull gives the error when the run of the level
    /// ends. If several attachments fail in one run, the error names the
    /// attachment with the lowest checksum. So the error does not change with
    /// the order in which the fetches end.
    ///
    /// The pull makes no check of a `.commitpartial` marker on the remote. If
    /// the remote holds an attachment partial, the pull fails on the first
    /// object of the attachment that the remote does not hold.
    ///
    /// # Detached metadata
    ///
    /// The pull requests the `.commitmeta` of a commit before the commit
    /// object. For a step of a revision chain, it sends the two requests
    /// together. It requests no `.commitmeta` of an attachment that this
    /// repository holds complete, as `# Attachments` states. It stages the
    /// `.commitmeta` in the transaction when the commit object arrives, so no
    /// `.commitmeta` stays for a parent that the remote does not serve. Over
    /// HTTP, a 403, a 404, and a 410 mark a `.commitmeta` absent, and the
    /// pull then stores no detached metadata for the commit.
    /// [`pull_local`](Repo::pull_local) states when the transaction writes it
    /// and what a failure leaves.
    ///
    /// If `[ex-ostrya] keep-detached-related` of this repository is `false`
    /// ([`ex_ostrya::KeepDetachedRelated`](crate::config::ex_ostrya::KeepDetachedRelated)),
    /// the pull drops `ostrya.related` from each `.commitmeta` that it stores,
    /// also through a static delta.
    ///
    /// # Verification
    ///
    /// The pull stores each fetched object under the name that it requested.
    /// The write path hashes what it stores and compares the result with that
    /// name. So a corrupt or substituted object fails the pull, and the pull
    /// publishes nothing. No flag turns this verification off, so the pull
    /// ignores [`UNTRUSTED`](PullFlags::UNTRUSTED). A pull of a local
    /// repository reads the flag, as `# Local repository` states.
    ///
    /// The pull makes the mode checks of
    /// [`BAREUSERONLY_FILES`](PullFlags::BAREUSERONLY_FILES) and of a
    /// `bare-user-only` destination over the header of a content object.
    ///
    /// The header also declares the size of the decompressed payload. This
    /// size bounds the stream on both sides:
    ///
    /// - A payload larger than the declared size fails the pull. So a corrupt
    ///   or expanding stream writes at most the declared size before the
    ///   checksum comparison at the end of the payload.
    /// - A payload that takes more bytes off the connection than a compressed
    ///   form of that size fails the pull too. The limit is the declared size,
    ///   plus one byte for each 1024, plus 64 KiB. This limit bounds the time
    ///   and the bandwidth of a stream of empty DEFLATE blocks.
    ///
    /// # Static deltas
    ///
    /// A remote that publishes static deltas delivers a commit as one delta,
    /// with no request for each object. Before the pull requests the first
    /// object, it looks for a delta:
    ///
    /// 1. If the remote serves a summary that states `indexed-deltas` or
    ///    omits the key, the pull fetches the delta index of the target
    ///    commit, `delta-indexes/<to_b64[0:2]>/<to_b64[2:]>.index`.
    /// 2. If the remote serves no index, the pull reads the
    ///    `ostree.static-deltas` map of the summary.
    ///
    /// Both map a delta name to the SHA-256 of the `superblock` of that delta.
    /// The pull fetches no delta that the map does not name. So a client that
    /// holds a commit with no published delta from it fetches loose.
    ///
    /// If the remote serves no summary, nothing advertises a delta. The pull
    /// then requests the `superblock` of one delta by name, with no digest to
    /// verify it against. That delta is `<from>-<to>` if this repository holds
    /// the commit of the ref complete, and the from-scratch `<to>` otherwise.
    ///
    /// A pull whose names are all commit operands reads no summary. If the
    /// `config` of the remote states `[core] indexed-deltas=true`, the pull
    /// fetches the delta index of the target commit, and takes no delta that
    /// the index does not name. A remote with no `config`, a `config` with no
    /// such key, and a value that is not a boolean give one superblock
    /// request by name, as for a remote with no summary. The source commit of
    /// the delta of a `NAME@CHECKSUM` operand is the commit of the ref that
    /// the operand writes. The pull looks for no delta to the commit of a
    /// `CHECKSUM` operand, also with a list of
    /// [`static_deltas`](PullOptions::static_deltas), and fetches its objects
    /// loose. The attachments of that commit keep the search of each
    /// attachment.
    ///
    /// The pull takes at most one delta for each target commit. It takes the
    /// first of these that the map names:
    ///
    /// - `<from>-<to>`, where `from` is the commit that the pulled ref names in
    ///   this repository
    /// - `<c>-<to>`, for each other commit `c` that this repository holds
    ///   complete
    /// - the from-scratch `<to>`, if the ref names no commit
    ///
    /// A from-to delta patches against the objects of the source commit, so
    /// this repository must hold the source commit complete. A ref whose
    /// commit is absent or partial counts as a ref that names no commit.
    ///
    /// If the ref names a commit that this repository holds complete, the pull
    /// takes no from-scratch delta, which delivers each object of the target
    /// again. It fetches the missing objects loose. With a map, a ref that
    /// names the target commit, held here partial, also leaves the
    /// from-scratch delta alone. The `ostree` command does the same.
    ///
    /// The pull looks for no delta to a target commit that this repository
    /// holds complete. It looks for a delta to a target commit held partial
    /// as for a commit that it does not hold. A
    /// [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull takes no delta.
    /// [`subpaths`](PullOptions::subpaths) states the delta rules of a
    /// subpath pull.
    ///
    /// If the remote advertised a digest for a superblock, the pull hashes the
    /// superblock and compares the result with the digest before the parse.
    /// So a delta swapped under a signed summary fails the pull. The parsed
    /// superblock must name the pulled commit and the source commit that the
    /// delta name states.
    ///
    /// Before any part request, the pull verifies the signatures of the delta
    /// over the raw superblock bytes, under the policy of [`PullVerify`]. The
    /// delta of an attachment is the exception, as the list below for the delta
    /// of an attachment states. Also before any part request, it verifies each
    /// inline part against the size and the checksum of its meta-entry. A
    /// superblock that the remote does not hold (a stale advertisement) is a
    /// 404, and the pull fetches the objects loose. A 403 and a 410 for a
    /// superblock or a delta index have the same effect.
    ///
    /// The superblock holds the target commit, so the pull requests no
    /// `.commit`. A part that the superblock carries inline needs no request.
    /// The pull queues the objects that the delta hands over loose at once.
    /// Two part fetches run at a time, whatever the step count.
    ///
    /// The pull takes each part off the connection under the size that its
    /// meta-entry declares. It verifies the part against the checksum of that
    /// entry before decompression. So the remote puts at most the size that
    /// the superblock states onto the staging file system for one part. The
    /// pull writes each object of a part with its expected checksum asserted.
    ///
    /// The pull applies the parts of one delta in the order that they arrive.
    /// The format allows this order: a part patches against the objects of the
    /// source commit, which are present before the delta applies. A part never
    /// patches against the output of another part of the same delta.
    ///
    /// After the last part, the pull walks the tree of the commit and fetches
    /// loose each object that no part delivered. The `ostree` command takes
    /// the delta and its loose objects as the whole commit. If the delta was
    /// complete, the walk reads what the delta staged and requests nothing.
    ///
    /// Each part in flight costs one xz decoder and two blobs: the verified
    /// part body and the payload that it decompresses to. The xz decoder has a
    /// memory limit of 128 MiB, and the pull refuses a part whose xz stream
    /// states a dictionary that needs more. At most two parts are in flight
    /// at a time, so the xz decoders of a pull use at most 256 MiB. Each blob
    /// is on the heap while it is small. After a blob passes its heap
    /// threshold, it is a mapped temp file.
    ///
    /// [`static_deltas`](PullOptions::static_deltas) replaces this search with
    /// a list. The pull then reads no delta index and no `ostree.static-deltas`
    /// map, and it needs no summary for the deltas. For each target commit, it
    /// plans the chain with the fewest steps. A chain starts at a commit that
    /// this repository holds complete, or with a delta from scratch if the
    /// rules above for a map allow a from-scratch delta to the target. Of two
    /// chains with the same number of steps, the chain from a complete commit
    /// wins.
    ///
    /// Before the transaction opens, the pull fetches the superblock of each
    /// step and compares its SHA-256 with the digest in the list. It verifies
    /// the signatures and the inline parts of each superblock, as stated
    /// above, before it checks the commit of the step. For each commit of a
    /// chain, the target included, it also fetches the `.commitmeta` and
    /// checks the signatures of the commit. For each requested ref that names
    /// a commit of a chain, it makes the ref-binding check and the timestamp
    /// check, in the order of the refs. So a target that the policy, its ref
    /// binding, or the timestamp check refuses costs the superblocks that
    /// discovery fetched, and the pull requests no part.
    /// The pull does not request these files again, and does not check these
    /// commits again. A commit that has no record in the last plan gets its
    /// checks when the pull fetches it, and the pull requests its
    /// `.commitmeta` again. This is a target whose chain the pull drops, or a
    /// dropped intermediate commit that a depth walk reaches as a parent.
    ///
    /// Over a stream session, if no localcache repository holds the
    /// `.commitmeta` of the commit of a step, the pull sends the request of
    /// the superblock and the request of the `.commitmeta` as one pair. The
    /// reply of the `.commitmeta` arrives while the pull parses and verifies
    /// the superblock. So discovery then holds one superblock and one
    /// `.commitmeta` on the heap, up to 128 MiB each, and the parse of the
    /// superblock. A superblock that the remote does not hold costs its paired
    /// `.commitmeta` request. If a later plan reaches the same commit through
    /// another delta, the pull requests the `.commitmeta` again and counts it
    /// again. So for the same pull, the metadata count over a stream session
    /// can be higher than over HTTP: one more for each superblock that the
    /// remote does not hold, if the remote holds the `.commitmeta` of its
    /// commit.
    ///
    /// The pull keeps the verified superblocks and `.commitmeta` files of
    /// discovery in one temp file in `tmp/` of this repository until it ends.
    /// The file holds at most 1 GiB, the bytes of the steps that discovery
    /// drops included. A list whose steps pass this limit fails the pull with
    /// [`Error::Pull`], and the pull does not fetch loose.
    ///
    /// The pull applies a chain one level at a time, in its one transaction. A
    /// part of a later step can patch against an object that an earlier step
    /// wrote, also an object that the earlier step hands over loose. So the
    /// parts, the loose objects, and the tree walk of one level end before the
    /// next level starts. Each intermediate commit ends complete, with no
    /// `.commitpartial` marker. The pull writes a ref for an intermediate
    /// commit only if a requested ref names it.
    ///
    /// Discovery checks only the signatures of an intermediate commit that
    /// no requested ref names. It makes no ref-binding check and no timestamp
    /// check on it, so a chain can go through a commit whose ref binding
    /// names another ref. If a requested ref names an intermediate commit,
    /// discovery makes both checks for that ref.
    ///
    /// If the remote does not hold a superblock of a chain, the pull plans
    /// again without that delta. If no chain reaches a target, the pull
    /// fetches its objects loose, or fails under `require_static_deltas`. A
    /// listed delta from scratch to the target that the rules above refuse
    /// counts as found: the pull does not fail, and fetches that target loose.
    /// A [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull ignores the list.
    ///
    /// A static delta carries its target commit alone, so each attachment
    /// gets a delta of its own. The pull takes the attachments one level at a
    /// time, as `# Attachments` states. After the run of the level above, the
    /// pull looks for a delta of each attachment of the level that this
    /// repository does not hold complete. Then it fetches the attachments of
    /// the level in one more run, at depth 0. The levels stop when a level
    /// has no new attachment. The search for the delta of an attachment is
    /// the search for the delta of a target, with these changes:
    ///
    /// - The `from` comes from the paired entries of the attachment. Each
    ///   target whose chain names the attachment gives at most one paired
    ///   entry: the entry with the same name in field 2 of the commit that the
    ///   ref of the target names in this repository before the pull. The chain
    ///   of a target is the target and the parents that
    ///   [`depth`](PullOptions::depth) takes. If the chain names the
    ///   attachment under two names, the name nearest to the tip applies.
    /// - An attachment X that no chain names, and that an attachment D of the
    ///   level above names, takes its paired entries from the `from` of the
    ///   delta of D. Each such D with a `from` gives at most one paired entry:
    ///   the entry with the name of the first entry that names X in field 2 of
    ///   D, in field 2 of the `from` of D. The paired entries follow the order
    ///   of the attachments of the level above. A D with no `from` gives X no
    ///   paired entry.
    /// - The `from` is the first paired entry, in the order of the targets or
    ///   of the attachments of the level above, that this repository holds
    ///   complete. The step `<c>-<to>` finds a delta from each other commit
    ///   held complete, the other paired entries included.
    /// - The pull takes the from-scratch delta only if this repository holds
    ///   no paired entry complete.
    /// - A target with no local ref gives no paired entry. A ref gives none if
    ///   this repository does not hold its commit, or if field 2 of that
    ///   commit does not decode or has a defective entry. If field 2 holds two
    ///   entries with one name, the first entry applies. An intermediate
    ///   commit of a chain of static deltas that the depth does not take is
    ///   not in the chain of a target, so it gives no paired entry.
    /// - With [`static_deltas`](PullOptions::static_deltas), the pull takes
    ///   one entry of the list whose target is the attachment, in the same
    ///   order. It plans no chain for an attachment, and reads no delta index
    ///   and no summary map.
    /// - With no summary, the pull requests the delta from the `from` by
    ///   name, or the from-scratch delta if it has no `from`.
    /// - The pull checks no signature of the superblock. Field 2 names the
    ///   attachment by its checksum, and the parse of the superblock compares
    ///   the checksum of the commit that the superblock carries with that
    ///   checksum. The checks of the digest, of the `from` and the `to`, and
    ///   of the inline parts stay.
    ///
    /// An attachment with no delta comes as loose objects, or fails the pull
    /// under `require_static_deltas`. An attachment that a run of the targets
    /// or of a level reaches, for example as a parent, gets no delta of its
    /// own.
    ///
    /// A completion of a revision chain operand looks for a static delta of
    /// the final commit of the path alone. The base commit and each commit
    /// between the base and the final commit come as commit objects with no
    /// delta. A [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY) pull looks for no
    /// delta. The search for the delta of a final commit that no run of the
    /// targets or of a level reaches is the search for the delta of an
    /// attachment, with these changes:
    ///
    /// - The old final commit gives the `from`. The pull reads the commit
    ///   that the ref of the head names in this repository before the pull,
    ///   and follows the same entries from it through field 2 of each
    ///   commit, also of a partial commit. The last commit of this old path
    ///   is the old final commit. If the old final commit is held complete
    ///   here, it is the `from`. If two operands have one final commit, the
    ///   first old final commit held complete, in the order of the operands,
    ///   applies.
    /// - A `CHECKSUM` head, an absent ref, a commit of the old path that
    ///   this repository does not hold, a field 2 that does not decode or
    ///   has a defective entry, and an entry name that is absent or occurs
    ///   two or more times give no old path. A ref that names the base
    ///   commit gives no `from`.
    /// - With no old final commit held complete, the search has no `from`.
    ///   The step `<c>-<to>` still finds a delta from each commit held
    ///   complete. If no summary map, no delta index, and no list advertises
    ///   deltas, the pull makes no such search, because a request by name
    ///   would fetch the from-scratch delta.
    /// - The final commit never takes the from-scratch delta. Under
    ///   `require_static_deltas`, a from-scratch delta that the search does
    ///   not take counts as none for a final commit with no old final commit
    ///   held complete, and the pull fails. With an old final commit held
    ///   complete, it counts as found, and the pull fetches the final commit
    ///   loose.
    /// - The attachments of the final commit pair with field 2 of the old
    ///   final commit, also when this repository holds the old final commit
    ///   partial. A paired entry must be held complete to be a `from`.
    /// - The pull checks no signature of the superblock, as for an
    ///   attachment. The error of `require_static_deltas` names the operand
    ///   as given.
    ///
    /// After its checks, the pull keeps the superblock of the delta of each
    /// attachment of a level, and the commit that it carries, in one temp
    /// file in `tmp/` of this repository until the run of the level ends. Each
    /// level has a file of its own, and the pull removes it before the search
    /// of the next level. The run of the final commits of the revision chain
    /// operands keeps the superblocks of their deltas in such a file too, with
    /// no commit: the run takes the commit that the walk of the path staged.
    /// A search holds the superblock that it fetched and the parse of it
    /// until its checks end, so during the search the heap holds at most one
    /// superblock and its parse for each search in flight. The pull reads the commit from the file in the step of the
    /// commit. It parses the superblock again from the file just before the
    /// parts of the delta, and drops the parse after the last part. So the pull
    /// requests each superblock one time, also from a remote with no summary,
    /// and the application of the parts holds the parsed deltas of at most two
    /// attachments at a time. The file holds at most 1 GiB. If the superblocks
    /// and the commits of the attachments of one level pass this limit, the
    /// pull fails with [`Error::Pull`], and does not fetch loose.
    ///
    /// [`disable_static_deltas`](PullOptions::disable_static_deltas) and
    /// [`require_static_deltas`](PullOptions::require_static_deltas) control
    /// the search, also for the attachments.
    ///
    /// # Failure
    ///
    /// The steps borrow the repository, the transaction, and the fetcher. A
    /// failure drops each step in flight, which closes its connection and
    /// releases its fetcher permit. The transaction removes its staging
    /// directory, and the pull writes no ref.
    ///
    /// # Errors
    ///
    /// These errors stop the pull before its first request:
    ///
    /// - [`Error::InvalidInput`] if [`depth`](PullOptions::depth) is below
    ///   `-1`.
    /// - [`Error::InvalidInput`] if [`remote`](PullOptions::remote) holds a
    ///   name that [`valid_remote_name`](crate::config::valid_remote_name)
    ///   refuses, also under [`MIRROR`](PullFlags::MIRROR).
    /// - [`Error::Pull`] if a subpath does not start with `/`.
    /// - [`Error::InvalidInput`] if
    ///   [`static_deltas`](PullOptions::static_deltas) holds two digests for
    ///   one delta, or is set together with
    ///   [`disable_static_deltas`](PullOptions::disable_static_deltas) or with
    ///   [`subpaths`](PullOptions::subpaths).
    /// - [`Error::InvalidRefspec`] if a name in [`refs`](PullOptions::refs) is
    ///   not a ref `NAME` or `@ID:NAME` that [`Ref`] reads, with or without a
    ///   `@CHECKSUM` part, and is not a `CHECKSUM`: a remote ref
    ///   `REMOTE:NAME`, a `^` suffix, a part that fails its rule, or a part
    ///   after the last `@` that is not 64 lowercase hex characters. For a
    ///   revision chain operand, these rules apply to the head, and the
    ///   error holds the whole operand.
    /// - [`Error::InvalidRevChain`] if an entry of a revision chain operand
    ///   is empty, has `^` after it, or fails
    ///   [`is_ref_name`](ostrya_core::is_ref_name). The pull checks the head of an
    ///   operand before its entries, and the operands in order.
    /// - [`Error::InvalidInput`] if [`refs`](PullOptions::refs) holds a
    ///   revision chain operand and [`depth`](PullOptions::depth) is not 0,
    ///   and then if [`subpaths`](PullOptions::subpaths) is not empty.
    /// - [`Error::InvalidRefspec`] if [`hold_ref`](PullOptions::hold_ref)
    ///   fails [`Ref::validate`]. The error holds the text of the ref.
    /// - [`Error::InvalidInput`] if [`hold_ref`](PullOptions::hold_ref) is set
    ///   and [`refs`](PullOptions::refs) does not hold one name. A name that
    ///   occurs two times counts two times.
    /// - [`Error::InvalidInput`] if [`refs`](PullOptions::refs) holds a
    ///   `CHECKSUM` operand and
    ///   [`timestamp_check`](PullOptions::timestamp_check) is
    ///   [`TimestampCheck::CurrentRef`](crate::TimestampCheck::CurrentRef).
    ///   A revision chain operand with a `CHECKSUM` head is a `CHECKSUM`
    ///   operand in this item and in the item of the key `collection-id`.
    /// - [`Error::Pull`] if
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) is set
    ///   and [`refs`](PullOptions::refs) holds a `CHECKSUM` operand whose
    ///   commit this repository does not hold complete. The pull does not
    ///   make this check with
    ///   [`disable_static_deltas`](PullOptions::disable_static_deltas) or
    ///   under [`COMMIT_ONLY`](PullFlags::COMMIT_ONLY). A revision chain
    ///   operand with a `CHECKSUM` head is outside this item: the final
    ///   commit of its path can take a static delta.
    /// - [`Error::Core`] if [`refs`](PullOptions::refs) holds a `CHECKSUM`
    ///   operand and the value of the key `collection-id` of the section of
    ///   the remote holds a malformed escape sequence.
    /// - [`Error::Core`] if `[ex-ostrya] keep-detached-related` of this
    ///   repository is not a boolean.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` of
    ///   this repository is not a boolean.
    /// - [`Error::InvalidFormat`] if [`refs`](PullOptions::refs) is empty,
    ///   [`MIRROR`](PullFlags::MIRROR) is not set, and an entry of the key
    ///   `pull-branches` of the remote is not a valid ref pattern. Under the
    ///   same conditions, [`Error::Core`] if the value of the key
    ///   `pull-branches` or `branches` holds a malformed escape sequence, and
    ///   [`Error::InvalidRefspec`] if a name of the key `branches` is not a
    ///   valid ref name. The pull checks `pull-branches` first.
    /// - The errors of [`resolve_pull`](crate::endpoint::resolve_pull). Among
    ///   them, [`Error::Io`] names the key and the path of a PEM file that
    ///   cannot be read, and a PEM file over 1 MiB is [`Error::InvalidInput`].
    /// - [`Error::InvalidInput`] if the address of the remote is a valid
    ///   `file://` address and [`overrides`](PullOptions::overrides) sets a
    ///   push field or a field of another transport. The message names the
    ///   field.
    /// - For a local repository, the errors of [`Repo::open`], except the
    ///   errors of the remotes directory.
    /// - [`Error::Remote`] with
    ///   [`InvalidInput`](crate::remote::Error::InvalidInput) if the ssh
    ///   command or the send command of an [`Endpoint::Ssh`] is empty or holds
    ///   only white space.
    /// - [`Error::Unsupported`] if the scheme of a mirror is neither `http`
    ///   nor `https`, or if the fetcher refuses the proxy URL or a proxy
    ///   environment variable.
    /// - [`Error::Fetch`] if a mirror is not a valid absolute URL, if a header
    ///   is invalid, or if the TLS material does not parse.
    /// - The errors of [`PullTrust::from_remote`]. Among them,
    ///   [`Error::InvalidInput`] if
    ///   [`valid_remote_name`](crate::config::valid_remote_name) refuses
    ///   `remote`.
    /// - The errors of [`trust_group`](PullOptions::trust_group), if it is
    ///   set.
    ///
    /// These errors stop the pull before it fetches an object:
    ///
    /// - [`Error::Signature`] if the policy of
    ///   [`PullVerify`] refuses the summary.
    /// - [`Error::Unsupported`] if the `config` of the remote states a mode
    ///   other than `archive`.
    /// - [`Error::HttpStatus`] if the remote answers 403 or 410 for its
    ///   `config`. A bucket repository gives [`Error::Remote`] for a 403.
    /// - [`Error::InvalidFormat`] if the `config` of the remote is not valid
    ///   UTF-8 or has no valid `[core]` group.
    /// - [`Error::InvalidFormat`] if a ref file of the remote is not valid
    ///   UTF-8.
    /// - [`Error::InvalidFormat`] if the summary holds an
    ///   `ostree.summary.collection-map` that is malformed, and the pull reads
    ///   it for an `@ID:NAME` ref, for a `MIRROR` pull of every ref, or for
    ///   the key `pull-branches`.
    /// - [`Error::Core`] if the `config` of the remote does not parse as a key
    ///   file, or if a ref file of the remote holds no checksum.
    /// - [`Error::InvalidRefspec`] if a ref of the summary under `MIRROR`, or
    ///   a ref of the summary that the key `pull-branches` selects, is not a
    ///   valid ref name.
    ///   A `MIRROR` pull of every ref
    ///   fails with this error if the summary lists one name that the ref-name
    ///   rule refuses, or one collection id that the collection-id rule
    ///   refuses. The pull does not skip the name. A `MIRROR` pull of a plain
    ///   name in [`refs`](PullOptions::refs) fails with this error if the
    ///   `ostree.summary.collection-id` of the summary fails the
    ///   collection-id rule.
    /// - [`Error::Pull`] if two names of the pull write one ref.
    /// - [`Error::RefNotFound`] if neither the summary nor the ref file of the
    ///   remote names a requested ref or a name of the key `branches`. Over
    ///   HTTP, a 403, a 404, and a 410 for the ref file mark it absent. Under
    ///   the summary policy, if the checked summary does not list such a
    ///   name, with no read of a ref file.
    /// - [`Error::Pull`] if [`refs`](PullOptions::refs) is empty and the remote
    ///   serves no summary under `MIRROR` or with the key `pull-branches`, if
    ///   no ref of the summary matches `pull-branches` and the key `branches`
    ///   holds no ref, or if the remote has no key `pull-branches` and no ref
    ///   in the key `branches`.
    /// - These errors of the commit of
    ///   [`TimestampCheck::Rev`](crate::TimestampCheck::Rev), if
    ///   [`timestamp_check`](PullOptions::timestamp_check) is that check and
    ///   the pull has at least one target. The pull reads the commit after the
    ///   ref files of the remote and before it fetches a delta index or a
    ///   static delta superblock.
    ///   - [`Error::ObjectNotFound`] if this repository does not hold the
    ///     commit.
    ///   - [`Error::InvalidFormat`] if the commit object is larger than
    ///     [`MAX_METADATA_SIZE`] or is not a regular file, or if a symlink is
    ///     on its path.
    ///   - [`Error::Io`] if a read of the commit object fails.
    ///   - [`Error::Core`] if the tuple frame, the subject, or the body of the
    ///     commit is not in normal form, or if its parent, root dirtree, or
    ///     root dirmeta checksum has a wrong length.
    /// - [`Error::Pull`] if
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) is set
    ///   and the pull finds no delta, or no chain to a target under a list. A
    ///   listed delta from scratch to the target that the from-scratch rules
    ///   of `# Static deltas` refuse counts as found, and the pull fetches
    ///   that target loose.
    /// - [`Error::Pull`] if a superblock names other commits than its delta
    ///   name.
    /// - [`Error::Pull`] if the superblocks and the `.commitmeta` files of the
    ///   chains of a list pass the limit of 1 GiB.
    /// - [`Error::Signature`] if the policy refuses a commit of a chain of a
    ///   list, or the superblock of a step.
    /// - [`Error::Pull`] if a requested ref that names a commit of a chain of
    ///   a list fails the ref-binding check or the timestamp check.
    /// - For a local repository, [`Error::InvalidFormat`] if `summary` or
    ///   `summary.sig` is a symlink, is not a regular file, or is larger than
    ///   64 MiB, and [`Error::Io`] if a file cannot be opened or read.
    /// - For a local repository, the errors of [`Repo::resolve_ref_tip`] for
    ///   a ref file that the pull reads. Among them, [`Error::NotARef`] for a
    ///   directory or a FIFO at the path of the ref, or for an alias that
    ///   breaks the alias rule, and [`Error::InvalidFormat`] for a symlink on
    ///   the path or a ref file larger than 4096 bytes.
    ///
    /// For a local repository, the errors of [`pull_local`](Repo::pull_local)
    /// that come after the read of the names replace the errors of a fetch
    /// below. Among them, [`Error::ChecksumMismatch`] under
    /// [`UNTRUSTED`](PullFlags::UNTRUSTED) if an imported object does not
    /// hash to its name.
    ///
    /// These errors stop the pull while it fetches:
    ///
    /// - [`Error::Signature`] if the policy refuses a commit, or the static
    ///   delta of a target.
    /// - [`Error::Pull`] if
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) is set
    ///   and the pull finds no delta for an attachment, at any level. The pull
    ///   looks for it after it fetched the objects of the level above, and
    ///   publishes nothing. The search comes before the fetch of the
    ///   attachment. So an attachment with no delta that no source holds gives
    ///   this error, and not [`Error::InvalidRelations`].
    /// - [`Error::Pull`] if
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) is set
    ///   and the pull finds no delta for the final commit of a revision chain
    ///   operand, as `# Static deltas` states. The error names the operand as
    ///   given and the final commit. The pull looks for the delta after the
    ///   walk of the paths and the runs of the attachments that a level
    ///   reached, and before it fetches the tree of the final commit. If no
    ///   summary map, no delta index, and no list advertises deltas, a final
    ///   commit with no old final commit held complete fails before the pull
    ///   requests a superblock of a final commit. If more than one final
    ///   commit has no delta, the error names the operand of one of them.
    /// - [`Error::InvalidRelations`] if an entry of field 2 of a commit has an
    ///   empty name or a checksum that is not 32 bytes. If the commit is an
    ///   attachment with a delta, the pull fetches and checks the superblock
    ///   first, and the error comes when the pull reads the commit from the
    ///   superblock. Also, at each level of the attachments, if neither this
    ///   repository, a localcache repository, nor the remote holds an
    ///   attachment. The error then names a commit that names the
    ///   attachment, as `# Attachments` states.
    /// - [`Error::Pull`] if the `ostree.ref-binding` of a commit does not list
    ///   the ref, or if the `ostree.collection-binding` of the tip of an
    ///   `@ID:NAME` ref does not state `ID`. Also if the commit of a commit
    ///   operand fails its collection-binding check, as `# Refs` states.
    /// - [`Error::Pull`] if a tip is older than the
    ///   [`timestamp_check`](PullOptions::timestamp_check) allows, or if a
    ///   content object fails a mode check.
    /// - [`Error::ObjectNotFound`] if the remote does not hold a requested
    ///   commit or an object of a tree, the tree of an attachment included.
    ///   Over HTTP, the remote answers 404 for such an object. A 403 and a
    ///   410 for it give [`Error::HttpStatus`], with the status and the URL.
    /// - [`Error::ChecksumMismatch`] if a fetched object does not hash to its
    ///   name, or a superblock does not hash to its advertised digest.
    /// - [`Error::Core`] if a fetched commit or the header of a content object
    ///   does not parse. Also if a `.commitmeta` does not parse. If the
    ///   signature policy verifies commits, the pull parses the `.commitmeta`
    ///   of each commit that it verifies: the copy that it reads from the
    ///   remote or a localcache repository, or the copy in this repository if
    ///   no source holds one. It verifies no attachment. If
    ///   `[ex-ostrya] keep-detached-related` of this repository is `false`, the
    ///   pull parses each `.commitmeta` that it stores.
    /// - [`Error::InvalidFormat`] if a content object breaks its framing, or
    ///   passes its declared size or its compressed limit.
    /// - [`Error::InvalidFormat`] if a content object inflates to fewer bytes
    ///   than declared, or has bytes after its end. A malformed static delta,
    ///   and a delta part whose xz stream needs more than 128 MiB of decoder
    ///   memory, have the same error.
    /// - [`Error::Unsupported`] on macOS in a `bare` repository if a content
    ///   object records the xattr `com.apple.provenance`. The kernel sets this
    ///   xattr on each file with its own value. The pull stores no such
    ///   object.
    /// - [`Error::InsufficientFreeSpace`] if a stored object needs more space
    ///   than the free-space budget of the transaction holds.
    ///
    /// These errors can stop the pull at any request or write:
    ///
    /// - [`Error::Fetch`], [`Error::HttpStatus`], [`Error::FetchTooLarge`],
    ///   [`Error::ContentEncoded`], or [`Error::RedirectLimit`] if an HTTP
    ///   request fails after its retries.
    /// - [`Error::Remote`] if the session of a pull over ssh fails, or if a
    ///   read of `summary.sig`, `summary`, or `config` from a bucket
    ///   repository fails. A 403 with the code `AccessDenied` for
    ///   `summary.sig` or `summary` marks the file absent. Each other 403
    ///   fails the read, also a 403 for `config`.
    /// - [`Error::LockTimeout`] if the wait for the repository lock or the
    ///   update lock passes `[core] lock-timeout-secs`.
    /// - [`Error::InvalidFormat`] if `state` is a symlink or is not a
    ///   directory. The pull fails at the write of the marker of the first
    ///   commit that it fetches, before it stages that commit.
    /// - [`Error::Io`] with `EISDIR` if a directory is at the name of a
    ///   marker that the pull removes after its transaction commits.
    /// - [`Error::Io`] if the load of a content object of a localcache
    ///   repository fails with an error of the operating system, for example
    ///   `EACCES`. The error keeps the kind of that error, and its text is
    ///   `<path of the localcache repository>/objects/<xx>/<rest>: <reason>`.
    /// - [`Error::Io`] for an I/O error of the file system.
    ///
    /// # Examples
    ///
    /// Pull one ref from the remote `origin` of the config:
    ///
    /// ```no_run
    /// # async fn run() -> ostrya::Result<()> {
    /// let repo = ostrya::Repo::open("/srv/repo".as_ref()).await?;
    /// let opts = ostrya::PullOptions {
    ///     refs: vec!["exampleos/stable".to_owned()],
    ///     ..Default::default()
    /// };
    /// let stats = repo.pull("origin", opts).await?;
    /// println!("{} content objects fetched", stats.content_fetched);
    /// # Ok(()) }
    /// ```
    pub async fn pull(&self, remote: &str, opts: PullOptions) -> Result<PullStats> {
        self.pull_remote(remote, opts, false)
            .await
            .map(|report| report.stats)
    }

    /// Pulls refs and their objects from a remote as [`pull`](Repo::pull)
    /// does, and returns the statistics and the refs that the pull changed.
    ///
    /// [`PullReport::changed_refs`] holds each ref that is new and each ref
    /// that moved, remote refs too. A ref that the pull wrote again with the
    /// commit that it named before is not in the list. A pull that fails
    /// returns the error and no list. The list holds the
    /// [`hold_ref`](PullOptions::hold_ref) if the pull changed it, also under
    /// [`no_ref_writes`](PullOptions::no_ref_writes).
    /// [`PullReport::chains`] holds the path of each revision chain operand,
    /// as [`pull`](Repo::pull) states in "Revision chains".
    ///
    /// # Errors
    ///
    /// The errors of [`pull`](Repo::pull).
    ///
    /// # Examples
    ///
    /// Pull one ref from the remote `origin` of the config, and print each
    /// ref that changed:
    ///
    /// ```no_run
    /// # async fn run() -> ostrya::Result<()> {
    /// let repo = ostrya::Repo::open("/srv/repo".as_ref()).await?;
    /// let opts = ostrya::PullOptions {
    ///     refs: vec!["exampleos/stable".to_owned()],
    ///     ..Default::default()
    /// };
    /// let report = repo.pull_with_report("origin", opts).await?;
    /// for change in &report.changed_refs {
    ///     println!("{} is at {}", change.name, change.new);
    /// }
    /// # Ok(()) }
    /// ```
    pub async fn pull_with_report(&self, remote: &str, opts: PullOptions) -> Result<PullReport> {
        self.pull_remote(remote, opts, true).await
    }

    /// Runs the pull of [`pull`](Repo::pull) from the remote `remote`.
    ///
    /// If `record` is `true`, the pull reads the old commit of each ref that
    /// it writes, and the report holds each ref that the pull changed. Else
    /// the pull reads no old commit, and the list of the report is empty.
    async fn pull_remote(
        &self,
        remote: &str,
        mut opts: PullOptions,
        record: bool,
    ) -> Result<PullReport> {
        let started = Instant::now();
        // A subpath the walk cannot read is refused before anything else, so it
        // costs no request and opens no transaction.
        let subpaths = Subpaths::parse(&opts.subpaths)?;
        check_depth(opts.depth)?;
        check_remote_option(&opts)?;
        check_static_deltas(&opts)?;
        check_remote_operands(&opts)?;
        check_rev_chain_operands(&opts.refs, &opts)?;
        check_hold_ref(&opts.refs, &opts)?;
        check_commit_operands(self, &opts).await?;
        // The key `collection-id` of the remote section gives the collection
        // of a commit that an operand names with no ref. The pull reads the
        // key for such an operand alone, here, so a malformed value stops
        // the pull before it resolves the endpoint and before it connects.
        let commit_collection = match self.config().section::<config::remote::Group>(remote) {
            Some(section)
                if opts.refs.iter().any(|name| {
                    matches!(Operand::parse(operand_head(name)), Ok(Operand::Commit(_)))
                }) =>
            {
                section.get::<config::remote::CollectionId>()?
            }
            _ => None,
        };
        // The pull reads the rule one time, here. A value that is not a
        // boolean stops the pull before its first request.
        let related = RelatedRule::of(self.config())?;
        // The writes of the transaction read these keys again. This read
        // fails a bad value before the first request.
        self.config().get::<repo::Fsync>()?;
        self.config().get::<repo::PerObjectFsync>()?;
        // A pull with no ref and no `MIRROR` takes the refs of `branches` and
        // the refs that `pull-branches` selects. A malformed value of either
        // key stops the pull here, before it resolves the endpoint and before
        // it connects. Each name of `branches` goes on the wire as a request
        // path, so it passes the ref-name rule here too.
        if opts.refs.is_empty()
            && !opts.flags.contains(PullFlags::MIRROR)
            && let Some(section) = self.config().section::<config::remote::Group>(remote)
        {
            section.get::<config::remote::PullBranches>()?;
            for name in section
                .get::<config::remote::Branches>()?
                .unwrap_or_default()
            {
                crate::refs::check_ref_path(&name)?;
            }
        }
        let edges = take_static_deltas(&mut opts).await?;
        // The endpoint is resolved first, so a remote the config does not
        // describe reports that before a policy is resolved for it.
        let overrides = std::mem::take(&mut opts.overrides);
        let origin = resolve_origin(self, remote, overrides).await?;
        // The trust comes before the session, so a refused policy starts no
        // fetcher and no ssh client, and opens no local repository.
        let mut group = opts.trust_group.as_deref().map(FieldGroup::new);
        let trust = PullTrust::for_pull(self, remote, &opts.verify, group.as_mut()).await?;
        let endpoint = match origin {
            Origin::Endpoint(endpoint) => endpoint,
            Origin::Local(path) => {
                // The local import hashes an object of the source under
                // `UNTRUSTED` alone. A pull that checks signatures checks
                // them over the bytes that it imports.
                if trust.checks_signatures() {
                    opts.flags |= PullFlags::UNTRUSTED;
                }
                opts.remote = opts.remote.or_else(|| Some(remote.to_owned()));
                let src = ostrya_rt::unblock(move || open_local_blocking(path)).await?;
                let mut on_step = opts.on_step.take();
                // The state of `pull_local_from` is on the heap, which keeps
                // the future of this entry small.
                return Box::pin(self.pull_local_from(
                    &src,
                    trust,
                    related,
                    opts,
                    subpaths,
                    super::LocalWanted::Config {
                        remote,
                        commit_collection: commit_collection.as_deref(),
                    },
                    edges,
                    on_step.as_deref_mut(),
                    started,
                    record,
                ))
                .await;
            }
        };
        let (endpoint, stream) = session_options(endpoint, opts.max_outstanding_fetches);
        let connection = connect(endpoint, stream).await?;
        // The trust and the session now hold what these fields gave.
        opts.verify = PullVerify::default();
        opts.trust_group = None;
        opts.max_outstanding_fetches = None;
        opts.remote = opts.remote.or_else(|| Some(remote.to_owned()));
        let mut on_step = opts.on_step.take();
        self.run_session(
            connection,
            trust,
            related,
            opts,
            Wanted::Config {
                remote,
                commit_collection: commit_collection.as_deref(),
            },
            subpaths,
            edges,
            on_step.as_deref_mut(),
            started,
            record,
        )
        .await
    }

    /// Pulls refs and their objects through a session that the caller opened.
    ///
    /// `session` reads the remote, and `trust` holds each key that the pull
    /// checks a signature against. The pull obeys the rules of
    /// [`pull`](Repo::pull) that do not come from the config of a remote: the
    /// transaction, the commit walk, [`depth`](PullOptions::depth), the
    /// attachments, the subpaths, the verification of signatures, the static
    /// deltas, and the statistics.
    ///
    /// The pull reads no remote section and no trust group of the config of
    /// this repository. It reads the `[core]` keys that each transaction
    /// reads, and `[ex-ostrya] keep-detached-related`.
    ///
    /// # Refs
    ///
    /// The pull takes the refs in [`refs`](PullOptions::refs) alone, and
    /// resolves each one as [`pull`](Repo::pull) does. The prefix of the
    /// written refs comes from [`remote`](PullOptions::remote):
    ///
    /// - `None` writes local refs, `refs/heads/<ref>`, as
    ///   [`pull_local`](Repo::pull_local) does.
    /// - `Some(name)` writes `refs/remotes/<name>/<ref>`.
    /// - [`MIRROR`](PullFlags::MIRROR) writes each plain ref as
    ///   [`pull`](Repo::pull) states, whatever `remote` holds: as the ref of
    ///   the collection that the summary of the remote states, or as a local
    ///   ref.
    /// - An `@ID:NAME` ref writes the collection ref, as
    ///   [`pull`](Repo::pull) states, whatever `remote` holds.
    /// - A commit operand has the rules of [`pull`](Repo::pull). A
    ///   `NAME@CHECKSUM` operand writes the ref that `NAME` writes, and a
    ///   `CHECKSUM` operand writes no ref. The pull reads no remote section,
    ///   so it makes no collection-binding check of a `CHECKSUM` operand.
    ///
    /// Two names that write one ref stop the pull, as [`pull`](Repo::pull)
    /// states.
    ///
    /// The pull takes a revision chain operand by the rules of
    /// [`pull`](Repo::pull) in "Revision chains", and calls
    /// [`on_step`](PullOptions::on_step) for each step. The call returns no
    /// path. After the pull, a caller reads the path with
    /// [`resolve_rev_chain`](Repo::resolve_rev_chain) on the written ref with
    /// the same entries, for example `NAME#ENTRY` with no
    /// [`remote`](PullOptions::remote). The pull writes
    /// [`hold_ref`](PullOptions::hold_ref) as [`pull`](Repo::pull) does.
    ///
    /// The pull does not protect the local refs of this repository. Under
    /// [`no_ref_writes`](PullOptions::no_ref_writes), the pull writes no ref
    /// of an operand, and the rules above select the ref that the pull reads
    /// for delta discovery and for
    /// [`TimestampCheck::CurrentRef`](crate::TimestampCheck::CurrentRef).
    ///
    /// A `MIRROR` pull copies no `summary` and no `summary.sig`, because the
    /// pull refuses an empty `refs`.
    ///
    /// # Session
    ///
    /// The pull keeps as many steps in flight as the session admits:
    /// [`PullSession::max_outstanding`]. It takes the session by value. A
    /// stream session ends before the transaction commits, as in
    /// [`pull`](Repo::pull).
    ///
    /// # Counters
    ///
    /// [`PullStats::elapsed`] starts at the call of this method.
    /// [`PullStats::bytes_transferred`] and [`progress`](PullOptions::progress)
    /// count as for [`pull`](Repo::pull): the count starts after the
    /// `summary`, the `config`, and the ref files of the remote.
    ///
    /// The caller can attach its own counters to the fetcher of an
    /// [`Http`](PullSession::Http) session with
    /// [`Fetcher::counted`](crate::fetch::Fetcher::counted). Those counters
    /// get the bytes of each body that the fetcher reads, the `summary`, the
    /// `config`, and the ref files included. So their count can be larger
    /// than `bytes_transferred`.
    ///
    /// # Errors
    ///
    /// These errors stop the pull before its first request, before the
    /// transaction opens, and before the pull counts into
    /// [`progress`](PullOptions::progress). The pull writes no object and no
    /// ref. It calls [`PullSession::finish`] before it returns the error, and
    /// ignores the result of that call.
    ///
    /// - [`Error::Core`] if `[ex-ostrya] keep-detached-related` of this
    ///   repository is not a boolean.
    /// - [`Error::Core`] if `[core] fsync` or `[core] per-object-fsync` of
    ///   this repository is not a boolean.
    /// - [`Error::Pull`] if a subpath does not start with `/`.
    /// - [`Error::InvalidInput`] if [`depth`](PullOptions::depth) is below
    ///   `-1`.
    /// - [`Error::InvalidInput`] if [`remote`](PullOptions::remote) holds a
    ///   name that [`valid_remote_name`](crate::config::valid_remote_name)
    ///   refuses, also under `MIRROR`.
    /// - [`Error::InvalidInput`] if
    ///   [`static_deltas`](PullOptions::static_deltas) holds two digests for
    ///   one delta, or is set together with
    ///   [`disable_static_deltas`](PullOptions::disable_static_deltas) or with
    ///   [`subpaths`](PullOptions::subpaths).
    /// - [`Error::InvalidInput`] if [`refs`](PullOptions::refs) is empty, also
    ///   under `MIRROR`.
    /// - [`Error::InvalidRefspec`] if a name in [`refs`](PullOptions::refs) is
    ///   not a ref `NAME` or `@ID:NAME` or a commit operand, as for
    ///   [`pull`](Repo::pull). For a revision chain operand, the rule applies
    ///   to the head.
    /// - [`Error::InvalidRevChain`] and [`Error::InvalidInput`] for a revision
    ///   chain operand, as for [`pull`](Repo::pull).
    /// - [`Error::InvalidRefspec`] and [`Error::InvalidInput`] for
    ///   [`hold_ref`](PullOptions::hold_ref), as for [`pull`](Repo::pull).
    /// - The errors of [`pull`](Repo::pull) for a `CHECKSUM` operand under
    ///   [`TimestampCheck::CurrentRef`](crate::TimestampCheck::CurrentRef) and
    ///   under [`require_static_deltas`](PullOptions::require_static_deltas).
    ///   For a revision chain operand, the second rule does not apply.
    /// - [`Error::InvalidInput`] if [`verify`](PullOptions::verify) is not the
    ///   default, or if [`trust_group`](PullOptions::trust_group) is set.
    ///   `trust` holds the keys.
    /// - [`Error::InvalidInput`] if
    ///   [`max_outstanding_fetches`](PullOptions::max_outstanding_fetches) is
    ///   set. The limit of the session applies.
    /// - [`Error::InvalidInput`] if [`overrides`](PullOptions::overrides) is
    ///   not the default. The session selects the server.
    ///
    /// After these checks, the pull has the errors of [`pull`](Repo::pull)
    /// that stop it before it fetches an object, while it fetches, and at any
    /// request or write. A stream session that fails is [`Error::Remote`].
    ///
    /// # Examples
    ///
    /// Pull one ref over HTTP with no check of signatures, into the local ref
    /// `exampleos/stable`:
    ///
    /// ```no_run
    /// use ostrya::fetch::{Fetcher, FetcherOptions};
    /// use ostrya::remote::PullSession;
    /// use ostrya::verify::PullTrust;
    ///
    /// # async fn run() -> ostrya::Result<()> {
    /// let repo = ostrya::Repo::open("/srv/repo".as_ref()).await?;
    /// let fetcher = Fetcher::new(FetcherOptions::new("https://example.com/repo")).await?;
    /// let opts = ostrya::PullOptions {
    ///     refs: vec!["exampleos/stable".to_owned()],
    ///     ..Default::default()
    /// };
    /// let stats = repo
    ///     .pull_with_session(PullSession::Http(fetcher), PullTrust::unverified(), opts)
    ///     .await?;
    /// println!("{} content objects fetched", stats.content_fetched);
    /// # Ok(()) }
    /// ```
    pub async fn pull_with_session(
        &self,
        session: PullSession,
        trust: PullTrust,
        mut opts: PullOptions,
    ) -> Result<PullStats> {
        let started = Instant::now();
        let checked = match RelatedRule::of(self.config())
            .and_then(|related| self.config().get::<repo::Fsync>().map(|_| related))
            .and_then(|related| self.config().get::<repo::PerObjectFsync>().map(|_| related))
        {
            Ok(related) => match check_session_pull(&mut opts).await {
                Ok(checked) => check_commit_operands(self, &opts)
                    .await
                    .map(|()| (related, checked)),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        let (related, (subpaths, edges)) = match checked {
            Ok(checked) => checked,
            Err(e) => {
                // The refusal comes before the first request. The result of
                // the session end does not change it.
                let _ = session.finish().await;
                return Err(e);
            }
        };
        let mut on_step = opts.on_step.take();
        self.run_session(
            session.into(),
            trust,
            related,
            opts,
            Wanted::Named,
            subpaths,
            edges,
            on_step.as_deref_mut(),
            started,
            false,
        )
        .await
        .map(|report| report.stats)
    }

    /// Runs a pull through the session of `connection` to its end, under
    /// `trust`.
    ///
    /// The caller made each check of `opts` that applies to its entry.
    /// [`remote`](PullOptions::remote) gives the prefix of the written refs,
    /// and the session gives the number of steps in flight. `edges` is the
    /// index of the list of static deltas that the caller took out of `opts`.
    /// `on_step` is the callback of [`on_step`](PullOptions::on_step), which
    /// the caller took out of `opts`. `started` is the start of
    /// [`PullStats::elapsed`]. If `record` is `true`, the report holds each
    /// ref that the pull changed, else no ref.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn run_session(
        &self,
        connection: Connection,
        trust: PullTrust,
        related: RelatedRule,
        opts: PullOptions,
        wanted: Wanted<'_>,
        subpaths: Option<Subpaths>,
        edges: Option<Edges>,
        on_step: Option<&mut StepFn>,
        started: Instant,
        record: bool,
    ) -> Result<PullReport> {
        let counters = PullCounters::new(opts.progress.as_ref());
        let source = RemoteSource::new(connection, counters.transferred_sinks());
        let verification = Verification::from_trust(trust).caching_crls(self);
        // The state of `pull_from` is on the heap, which keeps the future of
        // each entry small.
        Box::pin(self.pull_from(
            wanted,
            source,
            &opts,
            &verification,
            related,
            subpaths,
            edges,
            on_step,
            &counters,
            started,
            record,
        ))
        .await
    }

    /// Runs a pull from `source` to its end: fetches what the refs reach into
    /// a transaction, ends the source, commits the transaction, and writes the
    /// refs. If `record` is `true`, the report holds each ref that the commit
    /// changed, else no ref.
    #[allow(clippy::too_many_arguments)]
    async fn pull_from(
        &self,
        wanted: Wanted<'_>,
        source: RemoteSource,
        opts: &PullOptions,
        verification: &Verification,
        related: RelatedRule,
        subpaths: Option<Subpaths>,
        edges: Option<Edges>,
        on_step: Option<&mut StepFn>,
        counters: &PullCounters,
        started: Instant,
        record: bool,
    ) -> Result<PullReport> {
        let mirror = opts.flags.contains(PullFlags::MIRROR);
        // A mirror pull writes a plain name as a local ref. Its targets name
        // the ref of a collection as `@ID:NAME`.
        let place = match wanted {
            Wanted::Pinned(pinned) => pinned.place,
            _ => RefPlace::Operands {
                remote: opts.remote.as_deref().filter(|_| !mirror),
                own: self.config().collection_id(),
            },
        };

        // The markers that the pull writes, and the `fsync` rule of the
        // transaction for them. They stay outside the span that writes them,
        // so a failure in that span clears the markers it left.
        let mut marked = Vec::new();
        let mut marker_fsync = false;
        let fetched = self
            .fetch_from(
                &source,
                wanted,
                opts,
                place,
                verification,
                related,
                subpaths,
                edges,
                on_step,
                counters,
                &mut marked,
                &mut marker_fsync,
            )
            .await;
        // The source ends before the transaction commits. The stream source
        // closes the input of the server and, over ssh, waits for the ssh
        // client. As a result, a failure of the session fails the pull before
        // anything publishes.
        let fetched = source.finish(fetched).await;
        let published = match fetched {
            Ok(fetched) => {
                let FetchedPull {
                    txn,
                    targets,
                    base,
                    summary,
                    signature,
                    chains,
                    kept,
                } = fetched;
                if !opts.no_ref_writes {
                    for (name, tip) in &targets {
                        place.queue(&txn, name, tip);
                    }
                }
                // The hold ref names the base commit of the one operand, also
                // under `no_ref_writes` and `MIRROR`.
                if let (Some(hold), Some(base)) = (&opts.hold_ref, base) {
                    txn.set_ref(hold, Some(&base));
                }
                txn.commit_reporting(record)
                    .await
                    .map(|(stats, changed)| (stats, changed, summary, signature, chains, kept))
            }
            Err(e) => Err(e),
        };
        let (stats, changed_refs, summary_bytes, signature, mut chains, kept) = match published {
            Ok(published) => published,
            Err(e) => {
                // The transaction ended with the failed fetch or with the
                // failed commit, so the pull holds no repository lock here.
                self.clear_markers_for_absent_commits(marked, marker_fsync)
                    .await;
                return Err(e);
            }
        };

        // The content that a marker guarded is published. A commit-only pull
        // keeps its markers, because it fetched no tree. A pull with subpaths
        // keeps them too, because it fetched part of each tree. A pull of a
        // revision chain operand keeps the marker of each commit of a path
        // that it took as a commit object alone.
        if completes_marked(opts) {
            if !kept.is_empty() {
                marked.retain(|commit| !kept.contains(commit));
            }
            self.clear_markers(std::mem::take(&mut marked), marker_fsync)
                .await?;
        }
        // Another pull can complete a commit of a path while this pull runs.
        refresh_states(self, chains.iter_mut().map(|(_, path)| path)).await?;

        // A mirror pull of every ref copies the summary of the remote.
        if mirror
            && opts.refs.is_empty()
            && !opts.no_ref_writes
            && let Some(bytes) = summary_bytes
        {
            self.write_mirror_summary(bytes, signature, opts).await?;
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

    /// Fetches what a pull from `source` reaches into a new transaction: the
    /// summary and its checks, the refs, the deltas, and then the plan, to
    /// its end. With a list of static deltas, the plan runs one time for each
    /// level of intermediate commits, and then one time for the targets. A
    /// pull that follows attachments then runs the plan one time for each
    /// level of attachments that no run reached: it looks for the deltas of
    /// the level, and fetches them, until a level has no new attachment. The
    /// commits whose `.commitpartial` marker the pull wrote go into
    /// `marked`. The `fsync` rule of the transaction for the markers goes
    /// into `marker_fsync` when the transaction starts.
    ///
    /// After the run of the targets, the pull walks the path of each revision
    /// chain operand from its base, which is a target, and gives each step to
    /// `on_step`. The run of the targets takes the base commit of a path that
    /// no operand with no entry names as a commit object alone. A pull that
    /// follows attachments completes the final commit of each path in the
    /// runs of the attachments: a final commit that a level reaches as an
    /// attachment takes the delta of an attachment. When the levels drain,
    /// the plan runs one time for the final commits that no level reached,
    /// and the levels go on with their attachments. Before that run, the
    /// pull walks the old path of each operand here, and looks for the delta
    /// of each such final commit from its old final commit.
    #[allow(clippy::too_many_arguments)]
    async fn fetch_from(
        &self,
        source: &RemoteSource,
        wanted: Wanted<'_>,
        opts: &PullOptions,
        place: RefPlace<'_>,
        verification: &Verification,
        related: RelatedRule,
        subpaths: Option<Subpaths>,
        edges: Option<Edges>,
        on_step: Option<&mut StepFn>,
        counters: &PullCounters,
        marked: &mut Vec<Checksum>,
        marker_fsync: &mut bool,
    ) -> Result<FetchedPull> {
        let mut root;
        // The probe of a collection pull read this summary and checked it
        // under the trust of this pull, so the pull does not fetch it again.
        // The pull takes the bytes, so they drop after the parse.
        // The commit checks and the delta checks of this pull get the dict
        // of the `summary.sig` that the probe checked as a context dict.
        let probed = match wanted {
            Wanted::Pinned(pinned) => {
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
        // A commit operand names its commit, so the pull takes no ref of it
        // from the summary. If each operand names its commit, the pull reads
        // no summary and no `summary.sig`, and makes no check of them.
        let by_checksum_only = match wanted {
            Wanted::Pinned(pinned) => pinned.commits_alone,
            _ => commit_operands_alone(&opts.refs),
        };
        // A collection pull takes no ref of a probed summary, so the pull
        // builds no index of its refs, and keeps the delta advert alone.
        let (summary, picked, probed_advert) = if let Some(bytes) = probed {
            // The parse runs on the blocking pool, as below.
            root = RootFiles::default();
            let advert =
                ostrya_rt::unblock(move || Summary::parse(&bytes).map(DeltaAdvert::from_summary))
                    .await?;
            (None, None, Some(advert))
        } else if by_checksum_only {
            root = RootFiles::default();
            (None, None, None)
        } else {
            root = source.root_files().await?;
            // A mirror pull of every ref that writes refs copies the `summary`
            // and the `summary.sig` of the remote. Each other pull drops the
            // bytes after their checks.
            let copies_summary = opts.flags.contains(PullFlags::MIRROR)
                && opts.refs.is_empty()
                && !opts.no_ref_writes;
            // The pull checks the summary before it reads it. The pull acts on
            // the refs that the summary resolves and the deltas that it
            // advertises. As a result, a summary that the policy refuses stops
            // the pull before its first object request.
            let summary = root.summary.take().map(Arc::new);
            root.signature = verification
                .check_summary(summary.as_ref(), root.signature.take())
                .await?
                .filter(|_| copies_summary);
            // A summary can be as large as its read cap, so the parse, the
            // index of its refs, and the targets of its pick run on the
            // blocking pool. The bytes come back only for the write of a
            // mirror pull, and else drop there. The check is done, so the job
            // holds the one `Arc` of the bytes, and the unwrap makes no copy.
            let pick = SummaryPick::of(self, wanted, opts);
            match summary {
                Some(bytes) => {
                    let (parsed, bytes) = ostrya_rt::unblock(move || {
                        let parsed = Summary::parse(&bytes).map(|summary| {
                            let picked = pick.map(|pick| pick.targets(&summary));
                            (IndexedSummary::new(summary), picked)
                        });
                        (parsed, copies_summary.then(|| Arc::unwrap_or_clone(bytes)))
                    })
                    .await;
                    root.summary = bytes;
                    let (parsed, picked) = parsed?;
                    (Some(parsed), picked, None)
                }
                None => (None, None, None),
            }
        };
        let remote_config = check_remote_mode(root.config(source).await?)?;
        // Under the summary verification, the checked summary is the list of
        // the refs of the remote, and the pull reads no ref file.
        let resolved = self
            .remote_targets(
                wanted,
                opts,
                place,
                summary.as_ref(),
                picked,
                remote_config.collection_id.as_deref(),
                (!verification.checks_summary()).then_some(RefFiles::Remote(source)),
            )
            .await;
        let (targets, mut by_checksum, paths) = match resolved {
            Ok(resolved) => resolved,
            Err(err) => return Err(drop_unblocked(summary, err).await),
        };
        by_checksum.all = by_checksum_only;
        // Discovery reads two values of the summary alone. The pull keeps
        // them for the deltas of the attachments, and drops the rest of the
        // summary here, on the blocking pool, as the parse. A pull that read
        // no summary, because each operand names its commit, requests the
        // delta index of a commit if the `config` of the remote states
        // `indexed-deltas=true`. Else it requests a superblock by name.
        let advert = match (summary, probed_advert) {
            (Some(summary), _) => Some(
                ostrya_rt::unblock(move || DeltaAdvert::from_summary(summary.into_summary())).await,
            ),
            (None, Some(advert)) => Some(advert),
            (None, None) if by_checksum_only && remote_config.indexed_deltas => {
                Some(DeltaAdvert::index_alone())
            }
            (None, None) => None,
        };
        // The transferred count starts after the summary, the config, and the
        // ref files that a pull reads from a remote with no summary. The
        // `ostree` command reports the same count.
        counters.restart_transferred();

        // The timestamp check reads a commit that it names one time, before
        // discovery. A commit that this repository does not hold stops the
        // pull before its first superblock request. A pull with no target
        // checks no timestamp, so it reads no commit.
        let timestamp = if targets.is_empty() {
            TimestampBase::Off
        } else {
            TimestampBase::resolve(self, &opts.timestamp_check).await?
        };
        // The checks of each requested ref. A collection pull adds the check
        // of the collection binding and of the timestamp that the remote
        // listed. Each other pull checks the collection binding of each
        // `@ID:NAME` name, unless it writes no ref. Each pull makes the
        // checks of its commit operands.
        let tip_checks = match wanted {
            Wanted::Pinned(pinned) => TipChecks {
                collection: Some(pinned.collection),
                allow_unbound: pinned.allow_unbound,
                listed: Some(&pinned.listed),
                by_checksum: Some(&by_checksum),
                ..TipChecks::new(opts.flags, timestamp, place)
            },
            _ => TipChecks {
                operand_collections: !opts.no_ref_writes,
                by_checksum: Some(&by_checksum),
                ..TipChecks::new(opts.flags, timestamp, place)
            },
        };

        // The base commits that the pull takes as commit objects alone: the
        // base of a revision chain operand that no other target names. A pull
        // with no revision chain operand, and a commit-only pull, keep the set
        // empty.
        let alone: HashSet<Checksum> =
            if paths.is_empty() || opts.flags.contains(PullFlags::COMMIT_ONLY) {
                HashSet::new()
            } else {
                let bases: HashSet<usize> = paths
                    .iter()
                    .filter(|path| path.alone)
                    .map(|path| path.tip)
                    .collect();
                let whole: HashSet<Checksum> = targets
                    .iter()
                    .enumerate()
                    .filter(|(index, _)| !bases.contains(index))
                    .map(|(_, (_, commit))| *commit)
                    .collect();
                bases
                    .iter()
                    .map(|index| targets[*index].1)
                    .filter(|commit| !whole.contains(commit))
                    .collect()
            };
        // A static delta delivers the tree of its target, so the pull looks
        // for no delta of a base commit that it takes alone.
        let delta_targets: Cow<'_, [(String, Checksum)]> = if alone.is_empty() {
            Cow::Borrowed(&targets)
        } else {
            Cow::Owned(
                targets
                    .iter()
                    .filter(|(_, commit)| !alone.contains(commit))
                    .cloned()
                    .collect(),
            )
        };

        // The deltas that can deliver these commits, found before the first
        // object request. A commit that a delta carries has no `.commit`
        // request of its own.
        let delta_source = DeltaSource::Remote(source);
        let mut deltas = delta::discover(
            self,
            &delta_source,
            advert.as_ref(),
            &delta_targets,
            opts,
            tip_checks,
            edges,
            verification,
            related,
            counters,
        )
        .await?;
        drop(delta_targets);
        deltas.plan_parts(counters);
        // A commit-only pull and a pull with subpaths follow no attachment.
        // The search for the deltas of the attachments reads the list of
        // static deltas, else the summary values, after the run of the
        // targets. The pull keeps neither if it does not read it. The search
        // of each level of attachments reads it, so the parse stays in memory
        // until the run of the last level ends.
        let follows = !opts.flags.contains(PullFlags::COMMIT_ONLY) && opts.subpaths.is_empty();
        let looks = follows && !opts.disable_static_deltas;
        let edges = deltas.take_edges().filter(|_| looks);
        let advert = advert.filter(|_| looks && edges.is_none());

        let mut txn = self.transaction().await?;
        apply_durability(&mut txn, opts);
        *marker_fsync = txn.fsync_flags().0;
        // A part of a later step of a chain can patch against an object that
        // an earlier step wrote. So the run of each level of intermediate
        // commits ends before the next run starts. The jobs of a level live
        // for its run alone.
        let none = HashMap::new();
        let no_commit = HashSet::new();
        let no_taken = HashMap::new();
        let mut done = HashSet::new();
        let mut carry = Carry::default();
        // A pull that looks for no delta of an attachment pairs no attachment
        // with a target, so it keeps no entry of field 2.
        carry.attachments.inner = attachment::Attachments::new(!looks);
        for level in deltas.levels() {
            let jobs = deltas.parse_level(self, &delta_source, level).await?;
            let phase = Phase {
                roots: level,
                tips: &none,
                depth: 0,
                subpaths: None,
                deltas: RunDeltas::Ready(&jobs),
                done: &done,
                last: false,
                attachment_run: false,
                alone: &no_commit,
                taken: &no_taken,
            };
            self.drive(
                &txn,
                source,
                opts,
                tip_checks,
                phase,
                &deltas,
                verification,
                related,
                counters,
                &mut carry,
                marked,
                *marker_fsync,
            )
            .await?;
            drop(jobs);
            done.extend(level.iter().copied());
        }
        let jobs = deltas.target_jobs(self, &delta_source).await?;
        // The refs of each requested tip. The binding check and the timestamp
        // check apply to each ref. The plan fetches a commit once, whatever the
        // number of refs that name it. So the step that fetches a commit runs
        // the checks of every ref in its entry here.
        let mut tips: HashMap<Checksum, Vec<String>> = HashMap::new();
        for (name, tip) in &targets {
            tips.entry(*tip).or_default().push(name.clone());
        }
        let roots: Vec<Checksum> = targets.iter().map(|(_, tip)| *tip).collect();
        // The walk of the revision chains comes after this run, so the
        // scanning state stays on until the walk ends.
        let phase = Phase {
            roots: &roots,
            tips: &tips,
            depth: opts.depth,
            subpaths,
            deltas: RunDeltas::Ready(&jobs),
            done: &done,
            last: !follows && paths.is_empty(),
            attachment_run: false,
            alone: &alone,
            taken: &no_taken,
        };
        self.drive(
            &txn,
            source,
            opts,
            tip_checks,
            phase,
            &deltas,
            verification,
            related,
            counters,
            &mut carry,
            marked,
            *marker_fsync,
        )
        .await?;
        drop(jobs);
        // The runs of the attachments read no record of a chain: each commit
        // with a record is a commit that a run reached.
        drop(deltas);
        let chains = if paths.is_empty() {
            Vec::new()
        } else {
            let mut walk = ChainWalk {
                repo: self,
                txn: &txn,
                source,
                sources: &opts.localcache_repos,
                related,
                progress: counters,
                keeps_detached: on_step.is_some() && paths.len() > 1,
                on_step,
                taken: roots.iter().chain(&done).copied().collect(),
                walked: HashMap::new(),
                marked: &mut *marked,
                marker_fsync: *marker_fsync,
                started: carry.started,
            };
            let chains = walk.run(&paths, &targets, place).await?;
            carry.started = walk.started;
            counters.report(u32::try_from(carry.started).unwrap_or(u32::MAX), follows);
            chains
        };
        // The commits that the pull took as commit objects alone, and that
        // no run completed: the base commits that the pull takes alone and
        // the steps that the walk marked. The value is `false`. The final
        // commit of each path follows with the value `true` if this
        // repository holds it complete. A later run completes such a commit
        // from the copy here, with no request of the commit object, no
        // signature check, and no new marker.
        let mut taken = HashMap::new();
        // The final commit of each path that no run completed, one time, in
        // the order of the operands.
        let mut finals: Vec<Checksum> = Vec::new();
        if follows && !chains.is_empty() {
            taken.extend(
                marked
                    .iter()
                    .filter(|commit| !carry.parents.contains_key(*commit))
                    .map(|commit| (*commit, false)),
            );
            for (_, chain) in &chains {
                if !carry.parents.contains_key(&chain.commit) && !finals.contains(&chain.commit) {
                    taken.entry(chain.commit).or_insert(true);
                    finals.push(chain.commit);
                }
            }
        }
        if follows {
            // The attachments that no run reached, one level at a time. The
            // first level holds the attachments of the commits of the earlier
            // runs. Each later level holds the attachments that the run of the
            // level above recorded. The search for the deltas of a level runs
            // after the run of the level above, and the run of the level
            // fetches its attachments at depth 0. An attachment with no delta
            // is fetched object by object. Each commit of these runs is an
            // attachment alone, so the runs check no signature. The search for
            // the deltas checks no signature of a superblock. The levels stop
            // when a level records no new attachment and each final commit of
            // a path is complete. The record of the attachments adds each
            // attachment one time, and field 2 cannot make a cycle, so the
            // number of levels is finite.
            //
            // A final commit of a path that a level reaches is an attachment
            // of that level, and takes its delta. When a level records no new
            // attachment, the final commits that no level reached go through
            // one run, and the levels go on with their attachments. So that
            // run comes one time at most.
            //
            // `start` is the position in the record of the first attachment of
            // the next level. `above` holds each attachment of the level above,
            // in the order of the roots of that level, with the commit whose
            // field 2 gives the paired entries of its attachments: the `from`
            // of its delta, if it has one. For a final commit, it is the old
            // final commit. It is `None` for the first level.
            //
            // The scanning state of the pull stays on through the runs of all
            // levels, and ends one time after the last level.
            let mut start = 0;
            let mut above: Option<Vec<(Checksum, Option<Checksum>)>> = None;
            // The path of each operand, for the walk of its old path.
            let final_paths: Vec<attachment::FinalPath<'_>> = paths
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
            loop {
                let order = carry.attachments.inner.order();
                let mut pending: Vec<Checksum> = order[start..]
                    .iter()
                    .filter(|attachment| !carry.parents.contains_key(*attachment))
                    .copied()
                    .collect();
                start = order.len();
                if pending.is_empty() {
                    // The levels drained. A final commit of a path that no
                    // level reached as an attachment goes through one run of
                    // its own, and the levels resume with its attachments.
                    finals.retain(|commit| !carry.parents.contains_key(commit));
                    if finals.is_empty() {
                        break;
                    }
                    // The run checks no signature of a final commit. The old
                    // final commit of a final commit gives the `from` of its
                    // delta and the pair of its attachments.
                    let roots = std::mem::take(&mut finals);
                    let (olds, known) = if looks {
                        attachment::old_finals(self, place, &final_paths, &roots).await?
                    } else {
                        (HashMap::new(), HashMap::new())
                    };
                    let found = if looks {
                        self.final_deltas(
                            &delta_source,
                            advert.as_ref(),
                            edges.as_ref(),
                            &roots,
                            &taken,
                            &olds,
                            &known,
                            opts,
                            counters,
                        )
                        .await?
                    } else {
                        AttachmentDeltas::default()
                    };
                    let phase = Phase {
                        roots: &roots,
                        tips: &none,
                        depth: 0,
                        subpaths: None,
                        deltas: RunDeltas::Lazy(&found),
                        done: &done,
                        last: false,
                        attachment_run: false,
                        alone: &no_commit,
                        taken: &taken,
                    };
                    self.drive(
                        &txn,
                        source,
                        opts,
                        tip_checks,
                        phase,
                        &DeltaPlan::default(),
                        verification,
                        related,
                        counters,
                        &mut carry,
                        marked,
                        *marker_fsync,
                    )
                    .await?;
                    drop(found);
                    // The final commits are the level above of their
                    // attachments. The attachments of a final commit pair
                    // with field 2 of its old final commit, also when this
                    // repository holds the old final commit partial.
                    above = Some(
                        roots
                            .iter()
                            .map(|root| (*root, olds.get(root).and_then(|old| old.pair)))
                            .collect(),
                    );
                    continue;
                }
                pending.sort_unstable();
                let (roots, found) = if looks {
                    let level = match &above {
                        None => attachment::Level::First,
                        Some(above) => attachment::Level::Later(above),
                    };
                    let named = attachment::pair_targets(
                        &targets,
                        opts.depth,
                        &carry.parents,
                        carry.attachments.inner.naming(),
                        &level,
                        pending,
                    );
                    let roots: Vec<Checksum> = named.iter().map(|named| named.checksum).collect();
                    let (lookups, known) =
                        attachment::lookups(self, &targets, place, named, HashMap::new()).await?;
                    let froms: HashMap<Checksum, Checksum> = lookups
                        .iter()
                        .filter_map(|lookup| lookup.from.map(|from| (lookup.checksum, from)))
                        .collect();
                    above = Some(
                        roots
                            .iter()
                            .map(|root| (*root, froms.get(root).copied()))
                            .collect(),
                    );
                    // Each level gets a new record file.
                    let found = delta::discover_attachments(
                        self,
                        &delta_source,
                        advert.as_ref(),
                        edges.as_ref(),
                        lookups,
                        &known,
                        opts,
                        counters,
                    )
                    .await?;
                    (roots, found)
                } else {
                    (pending, AttachmentDeltas::default())
                };
                let phase = Phase {
                    roots: &roots,
                    tips: &none,
                    depth: 0,
                    subpaths: None,
                    deltas: RunDeltas::Lazy(&found),
                    done: &done,
                    last: false,
                    attachment_run: true,
                    alone: &no_commit,
                    taken: &taken,
                };
                self.drive(
                    &txn,
                    source,
                    opts,
                    tip_checks,
                    phase,
                    &DeltaPlan::default(),
                    verification,
                    related,
                    counters,
                    &mut carry,
                    marked,
                    *marker_fsync,
                )
                .await?;
                // The record file of the level goes away here, before the
                // search of the next level. The next level reads field 2 of
                // each attachment of this level from the step that staged it,
                // and reads no record of this file.
                drop(found);
            }
            // No run follows. Each run ends with an empty queue, so the total
            // is the units of work that the runs started.
            counters.report(u32::try_from(carry.started).unwrap_or(u32::MAX), false);
        }
        // The commits that the pull marked and did not complete keep their
        // markers: each commit of a commit-only pull, and each commit of a
        // path that no run completed. A pull with no revision chain operand
        // keeps the set empty, and completes each commit that it marked
        // unless it is commit-only or has subpaths.
        let kept: HashSet<Checksum> = if chains.is_empty() {
            HashSet::new()
        } else {
            marked
                .iter()
                .filter(|commit| !carry.parents.contains_key(*commit))
                .copied()
                .collect()
        };
        let mut chains = chains;
        let state = |commit: &Checksum| {
            if kept.contains(commit) {
                CommitState::Partial
            } else {
                CommitState::Normal
            }
        };
        for (_, chain) in &mut chains {
            chain.base_state = state(&chain.base_commit);
            for step in &mut chain.steps {
                step.state = state(&step.commit);
            }
        }
        // The hold ref names the commit of the one target, which is the base
        // commit of the one operand. A `CHECKSUM` target leaves the list below,
        // so the base comes from the list first.
        debug_assert!(opts.hold_ref.is_none() || targets.len() == 1);
        let base = opts
            .hold_ref
            .as_ref()
            .and_then(|_| targets.first().map(|(_, commit)| *commit));
        // A commit operand with no ref writes no ref.
        let mut targets = targets;
        targets.retain(|(name, commit)| !by_checksum.is_bare(name, commit));
        Ok(FetchedPull {
            txn,
            targets,
            base,
            summary: root.summary,
            signature: root.signature,
            chains,
            kept,
        })
    }

    /// Finds the static delta of each final commit of `roots` that the run
    /// of the final commits takes from the copy of the walk, and whose tree
    /// this repository does not hold: the commits whose value in `taken` is
    /// `false`.
    ///
    /// `olds` holds the old final commit of each final commit, as
    /// [`attachment::old_finals`] gives it, and `known` the completeness that
    /// it checked. The search of a final commit is the search for the delta
    /// of an attachment, with the operand as its subject and no from-scratch
    /// delta. With an old final commit that this repository holds complete,
    /// the `from` is that commit. With no such commit, the search has no
    /// `from`, and takes a delta from a commit that this repository holds
    /// complete. If no map and no list advertises deltas, a search with no
    /// `from` would request the from-scratch delta by name, so the call makes
    /// no such search. The searches check no signature of a superblock.
    ///
    /// # Errors
    ///
    /// - [`Error::Pull`] under
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) if no
    ///   map and no list advertises deltas, and a final commit has no old
    ///   final commit held complete. The call then makes no search, so it
    ///   requests no superblock. The error names the first operand of the
    ///   first such final commit of `roots`.
    /// - The errors of [`delta::discover_attachments`].
    /// - [`Error::Pull`] under
    ///   [`require_static_deltas`](PullOptions::require_static_deltas) if a
    ///   final commit with no old final commit held complete has no delta. A
    ///   from-scratch delta that the search does not take counts as none
    ///   for such a commit. The error names the first operand of the final
    ///   commit.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn final_deltas(
        &self,
        source: &DeltaSource<'_>,
        advert: Option<&DeltaAdvert>,
        edges: Option<&Edges>,
        roots: &[Checksum],
        taken: &HashMap<Checksum, bool>,
        olds: &HashMap<Checksum, attachment::OldFinal>,
        known: &HashMap<Checksum, bool>,
        opts: &PullOptions,
        progress: &PullCounters,
    ) -> Result<AttachmentDeltas> {
        let open: Vec<(&Checksum, &attachment::OldFinal)> = roots
            .iter()
            .filter(|root| taken.get(*root) == Some(&false))
            .filter_map(|root| olds.get(root).map(|old| (root, old)))
            .collect();
        let listed = advert.is_some() || edges.is_some();
        // With nothing that advertises deltas, a final commit with no `from`
        // gets no search, so the requirement fails for it whatever the other
        // searches find. The pull fails before it requests a superblock.
        if opts.require_static_deltas
            && !listed
            && let Some((root, old)) = open.iter().find(|(_, old)| old.from.is_none())
        {
            return Err(delta::none_found_error(&old.subject, root));
        }
        let lookups: Vec<AttachmentLookup> = open
            .iter()
            .filter(|(_, old)| old.from.is_some() || listed)
            .map(|(root, old)| AttachmentLookup {
                checksum: **root,
                subject: old.subject.clone(),
                from: old.from,
                scratch: false,
                commit: false,
            })
            .collect();
        let found = if lookups.is_empty() {
            AttachmentDeltas::default()
        } else {
            delta::discover_attachments(self, source, advert, edges, lookups, known, opts, progress)
                .await?
        };
        if opts.require_static_deltas
            && let Some((root, old)) = open
                .iter()
                .find(|(root, old)| old.from.is_none() && !found.has_delta(root))
        {
            return Err(delta::none_found_error(&old.subject, root));
        }
        Ok(found)
    }

    /// Fetches the `summary` and `summary.sig` files of a remote, as
    /// [`remote_fetch_summary_with`](Repo::remote_fetch_summary_with) does
    /// with the default overrides.
    ///
    /// The default overrides do not set `allow_cleartext_credentials`, so the
    /// call refuses an `http://` S3 endpoint.
    ///
    /// # Errors
    ///
    /// The errors of
    /// [`remote_fetch_summary_with`](Repo::remote_fetch_summary_with).
    pub async fn remote_fetch_summary(
        &self,
        remote: &str,
    ) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
        self.remote_fetch_summary_with(remote, EndpointOverrides::default())
            .await
    }

    /// Fetches the `summary` and `summary.sig` files of a remote, with the
    /// overrides `overrides` of the caller.
    ///
    /// Returns the bytes of `summary` and of `summary.sig`, in this order. A
    /// file that the remote does not serve is `None`. Over HTTP, a 403, a 404,
    /// and a 410 mark a file absent. A bucket repository marks a file absent
    /// for a 404 that `Bucket::get` reads as an absent key, and for a 403 with
    /// the code `AccessDenied`. So credentials that S3 accepts and that cannot
    /// read the bucket give `(None, None)`, as a bucket with no summary does.
    /// Each file has a cap of 64 MiB.
    ///
    /// The call reaches the remote as [`pull`](Repo::pull) does. It resolves
    /// the endpoint of `remote` with
    /// [`resolve_pull`](crate::endpoint::resolve_pull) and `overrides`. The
    /// address is [`EndpointOverrides::url`], else `pull-url`, else `url`.
    /// Over HTTP, the call uses the TLS material and the proxy of the remote.
    /// Over ssh, the remote keys `ssh-command` and `send-command` give the
    /// commands. The `OSTRYA_SSH_COMMAND` environment variable has precedence
    /// over `ssh-command`. For an `s3://` address, the S3 fields of
    /// `overrides` win over the S3 keys of the remote, and
    /// `allow_cleartext_credentials` permits an `http://` S3 endpoint.
    ///
    /// Over HTTP, the call requests `summary.sig` and then `summary`. Over
    /// ssh, the two requests are in flight together, and the session ends
    /// before the call returns. For an `s3://` address, the bucket client
    /// reads the two files with signed requests. It asks for `summary.sig`
    /// first. If the fetcher admits two requests at once, the two requests
    /// are in flight together.
    ///
    /// # Local repository
    ///
    /// A remote at a `file://` address is a local repository, and the call
    /// does not call `resolve_pull` for it. The call opens the repository at
    /// the path in the strict open mode: the open reads `config` and opens
    /// `objects` as [`Repo::open`] does, and reads no
    /// `[ex-ostrya] remotes-config-dir` key and no remotes directory of the
    /// repository. Then the call reads `summary.sig` and then `summary` at
    /// its root through the file system. The read of a file
    /// follows no symlink, does not block on a FIFO, and has the cap of
    /// 64 MiB. An absent file is `None`. The call ignores the TLS keys, the
    /// key `proxy`, and the ssh keys of the remote. It refuses a field of
    /// `overrides` that applies to another transport, before it opens the
    /// repository. [`pull_collection`](Repo::pull_collection) states the
    /// rules of the address.
    ///
    /// # Errors
    ///
    /// - The errors of [`resolve_pull`](crate::endpoint::resolve_pull).
    /// - For a remote at a `file:` address, [`Error::InvalidInput`] if
    ///   `overrides` sets `push_token_file` or `push_user`, or a field of
    ///   another transport. The message names the field.
    /// - For a remote at a `file:` address, [`Error::Pull`] if the address
    ///   does not start with `file://`, names a host (`localhost` too), has no
    ///   path, or holds `%`, `?`, or `#`, or if the remote sets an S3 key.
    /// - For a local repository, the errors of [`Repo::open`], except the
    ///   errors of the remotes directory.
    /// - For a local repository, [`Error::InvalidFormat`] if `summary` or
    ///   `summary.sig` is a symlink, is not a regular file, or is larger than
    ///   64 MiB, and [`Error::Io`] if a file cannot be opened or read.
    /// - [`Error::Remote`] with
    ///   [`InvalidInput`](crate::remote::Error::InvalidInput) if the ssh
    ///   command or the send command of an [`Endpoint::Ssh`] is empty or holds
    ///   only white space.
    /// - [`Error::Unsupported`] if the scheme of a mirror is neither `http`
    ///   nor `https`, or if the fetcher refuses the proxy URL or a proxy
    ///   environment variable.
    /// - [`Error::FetchTooLarge`] if an HTTP response declares a file larger
    ///   than 64 MiB.
    /// - [`Error::Fetch`], [`Error::HttpStatus`] other than 403, 404, and
    ///   410, [`Error::ContentEncoded`], or [`Error::RedirectLimit`] if an
    ///   HTTP request fails after its retries.
    /// - [`Error::Remote`] if the ssh session fails, or if a read from a
    ///   bucket repository fails.
    pub async fn remote_fetch_summary_with(
        &self,
        remote: &str,
        overrides: EndpointOverrides,
    ) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
        let endpoint = match resolve_origin(self, remote, overrides).await? {
            Origin::Endpoint(endpoint) => endpoint,
            Origin::Local(path) => return read_local_summary_files(path).await,
        };
        let connection = connect(endpoint, StreamSessionOptions::default()).await?;
        let source = RemoteSource::new(connection, Vec::new());
        let read = source.summary_files().await;
        source.finish(read).await
    }

    /// Resolves what to pull: the requested refs, the summary refs of the
    /// remote under [`MIRROR`](PullFlags::MIRROR), or the refs of the
    /// `branches` key of the remote that `wanted` names and the summary refs
    /// that the `pull-branches` key of that remote selects.
    ///
    /// `remote_id` is the `[core] collection-id` of the `config` of the
    /// remote. The target of an `@ID:NAME` name keeps the name as given.
    /// Under `MIRROR`, the target of a plain name is `@ID:NAME` if the
    /// summary states the collection id `ID`. Names that are the same text
    /// count one time. Two other names that write one ref at `place` stop the
    /// pull before it reads a ref file, unless the pull writes no ref.
    ///
    /// A commit operand gives its commit with no read of the summary or of a
    /// ref file. The target of `REF@CHECKSUM` is `REF` as given, also under
    /// `MIRROR`. The target of `CHECKSUM` is the hex form of the commit. The
    /// second value of the result holds these targets. For
    /// [`Wanted::Config`], it also holds the key `collection-id` of the
    /// remote section of this repository that `wanted` gives, for the
    /// collection-binding check of a commit with no ref.
    ///
    /// The call reads the commit of each name by [`resolve_tips`]: from
    /// `summary` first, and else from a ref file of the source through
    /// `refs`: the ref files that a remote serves, or the ref store of a
    /// local repository. `refs` is `None` under the summary verification. The
    /// call then reads no ref file, and a name that `summary` does not list
    /// fails the call. The caller reads `summary` and `remote_id`.
    ///
    /// `picked` is the result of [`SummaryPick::targets`] for the pick that
    /// [`SummaryPick::of`] gives, from the job that parsed `summary`. The
    /// call reports it in place of a call to [`summary_targets`]. If it is
    /// `None`, the call gets the targets itself.
    ///
    /// A revision chain operand reads as its head. Operands whose heads are
    /// the same text are one name, and give one target: the target of the
    /// first of them. The check of `place` names that first operand as
    /// given. The third value of the result holds the path of each revision
    /// chain operand, one time for each operand text, in the order of the
    /// operands. Each path holds the position of the base commit in the
    /// first value.
    ///
    /// For [`Wanted::Pinned`], the call reads nothing, and returns the
    /// targets, the commits with no ref, and the paths of the [`Pinned`].
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn remote_targets(
        &self,
        wanted: Wanted<'_>,
        opts: &PullOptions,
        place: RefPlace<'_>,
        summary: Option<&IndexedSummary>,
        picked: Option<Result<Vec<(String, Checksum)>>>,
        remote_id: Option<&str>,
        refs: Option<RefFiles<'_>>,
    ) -> Result<(Vec<(String, Checksum)>, ChecksumTargets, Vec<OperandPath>)> {
        let mut by_checksum = ChecksumTargets::default();
        if let Wanted::Pinned(pinned) = wanted {
            by_checksum.bare.clone_from(&pinned.bare);
            return Ok((pinned.targets.clone(), by_checksum, pinned.paths.clone()));
        }
        let indexed = summary;
        let summary = indexed.map(IndexedSummary::summary);
        let mirror = opts.flags.contains(PullFlags::MIRROR);
        // Under `MIRROR`, a plain name and each ref of field 0 of the summary
        // are refs of the collection that the summary states.
        let summary_collection_id = summary
            .and_then(|summary| summary.metadata_value(COLLECTION_ID_KEY))
            .and_then(Value::as_str);
        let summary_id = summary_collection_id.filter(|_| mirror);
        let (names, mut selected) = if !opts.refs.is_empty() {
            (opts.refs.clone(), Vec::new())
        } else if mirror {
            let Some(summary) = summary else {
                return Err(Error::Pull(
                    "fetching all refs was requested in mirror mode, but the remote \
                     repository does not have a summary"
                        .into(),
                ));
            };
            let targets =
                picked.unwrap_or_else(|| summary_targets(summary, summary_id, |_| true))?;
            check_one_place(
                place,
                targets
                    .iter()
                    .map(|(text, _)| (text.as_str(), text.as_str())),
            )?;
            return Ok((targets, by_checksum, Vec::new()));
        } else {
            let Wanted::Config { remote, .. } = wanted else {
                return Err(no_refs());
            };
            let section = self.config().section::<config::remote::Group>(remote);
            // The pull takes each ref of `branches` and each ref of the
            // summary that `pull-branches` selects. The key `pull-branches`
            // selects refs of the summary, so a remote with no summary fails
            // the pull before its first object request, also when `branches`
            // holds refs. `Repo::pull` parsed both keys, and checked each name
            // of `branches` with the ref-name rule, before it connected. So a
            // malformed value of either key does not fail these reads.
            let pull_branches = match &section {
                Some(section) => section.get::<config::remote::PullBranches>()?,
                None => None,
            };
            let selected = match pull_branches {
                Some(selector) => {
                    let Some(summary) = summary else {
                        return Err(Error::Pull(format!(
                            "[remote \"{remote}\"] pull-branches selects refs of the summary, \
                             but the remote repository does not have a summary"
                        )));
                    };
                    // A ref of field 0 stays the target `NAME`, and the pull
                    // writes it under the prefix of `place`. The check of
                    // `place` below covers these targets.
                    Some(picked.unwrap_or_else(|| {
                        summary_targets(summary, None, |r| {
                            selector.matches(r, summary_collection_id)
                        })
                    })?)
                }
                None => None,
            };
            let branches = match section {
                Some(section) => section
                    .get::<config::remote::Branches>()?
                    .unwrap_or_default(),
                None => Vec::new(),
            };
            if branches.is_empty() {
                match &selected {
                    None => {
                        return Err(Error::Pull(format!(
                            "no configured branches for remote {remote}"
                        )));
                    }
                    Some(targets) if targets.is_empty() => {
                        return Err(Error::Pull(format!(
                            "no ref of the summary matches [remote \"{remote}\"] pull-branches"
                        )));
                    }
                    Some(_) => {}
                }
            }
            (branches, selected.unwrap_or_default())
        };

        // The entry checked each name of `refs`, so an `@ID:NAME` name holds a
        // valid id and a valid name, and each commit operand parses. A name
        // of the `branches` key is a plain name, and the ref-name rule below
        // refuses each other name.
        let operands = !opts.refs.is_empty();
        let mut seen = HashSet::new();
        // Each name with its head, its target, and its resolution. The head
        // reads the commit of the name. The head is `None` for a name with no
        // `#`, whose head is the name itself.
        let mut wanted_refs: Vec<(String, Option<String>, String, Resolved)> =
            Vec::with_capacity(names.len());
        // The commit of each `REF@CHECKSUM` operand whose `REF` is the hex
        // form of that commit.
        let mut own_name = HashSet::new();
        for name in names {
            let head = name
                .split_once('#')
                .filter(|_| operands)
                .map(|(head, _)| head.to_owned());
            let head_text = head.as_deref().unwrap_or(&name);
            if !seen.insert(head_text.to_owned()) {
                continue;
            }
            let parsed = if operands {
                Operand::parse(head_text)?
            } else {
                Operand::Name(head_text)
            };
            let (ref_text, commit) = match parsed {
                // The commit has no ref, so it has no place to check.
                Operand::Commit(commit) => {
                    by_checksum.bare.insert(commit);
                    wanted_refs.push((name, head, commit.to_hex(), Resolved::Bare(commit)));
                    continue;
                }
                Operand::NameAt { name: r, commit } => (r, Some(commit)),
                Operand::Name(r) => (r, None),
            };
            let operand = operand_collection(ref_text)
                .filter(|_| operands)
                .map(|(id, ref_name)| (id.to_owned(), ref_name.to_owned()));
            let target = match (&operand, commit) {
                (Some(_), _) => ref_text.to_owned(),
                (None, commit) => {
                    // The name goes on the wire as a request path, so the pull
                    // checks it against the rule of the ref store. A component
                    // that the rule refuses, such as a traversal, can ask the
                    // server for a resource that the ref does not name. The
                    // name of a commit operand is the name of the ref that
                    // the pull writes, and passes the same rule.
                    crate::refs::check_ref_path(ref_text)?;
                    match (summary_id, commit) {
                        (Some(id), None) => Ref::collection(id, ref_text).to_string(),
                        (_, Some(commit)) => {
                            if Checksum::from_hex_lower(ref_text) == Ok(commit) {
                                own_name.insert(commit);
                            }
                            by_checksum.named.insert(ref_text.to_owned());
                            ref_text.to_owned()
                        }
                        (None, None) => ref_text.to_owned(),
                    }
                }
            };
            let resolved = match commit {
                Some(commit) => Resolved::At(commit),
                None => Resolved::Lookup(operand),
            };
            wanted_refs.push((name, head, target, resolved));
        }
        // The operands `<C>` and `<C>@<C>` give one target: the name `<C>` at
        // the commit C. The operand that writes a ref wins, so the pull
        // takes the target one time, writes the ref, and makes the checks of
        // `REF@CHECKSUM`. A revision chain operand of either form takes the
        // target of `<C>@<C>`.
        if !own_name.is_empty() {
            by_checksum.bare.retain(|commit| !own_name.contains(commit));
            wanted_refs.retain(|(_, _, _, resolved)| {
                !matches!(resolved, Resolved::Bare(commit) if own_name.contains(commit))
            });
        }
        // The path of each revision chain operand, one time for each operand
        // text, in the order of the operands. The entry checked each entry.
        // `wanted_refs` is the input of `resolve_tips`, which gives one tip
        // for each entry, in order. So the position of the entry of a head
        // is the position of the base commit of its paths in the result.
        // Under `no_ref_writes`, two heads can have one target text, so the
        // path keeps this position.
        let mut paths: Vec<OperandPath> = Vec::new();
        if operands && opts.refs.iter().any(|name| name.contains('#')) {
            let tips: HashMap<&str, usize> = wanted_refs
                .iter()
                .enumerate()
                .map(|(index, (name, head, _, _))| (head.as_deref().unwrap_or(name), index))
                .collect();
            // The position of the target of `head`, and the commit of a
            // `CHECKSUM` head. A `<C>` head takes the target of `<C>@<C>`
            // if the pull has one.
            let position = |head: &str| {
                let bare = match Operand::parse(head) {
                    Ok(Operand::Commit(commit)) => Some(commit),
                    _ => None,
                };
                let tip = match (tips.get(head), bare) {
                    (Some(tip), _) => *tip,
                    (None, Some(commit)) => {
                        let hex = commit.to_hex();
                        tips[format!("{hex}@{hex}").as_str()]
                    }
                    (None, None) => unreachable!("each head of an operand has a target"),
                };
                (tip, bare)
            };
            // The targets that an operand with no entry names. The pull
            // fetches the commit of such a target complete.
            let whole: HashSet<usize> = opts
                .refs
                .iter()
                .filter(|name| !name.contains('#'))
                .map(|name| position(name).0)
                .collect();
            for name in &opts.refs {
                let Some((head, rest)) = name.split_once('#') else {
                    continue;
                };
                if paths.iter().any(|path| path.operand == *name) {
                    continue;
                }
                let (tip, bare) = position(head);
                paths.push(OperandPath {
                    operand: name.clone(),
                    target: wanted_refs[tip].2.clone(),
                    tip,
                    bare: bare.is_some(),
                    alone: !whole.contains(&tip),
                    entries: crate::rev_chain::parse_entries(name, rest)?,
                });
            }
        }
        if let Wanted::Config {
            commit_collection, ..
        } = wanted
        {
            by_checksum.bare_collection = commit_collection.map(str::to_owned);
        }
        // A name of `branches` is its own target, and a ref of field 0 that
        // `pull-branches` selects is the target `NAME`. So a ref that both
        // keys give is one target, and the pull takes it one time.
        selected.retain(|(target, _)| !seen.contains(target));
        // The check names each operand as given. A pull of operands that
        // writes no ref has no place to check.
        if !(operands && opts.no_ref_writes) {
            check_one_place(
                place,
                wanted_refs
                    .iter()
                    .filter(|(_, _, _, resolved)| !matches!(resolved, Resolved::Bare(_)))
                    .map(|(name, _, target, _)| (name.as_str(), target.as_str()))
                    .chain(
                        selected
                            .iter()
                            .map(|(target, _)| (target.as_str(), target.as_str())),
                    ),
            )?;
        }

        let wanted_refs = wanted_refs
            .into_iter()
            .map(|(name, head, target, resolved)| (head.unwrap_or(name), target, resolved))
            .collect();
        let mut out = resolve_tips(wanted_refs, indexed, remote_id, refs).await?;
        out.extend(selected);
        Ok((out, by_checksum, paths))
    }

    /// Runs one run of the plan to its end, from the roots of `phase`. The
    /// commits whose `.commitpartial` marker this pull wrote, and must clear,
    /// go into `marked`.
    ///
    /// The run starts from the objects that the earlier runs of this pull
    /// queued, and gives them back in `carry` when it ends. So the pull
    /// fetches an object once over all runs. `carry` also keeps a running
    /// count of the units of work, for the progress total. `delta_plan` holds
    /// the checks that discovery made on the commits of the chains.
    ///
    /// `marked` is an argument, so the caller holds the written markers when a
    /// step fails.
    ///
    /// `marker_fsync` is the `fsync` rule of the transaction for the markers,
    /// which the caller reads one time.
    #[allow(clippy::too_many_arguments)]
    async fn drive(
        &self,
        txn: &Transaction,
        source: &RemoteSource,
        opts: &PullOptions,
        tip_checks: TipChecks<'_>,
        phase: Phase<'_>,
        delta_plan: &DeltaPlan,
        verification: &Verification,
        related: RelatedRule,
        progress: &PullCounters,
        carry: &mut Carry,
        marked: &mut Vec<Checksum>,
        marker_fsync: bool,
    ) -> Result<()> {
        // A commit-only pull and a pull with subpaths take part of each commit.
        // They follow no attachment.
        let whole = !opts.flags.contains(PullFlags::COMMIT_ONLY) && opts.subpaths.is_empty();
        let ctx = StepCtx {
            txn,
            source,
            writes: Arc::new(Gate::new(WRITE_THROTTLE)),
            sources: &opts.localcache_repos,
            flags: opts.flags,
            checks: ModeChecks::new(opts.flags, self.mode()),
            tip_checks,
            tips: phase.tips,
            deltas: phase.deltas,
            done: phase.done,
            delta_plan,
            verification,
            related,
            attachments: whole,
            attachment_run: phase.attachment_run,
            alone: phase.alone,
            taken: phase.taken,
            marking: Mutex::new(Vec::new()),
            marker_fsync,
            progress,
        };
        let mut plan = Plan::new(phase.subpaths);
        plan.queued = std::mem::take(&mut carry.queued);
        plan.attachments = std::mem::take(&mut carry.attachments);
        // Each run of the attachments is one level more. An attachment that
        // no source holds ends as an absent commit, and the plan gives the
        // error that names a commit that names it at the end of the run.
        if phase.attachment_run {
            plan.attachments.level += 1;
        }
        for root in phase.roots {
            plan.push_commit(CommitItem {
                checksum: *root,
                depth: phase.depth,
                optional: phase.attachment_run,
            });
        }

        // The pull keeps as many steps in flight as the session admits.
        let mut slots = Slots::new(source.max_outstanding());
        // The read buffers for content objects, from each source. A localcache
        // import verifies its payload through one, and a fetched payload
        // streams into the object store through one. A step takes a buffer at
        // its start and gives it back with its outcome. So a pull holds one
        // buffer for each slot, whatever the number of objects it stores. A
        // step that fails takes its buffer with it, and the failure ends the
        // pull.
        let mut buffers: Vec<Vec<u8>> = Vec::new();
        // The units of work given to a slot by this pull, for the progress
        // total.
        let mut started = carry.started;
        let earlier = marked.len();
        let ran = async {
            loop {
                while slots.has_room()
                    && let Some(item) = plan.next()
                {
                    // The load of a job is no unit of work of the progress.
                    let counted = !matches!(item, Item::Load(_));
                    let buffer = buffers.pop().unwrap_or_default();
                    slots.push(self.step(&ctx, item, buffer));
                    started += usize::from(counted);
                }
                plan.report(progress, started, !phase.last);
                let Some(outcome) = slots.next_ready().await else {
                    return plan.check_attachments();
                };
                let (step, buffer) = outcome?;
                buffers.push(buffer);
                if !matches!(step, Step::Loaded(_)) {
                    progress.object_done();
                }
                let part = match step {
                    Step::Part(commit) => Some(commit),
                    _ => None,
                };
                plan.apply(step, marked);
                // After the last part of a delta, the plan counts no part of
                // it, and the run releases the job of an attachment.
                if let Some(commit) = part
                    && !plan.delta_parts.contains_key(&commit)
                {
                    ctx.deltas.release(&commit);
                }
            }
        }
        .await;
        if let Err(e) = ran {
            // The steps that are still in flight end here. A blocking job of a
            // dropped step continues, so the run waits for each tracked job
            // that a dropped step left. The cleanup then sees each marker that
            // the run wrote. `marked` takes each such marker, whether or not
            // its step reached the plan.
            drop(slots);
            ctx.txn.settle().await;
            let marking = ctx
                .marking
                .into_inner()
                .unwrap_or_else(PoisonError::into_inner);
            marked.truncate(earlier);
            marked.extend(marking);
            return Err(e);
        }
        carry.queued = plan.queued;
        carry.attachments = plan.attachments;
        // The parents tell which commits a run completed, and give the
        // chains of the targets. A pull that follows no attachment reads
        // neither. A commit that the run took as a commit object alone stays
        // out of them.
        if whole {
            if !ctx.alone.is_empty() {
                plan.parents.retain(|commit, _| !ctx.alone.contains(commit));
            }
            if carry.parents.is_empty() {
                carry.parents = plan.parents;
            } else {
                carry.parents.extend(plan.parents);
            }
        }
        carry.started = started;
        Ok(())
    }

    /// Runs one unit of work: fetches an object and stores it.
    ///
    /// `read_buf` is the read buffer of the slot. The step returns it with the
    /// outcome, for the next step in that slot. A content object reads through
    /// it: the payload of an object from the remote, and the verification of
    /// an object from a localcache repository.
    async fn step(
        &self,
        ctx: &StepCtx<'_>,
        item: Item,
        mut read_buf: Vec<u8>,
    ) -> Result<(Step, Vec<u8>)> {
        let step = match item {
            Item::Commit(commit) => self.fetch_commit(ctx, commit).await?,
            Item::Object(name) if name.ty == ObjectType::File => {
                self.fetch_content(ctx, name, &mut read_buf).await?
            }
            Item::Object(name) => self.fetch_metadata(ctx, name).await?,
            Item::Load(commit) => {
                if let RunDeltas::Lazy(found) = ctx.deltas {
                    found.load_job(self, &commit).await?;
                }
                Step::Loaded(commit)
            }
            Item::Part(part) => {
                // A load step loaded the job of an attachment before the plan
                // queued its parts. The step holds the job until it ends.
                let loaded;
                let job = match ctx.deltas {
                    RunDeltas::Ready(jobs) => jobs.get(&part.commit),
                    RunDeltas::Lazy(found) => {
                        loaded = found.live_job(&part.commit);
                        loaded.as_deref()
                    }
                }
                .expect("a queued part belongs to a delta this pull found");
                delta::apply_job_part(
                    ctx.txn,
                    &DeltaSource::Remote(ctx.source),
                    job,
                    part.index,
                    ctx.checks,
                    ctx.progress,
                )
                .await?;
                Step::Part(part.commit)
            }
        };
        Ok((step, read_buf))
    }

    /// Fetches one commit: its detached metadata, then the object, then the
    /// checks of each requested ref that names it. The step stages the
    /// detached metadata when the commit object is here.
    ///
    /// In a run of the attachments, the step checks no signature. For an
    /// attachment that this repository holds complete, it requests no
    /// detached metadata and no object. It reads the commit object of this
    /// repository, and gives the attachments that field 2 of it names. An
    /// attachment that no source holds gives [`Step::Absent`].
    async fn fetch_commit(&self, ctx: &StepCtx<'_>, item: CommitItem) -> Result<Step> {
        let checksum = item.checksum;
        let name = ObjectName::new(checksum, ObjectType::Commit);
        if ctx.done.contains(&checksum) {
            // The commit needs no delta. The head of the delta of an
            // attachment goes here.
            ctx.deltas.release(&checksum);
            return self.done_commit(ctx, checksum).await;
        }
        if let Some(&complete) = ctx.taken.get(&checksum) {
            return self.taken_commit(ctx, checksum, complete).await;
        }
        let alone = ctx.alone.contains(&checksum);
        // Discovery checked the signatures of each commit of a chain, and kept
        // the verified `.commitmeta`: the result of the rule if the check
        // parsed it, else the bytes of the source. The step stages these bytes
        // and does not request them again.
        let (prechecked, filtered, mut known) = match ctx.delta_plan.commit_check(&checksum).await?
        {
            CommitCheck::NotChecked => (false, false, None),
            CommitCheck::Checked { detached, filtered } => (true, filtered, Some(detached)),
        };

        // The two probes of this repository, and the read of a commit that
        // it holds, run in one call on the blocking pool.
        let repo = self.clone();
        let held = ostrya_rt::unblock(move || {
            if !repo.has_object_blocking(ObjectType::Commit, &checksum)? {
                return Ok::<_, Error>(None);
            }
            let complete = repo.commit_state_blocking(&checksum)? == CommitState::Normal;
            let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &checksum)?;
            Ok(Some((complete, bytes)))
        })
        .await?;
        let complete = held.as_ref().is_some_and(|(complete, _)| *complete);
        // How the commit object reaches the object store, after the checks
        // pass. A commit that this repository holds is there already.
        let mut staging = CommitStaging::Held;
        // Detached metadata goes with its commit, and the pull fetches it
        // before the commit. The `ostree` command was observed to request the
        // pair in this order. The pull holds the bytes until the commit object
        // is here, so a commit that the remote does not hold leaves none.
        //
        // The commit bytes are shared, so the bytes of a delta job need no
        // copy.
        let (detached, bytes) = if let Some((_, bytes)) = held {
            let detached = match known.take() {
                Some(detached) => detached,
                // The pull checks no signature of an attachment, and the
                // attachment keeps the detached metadata of this repository.
                None if ctx.attachment_run && complete => None,
                None => {
                    fetch_detached_metadata(ctx.source, ctx.sources, ctx.progress, &checksum)
                        .await?
                }
            };
            (detached, Arc::new(bytes))
        } else if let Some(src) = cached_source(ctx.sources, name).await? {
            // A localcache source holds the object. The pull reads the bytes
            // from there one time. The checks read these bytes, and the write
            // after the checks hashes and stages them, in the order of the
            // fetched branches.
            let detached = match known.take() {
                Some(detached) => detached,
                None => {
                    fetch_detached_metadata(ctx.source, ctx.sources, ctx.progress, &checksum)
                        .await?
                }
            };
            let bytes = Arc::new(src.load_object_bytes(ObjectType::Commit, &checksum).await?);
            #[cfg(test)]
            super::import_seam::run(self.repo_fd());
            staging = CommitStaging::Write(Arc::clone(&bytes));
            (detached, bytes)
        } else if let Some(commit_bytes) = ctx.deltas.commit_bytes(&checksum).await? {
            // A delta carries the target commit in its superblock, and these
            // bytes come from there. The parse of the superblock verified that
            // they hash to this checksum. For an attachment, discovery wrote
            // them to its record file after that parse, and the step reads
            // them back. The write at staging verifies the checksum again.
            staging = CommitStaging::Write(Arc::clone(&commit_bytes));
            let detached = match known.take() {
                Some(detached) => detached,
                None => {
                    fetch_detached_metadata(ctx.source, ctx.sources, ctx.progress, &checksum)
                        .await?
                }
            };
            (detached, commit_bytes)
        } else {
            match fetch_remote_commit(
                ctx.source,
                ctx.sources,
                ctx.progress,
                &checksum,
                item.optional,
                false,
            )
            .await?
            {
                (detached, Some(bytes)) => {
                    ctx.progress.metadata_fetched();
                    let bytes = Arc::new(bytes);
                    staging = CommitStaging::Write(Arc::clone(&bytes));
                    (detached, bytes)
                }
                // A parent that the remote does not hold ends that chain, as a
                // source with truncated history does for a local pull. The pull
                // drops its detached metadata: this repository holds no commit
                // for it. The plan fails the pull at the end of the run if a
                // commit names the parent as an attachment. A root of a run of
                // the attachments ends here too, and the plan gives the error
                // that names a commit that names it at the end of the run.
                (_, None) if item.optional => return Ok(Step::Absent(checksum)),
                (_, None) => {
                    return Err(Error::ObjectNotFound {
                        checksum,
                        ty: ObjectType::Commit,
                    });
                }
            }
        };

        // A commit object can be as large as `MAX_METADATA_SIZE`, so the parse
        // and the format check of field 2 run on the blocking pool. The check
        // takes the entries out of the parse. The format of field 2 is checked
        // for each commit that the pull reads, also for a pull that follows no
        // attachment. A defective entry fails the pull after the checks of the
        // signatures and of the refs, and before the marker and the staging of
        // the commit. The rule also applies to an attachment that this
        // repository holds complete: a repository that the `ostree` command
        // wrote can hold a commit complete with its attachments absent. So
        // the run reads field 2 of such an attachment from the commit object
        // of this repository, and the next level takes each attachment that
        // it names.
        let shared = Arc::clone(&bytes);
        let (commit, attachments) = ostrya_rt::unblock(move || {
            let mut commit = Commit::parse(&shared)?;
            let related = std::mem::take(&mut commit.related);
            let attachments = related::checked_attachments(&checksum, related);
            Ok::<_, Error>((commit, attachments))
        })
        .await?;
        // The signature verification runs before the pull stages the commit
        // and requests its tree, so a commit that the policy refuses costs no
        // fetch of its own objects. Discovery checked each commit of a chain
        // before the transaction opened: its signatures, and the checks of
        // each requested ref that names it. The step does not check that
        // commit again. The verification reads the detached metadata that
        // this pull puts in place. That is the copy of the remote if it served
        // one, else the copy of this repository. A later verification of the
        // stored commit reads the same metadata.
        // If the verification parses the metadata, the rule of `[ex-ostrya]
        // keep-detached-related` reads that parse right after the
        // verification, and the step keeps only its result. The bytes that
        // the rule of discovery read pass as they are. The step applies the
        // rule to the other bytes that discovery kept, and to a `.commitmeta`
        // that it fetched itself.
        let detached = if prechecked {
            match known {
                None if filtered => Some(CheckedMeta::Filtered(detached)),
                _ => detached.map(CheckedMeta::Source),
            }
        } else if ctx.attachment_run {
            // The pull checks no signature of an attachment. Field 2 of the
            // commit that names the attachment holds its checksum, and the
            // checksum and the signatures of that commit cover field 2. A
            // commit that this repository does not hold is hashed against that
            // checksum when the step below stages it. A commit that this
            // repository holds was hashed when the repository stored it. A
            // target, a parent, and a commit of a chain are not in this run,
            // so each keeps the check of its role. This run has no requested
            // ref.
            detached.map(CheckedMeta::Source)
        } else {
            let detached = check_commit_signatures_filtered(
                self,
                ctx.verification,
                ctx.related,
                &checksum,
                (&bytes).into(),
                detached,
            )
            .await?;
            self.check_tips(ctx, &checksum, &commit).await?;
            detached
        };
        let attachments = attachments?;
        // The checks are the last readers of these bytes. A write keeps its
        // own reference in `staging`, so the other stagings drop the bytes
        // here.
        drop(bytes);

        // The pull writes no partial marker for a commit that this repository
        // holds complete: a pull that fails elsewhere must not demote it.
        if !complete {
            ctx.marking
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(checksum);
            ctx.txn
                .track(self.partial_marker_job(&checksum, ctx.marker_fsync))
                .await?;
        }
        // The pull stages the commit here, after its marker and before its
        // tree. The write hashes the bytes that the checks read and compares
        // the result with the requested name. So a commit stored under a wrong
        // name fails here, before the pull fetches its tree, and nothing stays
        // after the step. The marker guards a reader against a commit whose
        // tree is not yet complete. The pull clears the marker after the
        // transaction publishes.
        match staging {
            CommitStaging::Held => {}
            CommitStaging::Write(bytes) => match Arc::try_unwrap(bytes) {
                Ok(bytes) => {
                    ctx.txn
                        .write_metadata_owned(ObjectType::Commit, Some(&checksum), bytes)
                        .await?;
                }
                Err(bytes) => {
                    ctx.txn
                        .write_metadata(ObjectType::Commit, Some(&checksum), &bytes)
                        .await?;
                }
            },
        }
        // The commit object is here, so the pull stages its detached metadata
        // now. The transaction commit writes it before the ref that names the
        // commit. A verifier that reads the signatures with the commit needs
        // this order. For a commit that this repository already holds, the
        // copy of the remote replaces the copy here. That is the purpose of a
        // new read of a mutable file on each pull. An attachment that this
        // repository holds complete is the exception: the step requests no
        // copy, and the copy here stays as it is.
        //
        // The rule runs after the checks read the metadata as the remote
        // holds it: here, after the verification that parsed it, or in
        // discovery after the verification of a commit of a chain that parsed
        // it. So the rule drops `ostrya.related` from what the pull stores,
        // and the verified metadata stays whole. A dict of which the rule
        // keeps no property stages nothing, and the copy of this repository
        // stays as it is.
        if let Some(meta) = detached
            && let Some(meta) = meta.filtered(ctx.related, &checksum).await?
        {
            ctx.txn.stage_commit_detached_bytes(&checksum, meta).await?;
        }
        // Where the objects of the commit come from. A commit that is complete
        // here needs none of them: what it references is present. Its parent
        // is a different case. The depth of an earlier pull can be smaller
        // than the depth of this pull. So the chain walks on, and the step of
        // the parent decides what it needs.
        let tree = vec![
            ObjectName::new(commit.root_dirmeta, ObjectType::DirMeta),
            ObjectName::new(commit.root_dirtree, ObjectType::DirTree),
        ];
        let next = if complete || alone || ctx.flags.contains(PullFlags::COMMIT_ONLY) {
            // The head of the delta of an attachment goes here.
            ctx.deltas.release(&checksum);
            CommitNext::Nothing
        } else {
            // A delta delivers the tree: its parts, and the objects that it
            // names and hands over loose. The tree walk comes after the last
            // part. It finds each object that no part delivered and fetches it
            // loose. The head of the delta of an attachment drops the range of
            // its commit and its fallbacks here.
            ctx.deltas.commit_next(&checksum, tree)
        };
        Ok(Step::Commit(CommitOutcome {
            checksum,
            next,
            parent: commit.parent,
            attachments: if ctx.attachments && !alone {
                attachments
            } else {
                Vec::new()
            },
            marked: !complete,
        }))
    }

    /// Makes the ref-binding check and the timestamp check of each requested
    /// ref that names `checksum`.
    ///
    /// The plan fetches a commit once, so a second ref at the same commit has
    /// no step of its own for its checks.
    async fn check_tips(
        &self,
        ctx: &StepCtx<'_>,
        checksum: &Checksum,
        commit: &Commit,
    ) -> Result<()> {
        let refs: Vec<&str> = ctx
            .tips
            .get(checksum)
            .into_iter()
            .flatten()
            .map(String::as_str)
            .collect();
        check_tip_refs(self, ctx.tip_checks, checksum, commit, &refs).await
    }

    /// Runs the step of a commit that an earlier run of this pull made
    /// complete in the transaction.
    ///
    /// The step reads and parses the commit from the transaction in one call
    /// on the blocking pool. It then makes the checks of each requested ref
    /// that names the commit, unless discovery made them. It checks no
    /// signature, requests nothing, and stages nothing. The plan follows the
    /// parent of the commit under `depth`, and its attachments.
    async fn done_commit(&self, ctx: &StepCtx<'_>, checksum: Checksum) -> Result<Step> {
        let mut commit = ctx.txn.load_commit_staged_first(&checksum).await?;
        if !ctx.delta_plan.checked(&checksum) {
            self.check_tips(ctx, &checksum, &commit).await?;
        }
        // Field 2 can hold many entries, so the check runs on the blocking
        // pool.
        let related = std::mem::take(&mut commit.related);
        let attachments =
            ostrya_rt::unblock(move || related::checked_attachments(&checksum, related)).await?;
        Ok(Step::Commit(CommitOutcome {
            checksum,
            next: CommitNext::Nothing,
            parent: commit.parent,
            attachments: if ctx.attachments {
                attachments
            } else {
                Vec::new()
            },
            marked: false,
        }))
    }

    /// Runs the step of a commit that this pull took as a commit object
    /// alone, and that this run completes: a commit of the path of a
    /// revision chain operand.
    ///
    /// The step reads and parses the commit that the transaction staged,
    /// else the commit of this repository, and checks the format of its
    /// field 2, in one call on the blocking pool. It requests nothing, checks no signature, writes no marker, and
    /// stages nothing: the pull checked, marked, and staged the commit when
    /// it took it. The plan walks the tree of the commit, or applies the
    /// delta of the commit that the run holds, unless `complete` tells that
    /// this repository holds the commit complete, and records its
    /// attachments.
    async fn taken_commit(
        &self,
        ctx: &StepCtx<'_>,
        checksum: Checksum,
        complete: bool,
    ) -> Result<Step> {
        // Field 2 can hold many entries, so its check runs with the read and
        // the parse on the blocking pool.
        let (commit, attachments) = ctx
            .txn
            .load_commit_staged_first_then(&checksum, move |mut commit| {
                let related = std::mem::take(&mut commit.related);
                let attachments = related::checked_attachments(&checksum, related)?;
                Ok((commit, attachments))
            })
            .await?;
        let next = if complete {
            ctx.deltas.release(&checksum);
            CommitNext::Nothing
        } else {
            let tree = vec![
                ObjectName::new(commit.root_dirmeta, ObjectType::DirMeta),
                ObjectName::new(commit.root_dirtree, ObjectType::DirTree),
            ];
            ctx.deltas.commit_next(&checksum, tree)
        };
        Ok(Step::Commit(CommitOutcome {
            checksum,
            next,
            parent: commit.parent,
            attachments,
            marked: false,
        }))
    }

    /// Fetches one dirtree or dirmeta object and stores it. A dirtree also
    /// reports what it references, for the scan to walk on from.
    async fn fetch_metadata(&self, ctx: &StepCtx<'_>, name: ObjectName) -> Result<Step> {
        // The pull does not fetch an object that is here. It still reads a
        // dirtree: an object that it references can be missing, and the walk
        // finds that.
        if ctx.txn.is_staged(&name.checksum, name.ty)
            || self.has_object(name.ty, &name.checksum).await?
        {
            // An object that this transaction staged stays in the staging
            // directory until the transaction publishes. So the read looks in
            // the staged set before `objects/`.
            return self
                .walked(name, || ctx.txn.load_dirtree_staged_first(&name.checksum))
                .await;
        }
        if let Some(src) = cached_source(ctx.sources, name).await? {
            // The pull reads the object from the localcache source one time.
            // The write hashes these bytes and compares the result with the
            // requested name, and the walk reads the same bytes. So a source
            // that changes after the read cannot pass the hash or change the
            // walk.
            let bytes = src.load_object_bytes(name.ty, &name.checksum).await?;
            #[cfg(test)]
            super::import_seam::run(self.repo_fd());
            ctx.txn
                .write_metadata(name.ty, Some(&name.checksum), &bytes)
                .await?;
            return match name.ty {
                ObjectType::DirTree => Ok(Step::DirTree(name.checksum, DirTree::parse(&bytes)?)),
                _ => Ok(Step::Done),
            };
        }
        let path = object_path(&name.checksum, name.ty);
        let bytes = ctx
            .source
            .read_found(&path, Priority::High, MAX_METADATA_SIZE)
            .await?
            .ok_or(Error::ObjectNotFound {
                checksum: name.checksum,
                ty: name.ty,
            })?;
        // The write path hashes the bytes and compares the result with the
        // requested name, so a substituted object fails here.
        ctx.txn
            .write_metadata(name.ty, Some(&name.checksum), &bytes)
            .await?;
        ctx.progress.metadata_fetched();
        match name.ty {
            ObjectType::DirTree => Ok(Step::DirTree(name.checksum, DirTree::parse(&bytes)?)),
            _ => Ok(Step::Done),
        }
    }

    /// Returns the step of a stored metadata object. A dirtree reports itself,
    /// for the plan to walk on from. Any other object is a leaf, so the method
    /// calls `load` only for a dirtree.
    async fn walked<F>(&self, name: ObjectName, load: impl FnOnce() -> F) -> Result<Step>
    where
        F: Future<Output = Result<DirTree>>,
    {
        if name.ty != ObjectType::DirTree {
            return Ok(Step::Done);
        }
        Ok(Step::DirTree(name.checksum, load().await?))
    }

    /// Fetches one content object and stores it.
    async fn fetch_content(
        &self,
        ctx: &StepCtx<'_>,
        name: ObjectName,
        read_buf: &mut Vec<u8>,
    ) -> Result<Step> {
        if ctx.txn.is_staged(&name.checksum, ObjectType::File)
            || self.has_object(ObjectType::File, &name.checksum).await?
        {
            return Ok(Step::Done);
        }
        if let Some(src) = cached_source(ctx.sources, name).await? {
            self.import_from(
                ctx.txn,
                src,
                name,
                ctx.flags | PullFlags::UNTRUSTED,
                read_buf,
            )
            .await?;
            return Ok(Step::Done);
        }
        // The pull requests a content object as `.filez`, whatever the remote
        // stores on its disk. The framed, deflated form is the one form that an
        // HTTP client can read.
        let path = object_path(&name.checksum, ObjectType::File);
        let fetcher = match ctx.source.transfer() {
            Transfer::Http(fetcher) => fetcher,
            Transfer::Stream(stream) => {
                // A `.filez` has no whole read. The header read caps its header,
                // and the size that the header declares caps its payload.
                let body = stream
                    .get(&path, u64::MAX)
                    .await?
                    .ok_or(Error::ObjectNotFound {
                        checksum: name.checksum,
                        ty: name.ty,
                    })?;
                // The stream source takes no write permit. The session streams
                // one body at a time, and the depth of the pipeline bounds the
                // stores that finish after the end of their body. If the step
                // took a permit here, the permit holds the one reader of the
                // session while other stores finish.
                self.store_content(ctx, &name.checksum, body, read_buf)
                    .await
                    .map_err(session_error)?;
                ctx.progress.content_fetched();
                return Ok(Step::Done);
            }
        };
        // If a body fails in transit, the pull fetches it again from the
        // start, and the retry count of the fetcher pays for it. The write that
        // failed with it stages nothing, because an object is staged only
        // after the checksum comparison. The write removes its temp file when
        // it fails.
        let mut refetch = fetcher.refetching(FetchRequest {
            priority: Priority::Low,
            ..FetchRequest::path(&path)
        });
        loop {
            let body = match refetch.fetch().await {
                Ok(Fetched::Body(body)) => body,
                Ok(Fetched::NotModified) => {
                    return Err(Error::Fetch(format!(
                        "{path}: the remote answered 304 to an unconditional request"
                    )));
                }
                Err(e) => return Err(object_not_found(e.into(), name)),
            };
            // The step takes the write permit before it reads the body. A step
            // that waits for a permit did not ask the connection for bytes yet,
            // so the progress window of the fetcher does not run against it.
            // The permit covers the whole body: the header read, the payload,
            // and the end-of-stream read. The step releases it before a refetch
            // waits for its delay.
            let permit = ctx.writes.acquire(Priority::Normal).await;
            let stored = self
                .store_content(ctx, &name.checksum, body, read_buf)
                .await;
            drop(permit);
            match stored {
                Ok(()) => {
                    ctx.progress.content_fetched();
                    return Ok(Step::Done);
                }
                Err(e) => refetch.retry(e).await?,
            }
        }
    }

    /// Stores one fetched content object under the requested name.
    ///
    /// The payload streams through `read_buf`, the buffer of the slot, so the
    /// objects that a slot stores share one allocation.
    async fn store_content<R: AsyncRead + Unpin>(
        &self,
        ctx: &StepCtx<'_>,
        expected: &Checksum,
        body: R,
        read_buf: &mut Vec<u8>,
    ) -> Result<()> {
        let (header, declared, framed_header, body) = read_archive_header(body).await?;
        let FileHeader {
            uid,
            gid,
            mode,
            symlink_target: _,
            xattrs,
        } = header.clone();
        let meta = FileMeta {
            uid,
            gid,
            mode,
            xattrs,
        };
        // The mode checks of a local pull, over the metadata in the header that
        // arrives with the object.
        ctx.checks.check(expected, &meta)?;
        store_filez_payload(
            ctx.txn,
            expected,
            &header,
            &meta,
            declared,
            &framed_header,
            body,
            read_buf,
        )
        .await
    }
}

/// What a pull fetched into its transaction, for the transaction commit.
struct FetchedPull {
    txn: Transaction,
    /// The refs to write, and the commit each names.
    targets: Vec<(String, Checksum)>,
    /// The base commit of the one operand of a pull with a
    /// [`hold_ref`](PullOptions::hold_ref). `None` for a pull with no hold
    /// ref.
    base: Option<Checksum>,
    /// The `summary` and `summary.sig` of the remote, which a mirror pull of
    /// every ref copies. Each other pull keeps neither.
    summary: Option<Vec<u8>>,
    signature: Option<Vec<u8>>,
    /// The path of each revision chain operand, for [`PullReport::chains`].
    chains: Vec<(String, ResolvedRevChain)>,
    /// The commits whose markers stay after the transaction commits: the
    /// commits that the pull marked and did not complete. The set is empty
    /// for a pull with no revision chain operand.
    kept: HashSet<Checksum>,
}

/// A revision chain operand of a pull from a remote, of a pull from a
/// local repository that reads the names of a remote, or of the pull from
/// one candidate of a collection pull.
#[derive(Clone)]
pub(super) struct OperandPath {
    /// The operand as [`PullOptions::refs`] holds it.
    pub(super) operand: String,
    /// The target of the head of the operand. The pull writes the ref of
    /// this target at the base commit.
    pub(super) target: String,
    /// The position of the target of the head, with the base commit, in the
    /// targets of the pull.
    pub(super) tip: usize,
    /// `true` if the head is a `CHECKSUM` with no ref.
    pub(super) bare: bool,
    /// `true` if no operand with no entry names the target of the head. The
    /// pull then takes the base commit as a commit object alone, unless
    /// another target names the same commit.
    pub(super) alone: bool,
    /// The entries of the operand, in the order of the path.
    pub(super) entries: Vec<String>,
}

/// How the walk of a revision chain gets the commit of a step.
#[derive(Clone, Copy, PartialEq, Eq)]
enum StepOrigin {
    /// The runs of the pull before the walk took the commit: a requested
    /// tip, or a commit that the transaction staged.
    Staged,
    /// This repository holds the commit complete.
    HeldComplete,
    /// This repository holds the commit partial.
    HeldPartial,
    /// A localcache repository or the remote gives the commit.
    Fetched,
}

/// A commit of a path that the walk read. The walk reads the commit object
/// again from its transaction or from this repository.
struct WalkedCommit {
    /// The detached metadata that the callback gets at a later step of the
    /// commit. `None` if the commit has none, or if
    /// [`keeps_detached`](ChainWalk::keeps_detached) is `false`.
    detached: Option<Arc<Vec<u8>>>,
}

/// The walk of the paths of the revision chain operands of a pull from a
/// remote.
///
/// The walk runs after the run of the targets, in the transaction of the
/// pull. The base of each path is a target, so the run of the targets
/// fetched it and made the checks of a tip. The walk fetches the commit
/// object of each step and its `.commitmeta`, and no other object. It checks
/// the hash, the parse, and field 2 of each commit, and no signature and no
/// binding.
///
/// With one path, the walk drops the commit object and the detached metadata
/// of a step before the next step, so it holds the bytes of one step at a
/// time. With two or more paths and a callback, it keeps the raw detached
/// metadata of each step until it ends, because a later path can reach the
/// same commit. A `.commitmeta` has at most [`MAX_METADATA_SIZE`] bytes, and
/// their sum has no limit.
struct ChainWalk<'a> {
    repo: &'a Repo,
    txn: &'a Transaction,
    source: &'a RemoteSource,
    /// The localcache repositories of the pull.
    sources: &'a [Repo],
    related: RelatedRule,
    progress: &'a PullCounters,
    /// The callback of [`PullOptions::on_step`].
    on_step: Option<&'a mut StepFn>,
    /// The commits that the runs before the walk took: the requested tips,
    /// and the commits of the levels of the static deltas. Each run fetched,
    /// checked, and staged the `.commitmeta` of such a commit, and marked it
    /// if this repository does not hold it complete.
    taken: HashSet<Checksum>,
    /// Each commit of a step that the walk read, so a step that two operands
    /// share costs one read.
    walked: HashMap<Checksum, WalkedCommit>,
    /// `true` if the walk keeps the detached metadata of each step for a
    /// later step of the same commit: the pull has a callback, and more than
    /// one path. A path names each commit one time, because field 2 cannot
    /// make a cycle.
    keeps_detached: bool,
    /// The commits whose `.commitpartial` marker the pull wrote.
    marked: &'a mut Vec<Checksum>,
    marker_fsync: bool,
    /// The units of work that the pull started, for the progress total.
    started: usize,
}

impl ChainWalk<'_> {
    /// Walks the path of each operand of `paths`, one after the other, and
    /// returns the path of each operand. The pull sets the state of each
    /// commit of a path after its last run, so each state in the result is
    /// [`CommitState::Partial`] until then.
    ///
    /// `targets` holds the base commit of each path, at the position that
    /// the path holds. `place` gives the ref of a named head.
    async fn run(
        &mut self,
        paths: &[OperandPath],
        targets: &[(String, Checksum)],
        place: RefPlace<'_>,
    ) -> Result<Vec<(String, ResolvedRevChain)>> {
        let mut chains = Vec::with_capacity(paths.len());
        for path in paths {
            let base_commit = targets[path.tip].1;
            let base = if path.bare {
                RevChainBase::Checksum(base_commit)
            } else {
                RevChainBase::Ref(place.named(&path.target))
            };
            // The walk reads field 2 of the base from the transaction, where
            // the run of the targets staged it.
            let mut commit = self.txn.load_commit_staged_first(&base_commit).await?;
            let mut current = base_commit;
            let mut steps = Vec::with_capacity(path.entries.len());
            for (index, entry) in path.entries.iter().enumerate() {
                // Field 2 can hold many entries, so the lookup runs on the
                // blocking pool.
                let from = current;
                let name = entry.clone();
                let next = ostrya_rt::unblock(move || {
                    rev_chain::select_entry(index, &from, commit, &name)
                })
                .await
                .map_err(|err| rev_chain::with_chain_text(err, &path.operand))?;
                let next_commit = self.step(&path.operand, index, entry, next).await?;
                steps.push(RevChainStep {
                    entry: entry.clone(),
                    commit: next,
                    state: CommitState::Partial,
                });
                current = next;
                commit = next_commit;
            }
            chains.push((
                path.operand.clone(),
                ResolvedRevChain {
                    base,
                    base_commit,
                    base_state: CommitState::Partial,
                    steps,
                    commit: current,
                },
            ));
        }
        Ok(chains)
    }

    /// Gets the commit `commit` of the step `index`, the entry `entry` of the
    /// operand `chain`, checks it, gives it to the callback, and marks and
    /// stages it. Returns the parsed commit.
    ///
    /// A commit that an earlier step of the walk read costs no request and no
    /// write, and the callback gets it again.
    async fn step(
        &mut self,
        chain: &str,
        index: usize,
        entry: &str,
        commit: Checksum,
    ) -> Result<Commit> {
        if let Some(walked) = self.walked.get(&commit) {
            let detached = walked.detached.clone();
            // The transaction staged the commit object, or this repository
            // holds it.
            let bytes = self.txn.load_commit_bytes_staged_first(&commit).await?;
            let (bytes, parsed, dict) =
                check_step(commit, bytes, detached.as_ref(), false, true).await?;
            self.call(chain, index, entry, commit, &bytes, dict.as_ref())?;
            return Ok(parsed);
        }
        self.started += 1;
        self.progress
            .report(u32::try_from(self.started).unwrap_or(u32::MAX), true);
        let (bytes, detached, origin) = self.get(commit).await?;
        let detached = detached.map(Arc::new);
        let calls = self.on_step.is_some();
        let (bytes, parsed, dict) = check_step(
            commit,
            bytes,
            detached.as_ref().filter(|_| calls),
            origin == StepOrigin::Fetched,
            calls,
        )
        .await?;
        self.call(chain, index, entry, commit, &bytes, dict.as_ref())?;
        // The pull writes no partial marker for a commit that this repository
        // holds complete, and the runs before the walk marked a commit that
        // they took. Each other commit gets its marker before its stage.
        let stages = matches!(origin, StepOrigin::HeldPartial | StepOrigin::Fetched);
        if stages {
            self.marked.push(commit);
            self.txn
                .track(self.repo.partial_marker_job(&commit, self.marker_fsync))
                .await?;
        }
        // The check above hashed the fetched bytes, so the stage takes them as
        // they are.
        if origin == StepOrigin::Fetched {
            self.txn
                .stage_metadata(commit, ObjectType::Commit, bytes)
                .await?;
        }
        // The walk keeps the copy that the callback gets for a later step of
        // the same commit. With no copy to keep, the stage below takes the
        // bytes as they are.
        let kept = detached.clone().filter(|_| self.keeps_detached);
        // The copy of the source replaces the copy of this repository, as
        // for a tip. The rule of `[ex-ostrya] keep-detached-related` runs on
        // the copy that the pull stages. If the check parsed the copy for the
        // callback, the rule reads that parse.
        if stages && let Some(meta) = detached {
            let meta = Arc::unwrap_or_clone(meta);
            let meta = match dict {
                Some(dict) if self.related.drop_related => {
                    let rule = self.related;
                    ostrya_rt::unblock(move || rule.apply_parsed(&commit, meta, dict)).await?
                }
                _ => {
                    CheckedMeta::Source(meta)
                        .filtered(self.related, &commit)
                        .await?
                }
            };
            if let Some(meta) = meta {
                self.txn.stage_commit_detached_bytes(&commit, meta).await?;
            }
        }
        self.progress.object_done();
        self.walked.insert(commit, WalkedCommit { detached: kept });
        Ok(parsed)
    }

    /// Gets the bytes of the commit object `commit` and its `.commitmeta`,
    /// and tells where the commit comes from.
    ///
    /// The `.commitmeta` of a commit that the runs before the walk took, or
    /// that the transaction staged, or that this repository holds complete,
    /// is read only for the callback. The pull requests nothing for such a
    /// commit. The read takes the copy that the transaction staged first,
    /// and else the copy of this repository. For a commit that this
    /// repository holds partial, the pull requests the `.commitmeta` again.
    async fn get(&self, commit: Checksum) -> Result<(Vec<u8>, Option<Vec<u8>>, StepOrigin)> {
        let calls = self.on_step.is_some();
        if self.taken.contains(&commit) || self.txn.is_staged(&commit, ObjectType::Commit) {
            let bytes = self.txn.load_commit_bytes_staged_first(&commit).await?;
            let detached = if !calls {
                None
            } else if let Some(staged) = self.txn.staged_commit_detached_bytes(&commit).await? {
                Some(staged)
            } else {
                self.repo
                    .held_object_bytes(ObjectType::CommitMeta, &commit)
                    .await?
            };
            return Ok((bytes, detached, StepOrigin::Staged));
        }
        // The two probes of this repository, and the read of a commit that it
        // holds, run in one call on the blocking pool.
        let repo = self.repo.clone();
        let held = ostrya_rt::unblock(move || {
            if !repo.has_object_blocking(ObjectType::Commit, &commit)? {
                return Ok::<_, Error>(None);
            }
            let complete = repo.commit_state_blocking(&commit)? == CommitState::Normal;
            let bytes = repo.load_object_bytes_blocking(ObjectType::Commit, &commit)?;
            Ok(Some((complete, bytes)))
        })
        .await?;
        match held {
            Some((true, bytes)) => {
                let detached = if calls {
                    self.repo
                        .held_object_bytes(ObjectType::CommitMeta, &commit)
                        .await?
                } else {
                    None
                };
                Ok((bytes, detached, StepOrigin::HeldComplete))
            }
            Some((false, bytes)) => {
                let detached =
                    fetch_detached_metadata(self.source, self.sources, self.progress, &commit)
                        .await?;
                Ok((bytes, detached, StepOrigin::HeldPartial))
            }
            None => {
                let name = ObjectName::new(commit, ObjectType::Commit);
                if let Some(src) = cached_source(self.sources, name).await? {
                    let detached =
                        fetch_detached_metadata(self.source, self.sources, self.progress, &commit)
                            .await?;
                    let bytes = src.load_object_bytes(ObjectType::Commit, &commit).await?;
                    return Ok((bytes, detached, StepOrigin::Fetched));
                }
                match fetch_remote_commit(
                    self.source,
                    self.sources,
                    self.progress,
                    &commit,
                    false,
                    true,
                )
                .await?
                {
                    (detached, Some(bytes)) => {
                        self.progress.metadata_fetched();
                        Ok((bytes, detached, StepOrigin::Fetched))
                    }
                    (_, None) => Err(Error::ObjectNotFound {
                        checksum: commit,
                        ty: ObjectType::Commit,
                    }),
                }
            }
        }
    }

    /// Gives the step to the callback, if the pull has one.
    ///
    /// # Errors
    ///
    /// [`Error::RevChainStepRefused`] if the callback refuses the step.
    fn call(
        &mut self,
        chain: &str,
        index: usize,
        entry: &str,
        commit: Checksum,
        bytes: &[u8],
        detached: Option<&Value>,
    ) -> Result<()> {
        call_step(
            self.on_step.as_deref_mut(),
            chain,
            index,
            entry,
            commit,
            bytes,
            detached,
        )
    }
}

/// Gives the step `index` of the revision chain operand `chain` to the
/// callback `on_step`, if the pull has one. The step selects `commit` by the
/// entry `entry`. `bytes` is the commit object, and `detached` its parsed
/// detached metadata.
///
/// # Errors
///
/// [`Error::RevChainStepRefused`] if the callback refuses the step. The error
/// keeps the error of the callback as its source.
pub(super) fn call_step(
    on_step: Option<&mut StepFn>,
    chain: &str,
    index: usize,
    entry: &str,
    commit: Checksum,
    bytes: &[u8],
    detached: Option<&Value>,
) -> Result<()> {
    let Some(on_step) = on_step else {
        return Ok(());
    };
    let step = PullStep {
        chain,
        step: index,
        entry,
        commit,
        commit_bytes: bytes,
        detached,
    };
    on_step(&step).map_err(|cause| Error::RevChainStepRefused {
        chain: chain.to_owned(),
        step: index,
        commit,
        entry: entry.to_owned(),
        cause,
    })
}

/// Checks the commit object `bytes` of a step of a revision chain, and
/// returns `bytes`, the parsed commit, and the parsed detached metadata
/// `detached`.
///
/// If `hash` is `true`, the bytes must hash to `commit`. The commit must
/// parse, and each entry of its field 2 must have a name and a checksum of
/// 32 bytes. The detached metadata is parsed if `parse_detached` is `true`,
/// and a zero-length file reads as `None`. The checks run in one call on the
/// blocking pool.
///
/// # Errors
///
/// - [`Error::ChecksumMismatch`] if the bytes do not hash to `commit`.
/// - [`Error::Core`] if the commit or the detached metadata does not parse.
/// - [`Error::InvalidRelations`] if an entry of field 2 is defective.
async fn check_step(
    commit: Checksum,
    bytes: Vec<u8>,
    detached: Option<&Arc<Vec<u8>>>,
    hash: bool,
    parse_detached: bool,
) -> Result<(Vec<u8>, Commit, Option<Value>)> {
    let detached = detached.cloned();
    ostrya_rt::unblock(move || {
        let detached = detached.as_deref().map(Vec::as_slice);
        let (parsed, dict) = check_step_blocking(&commit, &bytes, detached, hash, parse_detached)?;
        Ok((bytes, parsed, dict))
    })
    .await
}

/// Runs the checks of [`check_step`] on the calling thread, and returns the
/// parsed commit and the parsed detached metadata.
///
/// A caller on the executor calls it on the blocking pool.
///
/// # Errors
///
/// The errors of [`check_step`].
pub(super) fn check_step_blocking(
    commit: &Checksum,
    bytes: &[u8],
    detached: Option<&[u8]>,
    hash: bool,
    parse_detached: bool,
) -> Result<(Commit, Option<Value>)> {
    if hash {
        super::check_hash(commit, bytes)?;
    }
    let parsed = Commit::parse(bytes)?;
    related::borrowed_attachments(commit, &parsed.related)?;
    let dict = match detached {
        Some(detached) if parse_detached => crate::commit::parse_detached_metadata(detached)?,
        _ => None,
    };
    Ok((parsed, dict))
}

/// Returns `endpoint` with the request limit `max_outstanding` of the caller,
/// and the options of a stream session to it.
///
/// A limit of the caller replaces the limit of the endpoint. The pull keeps as
/// many steps in flight as the session admits.
pub(super) fn session_options(
    endpoint: Endpoint,
    max_outstanding: Option<usize>,
) -> (Endpoint, StreamSessionOptions) {
    match endpoint {
        Endpoint::Http(mut http) => {
            if let Some(n) = max_outstanding {
                http.max_outstanding = n;
            }
            (Endpoint::Http(http), StreamSessionOptions::default())
        }
        ssh @ Endpoint::Ssh { .. } => (
            ssh,
            StreamSessionOptions {
                agent: None,
                max_outstanding,
            },
        ),
        #[cfg(feature = "s3")]
        Endpoint::S3(mut s3) => {
            if let Some(n) = max_outstanding {
                s3.http.max_outstanding = n;
            }
            (Endpoint::S3(s3), StreamSessionOptions::default())
        }
        // `connect` refuses each other endpoint.
        other => (other, StreamSessionOptions::default()),
    }
}

/// Opens the session of a pull to `endpoint`.
///
/// Over ssh, the session takes the options `stream`. Over HTTP, the options
/// of the endpoint give the request limit, and `stream` must be the default.
///
/// An S3 endpoint gives an HTTP session whose fetcher signs each request,
/// and the bucket client of the repository over the same fetcher, which
/// reads the files at its root. An S3 endpoint has the rules of an HTTP
/// endpoint for `stream`.
pub(super) async fn connect(
    endpoint: Endpoint,
    stream: StreamSessionOptions,
) -> Result<Connection> {
    match endpoint {
        Endpoint::Http(http) => PullSession::connect(Endpoint::Http(http), stream)
            .await
            .map(Connection::from)
            .map_err(http_error),
        ssh @ Endpoint::Ssh { .. } => Ok(PullSession::connect(ssh, stream).await?.into()),
        #[cfg(feature = "s3")]
        Endpoint::S3(s3) => {
            let fetcher = s3_fetcher(&s3, stream).await?;
            // The bucket client shares the fetcher of the session, so the
            // pull builds one fetcher.
            let bucket = crate::remote::s3::Bucket::from_fetcher(&s3, fetcher.clone());
            Ok(Connection {
                session: PullSession::Http(fetcher),
                bucket: Some(bucket),
            })
        }
        _ => Err(crate::endpoint::neither_ssh_nor_http("a pull")),
    }
}

/// Opens the local repository at `path`, relative to the current working
/// directory, in the strict open mode of
/// [`Repo::open_at_strict`]. The open reads no remotes directory of the
/// repository. Blocks the calling thread.
///
/// # Errors
///
/// - The errors of [`Repo::open_at_strict`].
pub(super) fn open_local_blocking(path: std::path::PathBuf) -> Result<Repo> {
    let root = RepoDir::open_root(rustix::fs::CWD, &path)?;
    Repo::open_strict_blocking(root, path)
}

/// Opens the local repository at `path` with [`open_local_blocking`], and
/// reads `summary.sig` and then `summary` at its root, in one job on the
/// blocking pool.
///
/// Returns the bytes of `summary` and of `summary.sig`, in this order. An
/// absent file is `None`. The call does not check the signature.
///
/// # Errors
///
/// - The errors of [`open_local_blocking`].
/// - [`Error::InvalidFormat`] if a file is a symlink, is not a regular file,
///   or is larger than the cap of the summary.
/// - [`Error::Io`] if a file cannot be opened or read.
async fn read_local_summary_files(
    path: std::path::PathBuf,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    ostrya_rt::unblock(move || {
        let src = open_local_blocking(path)?;
        let root = src.root_dir();
        let signature = crate::summary::read_root_file_blocking(root, RootFile::SummarySig.name())?;
        let summary = crate::summary::read_root_file_blocking(root, RootFile::Summary.name())?;
        Ok((summary, signature))
    })
    .await
}

/// Builds the signed fetcher of a pull from the bucket repository of `s3`.
///
/// The fetcher takes the options that `S3Endpoint::pull_options` gives, and
/// `stream` has the rules of an HTTP endpoint. The fetcher is the fetcher
/// that [`PullSession::connect`] builds for an S3 endpoint. The call sends no
/// request.
#[cfg(feature = "s3")]
pub(super) async fn s3_fetcher(
    s3: &crate::remote::s3::S3Endpoint,
    stream: StreamSessionOptions,
) -> Result<Fetcher> {
    let options = s3.pull_options().map_err(http_error)?;
    // The future is boxed, so that the future of an ssh connect does not
    // hold the construction of the fetcher.
    let session = Box::pin(PullSession::connect(Endpoint::Http(options), stream))
        .await
        .map_err(http_error)?;
    let PullSession::Http(fetcher) = session else {
        unreachable!("an HTTP endpoint opens an HTTP session");
    };
    Ok(fetcher)
}

/// Makes the checks of [`Repo::pull_with_session`] over `opts`, and returns
/// the parsed subpaths and the index of the list of static deltas.
///
/// Each check reads `opts` alone, so a refusal sends no request and opens no
/// transaction. The call takes the list out of `opts`, as
/// [`take_static_deltas`] states.
async fn check_session_pull(opts: &mut PullOptions) -> Result<(Option<Subpaths>, Option<Edges>)> {
    let subpaths = Subpaths::parse(&opts.subpaths)?;
    check_depth(opts.depth)?;
    check_remote_option(opts)?;
    check_static_deltas(opts)?;
    if opts.refs.is_empty() {
        return Err(no_refs());
    }
    check_remote_operands(opts)?;
    check_rev_chain_operands(&opts.refs, opts)?;
    check_hold_ref(&opts.refs, opts)?;
    if opts.verify != PullVerify::default() {
        return Err(Error::InvalidInput(
            "a pull with a session takes its signature policy from its trust, and \
             takes no verify option"
                .into(),
        ));
    }
    if opts.trust_group.is_some() {
        return Err(Error::InvalidInput(
            "a pull with a session takes its signature policy from its trust, and \
             takes no trust group"
                .into(),
        ));
    }
    if opts.max_outstanding_fetches.is_some() {
        return Err(Error::InvalidInput(
            "a pull with a session takes its request limit from the session, and \
             takes no max_outstanding_fetches option"
                .into(),
        ));
    }
    if opts.overrides != EndpointOverrides::default() {
        return Err(Error::InvalidInput(
            "a pull with a session takes its server from the session, and takes \
             no endpoint overrides"
                .into(),
        ));
    }
    let edges = take_static_deltas(opts).await?;
    Ok((subpaths, edges))
}

/// Returns the refusal of a pull with a session that names no ref.
fn no_refs() -> Error {
    Error::InvalidInput("a pull with a session needs at least one ref name".into())
}

/// How a pull gets the commit of one name.
pub(super) enum Resolved {
    /// From the summary, else, with no summary verification, from a ref file
    /// of the source. The value is the collection id and the ref name of an
    /// `@ID:NAME` operand.
    Lookup(Option<(String, String)>),
    /// From a `REF@CHECKSUM` operand.
    At(Checksum),
    /// From a `CHECKSUM` operand, which has no ref.
    Bare(Checksum),
}

/// The refs that a pull from a remote takes if
/// [`refs`](PullOptions::refs) is empty, or the refs of a collection pull.
#[derive(Clone, Copy)]
pub(super) enum Wanted<'a> {
    /// No other ref. [`Repo::pull_with_session`] refuses an empty list.
    Named,
    /// Under [`MIRROR`](PullFlags::MIRROR), each ref of the summary of the
    /// remote. Otherwise, the refs of the `branches` key of the remote
    /// section of this name and the refs of the summary that the
    /// `pull-branches` key of that section selects.
    Config {
        /// The name of the remote.
        remote: &'a str,
        /// The key `collection-id` of the remote section, for the
        /// collection-binding check of a commit that an operand names with
        /// no ref. `None` for a section with no such key, and for a pull
        /// with no such operand.
        commit_collection: Option<&'a str>,
    },
    /// The refs of a collection pull, each at the commit that the pull
    /// selected, and the paths of the revision chain operands whose bases
    /// are among them. The pull reads no ref of the remote, and does not read
    /// [`refs`](PullOptions::refs).
    Pinned(&'a Pinned<'a>),
}

/// The state that every step of one pull shares.
struct StepCtx<'a> {
    txn: &'a Transaction,
    source: &'a RemoteSource,
    /// The write throttle: the number of fetched content objects that stream
    /// into the object store at once.
    writes: Arc<Gate>,
    /// The repositories that the pull reads for an object before the network,
    /// in order.
    sources: &'a [Repo],
    flags: PullFlags,
    /// The mode checks for each content object that this pull writes, on each
    /// path: a loose fetch, a localcache import, or the parts of a static
    /// delta.
    checks: ModeChecks,
    /// The checks of each requested ref: the ref-binding check, the timestamp
    /// check that the pull resolved before discovery, and the place of the
    /// pulled refs, where the timestamp check reads the current tip of a ref.
    tip_checks: TipChecks<'a>,
    /// The requested refs of each tip commit, for the binding check and the
    /// timestamp check. A commit with no entry is a parent under `depth`,
    /// which no ref names. The map is empty in the run of a level of
    /// intermediate commits.
    tips: &'a HashMap<Checksum, Vec<String>>,
    /// The static delta that delivers each commit of this run, if the remote
    /// publishes one. The pull fetches a commit with no entry object by
    /// object.
    deltas: RunDeltas<'a>,
    /// The commits that an earlier run of this pull made complete in the
    /// transaction. The step stages nothing for them and checks no signature
    /// again.
    done: &'a HashSet<Checksum>,
    /// The checks that discovery made on the commit of each step of a chain.
    delta_plan: &'a DeltaPlan,
    /// The signature policy of this pull. The pull verifies each commit of a
    /// step before it stages its bytes, except in the run of the
    /// attachments.
    verification: &'a Verification,
    /// The rule of `[ex-ostrya] keep-detached-related` of this repository. It
    /// applies to the detached metadata that this pull stores, after the
    /// checks of the commit pass.
    related: RelatedRule,
    /// `true` if the pull follows the attachments of each commit that it
    /// reads: a pull that is not commit-only and has no subpath.
    attachments: bool,
    /// `true` for a run of the attachments, one for each level. Each commit
    /// of that run is an attachment alone, and the step checks no signature
    /// of it.
    attachment_run: bool,
    /// The commits that the step takes as commit objects alone: the base
    /// commits of the revision chain operands that no other target names.
    /// The step follows no tree and no attachment of such a commit.
    alone: &'a HashSet<Checksum>,
    /// The commits that this pull took as commit objects alone, and that a
    /// step of this run completes from the copy that the pull holds. The
    /// value is `true` for a commit that this repository holds complete.
    taken: &'a HashMap<Checksum, bool>,
    /// The commits whose `.commitpartial` marker a step of this run writes. A
    /// step adds the commit before it starts the write of the marker, and the
    /// write is a tracked job of the transaction. A failed run waits for the
    /// tracked jobs of its dropped steps before it reads the list. So it
    /// hands each marker that it wrote to the cleanup, also the marker of a
    /// step that failed or that the run dropped in flight.
    marking: Mutex<Vec<Checksum>>,
    /// The `fsync` rule of the transaction for the markers that a step
    /// writes.
    marker_fsync: bool,
    /// The live counters of the pull.
    progress: &'a PullCounters,
}

/// The commits of one run of the plan, and how the pull fetches them.
struct Phase<'a> {
    /// The commits that the run starts from.
    roots: &'a [Checksum],
    /// The requested refs of each tip commit, as [`StepCtx`] holds them.
    tips: &'a HashMap<Checksum, Vec<String>>,
    /// The number of parents to follow from each root, `-1` for all of them.
    depth: i32,
    /// The subpaths of the walk. `None` walks every tree whole.
    subpaths: Option<Subpaths>,
    /// The static delta of each commit of this run.
    deltas: RunDeltas<'a>,
    /// The commits that an earlier run made complete in the transaction.
    done: &'a HashSet<Checksum>,
    /// `true` for the last run of the pull. The scanning state of the pull
    /// ends with that run. A pull that follows attachments has no such run:
    /// a run of the attachments does not know if a level follows it, so the
    /// pull ends the scanning state after the last level.
    last: bool,
    /// `true` for a run of the attachments, as [`StepCtx`] holds it.
    attachment_run: bool,
    /// The commits that the run takes as commit objects alone, as
    /// [`StepCtx`] holds them.
    alone: &'a HashSet<Checksum>,
    /// The commits that the run completes from the copy that the pull
    /// holds, as [`StepCtx`] holds them.
    taken: &'a HashMap<Checksum, bool>,
}

/// The static deltas of one run of the plan.
#[derive(Clone, Copy)]
enum RunDeltas<'a> {
    /// The jobs that the pull parsed before the run: the jobs of a level of
    /// intermediate commits, or of the targets. They live for the run.
    Ready(&'a HashMap<Checksum, DeltaJob>),
    /// The deltas of the attachments of one level. The step of a commit
    /// reads the head of its delta. A load step parses the job just before
    /// the parts, and the run releases the job after the last part. The plan
    /// loads at most [`PART_CAP`] jobs at a time.
    Lazy(&'a AttachmentDeltas),
}

impl RunDeltas<'_> {
    /// Returns the commit bytes that the delta of `commit` carries, or `None`
    /// if the commit has no delta. For an attachment, the call reads them from
    /// the record file of the search.
    ///
    /// # Errors
    ///
    /// [`Error::Io`] if the record file cannot be read.
    async fn commit_bytes(self, commit: &Checksum) -> Result<Option<Arc<Vec<u8>>>> {
        match self {
            RunDeltas::Ready(jobs) => Ok(jobs.get(commit).map(|job| Arc::clone(&job.commit_bytes))),
            RunDeltas::Lazy(found) => Ok(found.commit_bytes(commit).await?.map(Arc::new)),
        }
    }

    /// Returns how the objects of `commit` reach this repository: by its
    /// delta, or by the walk from `tree` if the commit has no delta. For an
    /// attachment, the head of the delta then drops the range of its commit
    /// and its fallbacks, and a delta with no part drops its head.
    fn commit_next(self, commit: &Checksum, tree: Vec<ObjectName>) -> CommitNext {
        let delta = match self {
            RunDeltas::Ready(jobs) => jobs
                .get(commit)
                .map(|job| (job.parts(), job.fallbacks(), false)),
            RunDeltas::Lazy(found) => found
                .take_commit_delta(commit)
                .map(|(parts, fallbacks)| (parts, fallbacks, true)),
        };
        match delta {
            Some((parts, fallbacks, lazy)) => CommitNext::Delta {
                parts,
                fallbacks,
                tree,
                lazy,
            },
            None => CommitNext::Scan(tree),
        }
    }

    /// Releases the job and the head of the delta of `commit`: after its last
    /// part, or in the step of a commit that needs no delta. The call does
    /// nothing for a job that the pull parsed before the run.
    fn release(self, commit: &Checksum) {
        if let RunDeltas::Lazy(found) = self {
            found.release_job(commit);
        }
    }
}

/// What one run of the plan leaves for the next run.
#[derive(Default)]
struct Carry {
    /// The objects that the runs queued, so that the pull fetches an object
    /// once over all runs.
    queued: HashSet<ObjectName>,
    /// The units of work that the runs gave to a slot, for the progress total.
    started: usize,
    /// The attachments that the runs met, so that the checks of an
    /// attachment span all runs.
    attachments: PlanAttachments,
    /// The parent that each commit of the runs named. A commit is here if a
    /// run reached it, an attachment of a level included. A pull that follows
    /// no attachment keeps no parent.
    parents: HashMap<Checksum, Option<Checksum>>,
}

/// One commit to fetch.
struct CommitItem {
    checksum: Checksum,
    /// The number of parents to follow from here, `-1` for all of them.
    depth: i32,
    /// `true` if the step gives [`Step::Absent`] when no source holds this
    /// commit, and `false` if the step fails. A parent under `depth` and a
    /// root of a run of the attachments have the value `true`. A parent that
    /// no source holds ends its chain, and the pull goes on. The plan fails
    /// the pull at the end of the run if a commit of the pull names an absent
    /// commit as an attachment.
    optional: bool,
}

/// One part of the delta of one commit.
struct PartItem {
    /// The commit that the delta produces, which is the key of the job.
    commit: Checksum,
    /// The index of the part. It is the position of the part in the entry
    /// list of the superblock, and its file name on the remote.
    index: usize,
}

/// One unit of work that a slot runs.
enum Item {
    Commit(CommitItem),
    Object(ObjectName),
    /// The load of the job of the delta of an attachment, before its parts.
    /// The value is the commit of the delta.
    Load(Checksum),
    Part(PartItem),
}

/// The outcome of one step.
enum Step {
    /// A commit object arrived, or was already here.
    Commit(CommitOutcome),
    /// A dirtree is stored: its checksum and its entries, which the plan walks
    /// on from.
    DirTree(Checksum, DirTree),
    /// The job of the delta of an attachment is loaded. The value is the
    /// commit of the delta.
    Loaded(Checksum),
    /// A delta part is applied. The value is the commit of the part.
    Part(Checksum),
    /// Nothing follows: a dirmeta or content object is stored.
    Done,
    /// No source holds a commit of an optional item: a parent, which ends
    /// its chain, or an attachment. The value is the commit.
    Absent(Checksum),
}

/// What a commit adds to the plan.
struct CommitOutcome {
    checksum: Checksum,
    /// How the pull fetches the objects of the commit.
    next: CommitNext,
    /// The parent to follow under `depth`.
    parent: Option<Checksum>,
    /// The name and the checksum of each attachment to follow, in the order
    /// of field 2. The list is empty if the pull follows no attachment.
    attachments: Vec<(String, Checksum)>,
    /// `true` if this pull wrote the `.commitpartial` marker of the commit.
    marked: bool,
}

/// How a commit object reaches the object store, after the commit passes the
/// checks of its step.
enum CommitStaging {
    /// This repository holds it.
    Held,
    /// Its bytes are in memory, and the pull writes them into the transaction.
    Write(Arc<Vec<u8>>),
}

/// How the objects of a commit reach this repository.
enum CommitNext {
    /// Object by object: the root dirmeta and dirtree of the commit, and the
    /// walk from there.
    Scan(Vec<ObjectName>),
    /// By static delta: the parts of the delta, the objects that it hands over
    /// loose, and the tree walk after the last part.
    Delta {
        parts: usize,
        fallbacks: Vec<ObjectName>,
        tree: Vec<ObjectName>,
        /// `true` if a load step loads the job of the delta before the parts,
        /// as [`RunDeltas::Lazy`] states.
        lazy: bool,
    },
    /// Nothing: the commit is complete here, or the pull is commit-only.
    Nothing,
}

/// The work that the pull must still do, and the work that it did.
///
/// The loop owns the plan, so nothing here is shared or locked.
#[derive(Default)]
struct Plan {
    /// The commits, drained first and fetched at high priority.
    commits: VecDeque<CommitItem>,
    /// The delta parts, drained second and fetched at high priority. At most
    /// [`PART_CAP`] are in flight, whatever the slot count of the pull.
    parts: VecDeque<PartItem>,
    /// The number of part fetches in flight.
    parts_in_flight: usize,
    /// The commits whose job of a delta waits for its load step, drained
    /// after the parts and fetched at high priority.
    loads: VecDeque<Checksum>,
    /// The commits whose job a load step loads, or loaded, until the last
    /// part of the delta. The plan gives out no load step while
    /// [`PART_CAP`] commits are here, so at most [`PART_CAP`] jobs are loaded
    /// at once.
    loaded: HashSet<Checksum>,
    /// The number of parts of the deltas whose load step did not queue them
    /// yet. The progress total counts them, as it counts queued parts.
    waiting_parts: usize,
    /// The number of parts of the delta of each commit that are not applied
    /// yet. When that count is zero, the plan queues the tree walk that
    /// `delta_trees` holds.
    delta_parts: HashMap<Checksum, usize>,
    delta_trees: HashMap<Checksum, Vec<ObjectName>>,
    /// The dirtree and dirmeta objects that the walk waits for, drained third
    /// and fetched at high priority.
    scan: VecDeque<ObjectName>,
    /// The content objects, drained fourth and fetched at low priority.
    content: VecDeque<ObjectName>,
    /// The objects that this pull queued, so that the pull fetches an object
    /// once, also if several commits reach it.
    queued: HashSet<ObjectName>,
    /// The subpaths of the walk. `None` walks every tree whole.
    subpaths: Option<Subpaths>,
    /// The scope of the walk of the root dirtree of each commit.
    root: Scope,
    /// The dirtrees queued under a scope smaller than the whole tree. Each
    /// entry holds the scope of the walk, and a flag that tells if the plan
    /// applied that walk.
    ///
    /// If the plan reaches a dirtree again under a scope that its scope does
    /// not cover, the plan widens its scope. A dirtree that is still queued or
    /// in flight gets the walk under the wider scope when the plan applies its
    /// step. The plan queues a walked dirtree again, and that second step reads
    /// the dirtree that this pull stored.
    partial_trees: HashMap<Checksum, PartialTree>,
    /// The remaining depth at which the plan reached each commit. It decides
    /// if a chain that reaches the commit again walks on from it.
    seen: HashMap<Checksum, i32>,
    /// The parent that each fetched commit named. A chain that reaches the
    /// commit again, with more depth, resumes at the parent and does not fetch
    /// the commit again.
    parents: HashMap<Checksum, Option<Checksum>>,
    /// The attachments that the plan met, and the commits that it checks
    /// them against.
    attachments: PlanAttachments,
}

/// The state of the checks of the attachments of one pull.
///
/// The checks do not depend on the order in which the steps end. A commit
/// that a commit of the pull names as an attachment, and that no source
/// holds, fails the pull at the end of the run, whichever of the two facts
/// the plan learns first. The error names a commit that names the
/// attachment: of the commits of the lowest level that name it, the commit
/// with the lowest checksum. The entry name is the name of the first entry
/// of that commit that names the attachment. The commits of the runs of the
/// chains and of the targets are level 0, and the attachments of level `k`
/// are level `k`. If several attachments fail in one run, the error names
/// the attachment with the lowest checksum.
#[derive(Default)]
struct PlanAttachments {
    /// The attachments, and the commits that name them. A pull that looks
    /// for no delta of an attachment keeps no entry of field 2.
    inner: attachment::Attachments,
    /// The commits that no source holds: the parents under `depth`, and the
    /// roots of the runs of the attachments.
    absent: HashSet<Checksum>,
    /// The level of the commits of the current run.
    level: usize,
}

/// A dirtree walked under a scope smaller than the whole tree.
struct PartialTree {
    scope: Scope,
    walked: bool,
}

impl Plan {
    /// Creates a plan whose walk keeps to `subpaths`.
    fn new(subpaths: Option<Subpaths>) -> Plan {
        Plan {
            root: subpaths.as_ref().map(Subpaths::root).unwrap_or_default(),
            subpaths,
            ..Plan::default()
        }
    }

    /// Queues a commit, unless the plan reached it at this depth or deeper.
    ///
    /// The plan does not fetch again a commit that it reaches again with more
    /// depth: the walk resumes at the parent that the commit named. A commit
    /// still in flight named no parent yet. Its own outcome follows the parent
    /// to the depth recorded here.
    fn push_commit(&mut self, mut item: CommitItem) {
        loop {
            if let Some(&prev) = self.seen.get(&item.checksum)
                && reaches_at_least(prev, item.depth)
            {
                return;
            }
            let depth = item.depth;
            if self.seen.insert(item.checksum, depth).is_none() {
                self.commits.push_back(item);
                return;
            }
            if depth == 0 {
                return;
            }
            let Some(Some(parent)) = self.parents.get(&item.checksum).copied() else {
                return;
            };
            item = CommitItem {
                checksum: parent,
                depth: one_less(depth),
                optional: true,
            };
        }
    }

    /// Queues an object that this pull did not queue yet, and a dirtree that it
    /// queued under a scope that does not cover `scope`.
    fn push_object(&mut self, name: ObjectName, scope: Scope) {
        if self.queued.insert(name) {
            if name.ty == ObjectType::DirTree && scope != Scope::All {
                self.partial_trees.insert(
                    name.checksum,
                    PartialTree {
                        scope,
                        walked: false,
                    },
                );
            }
            match name.ty {
                ObjectType::File => self.content.push_back(name),
                _ => self.scan.push_back(name),
            }
            return;
        }
        if name.ty != ObjectType::DirTree {
            return;
        }
        // A dirtree with no entry here was queued whole.
        let Some(tree) = self.partial_trees.get_mut(&name.checksum) else {
            return;
        };
        if tree.scope.covers(&scope) {
            return;
        }
        tree.scope.widen(&scope);
        if tree.walked {
            tree.walked = false;
            self.scan.push_back(name);
        }
    }

    /// Queues one object of the tree of a commit: the root dirtree under the
    /// root scope, or the root dirmeta.
    fn push_root(&mut self, name: ObjectName) {
        let scope = if name.ty == ObjectType::DirTree {
            self.root.clone()
        } else {
            Scope::All
        };
        self.push_object(name, scope);
    }

    /// Queues the objects that a stored dirtree references, under the scope of
    /// its walk.
    fn apply_dirtree(&mut self, checksum: Checksum, dirtree: &DirTree) {
        let Some(subpaths) = &self.subpaths else {
            for name in children_of(dirtree) {
                self.push_object(name, Scope::All);
            }
            return;
        };
        let scope = match self.partial_trees.get_mut(&checksum) {
            Some(tree) => {
                tree.walked = true;
                tree.scope.clone()
            }
            None => Scope::All,
        };
        for (name, scope) in subpaths.children(dirtree, &scope) {
            self.push_object(name, scope);
        }
    }

    /// Returns the next unit of work: the commits, then the delta parts, then
    /// the loads of the jobs, then the scan, then the content.
    ///
    /// The plan holds back a queued part while [`PART_CAP`] parts are in
    /// flight. A pull with more slots spends the other slots on the scan and
    /// the content. The loop can run out of work while parts are queued. This
    /// is safe: the plan holds back a part only while a part is in flight, in a
    /// slot that the loop waits on.
    ///
    /// The plan also holds back a load while [`PART_CAP`] jobs are loaded and
    /// have parts to apply. This is safe for the same reason: each of these
    /// jobs has a load step or a part in flight, or a queued part that the
    /// plan gives out.
    fn next(&mut self) -> Option<Item> {
        if let Some(commit) = self.commits.pop_front() {
            return Some(Item::Commit(commit));
        }
        if self.parts_in_flight < PART_CAP
            && let Some(part) = self.parts.pop_front()
        {
            self.parts_in_flight += 1;
            return Some(Item::Part(part));
        }
        if self.loaded.len() < PART_CAP
            && let Some(commit) = self.loads.pop_front()
        {
            self.loaded.insert(commit);
            return Some(Item::Load(commit));
        }
        if let Some(name) = self.scan.pop_front() {
            return Some(Item::Object(name));
        }
        self.content.pop_front().map(Item::Object)
    }

    /// Stores the progress total and the scan state: the `started` units of
    /// work given to a slot, and the queued work. `more` is `true` if a later
    /// run of the plan follows this run. The pull then still scans.
    fn report(&self, progress: &PullCounters, started: usize, more: bool) {
        let queued = self.commits.len()
            + self.parts.len()
            + self.waiting_parts
            + self.scan.len()
            + self.content.len();
        let total = u32::try_from(started + queued).unwrap_or(u32::MAX);
        progress.report(
            total,
            more || !self.commits.is_empty() || !self.scan.is_empty(),
        );
    }

    /// Adds the outcome of one step to the plan.
    fn apply(&mut self, step: Step, marked: &mut Vec<Checksum>) {
        match step {
            Step::Commit(outcome) => self.apply_commit(outcome, marked),
            Step::DirTree(checksum, dirtree) => self.apply_dirtree(checksum, &dirtree),
            Step::Loaded(commit) => self.apply_load(commit),
            Step::Part(commit) => self.apply_part(commit),
            Step::Absent(commit) => self.apply_absent(commit),
            Step::Done => {}
        }
    }

    /// Checks the attachments at the end of a run, when each step of the run
    /// reached the plan.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRelations`] if a commit of the pull names as an
    /// attachment a commit that no source holds. The error names the commit
    /// and the entry, as [`PlanAttachments`] states.
    fn check_attachments(&self) -> Result<()> {
        let unheld = self
            .attachments
            .absent
            .iter()
            .filter(|commit| self.attachments.inner.named(commit).is_some())
            .min();
        match unheld.and_then(|commit| {
            self.attachments
                .inner
                .named_error(commit, related::UNHELD_REASON)
        }) {
            Some(err) => Err(err),
            None => Ok(()),
        }
    }

    /// Records a loaded job of a delta, and queues its parts.
    fn apply_load(&mut self, commit: Checksum) {
        let parts = *self
            .delta_parts
            .get(&commit)
            .expect("a loaded job belongs to a commit whose delta is counted");
        self.waiting_parts -= parts;
        for index in 0..parts {
            self.parts.push_back(PartItem { commit, index });
        }
    }

    /// Records an applied delta part. After the last part of the delta, queues
    /// the tree walk of its commit, and the plan no longer counts its job as
    /// loaded. The caller then releases the job.
    fn apply_part(&mut self, commit: Checksum) {
        self.parts_in_flight -= 1;
        let left = self
            .delta_parts
            .get_mut(&commit)
            .expect("an applied part belongs to a commit whose delta is counted");
        *left -= 1;
        if *left > 0 {
            return;
        }
        self.delta_parts.remove(&commit);
        self.loaded.remove(&commit);
        // Each object of the delta is staged now. The walk reads what is here,
        // and requests from the network only what the delta left out.
        for name in self.delta_trees.remove(&commit).unwrap_or_default() {
            self.push_root(name);
        }
    }

    /// Records a commit and queues what it needs: its objects and its parent
    /// under `depth`. The call records the attachments of the commit and does
    /// not queue them. The pull fetches them in a later run, at depth 0, so it
    /// follows no parent of an attachment. The commit can itself be an
    /// attachment, and its attachments then go into the next level. The marker
    /// of the commit goes into `marked` first, so the caller clears it if the
    /// run fails.
    fn apply_commit(&mut self, outcome: CommitOutcome, marked: &mut Vec<Checksum>) {
        if outcome.marked {
            marked.push(outcome.checksum);
        }
        self.parents.insert(outcome.checksum, outcome.parent);
        match outcome.next {
            CommitNext::Nothing => {}
            CommitNext::Scan(tree) => {
                for name in tree {
                    self.push_root(name);
                }
            }
            CommitNext::Delta {
                parts,
                fallbacks,
                tree,
                lazy,
            } => {
                // The plan queues the objects that the delta hands over loose at
                // once, so they travel together with the parts.
                for name in fallbacks {
                    self.push_object(name, Scope::All);
                }
                if parts == 0 {
                    // A delta of fallbacks alone has no part to wait for.
                    for name in tree {
                        self.push_root(name);
                    }
                } else if lazy {
                    // The job of the delta is not loaded yet. The load step
                    // queues the parts.
                    self.delta_parts.insert(outcome.checksum, parts);
                    self.delta_trees.insert(outcome.checksum, tree);
                    self.loads.push_back(outcome.checksum);
                    self.waiting_parts += parts;
                } else {
                    self.delta_parts.insert(outcome.checksum, parts);
                    self.delta_trees.insert(outcome.checksum, tree);
                    for index in 0..parts {
                        self.parts.push_back(PartItem {
                            commit: outcome.checksum,
                            index,
                        });
                    }
                }
            }
        }
        // The depth comes from the plan. A later chain can reach this commit
        // with more depth while the commit is in flight.
        let depth = self.seen.get(&outcome.checksum).copied().unwrap_or(0);
        if depth != 0
            && let Some(parent) = outcome.parent
        {
            self.push_commit(CommitItem {
                checksum: parent,
                depth: one_less(depth),
                optional: true,
            });
        }
        self.apply_attachments(outcome.checksum, outcome.attachments);
    }

    /// Records the attachments of `commit`, a commit of the level of the
    /// run, for the checks and for the run that fetches them.
    fn apply_attachments(&mut self, commit: Checksum, attachments: Vec<(String, Checksum)>) {
        let level = self.attachments.level;
        self.attachments.inner.record_at(level, commit, attachments);
    }

    /// Records a commit that no source holds: a parent under `depth`, or an
    /// attachment. [`check_attachments`](Plan::check_attachments) fails the
    /// pull at the end of the run if a commit of the pull names it as an
    /// attachment.
    fn apply_absent(&mut self, commit: Checksum) {
        self.attachments.absent.insert(commit);
    }
}

/// Returns the depth after one parent: a finite depth counts down, and `-1`
/// stays `-1`.
fn one_less(depth: i32) -> i32 {
    if depth > 0 { depth - 1 } else { depth }
}

/// Returns the objects that a dirtree references: its files, and the dirmeta
/// and dirtree of each subdirectory.
fn children_of(dirtree: &DirTree) -> Vec<ObjectName> {
    let mut out = Vec::with_capacity(dirtree.files.len() + 2 * dirtree.dirs.len());
    for (_, file) in &dirtree.files {
        out.push(ObjectName::new(*file, ObjectType::File));
    }
    for (_, subtree, submeta) in &dirtree.dirs {
        out.push(ObjectName::new(*submeta, ObjectType::DirMeta));
        out.push(ObjectName::new(*subtree, ObjectType::DirTree));
    }
    out
}

/// Returns the request path of a loose object. The remote is an archive
/// repository, so a content object has the name `.filez` there, whatever this
/// repository stores.
pub(super) fn object_path(checksum: &Checksum, ty: ObjectType) -> String {
    format!("objects/{}", loose_path(checksum, ty, RepoMode::Archive))
}

/// Reads the `.commitmeta` of a commit from the first localcache source in
/// `sources` that holds it, else from `source`, the remote.
///
/// The caller writes the bytes when the commit object is here. A 403, a 404,
/// or a 410 means that the commit has none, and the copy of this repository
/// stays as it is.
pub(super) async fn fetch_detached_metadata(
    source: &RemoteSource,
    sources: &[Repo],
    progress: &PullCounters,
    commit: &Checksum,
) -> Result<Option<Vec<u8>>> {
    if let Some(bytes) = cached_detached_metadata(sources, commit).await? {
        return Ok(Some(bytes));
    }
    fetch_remote_detached(source, progress, commit).await
}

/// Fetches the `.commitmeta` of a commit from the remote, or `None` if the
/// remote serves none. A file that the remote serves adds one to the metadata
/// count in `progress`.
pub(super) async fn fetch_remote_detached(
    source: &RemoteSource,
    progress: &PullCounters,
    commit: &Checksum,
) -> Result<Option<Vec<u8>>> {
    let path = object_path(commit, ObjectType::CommitMeta);
    let fetched = source
        .read_optional(&path, Priority::High, MAX_METADATA_SIZE)
        .await?;
    if fetched.is_some() {
        progress.metadata_fetched();
    }
    Ok(fetched)
}

/// Returns the `.commitmeta` of a commit from the first localcache repository
/// that holds it.
async fn cached_detached_metadata(sources: &[Repo], commit: &Checksum) -> Result<Option<Vec<u8>>> {
    for src in sources {
        if let Some(bytes) = src
            .held_object_bytes(ObjectType::CommitMeta, commit)
            .await?
        {
            return Ok(Some(bytes));
        }
    }
    Ok(None)
}

/// Fetches a commit that only the remote can give, with its detached
/// metadata. The `.commitmeta` comes from the first localcache source in
/// `sources` that holds it, else from `source`, the remote. `None` in either
/// place is a file that the remote does not serve. A `.commitmeta` that the
/// remote serves adds one to the metadata count in `progress`.
///
/// The `.commitmeta` is an optional file: over HTTP, a 403, a 404, and a
/// 410 mark it absent. If `optional` is `true`, the pull can do without
/// the commit, and the commit is an optional file too. Else a 404 alone
/// marks the commit absent, and a 403 and a 410 give
/// [`Error::HttpStatus`].
///
/// From the stream source, the two remote requests are in flight together,
/// the `.commitmeta` first, so the pair costs one round trip. From the HTTP
/// source, `together` selects the order. If it is `true`, the function also
/// sends the two requests together. The server can then get them in either
/// order. A fetcher that admits one request at a time sends the request of
/// the `.commitmeta` first, and the other request after its answer. If
/// `together` is `false`, the function requests the commit after the
/// `.commitmeta` arrives, as the `ostree` command does. The walk of a revision
/// chain gives `true`, because its steps run one after the other. Each other
/// step of a pull gives `false`.
async fn fetch_remote_commit(
    source: &RemoteSource,
    sources: &[Repo],
    progress: &PullCounters,
    commit: &Checksum,
    optional: bool,
    together: bool,
) -> Result<(Option<Vec<u8>>, Option<Vec<u8>>)> {
    let path = object_path(commit, ObjectType::Commit);
    let fetch = || async {
        if optional {
            source
                .read_optional(&path, Priority::High, MAX_METADATA_SIZE)
                .await
        } else {
            source
                .read_found(&path, Priority::High, MAX_METADATA_SIZE)
                .await
        }
    };
    match cached_detached_metadata(sources, commit).await? {
        Some(detached) => Ok((Some(detached), fetch().await?)),
        None if together || matches!(source.transfer(), Transfer::Stream(_)) => {
            let (detached, fetched) =
                futures_lite::future::zip(fetch_remote_detached(source, progress, commit), fetch())
                    .await;
            Ok((detached?, fetched?))
        }
        None => {
            let detached = fetch_remote_detached(source, progress, commit).await?;
            Ok((detached, fetch().await?))
        }
    }
}

/// Returns the first localcache repository that holds `name`.
pub(super) async fn cached_source(sources: &[Repo], name: ObjectName) -> Result<Option<&Repo>> {
    for src in sources {
        if src.has_object(name.ty, &name.checksum).await? {
            return Ok(Some(src));
        }
    }
    Ok(None)
}

/// Maps a 404 for an object to [`Error::ObjectNotFound`]. Any other error
/// stays as it is.
fn object_not_found(error: Error, name: ObjectName) -> Error {
    match error {
        Error::HttpStatus { status: 404, .. } => Error::ObjectNotFound {
            checksum: name.checksum,
            ty: name.ty,
        },
        other => other,
    }
}

/// What a pull reads of the `config` of its remote.
#[derive(Default)]
struct RemoteConfig {
    /// The `[core] collection-id` of the remote.
    collection_id: Option<String>,
    /// `true` if the `config` states `[core] indexed-deltas=true`. A remote
    /// with no `config`, a `config` with no such key, and a value that is
    /// not a boolean give `false`.
    indexed_deltas: bool,
}

/// Refuses a remote whose `[core] mode` is not archive, from the bytes of its
/// `config`, and returns what the pull reads of that `config`.
fn check_remote_mode(config: Option<Vec<u8>>) -> Result<RemoteConfig> {
    let Some(bytes) = config else {
        // The pull reads a remote that serves no config as an archive,
        // because the remote serves `.filez` objects.
        return Ok(RemoteConfig::default());
    };
    let text = String::from_utf8(bytes)
        .map_err(|_| Error::InvalidFormat("the remote config is not valid utf-8".into()))?;
    let config = RepoConfig::parse(&text)?;
    if config.mode().is_archive() {
        return Ok(RemoteConfig {
            collection_id: config.collection_id().map(str::to_owned),
            indexed_deltas: matches!(config.file_value::<repo::IndexedDeltas>(), Ok(Some(true))),
        });
    }
    Err(Error::Unsupported(format!(
        "can't pull from a remote in mode {}: an http pull reads an archive \
         repository, whose content objects are served in the framed, deflated \
         form a client can store",
        config.mode().as_mode_str()
    )))
}

/// The refs of the summary that a pull with no name in
/// [`refs`](PullOptions::refs) takes by [`summary_targets`]: every ref under
/// [`MIRROR`](PullFlags::MIRROR), or the refs that the key `pull-branches`
/// of the remote selects.
///
/// A summary can be as large as its read cap. So the job on the blocking
/// pool that parses the summary also gets the targets of the pick, and
/// [`Repo::remote_targets`] reports the result.
pub(super) enum SummaryPick {
    /// Every ref of the summary.
    All,
    /// The refs that this `pull-branches` value selects.
    Selected(crate::pattern::ReceiveSelector),
}

impl SummaryPick {
    /// Returns the pick of a pull of `wanted` with `opts` from a remote of
    /// `repo`, or `None` if [`Repo::remote_targets`] takes no ref of the
    /// summary by [`summary_targets`].
    ///
    /// A key that fails to parse gives `None`, so that
    /// [`Repo::remote_targets`] reads the key again and reports its error.
    pub(super) fn of(repo: &Repo, wanted: Wanted<'_>, opts: &PullOptions) -> Option<SummaryPick> {
        if !opts.refs.is_empty() || matches!(wanted, Wanted::Pinned(_)) {
            return None;
        }
        if opts.flags.contains(PullFlags::MIRROR) {
            return Some(SummaryPick::All);
        }
        let Wanted::Config { remote, .. } = wanted else {
            return None;
        };
        repo.config()
            .section::<config::remote::Group>(remote)?
            .get::<config::remote::PullBranches>()
            .ok()
            .flatten()
            .map(SummaryPick::Selected)
    }

    /// Returns the targets of the pick in `summary`, as
    /// [`Repo::remote_targets`] gets them.
    ///
    /// # Errors
    ///
    /// The errors of [`summary_targets`].
    pub(super) fn targets(&self, summary: &Summary) -> Result<Vec<(String, Checksum)>> {
        let summary_collection_id = summary
            .metadata_value(COLLECTION_ID_KEY)
            .and_then(Value::as_str);
        match self {
            SummaryPick::All => summary_targets(summary, summary_collection_id, |_| true),
            SummaryPick::Selected(selector) => summary_targets(summary, None, |r| {
                selector.matches(r, summary_collection_id)
            }),
        }
    }
}

/// Returns the targets of each ref that `summary` lists and `keep` keeps: the
/// targets of a [`MIRROR`](PullFlags::MIRROR) pull of every ref, or of the
/// key `pull-branches`.
///
/// A ref of field 0 is the target `@ID:NAME` if `summary_id` is `ID`, and
/// else the target `NAME`. A ref of the entry of `ID` in
/// `ostree.summary.collection-map` is the target `@ID:NAME`. `keep` gets the
/// ref of each target. If the summary lists one target two times, the first
/// ref counts. The caller checks that no two targets write one ref.
///
/// # Errors
///
/// - [`Error::InvalidFormat`] if the collection map is malformed.
/// - [`Error::InvalidRefspec`] if a target that `keep` keeps fails the rule
///   of [`Ref::validate`].
fn summary_targets(
    summary: &Summary,
    summary_id: Option<&str>,
    keep: impl Fn(&Ref) -> bool,
) -> Result<Vec<(String, Checksum)>> {
    let mut refs = Vec::with_capacity(summary.refs.len());
    for entry in &summary.refs {
        let r = match summary_id {
            Some(id) => Ref::collection(id, entry.name.as_str()),
            None => Ref::local(entry.name.as_str()),
        };
        if keep(&r) {
            refs.push((r, entry.commit));
        }
    }
    for (id, entries) in summary.collection_map()? {
        for entry in entries {
            let r = Ref::collection(id.as_str(), entry.name);
            if keep(&r) {
                refs.push((r, entry.commit));
            }
        }
    }
    // A target becomes a ref that this pull writes. The pull checks it
    // against the rule of the ref store here, before the first object
    // request. Without this check, the first check comes when the
    // transaction resolves the ref at publication.
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(refs.len());
    for (r, commit) in refs {
        r.validate()?;
        let text = r.to_string();
        if seen.insert(text.clone()) {
            out.push((text, commit));
        }
    }
    Ok(out)
}

/// Returns the target and the commit of each name of `wanted`, in order.
///
/// Each item of `wanted` is a name as given, its target, and how the call
/// gets its commit. A commit operand gives its commit. The call reads the
/// commit of each other name from `summary` first: field 0 for a plain
/// name, and for an `@ID:NAME` name the place that [`remote_collection_ref`]
/// states. If `summary` is `None` or does not list the ref, the call reads
/// the ref file of the source through `refs`. `remote_id` is the
/// `[core] collection-id` of the source.
///
/// `refs` is `None` under the summary verification. The checked summary is
/// then the list of the refs of the source, and the call reads no ref file.
///
/// The call first finds the source of the commit of each name, in order,
/// then reads the ref files that it needs, and then takes the names in order
/// again. A name that fails stops the call, so the first failure in the
/// order of the names is the error of the call.
///
/// # Errors
///
/// - [`Error::RefNotFound`] with the name as given if the summary does not
///   list a name and `refs` is `None`, or if the source holds no ref file
///   for it.
/// - The errors of [`remote_collection_ref`] and of
///   [`RefFiles::read_all`].
pub(super) async fn resolve_tips(
    wanted: Vec<(String, String, Resolved)>,
    summary: Option<&IndexedSummary>,
    remote_id: Option<&str>,
    refs: Option<RefFiles<'_>>,
) -> Result<Vec<(String, Checksum)>> {
    let summary_id = summary
        .and_then(|summary| summary.summary().metadata_value(COLLECTION_ID_KEY))
        .and_then(Value::as_str);
    let mut listed = HashMap::new();
    let mut tips = Vec::with_capacity(wanted.len());
    let mut failed = None;
    for (name, target, resolved) in wanted {
        let tip = match resolved {
            Resolved::Bare(commit) | Resolved::At(commit) => Ok(Tip::Known(commit)),
            Resolved::Lookup(Some((id, ref_name))) => {
                remote_collection_ref(summary, summary_id, &mut listed, remote_id, &id, ref_name)
            }
            Resolved::Lookup(None) => Ok(match summary.and_then(|summary| summary.get(&name)) {
                Some(commit) => Tip::Known(commit),
                None => Tip::File(HEADS_DIR.to_owned(), name.clone()),
            }),
        };
        let tip = match tip {
            Ok(Tip::File(..)) if refs.is_none() => Err(Error::RefNotFound(name.clone())),
            tip => tip,
        };
        match tip {
            Ok(tip) => tips.push((name, target, tip)),
            Err(err) => {
                failed = Some(err);
                break;
            }
        }
    }
    let files = tips
        .iter()
        .filter_map(|(_, _, tip)| match tip {
            Tip::File(dir, name) => Some((dir.as_str(), name.as_str())),
            Tip::Known(_) => None,
        })
        .collect();
    let mut read = match refs {
        Some(refs) => refs.read_all(files).await,
        None => Vec::new(),
    }
    .into_iter();
    let mut out = Vec::with_capacity(tips.len());
    for (name, target, tip) in tips {
        let checksum = match tip {
            Tip::Known(commit) => Some(commit),
            Tip::File(..) => read.next().transpose()?.flatten(),
        };
        let Some(checksum) = checksum else {
            return Err(Error::RefNotFound(name));
        };
        out.push((target, checksum));
    }
    if let Some(err) = failed {
        return Err(err);
    }
    Ok(out)
}

/// Returns where the commit of the ref `name` of the collection `id` on the
/// remote comes from.
///
/// The ref of the collection that the `ostree.summary.collection-id` of
/// `summary` states is in field 0 of the summary.
/// The ref of each other collection is in the entry of `id` of
/// `ostree.summary.collection-map`. If the summary does not list the ref, or
/// the remote serves no summary, the commit is in the ref file of the
/// remote: `refs/heads/<name>` if the collection id of the remote is `id`,
/// else `refs/mirrors/<id>/<name>`. The collection id of the remote is
/// `remote_id`, the `[core] collection-id` of the remote, or `summary_id` if
/// `remote_id` is `None`. [`resolve_tips`] reads that ref file only with no
/// summary verification.
///
/// `summary_id` is the `ostree.summary.collection-id` of `summary`, or `None`
/// if the summary states none.
///
/// `listed` holds the refs of each collection whose entry of the collection
/// map an earlier call parsed, by collection id and then by name. The call
/// parses the entry of `id` only if `listed` does not hold `id`, and then
/// adds it. If the entry holds a name two times, the first ref counts.
///
/// # Errors
///
/// - [`Error::InvalidFormat`] if the collection map of the summary is
///   malformed.
fn remote_collection_ref(
    summary: Option<&IndexedSummary>,
    summary_id: Option<&str>,
    listed: &mut HashMap<String, HashMap<String, Checksum>>,
    remote_id: Option<&str>,
    id: &str,
    name: String,
) -> Result<Tip> {
    if let Some(summary) = summary {
        let commit = if summary_id == Some(id) {
            summary.get(&name)
        } else {
            let refs = match listed.get(id) {
                Some(refs) => refs,
                None => {
                    let mut refs = HashMap::new();
                    for entry in collection_map_refs(&summary.summary().metadata, id)? {
                        refs.entry(entry.name).or_insert(entry.commit);
                    }
                    listed.entry(id.to_owned()).or_insert(refs)
                }
            };
            refs.get(&name).copied()
        };
        if let Some(commit) = commit {
            return Ok(Tip::Known(commit));
        }
    }
    if remote_id.or(summary_id) == Some(id) {
        Ok(Tip::File(HEADS_DIR.to_owned(), name))
    } else {
        Ok(Tip::File(format!("{MIRRORS_DIR}/{id}"), name))
    }
}

/// Where the commit of a name of a pull comes from.
enum Tip {
    /// The commit that an operand or the summary gives.
    Known(Checksum),
    /// The ref file `<dir>/<name>` of the source: a directory and a ref
    /// name.
    File(String, String),
}

/// A parsed summary and an index of its field 0 by ref name.
///
/// The parse of a summary builds the index in the same job on the blocking
/// pool, and the pull drops both together there. If the summary lists a
/// name two times, the first ref counts, as [`Summary::lookup`] reads it.
pub(super) struct IndexedSummary {
    /// The summary.
    summary: Summary,
    /// The position of each ref of field 0 in the list of `summary`, sorted
    /// by name. The sort is stable, so of two refs with one name, the first
    /// ref of the list comes first.
    by_name: Vec<usize>,
}

impl IndexedSummary {
    /// Indexes field 0 of `summary`.
    pub(super) fn new(summary: Summary) -> IndexedSummary {
        let mut by_name: Vec<usize> = (0..summary.refs.len()).collect();
        by_name.sort_by(|&a, &b| summary.refs[a].name.cmp(&summary.refs[b].name));
        IndexedSummary { summary, by_name }
    }

    /// Returns the summary.
    pub(super) fn summary(&self) -> &Summary {
        &self.summary
    }

    /// Returns the summary, and drops the index.
    pub(super) fn into_summary(self) -> Summary {
        self.summary
    }

    /// Returns the commit that field 0 lists for `name`, or `None` if it does
    /// not list the ref.
    pub(super) fn get(&self, name: &str) -> Option<Checksum> {
        let refs = &self.summary.refs;
        let at = self
            .by_name
            .partition_point(|&i| refs[i].name.as_str() < name);
        self.by_name
            .get(at)
            .map(|&i| &refs[i])
            .filter(|entry| entry.name == name)
            .map(|entry| entry.commit)
    }
}

/// Drops `value` on the blocking pool, and returns `err`.
///
/// A parsed summary can be as large as the read cap of a summary. The
/// success path of a pull drops it on the blocking pool, and a pull that
/// fails after the parse drops it there with this call.
pub(super) async fn drop_unblocked<T: Send + 'static>(value: T, err: Error) -> Error {
    ostrya_rt::unblock(move || drop(value)).await;
    err
}

/// The ref files of the source of a pull: the ref files that a remote
/// serves, or the ref store of a local repository.
#[derive(Clone, Copy)]
pub(super) enum RefFiles<'a> {
    /// The ref files of a remote, read with [`fetch_remote_ref`].
    Remote(&'a RemoteSource),
    /// The ref store of a local repository, read by the read rules of
    /// [`Repo::resolve_ref_tip`]: the read follows an alias, and refuses a
    /// symlink on the path.
    Local(&'a Repo),
}

impl RefFiles<'_> {
    /// Returns the commit that each ref file `<dir>/<name>` of `files` of the
    /// source names, in order, or `None` if the source holds no such ref.
    ///
    /// The reads stop after the first read that gives `None` or an error, so
    /// the result holds that read last. A remote reads one file after the
    /// other. A local repository reads the files in one job on the blocking
    /// pool.
    ///
    /// # Errors
    ///
    /// A failed read gives its error in the result:
    ///
    /// - For a remote, the errors of [`fetch_remote_ref`].
    /// - For a local repository, the errors of [`Repo::resolve_ref_tip`].
    async fn read_all(self, files: Vec<(&str, &str)>) -> Vec<Result<Option<Checksum>>> {
        let mut out = Vec::with_capacity(files.len());
        match self {
            RefFiles::Remote(source) => {
                for (dir, name) in files {
                    let read = fetch_remote_ref(source, dir, name).await;
                    let last = !matches!(read, Ok(Some(_)));
                    out.push(read);
                    if last {
                        break;
                    }
                }
            }
            RefFiles::Local(_) if files.is_empty() => {}
            RefFiles::Local(src) => {
                let relpaths: Vec<String> = files
                    .into_iter()
                    .map(|(dir, name)| format!("{dir}/{name}"))
                    .collect();
                let src = src.clone();
                out = ostrya_rt::unblock(move || {
                    for relpath in &relpaths {
                        let read = src.resolve_relpath_tip_blocking(relpath);
                        let last = !matches!(read, Ok(Some(_)));
                        out.push(read);
                        if last {
                            break;
                        }
                    }
                    out
                })
                .await;
            }
        }
        out
    }
}

/// Returns the commit that the ref file `<dir>/<name>` of the remote names,
/// or `None` if the remote serves no such ref.
async fn fetch_remote_ref(
    source: &RemoteSource,
    dir: &str,
    name: &str,
) -> Result<Option<Checksum>> {
    let path = source.ref_path(dir, name);
    let Some(bytes) = source
        .read_optional(&path, Priority::High, MAX_REF_FILE)
        .await?
    else {
        return Ok(None);
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| Error::InvalidFormat(format!("the remote ref {name} is not valid utf-8")))?;
    Ok(Some(Checksum::from_hex(text.trim())?))
}

/// Returns the request path of the remote ref `name` in the ref directory
/// `dir`: `dir`, a `/`, and the percent-encoded name.
///
/// A request path goes on the wire as written, so this function encodes the
/// name. It encodes each byte outside the unreserved set of RFC 3986: the
/// ASCII letters and digits, `-`, `.`, `_`, and `~`. It keeps `/`, which
/// separates the components of the name and of the path.
///
/// A `?`, `#`, or `%` in a name is so part of the ref name. The server cannot
/// read it as a query, a fragment, or an escape that decodes into a different
/// name.
pub(super) fn ref_request_path(dir: &str, name: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = format!("{dir}/");
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' | b'/' => {
                out.push(char::from(byte));
            }
            other => {
                out.push('%');
                out.push(char::from(HEX[usize::from(other >> 4)]));
                out.push(char::from(HEX[usize::from(other & 0x0f)]));
            }
        }
    }
    out
}

/// Fetches an optional file whole, or returns `None` if the remote answers
/// with a status that [`is_absent_status`] accepts: 403, 404, or 410.
pub(crate) async fn fetch_optional(
    fetcher: &Fetcher,
    path: &str,
    priority: Priority,
    max_size: u64,
) -> Result<Option<Vec<u8>>> {
    fetch_unless(fetcher, path, priority, max_size, is_absent_status).await
}

/// Fetches a file whole, or returns `None` if the remote answers 404.
///
/// A 403 and a 410 give [`Error::HttpStatus`]. The pull reads `config` and
/// each object that it needs with this call.
pub(crate) async fn fetch_found(
    fetcher: &Fetcher,
    path: &str,
    priority: Priority,
    max_size: u64,
) -> Result<Option<Vec<u8>>> {
    fetch_unless(fetcher, path, priority, max_size, |status| status == 404).await
}

/// Fetches a path whole, or returns `None` if the remote answers with a
/// status for which `absent` returns `true`.
async fn fetch_unless(
    fetcher: &Fetcher,
    path: &str,
    priority: Priority,
    max_size: u64,
    absent: fn(u16) -> bool,
) -> Result<Option<Vec<u8>>> {
    match fetch_whole(fetcher, path, priority, max_size).await {
        Ok(bytes) => Ok(Some(bytes)),
        Err(Error::HttpStatus { status, .. }) if absent(status) => Ok(None),
        Err(e) => Err(e),
    }
}

/// Fetches a path whole, under a size cap.
///
/// The fetcher refuses a declared `Content-Length` above the cap before it
/// reads the body. It stops a body that passes the cap when the bytes arrive.
/// Each fetch in flight has one buffer, so the cap of the caller bounds the
/// memory of one step:
///
/// - [`MAX_METADATA_SIZE`] for a metadata object
/// - [`MAX_ROOT_FILE`] for a repository-root file
/// - [`MAX_REF_FILE`] for a ref file
///
/// The size of the buffer comes from the declared length, which the fetcher
/// held to the cap. The body so goes into one allocation of its own size, and
/// the resident peak is the cap. Each read goes into a chunk of at most
/// 128 KiB, and the function appends the chunk to the buffer.
///
/// No read touches the rest of the buffer, also if the body arrives slowly and
/// a read waits many times. The final read, which finds the end of the stream,
/// goes into the chunk, so a buffer filled to its declared length does not
/// grow. If the remote declares no length, the buffer grows as the function
/// reads, under the same cap.
///
/// If a body fails in transit, the function fetches it again from the start,
/// into a new buffer. It does so while the retry count of the fetcher has a
/// repeat left.
async fn fetch_whole(
    fetcher: &Fetcher,
    path: &str,
    priority: Priority,
    max_size: u64,
) -> Result<Vec<u8>> {
    let mut refetch = fetcher.refetching(FetchRequest {
        priority,
        max_size: Some(max_size),
        ..FetchRequest::path(path)
    });
    loop {
        let Fetched::Body(body) = refetch.fetch().await? else {
            return Err(Error::Fetch(format!(
                "{path}: the remote answered 304 to an unconditional request"
            )));
        };
        let declared = body.content_length();
        match read_whole(body, declared, max_size).await {
            Ok(out) => return Ok(out),
            Err(e) => refetch.retry(Error::from(e)).await?,
        }
    }
}

/// Reads `body` to its end into one buffer. The size of the buffer comes from
/// `declared`, the declared length, which the source held to `max_size`. Each
/// read goes into a bounded chunk, also the read that finds the end of the
/// body. So a buffer filled to its declared length does not grow.
pub(super) async fn read_whole<R: AsyncRead + Unpin>(
    mut body: R,
    declared: Option<u64>,
    max_size: u64,
) -> std::io::Result<Vec<u8>> {
    let declared = usize::try_from(declared.unwrap_or(0).min(max_size)).unwrap_or(0);
    let mut out = Vec::with_capacity(declared);
    let mut chunk = vec![0u8; declared.saturating_add(1).clamp(4096, IO_CHUNK)];
    loop {
        let n = body.read(&mut chunk).await?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Reads the archive framing off the front of the stream of a content object.
///
/// The framing is a four-byte big-endian header length, four zero bytes, and
/// then the header. The rest of the stream is the raw-DEFLATE payload.
///
/// The function also returns the size that the header declares for the
/// payload. This size bounds the decompressed payload. The function also
/// returns the raw framed bytes: the length prefix and the header variant, as
/// the remote sent them. A caller can store these bytes as they are, with no
/// new serialization of the parsed header.
///
/// The remote states the header length and supplies the bytes after it. So the
/// function refuses a length above [`MAX_FILE_HEADER_SIZE`] before it
/// allocates the buffer. That bound holds for each fetch in flight, because
/// each content object has one header.
pub(crate) async fn read_archive_header<R: AsyncRead + Unpin>(
    mut stream: R,
) -> Result<(FileHeader, u64, Vec<u8>, R)> {
    let mut prefix = [0u8; 8];
    stream.read_exact(&mut prefix).await?;
    if prefix[4..] != [0u8; 4] {
        return Err(Error::InvalidFormat(
            "content framing padding is not zero".into(),
        ));
    }
    let header_len =
        u32::from_be_bytes(prefix[..4].try_into().expect("four bytes of a length")) as u64;
    if header_len > MAX_FILE_HEADER_SIZE {
        return Err(Error::InvalidFormat(
            "content header exceeds the size cap".into(),
        ));
    }
    let mut bytes = vec![0u8; header_len as usize];
    stream.read_exact(&mut bytes).await?;
    let (header, uncompressed) = FileHeader::parse_archive(&bytes)?;
    let mut framed = prefix.to_vec();
    framed.extend_from_slice(&bytes);
    Ok((header, uncompressed, framed, stream))
}

/// Stores one content object in the archive wire form, from the stream after
/// its framed header.
///
/// `header` and `declared` come from [`read_archive_header`], and
/// `framed_header` is the framing that it read. `meta` is the logical metadata
/// of `header`, which the caller checked against the destination mode.
///
/// A symlink carries no payload, so its stream must end after the header. An
/// archive destination stores the compressed bytes as they arrive. Each other
/// mode inflates them into a content writer. Both sides of the payload are
/// held to `declared`.
///
/// On each of the three paths, the function reads the stream to its end
/// before it stores the object. Each destination refuses a payload that
/// inflates to fewer bytes than `declared`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn store_filez_payload<R: AsyncRead + Unpin>(
    txn: &Transaction,
    expected: &Checksum,
    header: &FileHeader,
    meta: &FileMeta,
    declared: u64,
    framed_header: &[u8],
    mut body: R,
    read_buf: &mut Vec<u8>,
) -> Result<()> {
    if header.is_symlink() {
        check_stream_end(expected, "symlink header", &mut body).await?;
        txn.write_symlink(&header.symlink_target, meta, Some(expected))
            .await?;
        return Ok(());
    }
    // The declared size bounds both sides of the payload: the decompressed
    // size, and the bytes that come off the connection to produce it.
    let source = BoundedInput::new(body, *expected, compressed_bound(declared));
    if txn.repo().mode().is_archive() {
        // The remote stores this object deflated, in the wire form that this
        // destination writes. So the fetched bytes go to disk as they are,
        // with no inflate and no new compression.
        txn.write_archive_payload(expected, header, framed_header, declared, source, read_buf)
            .await
            .map_err(payload_refusal)?;
        return Ok(());
    }
    let mut writer = txn.content_writer(Some(expected), meta).await?;
    let mut payload = DeflateDecoder::new(BufSource::new(source));
    let short = copy_bounded(&mut payload, &mut writer, read_buf, expected, declared)
        .await
        .map_err(payload_refusal)?;
    if short != 0 {
        return Err(Error::InvalidFormat(format!(
            "content object {expected}: the payload inflates to {} byte(s), not the \
             {declared} its header declares",
            declared - short
        )));
    }
    // The decoder stops at the DEFLATE end-of-stream marker and asks its
    // input for no more bytes. So the function must read the stream to its
    // end here. That read returns the connection to the pool for the next
    // object, and moves a stream session to its next reply. It comes before
    // the finish of the writer, so the next reply arrives while this object
    // is stored.
    check_stream_end(expected, "deflated payload", payload.into_inner())
        .await
        .map_err(payload_refusal)?;
    writer.finish().await?;
    Ok(())
}

/// Streams the payload of a content object into `writer`, and stops if the
/// payload grows past the size that its header declared. Returns the number of
/// declared bytes that the payload did not hold.
///
/// A correct object decompresses to exactly `declared`. A stream that passes
/// it is corrupt or built to expand, so the rest of it has no value. The
/// checksum of the object covers the declared size only at the comparison at
/// the end of the payload. This bound limits the bytes written before that
/// comparison.
///
/// Each read is clamped to the bytes left plus the one byte that decides the
/// result. So at most one byte past the declaration is stored before the
/// refusal.
///
/// `buf` is the read buffer of the slot. It grows to [`READ_CHUNK`] on its
/// first use, and each later object of that slot uses it again.
///
/// [`BoundedInput`], under the decoder, bounds the compressed side of the same
/// declaration.
async fn copy_bounded<R, W>(
    mut reader: R,
    writer: &mut W,
    buf: &mut Vec<u8>,
    expected: &Checksum,
    declared: u64,
) -> Result<u64>
where
    R: AsyncRead + Unpin,
    W: futures_io::AsyncWrite + Unpin,
{
    if buf.len() < READ_CHUNK {
        buf.resize(READ_CHUNK, 0);
    }
    let mut left = declared;
    loop {
        let window = buf.len().min(
            usize::try_from(left)
                .unwrap_or(usize::MAX)
                .saturating_add(1),
        );
        let n = reader.read(&mut buf[..window]).await?;
        if n == 0 {
            return Ok(left);
        }
        if n as u64 > left {
            return Err(Error::InvalidFormat(format!(
                "content object {expected}: the payload outgrew the {declared} \
                 byte(s) its header declares"
            )));
        }
        left -= n as u64;
        writer.write_all(&buf[..n]).await?;
    }
}

/// Returns the number of bytes that a payload of `declared` uncompressed bytes
/// can take off the connection.
///
/// A DEFLATE compressor uses a stored block for data that it cannot shrink:
/// five bytes of framing for each 65535 bytes of input. That is one part in
/// thirteen thousand, and one part in 1024 covers it with a margin. The fixed
/// 64 KiB covers a small object, whose framing is larger than its content. A
/// stream past this bound is not a compressed form of the declared size,
/// whatever it decompresses to.
pub(crate) fn compressed_bound(declared: u64) -> u64 {
    declared
        .saturating_add(declared / 1024)
        .saturating_add(64 * 1024)
}

/// The compressed stream of a content object, bounded by the size that its
/// header declares.
///
/// [`copy_bounded`] bounds the decompressed payload. That bound does not limit
/// the compressed bytes that produce it. An empty non-final DEFLATE block is
/// five bytes that decompress to nothing. A stream of these blocks
/// decompresses to nothing for as long as the remote sends it.
///
/// Memory and disk then stay bounded, and time and bandwidth do not. The
/// decoder does not return to its caller while its input gives bytes. So the
/// bound on that input must be in the read of the decoder, which is this read.
///
/// The refusal is an [`Error::InvalidFormat`] in the `io::Error` that the
/// decoder passes up. [`payload_refusal`] takes it back out. The bound comes
/// from the declaration of the object, so the refusal names the object, as the
/// refusal of the decompressed size does.
pub(crate) struct BoundedInput<R> {
    inner: R,
    /// The object of the bound.
    checksum: Checksum,
    bound: u64,
    /// The bytes taken from `inner`. This count passes the bound by at most the
    /// one read that trips it.
    taken: u64,
}

impl<R> BoundedInput<R> {
    pub(crate) fn new(inner: R, checksum: Checksum, bound: u64) -> BoundedInput<R> {
        BoundedInput {
            inner,
            checksum,
            bound,
            taken: 0,
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for BoundedInput<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let n = ready!(Pin::new(&mut me.inner).poll_read(cx, buf))?;
        me.taken += n as u64;
        if me.taken > me.bound {
            return Poll::Ready(Err(std::io::Error::other(Error::InvalidFormat(format!(
                "content object {}: the compressed payload passed the {} byte(s) \
                 its declared size allows",
                me.checksum, me.bound
            )))));
        }
        Poll::Ready(Ok(n))
    }
}

/// Takes back the refusal that a bounded read reported.
///
/// The decoder returns the failure of its input as its own failure. So a
/// refusal of [`BoundedInput`] arrives here in an `io::Error`. The unwrap gives
/// that refusal the same form as a refusal of [`copy_bounded`]. Any other error
/// stays as it is.
pub(crate) fn payload_refusal(error: Error) -> Error {
    match error {
        Error::Io(io) => io.downcast::<Error>().unwrap_or_else(Error::Io),
        other => other,
    }
}

/// Checks that the stream of a content object ends after `after`, and reads to
/// that end.
///
/// One byte decides it. The remote sends the framing that selects the check of
/// the caller. If bytes follow, the remote chose their length, and a read of
/// all of them holds all of them. If the object ends at the correct point,
/// this read reaches the end of its response. The read then returns the
/// connection to the pool for the next object.
///
/// The stream of the payload is the input buffer of the decoder. It gives back
/// the read-ahead that the decoder left before it asks the body for more
/// bytes. A correct object leaves none: nothing follows its final DEFLATE
/// block.
pub(crate) async fn check_stream_end<R: AsyncRead + Unpin>(
    expected: &Checksum,
    after: &str,
    mut stream: R,
) -> Result<()> {
    let mut byte = [0u8; 1];
    if stream.read(&mut byte).await? != 0 {
        return Err(Error::InvalidFormat(format!(
            "content object {expected}: bytes follow the {after}"
        )));
    }
    Ok(())
}

/// A compile-time check that the future of a pull is `Send`: from a remote,
/// through a session of the caller, and from a local repository.
const _: fn() = || {
    fn assert_send<T: Send>(_: &T) {}
    let _ = |repo: &Repo| assert_send(&repo.pull("origin", PullOptions::default()));
    let _ = |repo: &Repo| assert_send(&repo.pull_with_report("origin", PullOptions::default()));
    let _ = |repo: &Repo, session: PullSession| {
        assert_send(&repo.pull_with_session(
            session,
            PullTrust::unverified(),
            PullOptions::default(),
        ))
    };
    let _ = |repo: &Repo, src: &Repo| assert_send(&repo.pull_local(src, PullOptions::default()));
    let _ = |repo: &Repo, src: &Repo| {
        assert_send(&repo.pull_local_with_report(src, PullOptions::default()))
    };
};

/// The in-process byte pipe of the integration tests, for the unit tests of a
/// pull through a stream session.
#[cfg(test)]
#[path = "../../tests/common/pipe.rs"]
mod test_pipe;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Ref;
    use async_compression::futures::bufread::DeflateEncoder;
    use futures_lite::io::Cursor;
    use ostrya_core::Xattrs;
    use ostrya_rt::block_on;
    use std::pin::Pin;
    use std::task::{Context, Poll};

    /// Returns the archive stored form of a content object: the framed header,
    /// then the payload that the caller supplies.
    fn framed(header: &FileHeader, uncompressed: u64, payload: &[u8]) -> Vec<u8> {
        let bytes = header.serialize_archive(uncompressed).unwrap();
        let mut out = Vec::new();
        out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&[0u8; 4]);
        out.extend_from_slice(&bytes);
        out.extend_from_slice(payload);
        out
    }

    fn regular_header() -> FileHeader {
        FileHeader {
            uid: 0,
            gid: 0,
            mode: 0o100644,
            symlink_target: String::new(),
            xattrs: Xattrs::default(),
        }
    }

    /// The header comes off the front of the stream, and the rest is the
    /// payload, which goes to the decoder.
    #[test]
    fn the_header_is_read_off_the_front_and_the_payload_is_left() {
        block_on(async {
            let stored = framed(&regular_header(), 4, b"payload bytes");
            let (header, declared, raw, mut rest) =
                read_archive_header(Cursor::new(stored.clone()))
                    .await
                    .unwrap();
            assert_eq!(header, regular_header());
            assert_eq!(declared, 4);
            assert_eq!(raw, stored[..stored.len() - b"payload bytes".len()]);
            let mut payload = Vec::new();
            rest.read_to_end(&mut payload).await.unwrap();
            assert_eq!(payload, b"payload bytes");
        });
    }

    /// The header of a symlink names its target, and its stored form carries no
    /// payload.
    #[test]
    fn a_symlink_header_names_its_target() {
        block_on(async {
            let header = FileHeader {
                uid: 0,
                gid: 0,
                mode: 0o120777,
                symlink_target: "hello.txt".to_owned(),
                xattrs: Xattrs::default(),
            };
            let stored = framed(&header, 0, b"");
            let (parsed, _declared, _raw, mut rest) =
                read_archive_header(Cursor::new(stored)).await.unwrap();
            assert!(parsed.is_symlink());
            assert_eq!(parsed.symlink_target, "hello.txt");
            let mut payload = Vec::new();
            rest.read_to_end(&mut payload).await.unwrap();
            assert!(payload.is_empty());
        });
    }

    /// The four bytes after the length are padding and must be zero. Other
    /// bytes are not the framing that this reader reads.
    #[test]
    fn nonzero_framing_padding_is_rejected() {
        block_on(async {
            let mut stored = framed(&regular_header(), 0, b"");
            stored[5] = 1;
            let err = read_archive_header(Cursor::new(stored)).await.unwrap_err();
            assert!(err.to_string().contains("padding"), "{err}");
        });
    }

    /// A stream that ends inside the framing is a truncated object, and the
    /// read fails.
    #[test]
    fn a_truncated_stream_fails_rather_than_ending() {
        block_on(async {
            let stored = framed(&regular_header(), 0, b"");
            for cut in [4, 8, stored.len() - 1] {
                let err = read_archive_header(Cursor::new(stored[..cut].to_vec()))
                    .await
                    .unwrap_err();
                assert!(matches!(err, Error::Io(_)), "cut at {cut}: {err}");
            }
        });
    }

    /// A stream that never ends. Past a small budget it fails. So a check that
    /// reads to an end fails this test, and the process does not run out of
    /// memory.
    struct Endless {
        handed_out: usize,
    }

    impl AsyncRead for Endless {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<usize>> {
            if self.handed_out >= 4096 {
                return Poll::Ready(Err(std::io::Error::other("the check read past the header")));
            }
            buf.fill(0);
            self.handed_out += buf.len();
            Poll::Ready(Ok(buf.len()))
        }
    }

    /// A symlink whose stored form carries a payload is refused. The refusal
    /// reads one byte of the payload, and holds none of the length that the
    /// remote chose to send.
    #[test]
    fn a_symlink_payload_is_refused_without_reading_it() {
        block_on(async {
            let mut stream = Endless { handed_out: 0 };
            let err = check_stream_end(&csum(1), "symlink header", &mut stream)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("bytes follow"), "{err}");
            assert_eq!(stream.handed_out, 1);
        });
    }

    /// The decoder stops at the end of the DEFLATE stream and does not read the
    /// bytes after it. So the end-of-stream check runs over the input buffer of
    /// the decoder. A payload that ends the stream passes the check, and the
    /// check refuses trailing bytes that the decoder did not consume.
    #[test]
    fn the_check_sees_what_the_decoder_left_behind() {
        block_on(async {
            let mut encoder = DeflateEncoder::new(Cursor::new(b"hello ostree\n".to_vec()));
            let mut compressed = Vec::new();
            encoder.read_to_end(&mut compressed).await.unwrap();

            for (trailing, expect_end) in [(&b""[..], true), (b"junk", false)] {
                let mut stored = compressed.clone();
                stored.extend_from_slice(trailing);
                let mut decoder = DeflateDecoder::new(BufSource::new(Cursor::new(stored)));
                let mut out = Vec::new();
                copy_bounded(&mut decoder, &mut out, &mut Vec::new(), &csum(1), 13)
                    .await
                    .unwrap();
                assert_eq!(out, b"hello ostree\n");
                let result =
                    check_stream_end(&csum(1), "deflated payload", decoder.into_inner()).await;
                assert_eq!(
                    result.is_ok(),
                    expect_end,
                    "trailing {trailing:?}: {result:?}"
                );
            }
        });
    }

    /// A payload that decompresses past the size that its header declares is
    /// refused. The refusal reads one byte past the declaration, and no more of
    /// a stream that never ends.
    #[test]
    fn a_payload_outgrowing_its_declared_size_is_refused() {
        block_on(async {
            let mut stream = Endless { handed_out: 0 };
            let mut out = Vec::new();
            let err = copy_bounded(&mut stream, &mut out, &mut Vec::new(), &csum(1), 4)
                .await
                .unwrap_err();
            assert!(err.to_string().contains("outgrew the 4 byte"), "{err}");
            assert_eq!(stream.handed_out, 5);
        });
    }

    /// A stream of empty non-final DEFLATE blocks: five bytes that decompress
    /// to nothing, repeated. Past a budget well above the bound under test it
    /// fails. So an unbounded compressed stream fails this test, and the
    /// process does not run out of memory.
    struct EmptyBlocks {
        handed_out: usize,
    }

    impl AsyncRead for EmptyBlocks {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<usize>> {
            const BLOCK: [u8; 5] = [0x00, 0x00, 0x00, 0xff, 0xff];
            if self.handed_out >= 1024 * 1024 {
                return Poll::Ready(Err(std::io::Error::other(
                    "the payload read past its compressed bound",
                )));
            }
            let base = self.handed_out;
            for (i, byte) in buf.iter_mut().enumerate() {
                *byte = BLOCK[(base + i) % BLOCK.len()];
            }
            self.handed_out += buf.len();
            Poll::Ready(Ok(buf.len()))
        }
    }

    /// A payload that decompresses to nothing for as long as it is sent is
    /// refused against the bound that its declared size sets. The decompressed
    /// bound never trips against it. The refusal reaches the caller as the
    /// refusal that it is. The stream delivered the bound plus the one read
    /// that tripped it.
    #[test]
    fn a_compressed_payload_passing_its_bound_is_refused() {
        block_on(async {
            let mut source = EmptyBlocks { handed_out: 0 };
            let mut out = Vec::new();
            let bound = compressed_bound(13);
            let err = {
                let source = BoundedInput::new(&mut source, csum(1), bound);
                let mut payload = DeflateDecoder::new(BufSource::new(source));
                copy_bounded(&mut payload, &mut out, &mut Vec::new(), &csum(1), 13)
                    .await
                    .unwrap_err()
            };
            let err = payload_refusal(err);
            assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
            assert!(
                err.to_string()
                    .contains(&format!("passed the {bound} byte")),
                "{err}"
            );
            assert!(out.is_empty());
            assert!(
                source.handed_out <= bound as usize + 16 * 1024,
                "{} bytes taken for a {bound}-byte bound",
                source.handed_out
            );
        });
    }

    /// The bound refuses no object of the size that it is stated for. Data that
    /// a compressor cannot shrink is the worst case, and its compressed form is
    /// inside the bound that its uncompressed size sets.
    #[test]
    fn the_compressed_bound_holds_incompressible_data() {
        block_on(async {
            // A linear congruential sequence, which DEFLATE cannot shrink.
            let mut state = 1u32;
            let data: Vec<u8> = (0..200_000)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect();
            let mut encoder = DeflateEncoder::new(Cursor::new(data.clone()));
            let mut compressed = Vec::new();
            encoder.read_to_end(&mut compressed).await.unwrap();
            let declared = data.len() as u64;
            let bound = compressed_bound(declared);
            assert!(
                compressed.len() as u64 <= bound,
                "{} compressed bytes for a {bound}-byte bound",
                compressed.len()
            );

            let source = BoundedInput::new(Cursor::new(compressed), csum(1), bound);
            let mut payload = DeflateDecoder::new(BufSource::new(source));
            let mut out = Vec::new();
            copy_bounded(&mut payload, &mut out, &mut Vec::new(), &csum(1), declared)
                .await
                .unwrap();
            assert_eq!(out, data);
        });
    }

    /// The declaration is a ceiling. A payload that reaches it is stored
    /// whole, and the checksum comparison decides a shorter one.
    #[test]
    fn a_payload_within_its_declared_size_is_stored() {
        block_on(async {
            // One buffer serves both objects, as the buffer of a slot does.
            let mut buf = Vec::new();
            for payload in [&b"four"[..], b"two"] {
                let mut out = Vec::new();
                copy_bounded(
                    Cursor::new(payload.to_vec()),
                    &mut out,
                    &mut buf,
                    &csum(1),
                    4,
                )
                .await
                .unwrap();
                assert_eq!(out, payload);
            }
            // The second object reads through the buffer that the first object
            // grew, and that buffer is the read chunk of the slot.
            assert_eq!(buf.len(), READ_CHUNK);
        });
    }

    /// A declared header length past the header cap is refused before the
    /// buffer is allocated. So a remote controls at most that cap for each
    /// fetch in flight. The test refuses the first byte past the cap and the
    /// largest length that the four-byte field holds.
    #[test]
    fn an_oversized_header_length_is_refused() {
        block_on(async {
            for header_len in [MAX_FILE_HEADER_SIZE as u32 + 1, u32::MAX] {
                let mut stored = Vec::new();
                stored.extend_from_slice(&header_len.to_be_bytes());
                stored.extend_from_slice(&[0u8; 4]);
                let err = read_archive_header(Cursor::new(stored)).await.unwrap_err();
                assert!(err.to_string().contains("size cap"), "{header_len}: {err}");
            }
        });
    }

    /// A ref name goes on the wire encoded. Its `/` separators stay, and each
    /// character that names something else in a URL is encoded.
    #[test]
    fn a_ref_request_path_encodes_the_name() {
        let heads = |name| ref_request_path("refs/heads", name);
        assert_eq!(heads("test/main"), "refs/heads/test/main");
        // The unreserved set passes through as itself.
        assert_eq!(heads("a-b.c_d~e"), "refs/heads/a-b.c_d~e");
        // A query, a fragment, and an escape name the ref, not a request target.
        assert_eq!(heads("a?b"), "refs/heads/a%3Fb");
        assert_eq!(heads("a#b"), "refs/heads/a%23b");
        assert_eq!(heads("a%2fb"), "refs/heads/a%252fb");
        // A space and a CRLF are bytes of the name.
        assert_eq!(heads("a b\r\n"), "refs/heads/a%20b%0D%0A");
        // A non-ASCII name is encoded as its UTF-8 bytes.
        assert_eq!(heads("é"), "refs/heads/%C3%A9");
        // The directory of a collection ref stays as given.
        assert_eq!(
            ref_request_path("refs/mirrors/org.example.Os", "a b"),
            "refs/mirrors/org.example.Os/a%20b"
        );
    }

    // --- the plan ---------------------------------------------------------

    fn csum(byte: u8) -> Checksum {
        Checksum::from_bytes([byte; 32])
    }

    fn object(byte: u8, ty: ObjectType) -> ObjectName {
        ObjectName::new(csum(byte), ty)
    }

    /// Returns the outcome of a fetched commit that holds `tree`.
    fn fetched(checksum: Checksum, tree: Vec<ObjectName>, parent: Option<Checksum>) -> Step {
        Step::Commit(CommitOutcome {
            checksum,
            next: CommitNext::Scan(tree),
            parent,
            attachments: Vec::new(),
            marked: true,
        })
    }

    /// Returns the outcome of a commit that a delta delivers.
    fn by_delta(
        checksum: Checksum,
        parts: usize,
        fallbacks: Vec<ObjectName>,
        tree: Vec<ObjectName>,
    ) -> Step {
        delta_outcome(checksum, parts, fallbacks, tree, false)
    }

    /// Returns the outcome of a commit that the delta of an attachment
    /// delivers. A load step loads the job of the delta.
    fn by_attachment_delta(checksum: Checksum, parts: usize, tree: Vec<ObjectName>) -> Step {
        delta_outcome(checksum, parts, Vec::new(), tree, true)
    }

    /// Returns the outcome of a commit that a delta delivers, with `lazy` as
    /// the load rule of its job.
    fn delta_outcome(
        checksum: Checksum,
        parts: usize,
        fallbacks: Vec<ObjectName>,
        tree: Vec<ObjectName>,
        lazy: bool,
    ) -> Step {
        Step::Commit(CommitOutcome {
            checksum,
            next: CommitNext::Delta {
                parts,
                fallbacks,
                tree,
                lazy,
            },
            parent: None,
            attachments: Vec::new(),
            marked: true,
        })
    }

    /// Drains the plan: applies a stored outcome for each queued object. The
    /// dirtrees reference no more objects.
    fn drain(plan: &mut Plan, marked: &mut Vec<Checksum>) {
        while let Some(item) = plan.next() {
            let step = match item {
                Item::Object(name) if name.ty == ObjectType::DirTree => {
                    Step::DirTree(name.checksum, DirTree::default())
                }
                Item::Object(_) => Step::Done,
                Item::Load(commit) => Step::Loaded(commit),
                Item::Part(part) => Step::Part(part.commit),
                Item::Commit(_) => panic!("the test queues no further commits"),
            };
            plan.apply(step, marked);
        }
    }

    /// A commit queues the objects that it references, and reports that this
    /// pull marked it partial.
    #[test]
    fn a_commit_queues_the_objects_it_references() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.push_commit(CommitItem {
            checksum: csum(1),
            depth: 0,
            optional: false,
        });
        assert!(matches!(plan.next(), Some(Item::Commit(_))));
        plan.apply(
            fetched(
                csum(1),
                vec![
                    object(2, ObjectType::DirMeta),
                    object(3, ObjectType::DirTree),
                ],
                None,
            ),
            &mut marked,
        );
        assert_eq!(plan.scan.len(), 2);
        drain(&mut plan, &mut marked);
        assert!(plan.next().is_none());
        assert_eq!(marked, [csum(1)]);
    }

    /// An object that several commits reach is queued once. This holds if the
    /// other commits reach it while it is queued, and after it is fetched.
    #[test]
    fn an_object_several_commits_reach_is_queued_once() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        let shared = object(9, ObjectType::DirMeta);
        for byte in [1u8, 2] {
            plan.apply(fetched(csum(byte), vec![shared], None), &mut marked);
        }
        assert_eq!(plan.scan.len(), 1);
        drain(&mut plan, &mut marked);
        plan.apply(fetched(csum(3), vec![shared], None), &mut marked);
        assert!(plan.next().is_none());
    }

    /// A commit reached again with more depth is not fetched again: the walk
    /// resumes at the parent that it named.
    #[test]
    fn a_commit_reached_deeper_resumes_at_its_parent() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        let tip = CommitItem {
            checksum: csum(1),
            depth: 0,
            optional: false,
        };
        plan.push_commit(tip);
        assert!(matches!(plan.next(), Some(Item::Commit(_))));
        // Its parent is recorded, but depth 0 followed none of it.
        plan.apply(fetched(csum(1), Vec::new(), Some(csum(2))), &mut marked);
        assert!(plan.next().is_none());

        // A second ref reaches the same commit with one parent to follow.
        plan.push_commit(CommitItem {
            checksum: csum(1),
            depth: 1,
            optional: false,
        });
        let Some(Item::Commit(next)) = plan.next() else {
            panic!("the parent was not queued");
        };
        assert_eq!(next.checksum, csum(2));
        assert_eq!(next.depth, 0);
        assert!(next.optional);
        assert!(plan.next().is_none());
    }

    /// The drain order is the fetch order of the pull: the commits, then the
    /// objects that the scan waits for, then the content.
    #[test]
    fn the_plan_drains_commits_then_scan_then_content() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.apply(
            fetched(
                csum(1),
                vec![
                    object(4, ObjectType::File),
                    object(2, ObjectType::DirMeta),
                    object(3, ObjectType::DirTree),
                ],
                None,
            ),
            &mut marked,
        );
        plan.push_commit(CommitItem {
            checksum: csum(5),
            depth: 0,
            optional: false,
        });
        let mut drained = Vec::new();
        while let Some(item) = plan.next() {
            drained.push(match item {
                Item::Commit(commit) => commit.checksum,
                Item::Object(name) => name.checksum,
                Item::Load(commit) => commit,
                Item::Part(part) => part.commit,
            });
        }
        assert_eq!(drained, [csum(5), csum(2), csum(3), csum(4)]);
    }

    /// A delta queues its parts and the objects that it hands over loose. The
    /// tree walk of the commit waits for the last part.
    #[test]
    fn a_delta_queues_its_parts_before_the_tree() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        let fallback = object(7, ObjectType::File);
        let tree = vec![
            object(2, ObjectType::DirMeta),
            object(3, ObjectType::DirTree),
        ];
        plan.apply(by_delta(csum(1), 2, vec![fallback], tree), &mut marked);

        // The parts come before the fallback, which is content.
        assert!(matches!(plan.next(), Some(Item::Part(_))));
        assert!(matches!(plan.next(), Some(Item::Part(_))));
        let Some(Item::Object(name)) = plan.next() else {
            panic!("the fallback was not queued");
        };
        assert_eq!(name, fallback);
        // The tree is not queued while a part is outstanding.
        assert!(plan.next().is_none());

        plan.apply(Step::Part(csum(1)), &mut marked);
        assert!(plan.next().is_none());
        plan.apply(Step::Part(csum(1)), &mut marked);
        let Some(Item::Object(name)) = plan.next() else {
            panic!("the tree was not queued after the last part");
        };
        assert_eq!(name, object(2, ObjectType::DirMeta));
    }

    /// The plan gives out no more than [`PART_CAP`] parts at once, whatever the
    /// number of parts of the delta and of slots of the pull.
    #[test]
    fn the_part_cap_holds_however_many_parts_a_delta_has() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.apply(by_delta(csum(1), 5, Vec::new(), Vec::new()), &mut marked);

        let mut in_flight = 0;
        let mut high_water = 0;
        let mut applied = 0;
        loop {
            while let Some(item) = plan.next() {
                assert!(matches!(item, Item::Part(_)));
                in_flight += 1;
                high_water = high_water.max(in_flight);
            }
            if in_flight == 0 {
                break;
            }
            plan.apply(Step::Part(csum(1)), &mut marked);
            in_flight -= 1;
            applied += 1;
        }
        assert_eq!(high_water, PART_CAP);
        assert_eq!(applied, 5);
    }

    /// The delta of an attachment queues a load step and no part. The parts
    /// follow the load. After the last part the plan counts the job as
    /// loaded no longer, and queues the tree.
    #[test]
    fn the_load_of_an_attachment_job_comes_before_its_parts() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        let tree = vec![object(2, ObjectType::DirMeta)];
        plan.apply(by_attachment_delta(csum(1), 2, tree), &mut marked);

        assert!(matches!(plan.next(), Some(Item::Load(commit)) if commit == csum(1)));
        assert!(plan.loaded.contains(&csum(1)));
        // No part and no tree before the job is loaded.
        assert!(plan.next().is_none());

        plan.apply(Step::Loaded(csum(1)), &mut marked);
        assert!(matches!(plan.next(), Some(Item::Part(_))));
        assert!(matches!(plan.next(), Some(Item::Part(_))));
        assert!(plan.next().is_none());

        plan.apply(Step::Part(csum(1)), &mut marked);
        assert!(plan.loaded.contains(&csum(1)));
        assert!(plan.delta_parts.contains_key(&csum(1)));
        assert!(plan.next().is_none());
        plan.apply(Step::Part(csum(1)), &mut marked);
        assert!(plan.loaded.is_empty());
        assert!(!plan.delta_parts.contains_key(&csum(1)));
        let Some(Item::Object(name)) = plan.next() else {
            panic!("the tree was not queued after the last part");
        };
        assert_eq!(name, object(2, ObjectType::DirMeta));
    }

    /// A run of more attachments than [`PART_CAP`] holds at most
    /// [`PART_CAP`] parsed jobs at once. The test runs the plan as the drive
    /// loop does, with the steps in flight applied in order, and reads the
    /// jobs of the deltas from the record file. Each job goes after its last
    /// part.
    #[test]
    fn an_attachment_run_holds_at_most_part_cap_jobs() {
        block_on(async {
            let dir = ScratchDir::new("dependency-jobs");
            let archive = || crate::CreateOptions::new(RepoMode::Archive);
            let src = Repo::create(&dir.0.join("src"), archive()).await.unwrap();
            let dest = Repo::create(&dir.0.join("dest"), archive()).await.unwrap();
            let mut deltas = Vec::new();
            for name in ["d1", "d2", "d3", "d4", "d5"] {
                let commit = commit_under(&src, name, name.as_bytes()).await;
                src.generate_static_delta(None, &commit, &crate::DeltaOptions::default())
                    .await
                    .unwrap();
                deltas.push((None, commit));
            }
            assert!(deltas.len() > PART_CAP);
            let found = AttachmentDeltas::kept_from(&dest, &src, &deltas).await;
            let run = RunDeltas::Lazy(&found);

            let mut plan = Plan::default();
            let mut marked = Vec::new();
            for (_, commit) in &deltas {
                let bytes = run.commit_bytes(commit).await.unwrap().unwrap();
                assert_eq!(Checksum::sha256(&bytes), *commit);
                assert!(found.holds_commit_data(commit));
                let next = run.commit_next(commit, Vec::new());
                let CommitNext::Delta {
                    parts, lazy: true, ..
                } = next
                else {
                    panic!("the attachment has no delta");
                };
                assert!(parts > 0);
                // The head keeps the number of parts and the range of the
                // superblock for the load step, and no commit data.
                assert!(run.commit_bytes(commit).await.unwrap().is_none());
                assert!(!found.holds_commit_data(commit));
                assert!(found.has_head(commit));
                plan.apply(by_attachment_delta(*commit, parts, Vec::new()), &mut marked);
            }

            let mut in_flight = VecDeque::new();
            let mut high_water = 0;
            let mut loads = 0;
            loop {
                while let Some(item) = plan.next() {
                    in_flight.push_back(match item {
                        Item::Load(commit) => {
                            found.load_job(&dest, &commit).await.unwrap();
                            loads += 1;
                            Step::Loaded(commit)
                        }
                        Item::Part(part) => {
                            assert!(found.live_job(&part.commit).is_some());
                            Step::Part(part.commit)
                        }
                        Item::Object(_) => Step::Done,
                        Item::Commit(_) => panic!("the test queues no further commits"),
                    });
                    high_water = high_water.max(found.live_jobs());
                    assert!(found.live_jobs() <= PART_CAP);
                }
                let Some(step) = in_flight.pop_front() else {
                    break;
                };
                let part = match step {
                    Step::Part(commit) => Some(commit),
                    _ => None,
                };
                plan.apply(step, &mut marked);
                if let Some(commit) = part
                    && !plan.delta_parts.contains_key(&commit)
                {
                    run.release(&commit);
                    assert!(found.live_job(&commit).is_none());
                }
            }
            assert_eq!(loads, deltas.len());
            assert_eq!(high_water, PART_CAP);
            assert_eq!(found.live_jobs(), 0);
            assert!(found.is_empty());
        });
    }

    /// The head of the delta of an attachment goes in the step of a commit
    /// that needs no delta: a commit that is complete here, a commit-only
    /// pull, or a commit that an earlier run made complete. No load follows,
    /// so the head goes with no job.
    #[test]
    fn a_commit_that_needs_no_delta_releases_the_attachment_head() {
        block_on(async {
            let dir = ScratchDir::new("dependency-head-release");
            let archive = || crate::CreateOptions::new(RepoMode::Archive);
            let src = Repo::create(&dir.0.join("src"), archive()).await.unwrap();
            let dest = Repo::create(&dir.0.join("dest"), archive()).await.unwrap();
            let commit = commit_under(&src, "d1", b"d1").await;
            src.generate_static_delta(None, &commit, &crate::DeltaOptions::default())
                .await
                .unwrap();
            let found = AttachmentDeltas::kept_from(&dest, &src, &[(None, commit)]).await;
            assert!(found.holds_commit_data(&commit));

            RunDeltas::Lazy(&found).release(&commit);
            assert!(!found.has_head(&commit));
            assert_eq!(found.live_jobs(), 0);
            assert!(found.is_empty());
        });
    }

    /// The progress total counts the parts of the delta of an attachment at
    /// the step of its commit, before the load step queues them. The total
    /// is the total of a delta whose parts the plan queues at once, and it
    /// does not change at the load.
    #[test]
    fn the_progress_total_counts_the_parts_of_a_job_before_its_load() {
        let total = |progress: &PullCounters| {
            progress
                .own
                .objects_total
                .load(std::sync::atomic::Ordering::Relaxed)
        };
        let tree = || vec![object(2, ObjectType::DirMeta)];
        let mut marked = Vec::new();

        let eager_progress = PullCounters::new(None);
        let mut eager = Plan::default();
        eager.apply(by_delta(csum(1), 3, Vec::new(), tree()), &mut marked);
        eager.report(&eager_progress, 1, false);

        let lazy_progress = PullCounters::new(None);
        let mut lazy = Plan::default();
        lazy.apply(by_attachment_delta(csum(1), 3, tree()), &mut marked);
        lazy.report(&lazy_progress, 1, false);
        assert_eq!(total(&lazy_progress), total(&eager_progress));
        assert_eq!(total(&lazy_progress), 1 + 3);

        // The load step is in flight, and is no unit of work.
        assert!(matches!(lazy.next(), Some(Item::Load(_))));
        lazy.report(&lazy_progress, 1, false);
        assert_eq!(total(&lazy_progress), 1 + 3);
        lazy.apply(Step::Loaded(csum(1)), &mut marked);
        lazy.report(&lazy_progress, 1, false);
        assert_eq!(total(&lazy_progress), 1 + 3);
        assert_eq!(lazy.waiting_parts, 0);
    }

    /// A stream that checks, at its end, that the transaction did not stage the
    /// object yet.
    struct EndBeforeStore<'a> {
        inner: Cursor<Vec<u8>>,
        txn: &'a Transaction,
        checksum: Checksum,
        ended: bool,
    }

    impl AsyncRead for EndBeforeStore<'_> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut [u8],
        ) -> Poll<std::io::Result<usize>> {
            let me = self.get_mut();
            let n = ready!(Pin::new(&mut me.inner).poll_read(cx, buf))?;
            if n == 0 && !buf.is_empty() {
                assert!(
                    !me.txn.is_staged(&me.checksum, ObjectType::File),
                    "the object was stored before its stream ended"
                );
                me.ended = true;
            }
            Poll::Ready(Ok(n))
        }
    }

    /// Each destination reads the end of the stream of a content object before
    /// it stores the object. So a stream session moves to its next reply while
    /// the store finishes. The test covers the regular-file path of an archive
    /// and of a bare-user destination, and the symlink path.
    #[test]
    fn the_stream_ends_before_the_object_is_stored() {
        let dir =
            std::env::temp_dir().join(format!("ostrya-pull-stream-end-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let payload = b"payload of a regular file".to_vec();
        let symlink = FileHeader {
            symlink_target: "target".to_owned(),
            mode: 0o120777,
            ..regular_header()
        };
        block_on(async {
            for (mode, header) in [
                (RepoMode::Archive, regular_header()),
                (RepoMode::BareUser, regular_header()),
                (RepoMode::BareUser, symlink.clone()),
            ] {
                let root = dir.join(format!("{}-{}", mode.as_mode_str(), header.is_symlink()));
                let repo = Repo::create(&root, crate::CreateOptions::new(mode))
                    .await
                    .unwrap();
                let txn = repo.transaction().await.unwrap();
                let body = if header.is_symlink() {
                    Vec::new()
                } else {
                    payload.clone()
                };
                let mut hasher = ostrya_core::ContentHasher::new(&header).unwrap();
                hasher.update(&body);
                let checksum = hasher.finish();
                let mut deflated = Vec::new();
                if !header.is_symlink() {
                    DeflateEncoder::new(&body[..])
                        .read_to_end(&mut deflated)
                        .await
                        .unwrap();
                }
                let stored = framed(&header, body.len() as u64, &deflated);
                let (parsed, declared, framed_header, rest) =
                    read_archive_header(Cursor::new(stored)).await.unwrap();
                let FileHeader {
                    uid,
                    gid,
                    mode: file_mode,
                    xattrs,
                    ..
                } = parsed.clone();
                let meta = FileMeta {
                    uid,
                    gid,
                    mode: file_mode,
                    xattrs,
                };
                let mut stream = EndBeforeStore {
                    inner: rest,
                    txn: &txn,
                    checksum,
                    ended: false,
                };
                store_filez_payload(
                    &txn,
                    &checksum,
                    &parsed,
                    &meta,
                    declared,
                    &framed_header,
                    &mut stream,
                    &mut Vec::new(),
                )
                .await
                .unwrap();
                assert!(stream.ended, "{mode:?}: the stream was not read to its end");
                assert!(txn.is_staged(&checksum, ObjectType::File), "{mode:?}");
            }
        });
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Pops the next item, which must be the dirtree `byte`.
    fn pop_dirtree(plan: &mut Plan, byte: u8) {
        loop {
            match plan.next() {
                Some(Item::Object(name)) if name.ty == ObjectType::DirMeta => continue,
                Some(Item::Object(name)) => {
                    assert_eq!(name, object(byte, ObjectType::DirTree));
                    return;
                }
                _ => panic!("dirtree {byte} was not queued"),
            }
        }
    }

    /// A dirtree reached at two subpath positions gets a walk under both, also
    /// if the second position reaches it after its first walk. The plan queues
    /// it again, and the second walk fetches what the first walk left out.
    #[test]
    fn a_dirtree_reached_again_under_a_wider_scope_is_walked_again() {
        let values = ["/p/x/".to_owned(), "/q/x".to_owned()];
        let mut plan = Plan::new(Subpaths::parse(&values).unwrap());
        let mut marked = Vec::new();
        // The root (1) holds `p` (10) and `q` (11), and both hold `x`, the one
        // dirtree 20, which holds the file 30.
        let root = DirTree {
            files: Vec::new(),
            dirs: vec![
                ("p".into(), csum(10), csum(2)),
                ("q".into(), csum(11), csum(2)),
            ],
        };
        let parent = DirTree {
            files: Vec::new(),
            dirs: vec![("x".into(), csum(20), csum(2))],
        };
        let x = DirTree {
            files: vec![("f".into(), csum(30))],
            dirs: Vec::new(),
        };
        plan.apply(
            fetched(
                csum(1),
                vec![
                    object(2, ObjectType::DirMeta),
                    object(1, ObjectType::DirTree),
                ],
                None,
            ),
            &mut marked,
        );
        pop_dirtree(&mut plan, 1);
        plan.apply(Step::DirTree(csum(1), root), &mut marked);
        pop_dirtree(&mut plan, 10);
        pop_dirtree(&mut plan, 11);
        plan.apply(Step::DirTree(csum(10), parent.clone()), &mut marked);
        // The walk of `x` is under `/p/x/` alone, which fetches nothing in it.
        pop_dirtree(&mut plan, 20);
        plan.apply(Step::DirTree(csum(20), x.clone()), &mut marked);
        assert!(plan.content.is_empty());
        // `/q/x` reaches it again and names it whole.
        plan.apply(Step::DirTree(csum(11), parent), &mut marked);
        pop_dirtree(&mut plan, 20);
        plan.apply(Step::DirTree(csum(20), x.clone()), &mut marked);
        assert_eq!(
            plan.content.iter().copied().collect::<Vec<_>>(),
            [object(30, ObjectType::File)]
        );
        // The scope covers a third reach, so the plan queues nothing again.
        plan.push_object(object(20, ObjectType::DirTree), Scope::All);
        assert!(plan.scan.is_empty());
    }

    /// A delta whose objects all went to fallbacks has no part to wait for. So
    /// the plan queues its tree walk at once.
    #[test]
    fn a_delta_with_no_parts_queues_its_tree_at_once() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.apply(
            by_delta(
                csum(1),
                0,
                vec![object(7, ObjectType::File)],
                vec![object(2, ObjectType::DirMeta)],
            ),
            &mut marked,
        );
        assert_eq!(plan.scan.len(), 1);
        assert_eq!(plan.content.len(), 1);
        assert!(plan.parts.is_empty());
    }

    /// Returns the outcome of a fetched commit with no tree to fetch, which
    /// names the commit `att` of each `(name, att)` as an attachment.
    fn naming(checksum: Checksum, parent: Option<Checksum>, atts: &[(&str, u8)]) -> Step {
        Step::Commit(CommitOutcome {
            checksum,
            next: CommitNext::Nothing,
            parent,
            attachments: atts
                .iter()
                .map(|(name, byte)| ((*name).to_owned(), csum(*byte)))
                .collect(),
            marked: true,
        })
    }

    /// Returns the next queued commit item.
    fn next_commit(plan: &mut Plan) -> CommitItem {
        match plan.next() {
            Some(Item::Commit(item)) => item,
            _ => panic!("the plan gave no commit"),
        }
    }

    /// Returns the commit, the field, and the reason of an
    /// [`Error::InvalidRelations`].
    fn invalid_relations(err: Error) -> (Option<Checksum>, String) {
        match err {
            Error::InvalidRelations {
                commit,
                field: crate::related::RelationField::Attachments,
                reason,
            } => (commit, reason),
            other => panic!("expected InvalidRelations in field 2, got {other:?}"),
        }
    }

    /// An attachment is recorded and not queued, also under a commit that the
    /// plan follows to its full depth. The parent is queued.
    #[test]
    fn an_attachment_is_recorded_and_not_queued() {
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.push_commit(CommitItem {
            checksum: csum(1),
            depth: -1,
            optional: false,
        });
        next_commit(&mut plan);
        plan.apply(
            naming(csum(1), Some(csum(2)), &[("boot/uki", 3)]),
            &mut marked,
        );
        let parent = next_commit(&mut plan);
        assert_eq!((parent.checksum, parent.depth), (csum(2), -1));
        assert!(parent.optional);
        assert!(plan.next().is_none());
        assert_eq!(marked, [csum(1)]);
        assert_eq!(
            plan.attachments.inner.named(&csum(3)),
            Some((csum(1), "boot/uki"))
        );
        assert_eq!(
            plan.attachments.inner.naming().get(&csum(1)),
            Some(&vec![("boot/uki".to_owned(), csum(3))])
        );
    }

    /// An attachment that two commits of one level name keeps the commit
    /// with the lower checksum and its first entry, in either order of the
    /// two steps. A commit of a lower level stays over a commit of a later
    /// level. The plan records the entries of each commit.
    #[test]
    fn an_attachment_two_commits_name_keeps_the_lowest_commit() {
        for order in [[1, 2], [2, 1]] {
            let mut plan = Plan::default();
            let mut marked = Vec::new();
            for byte in order {
                let entries: &[(&str, u8)] = if byte == 1 {
                    &[("a/x", 3), ("a/y", 3)]
                } else {
                    &[("b/x", 3)]
                };
                plan.apply(naming(csum(byte), None, entries), &mut marked);
            }
            assert!(plan.next().is_none());
            assert_eq!(
                plan.attachments.inner.named(&csum(3)),
                Some((csum(1), "a/x")),
                "{order:?}"
            );
            assert_eq!(plan.attachments.inner.order(), [csum(3)]);
            assert_eq!(plan.attachments.inner.naming().len(), 2);
            plan.apply(naming(csum(3), None, &[]), &mut marked);
            assert_eq!(plan.parents.get(&csum(3)), Some(&None));
        }

        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.apply(naming(csum(2), None, &[("b/x", 3)]), &mut marked);
        plan.attachments.level += 1;
        plan.apply(naming(csum(1), None, &[("a/x", 3)]), &mut marked);
        assert_eq!(
            plan.attachments.inner.named(&csum(3)),
            Some((csum(2), "b/x"))
        );
    }

    /// An attachment that names attachments of its own is recorded, in
    /// either order of the two steps. Its attachments follow the attachments
    /// of the earlier commits in the order of the record, and keep the
    /// attachment as the commit that names them.
    #[test]
    fn a_nested_attachment_is_recorded_in_either_order() {
        // The commit that names the attachment comes first.
        let mut plan = Plan::default();
        let mut marked = Vec::new();
        plan.apply(naming(csum(1), None, &[("lib/b", 2)]), &mut marked);
        plan.apply(naming(csum(2), None, &[("lib/c", 3)]), &mut marked);
        assert_eq!(marked, [csum(1), csum(2)]);
        assert_eq!(plan.attachments.inner.order(), [csum(2), csum(3)]);
        assert_eq!(
            plan.attachments.inner.named(&csum(2)),
            Some((csum(1), "lib/b"))
        );
        assert_eq!(
            plan.attachments.inner.named(&csum(3)),
            Some((csum(2), "lib/c"))
        );

        // The attachment comes first.
        let mut plan = Plan::default();
        plan.apply(naming(csum(2), None, &[("lib/c", 3)]), &mut marked);
        plan.apply(naming(csum(1), None, &[("lib/b", 2)]), &mut marked);
        assert_eq!(plan.attachments.inner.order(), [csum(3), csum(2)]);
        assert_eq!(
            plan.attachments.inner.named(&csum(3)),
            Some((csum(2), "lib/c"))
        );
        assert!(plan.next().is_none());
    }

    /// A parent that no source holds fails the pull at the end of the run if
    /// a commit names it as an attachment, in each order of the steps. The
    /// error names the commit with the lower checksum of the two that name
    /// the attachment.
    #[test]
    fn an_absent_parent_that_is_an_attachment_fails_in_each_order() {
        let unheld = format!(
            "attachment lib/b names commit {}, which neither a source nor this repository holds",
            csum(2)
        );
        let steps = || {
            [
                naming(csum(1), None, &[("lib/b", 2)]),
                naming(csum(4), None, &[("lib/x", 2)]),
                Step::Absent(csum(2)),
            ]
        };
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let mut marked = Vec::new();
            let mut plan = Plan::default();
            let mut steps = steps().map(Some);
            for at in order {
                plan.apply(steps[at].take().unwrap(), &mut marked);
            }
            let err = plan.check_attachments().unwrap_err();
            assert_eq!(
                invalid_relations(err),
                (Some(csum(1)), unheld.clone()),
                "{order:?}"
            );
        }

        // An absent parent that no commit names ends its chain.
        let mut marked = Vec::new();
        let mut plan = Plan::default();
        plan.apply(Step::Absent(csum(2)), &mut marked);
        plan.apply(naming(csum(1), None, &[("lib/b", 3)]), &mut marked);
        plan.check_attachments().unwrap();
        assert!(plan.attachments.inner.named(&csum(3)).is_some());
        assert!(!plan.parents.contains_key(&csum(2)));
    }

    /// A scratch directory, removed on drop.
    struct ScratchDir(std::path::PathBuf);

    impl ScratchDir {
        fn new(tag: &str) -> ScratchDir {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("ostrya-pull-jobs-{}-{tag}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            ScratchDir(dir)
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The time that a test waits for the end of a held job.
    const JOB_END: std::time::Duration = std::time::Duration::from_secs(120);

    /// Writes a commit whose tree holds the file `f` with `content` under the
    /// ref `name`, and returns it.
    async fn commit_under(repo: &Repo, name: &str, content: &[u8]) -> Checksum {
        let txn = repo.transaction().await.unwrap();
        let dirmeta = ostrya_core::DirMeta {
            uid: 0,
            gid: 0,
            mode: 0o40755,
            xattrs: Default::default(),
        };
        let dirmeta = txn
            .write_metadata(ObjectType::DirMeta, None, &dirmeta.serialize().unwrap())
            .await
            .unwrap();
        let file = txn
            .write_regfile_inline(None, &FileMeta::regular(0, 0, 0o644), content)
            .await
            .unwrap();
        let mut mtree = crate::mtree::MutableTree::new();
        mtree.set_metadata_checksum(dirmeta);
        mtree.replace_file("f", file).unwrap();
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let options = crate::commit::CommitOptions {
            parent: None,
            subject: None,
            body: None,
            timestamp: Some(1_700_000_000),
            metadata: None,
            attachments: Vec::new(),
        };
        let commit = txn.write_commit(options, &root).await.unwrap();
        txn.set_ref(&Ref::local(name), Some(&commit));
        txn.commit().await.unwrap();
        commit
    }

    /// A source repository with the ref `left` at the commit `left` and the
    /// ref `right` at the commit `right`, and an empty destination.
    struct TwoRefs {
        dir: ScratchDir,
        src: Repo,
        dest: Repo,
        left: Checksum,
        right: Checksum,
    }

    async fn two_refs(tag: &str) -> TwoRefs {
        let dir = ScratchDir::new(tag);
        let archive = || crate::CreateOptions::new(RepoMode::Archive);
        let src = Repo::create(&dir.0.join("src"), archive()).await.unwrap();
        let dest = Repo::create(&dir.0.join("dest"), archive()).await.unwrap();
        let left = commit_under(&src, "left", b"left content").await;
        let right = commit_under(&src, "right", b"right content").await;
        TwoRefs {
            dir,
            src,
            dest,
            left,
            right,
        }
    }

    /// Pulls the refs `left` and `right` from `src` into `dest` through a
    /// stream session, with `Repo::send` as the server of `src`.
    async fn pull_both_refs(src: &Repo, dest: &Repo) -> Result<PullStats> {
        let opts = PullOptions {
            refs: vec!["left".to_owned(), "right".to_owned()],
            ..PullOptions::default()
        };
        pull_over_stream(src, dest, opts).await
    }

    /// Pulls from `src` into `dest` with `opts` through a stream session,
    /// with `Repo::send` as the server of `src`.
    async fn pull_over_stream(src: &Repo, dest: &Repo, opts: PullOptions) -> Result<PullStats> {
        let (to_server, server_in) = test_pipe::pipe(64 * 1024);
        let (server_out, from_server) = test_pipe::pipe(64 * 1024);
        let access = crate::access::ReadAccess::new(
            Arc::new(crate::access::ClientAccess::implicit(None)),
            crate::access::AuthItem::Anonymous,
            None,
        );
        let (pulled, _) = futures_lite::future::zip(
            async {
                let session = PullSession::over_stream(
                    from_server,
                    to_server,
                    StreamSessionOptions::default(),
                )
                .await?;
                dest.pull_with_session(session, PullTrust::unverified(), opts)
                    .await
            },
            async move { src.send(server_in, server_out, &access).await },
        )
        .await;
        pulled
    }

    fn marker(repo: &Repo, commit: &Checksum) -> std::path::PathBuf {
        repo.path().join(super::super::partial_path(commit))
    }

    /// A failed pull removes the marker that the blocking job of a dropped
    /// step writes after the failure. The marker job of `left` waits until
    /// the run has failed, and the marker job of `right` fails once the job of
    /// `left` has started. Neither marker stays.
    #[test]
    fn a_failed_pull_clears_the_marker_of_a_dropped_step() {
        let fixture = block_on(two_refs("marker"));
        let dest_root = fixture.dest.path().to_path_buf();
        let held = format!("marker {}", fixture.left.to_hex());
        let finished = crate::jobs::job_gate::hold(&dest_root, held.clone());
        crate::jobs::job_gate::fail(
            &dest_root,
            format!("marker {}", fixture.right.to_hex()),
            held,
        );
        let pulled = block_on(pull_both_refs(&fixture.src, &fixture.dest));
        let err = pulled.unwrap_err();
        assert!(err.to_string().contains("injected job failure"), "{err}");
        finished.recv_timeout(JOB_END).unwrap();
        for commit in [&fixture.left, &fixture.right] {
            let path = marker(&fixture.dest, commit);
            assert!(!path.exists(), "{} stays", path.display());
        }
        drop(fixture.dir);
    }

    /// A failed pull removes its staging directory after the staging job of a
    /// dropped step ends. The job that stages the root dirtree of `left` waits
    /// until the run has failed, and it finds the staging directory in place.
    /// The marker job of `right` fails once that job has started.
    #[test]
    fn a_failed_pull_removes_the_staging_directory_after_a_dropped_step() {
        let fixture = block_on(two_refs("staging"));
        let dest_root = fixture.dest.path().to_path_buf();
        let (commit, _) = block_on(fixture.src.load_commit(&fixture.left)).unwrap();
        let held = format!("stage {}", commit.root_dirtree.to_hex());
        let finished = crate::jobs::job_gate::hold(&dest_root, held.clone());
        crate::jobs::job_gate::fail(
            &dest_root,
            format!("marker {}", fixture.right.to_hex()),
            held,
        );
        let pulled = block_on(pull_both_refs(&fixture.src, &fixture.dest));
        let err = pulled.unwrap_err();
        assert!(err.to_string().contains("injected job failure"), "{err}");
        let linked = finished.recv_timeout(JOB_END).unwrap();
        assert!(
            linked,
            "the job ran after the removal of the staging directory"
        );
        let staging: Vec<_> = std::fs::read_dir(dest_root.join("tmp"))
            .unwrap()
            .map(|entry| entry.unwrap())
            .filter(|entry| {
                entry.file_name().to_string_lossy().starts_with("staging-")
                    && entry.file_type().unwrap().is_dir()
            })
            .map(|entry| entry.file_name())
            .collect();
        assert!(staging.is_empty(), "{staging:?}");
        drop(fixture.dir);
    }

    /// Returns the path of the object `checksum` of type `ty` in the archive
    /// repository `repo`.
    fn object_file(repo: &Repo, checksum: &Checksum, ty: ObjectType) -> std::path::PathBuf {
        repo.path()
            .join("objects")
            .join(ostrya_core::loose_path(checksum, ty, RepoMode::Archive))
    }

    /// Copies the object file `from` to the object file `to`, in place of a
    /// file at `to`.
    fn put_object_file(from: &std::path::Path, to: &std::path::Path) {
        let _ = std::fs::remove_file(to);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(from, to).unwrap();
    }

    /// The pull hashes the commit bytes that the checks read from a
    /// localcache repository, and stages these bytes. The cache holds the
    /// bytes of `right` under the name of `left`, and the right bytes after
    /// the read. The pull fails with [`Error::ChecksumMismatch`], and does
    /// not store `left`.
    #[test]
    fn a_localcache_commit_that_changes_after_the_checks_fails_the_pull() {
        let fixture = block_on(two_refs("cache-commit"));
        let cache = block_on(Repo::create(
            &fixture.dir.0.join("cache"),
            crate::CreateOptions::new(RepoMode::Archive),
        ))
        .unwrap();
        let commit =
            |repo: &Repo, checksum: &Checksum| object_file(repo, checksum, ObjectType::Commit);
        let cached = commit(&cache, &fixture.left);
        put_object_file(&commit(&fixture.src, &fixture.right), &cached);
        let good = commit(&fixture.src, &fixture.left);
        let dest_root = fixture.dest.path().to_path_buf();
        super::super::import_seam::arm(&dest_root, move || put_object_file(&good, &cached));
        let opts = PullOptions {
            refs: vec!["left".to_owned()],
            localcache_repos: vec![cache],
            ..PullOptions::default()
        };
        let pulled = block_on(pull_over_stream(&fixture.src, &fixture.dest, opts));
        let armed = super::super::import_seam::disarm(&dest_root);
        assert!(!armed, "the pull did not read the cache");
        match pulled {
            Err(Error::ChecksumMismatch { expected, actual }) => {
                assert_eq!((expected, actual), (fixture.left, fixture.right));
            }
            other => panic!("{other:?}"),
        }
        let stored = block_on(fixture.dest.has_object(ObjectType::Commit, &fixture.left));
        assert!(!stored.unwrap(), "the pull stored the commit");
        drop(fixture.dir);
    }

    /// The walk reads a dirtree of a localcache repository from the bytes that
    /// the pull hashed and staged. The cache holds the root dirtree of `left`,
    /// and the root dirtree of `right` under its name after the read. The
    /// pull stores the file of `left` and not the file of `right`.
    #[test]
    fn the_walk_reads_the_localcache_dirtree_that_the_pull_staged() {
        let fixture = block_on(two_refs("cache-dirtree"));
        let cache = block_on(Repo::create(
            &fixture.dir.0.join("cache"),
            crate::CreateOptions::new(RepoMode::Archive),
        ))
        .unwrap();
        let root = |commit: &Checksum| {
            let (commit, _) = block_on(fixture.src.load_commit(commit)).unwrap();
            commit.root_dirtree
        };
        let (left_root, right_root) = (root(&fixture.left), root(&fixture.right));
        let dirtree =
            |repo: &Repo, checksum: &Checksum| object_file(repo, checksum, ObjectType::DirTree);
        let cached = dirtree(&cache, &left_root);
        put_object_file(&dirtree(&fixture.src, &left_root), &cached);
        let other = dirtree(&fixture.src, &right_root);
        let dest_root = fixture.dest.path().to_path_buf();
        super::super::import_seam::arm(&dest_root, move || put_object_file(&other, &cached));
        let opts = PullOptions {
            refs: vec!["left".to_owned()],
            localcache_repos: vec![cache],
            ..PullOptions::default()
        };
        let pulled = block_on(pull_over_stream(&fixture.src, &fixture.dest, opts));
        let armed = super::super::import_seam::disarm(&dest_root);
        assert!(!armed, "the pull did not read the cache");
        pulled.unwrap();
        let file = |root: &Checksum| block_on(fixture.src.load_dirtree(root)).unwrap().files[0].1;
        let (left_file, right_file) = (file(&left_root), file(&right_root));
        let held = |checksum: &Checksum| {
            block_on(fixture.dest.has_object(ObjectType::File, checksum)).unwrap()
        };
        assert!(held(&left_file), "the pull did not store the file of left");
        assert!(!held(&right_file), "the pull stored the file of right");
        drop(fixture.dir);
    }
}
