//! The `Commit` message that ends a push session.
//!
//! This module holds the checks of the ref updates and the server
//! signatures. It also holds the hooks of the host, the update lock, the ref
//! writes, the transaction commit, and the summary.

use std::any::Any;
use std::borrow::Cow;
use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock};

use ostrya_core::{
    ArrayIter, Checksum, Commit, GvDecode, ObjectName, ObjectType, Ref, Type, Value, to_bytes,
    validate,
};

use super::ancestry::{Parents, Walks};
use super::hooks::{self, HookRefusal, HostEntry, ReceiveHooks, ReceiveRefUpdate, UpdatePlan};
use super::merge::{
    SIGNATURE_KEYS, X509_KEYS, check_stored, check_stored_x509, check_x509_union, merge_detached,
    replace_entries, signature_keys_in,
};
use super::policy::{SessionPolicy, UpdateRule};
use super::session::{
    Failure, ReceiveCommit, ReceiveRefOutcome, ReceiveReport, ReceiveStep, ReceiveWarning,
};
use super::walk::{self, Missing};
use super::{ReceiveVerify, TrustedKeys};
use crate::MAX_METADATA_SIZE;
use crate::access::ClientAccess;
use crate::error::{Error, Result};
use crate::lock::UpdateLockHeld;
use crate::read::CommitState;
use crate::refs::{RefFileState, nested_ref_paths};
use crate::related::{self, HeldAttachment, RelatedRule, RelationField};
use crate::remote::proto::{CommitRequest, MAX_FRAME, Message};
use crate::remote::{self, Expected, RefOutcome, RefUpdate};
use crate::repo::Repo;
use crate::sign::{SigningKey, X509Attachments, append_signed};
use crate::summary::{
    OSTREE_METADATA_REF, SummaryOptions, SummaryStep, gpg_first, parse_signature_dict,
    serialize_signature_dict,
};
use crate::transaction::{Transaction, TransactionStats};
use crate::verify::{CrlScope, Payload};
use crate::write::flat_name;

pub(super) type Checked<T> = std::result::Result<T, Failure>;

/// A serialized detached-metadata dict, shared with the blocking pool.
type Bytes = Arc<Vec<u8>>;

/// The states of the held attachments, and the entries below the first level
/// of attachments, that [`held_levels_blocking`] reads.
type HeldLevels = (
    HashMap<Checksum, HeldAttachment>,
    Vec<(Checksum, Checksum, String)>,
);

pub(super) fn protocol(message: String) -> Failure {
    Failure::Wire(remote::Error::Protocol(message))
}

pub(super) fn ref_denied(message: String) -> Failure {
    Failure::Wire(remote::Error::RefDenied(message))
}

/// The refs that `Hello` named.
pub(super) struct Named<'a> {
    /// The refs of `Hello`, as the client sent them.
    pub(super) names: &'a [String],
    /// The canonical form of each ref of `names`, in the same order.
    pub(super) refs: &'a [Ref],
    /// The path under `refs/` of each ref of `names`, in the same order.
    pub(super) paths: &'a [String],
    /// `true` if the session reads a one-way stream.
    pub(super) one_way: bool,
}

impl Named<'_> {
    /// Returns a map from each name of `names` to its index.
    pub(super) fn by_name(&self) -> HashMap<&str, usize> {
        self.names
            .iter()
            .enumerate()
            .map(|(i, name)| (name.as_str(), i))
            .collect()
    }

    /// Returns the index in `names` of each name of `wanted`, in order, as
    /// `index` maps it. `index` is the map that [`Named::by_name`] returns.
    ///
    /// A name that `Hello` did not name is `protocol`, and so is a name that
    /// `wanted` holds two times. `what` is the verb of the message of the
    /// second case.
    pub(super) fn indices<'n>(
        index: &HashMap<&str, usize>,
        wanted: impl Iterator<Item = &'n str>,
        what: &str,
    ) -> Checked<Vec<usize>> {
        let mut seen = HashSet::new();
        let mut found = Vec::new();
        for name in wanted {
            let Some(&i) = index.get(name) else {
                return Err(protocol(format!("ref '{name}' was not named in Hello")));
            };
            if !seen.insert(i) {
                return Err(protocol(format!("ref '{name}' is {what} more than once")));
            }
            found.push(i);
        }
        Ok(found)
    }
}

/// Reads the ref name `name` of a `Commit` message, and returns its
/// canonical form in a repository whose collection id is `own`.
///
/// A name that [`Ref`] does not read is `invalid-ref`. So is a local ref of
/// 64 lowercase hex characters if `writes` is `true`: a revision reads such
/// text as a checksum, so a push writes no commit to such a ref.
pub(super) fn commit_ref(own: Option<&str>, name: &str, writes: bool) -> Checked<Ref> {
    let r = name
        .parse::<Ref>()
        .map_err(|_| invalid_ref(name))?
        .canonical(own);
    check_shape(&r, name, writes)?;
    Ok(r)
}

/// Checks the canonical ref `r` of the ref name `name` of a `Commit`
/// message.
///
/// A local ref of 64 lowercase hex characters is `invalid-ref` if `writes`
/// is `true`.
fn check_shape(r: &Ref, name: &str, writes: bool) -> Checked<()> {
    match r {
        Ref::Local { name: local } if writes && ostrya_core::is_checksum_shaped(local) => {
            Err(invalid_ref(name))
        }
        _ => Ok(()),
    }
}

fn invalid_ref(name: &str) -> Failure {
    Failure::Wire(remote::Error::InvalidRef(format!(
        "invalid ref name '{name}'"
    )))
}

/// A commit that a ref update names as its new value.
struct Target {
    checksum: Checksum,
    /// The serialized commit, the payload of its signatures. The trust check
    /// and the search for a signature of a server key give it to the blocking
    /// pool with no copy.
    bytes: Arc<Vec<u8>>,
    commit: Commit,
    /// The index of each ref update whose new value the commit is, in order.
    /// The rules of these updates verify and sign the commit.
    updates: Vec<usize>,
}

/// A server signature over the bytes of a new commit, made before the
/// update lock.
struct Prepared<'a> {
    signer: &'a SigningKey,
    signature: Vec<u8>,
}

/// The detached-metadata edit of one commit of the session, planned before
/// the update lock and checked again under it.
pub(super) struct Edit<'a> {
    commit: Checksum,
    /// The commit bytes, the payload of its signatures. A commit that no
    /// update names gets no signature, and its payload is empty.
    payload: Payload<'a>,
    /// The dict that the repository held at the time of the plan, `None` for
    /// no dict.
    stored: Option<Bytes>,
    /// The filtered incoming dict, with the entries of the host in place of
    /// each client entry of the same key.
    incoming: Option<Bytes>,
    /// The keys of the host entries whose value stays where the stored dict
    /// holds the key, shared with the blocking pool.
    keep: Arc<Vec<String>>,
    /// The server keys of the rules of the updates of the commit, which the
    /// plan before the lock signs with.
    signers: Vec<&'a Arc<SigningKey>>,
    /// The prepared signatures whose key did not sign the commit in the
    /// merged dict, with the signatures kept before each.
    signatures: Vec<Prepared<'a>>,
    /// The size of the dict the commit writes, where it is over
    /// `MAX_METADATA_SIZE`.
    oversize: Option<u64>,
}

/// Runs the checks of the ref updates of `request`, then writes the refs and
/// commits `txn` under the update lock.
///
/// `named` holds the refs of `Hello`, their canonical forms, and their
/// paths. `commit_meta` holds the detached metadata dicts of the session.
/// The ref of a collection other than the collection id of the repository is
/// under `refs/mirrors/ID/`.
///
/// A request with a server commit goes to
/// [`server_commit::finish`](super::server_commit::finish), and the sections
/// below do not apply to it.
///
/// # Checks
///
/// The checks run in this order. The first failure ends the session, and the
/// session publishes nothing.
///
/// - Each ref name is valid, and no update writes a commit to a local ref of
///   64 lowercase hex characters (`invalid-ref`). A delete of such a ref
///   passes. The message holds one update at least, and each update names a
///   ref of `Hello` once, with the text of `Hello` (`protocol`).
/// - The `CommitReply` of the updates fits in a frame of [`MAX_FRAME`], with
///   the longest outcome of each update (`limit-exceeded`). Because of this
///   check, the server can always send the reply of a commit that wrote its
///   refs.
/// - Each detached metadata dict belongs to a commit of the session, a staged
///   commit or the new commit of an update, or to a commit that the
///   repository holds (`protocol`).
/// - No update names the collection anchor ref of the local refs of a
///   repository with a collection id, and `policy` gives a rule for each
///   update, in the namespace of its ref (`ref-denied`).
///   The policy of a client group needs `w` or `t` for an update that writes
///   a commit. The policy of a one-way stream needs a rule that accepts the
///   ref.
/// - Each new commit is staged or present (`missing-objects`), and each
///   commit of the session parses.
/// - A dict for a commit that the repository holds, that the session did not
///   stage, and that no update names, belongs to an attachment: an entry of
///   field 2 of a commit of the session, or of a held attachment below the
///   session, names the commit (`protocol`). The check reads field 2 of the
///   held attachments only if a dict stays unnamed after the commits of the
///   session, and it reads their commit objects alone. The session drops each
///   such dict, with no merge and no write. The repository held the
///   attachment and its dict before the session, and no rule of the session
///   covers a change to them.
/// - The tree of each commit of the session is complete (`missing-objects`).
/// - Each entry of field 2 of each staged commit, the staged parents of a new
///   commit included, has a name that is not empty and a 32-byte checksum
///   (`protocol`). A new commit that the repository holds with a partial
///   marker gets the same check. Each attachment that these entries name is
///   staged or held (`missing-objects`, with each absent attachment listed).
///   A held attachment is complete (`missing-objects`, with no object
///   listed). A staged attachment is a staged commit, so its own entries get
///   these checks. For an attachment that the repository holds complete, and
///   for a new commit that the repository holds complete, the check reads
///   field 2 from its commit object, and each attachment that it names gets
///   the same checks, one level at a time. A defective entry in field 2 of
///   such a held commit is `internal`. An attachment that is a new commit is
///   complete, also with a partial marker, because the completeness walk ran
///   over its tree.
/// - The ref binding and the collection binding of each new commit name each
///   of its refs and the namespace of each ref (`binding-mismatch`), as
///   [`check_bindings`] states.
/// - Each new commit passes the signature verification of each of its rules
///   (`signature-required`). The verification reads the union of the stored
///   and the incoming detached metadata. A union with more than
///   [`MAX_SIGNATURES_PER_ENGINE`](crate::sign::MAX_SIGNATURES_PER_ENGINE)
///   blobs under the key of one engine fails it. A rule that accepts a commit with no
///   signature skips a commit whose union holds no signature blob. A commit
///   that no update names gets no verification, a staged parent and an
///   attachment included. The checksum of an attachment is in field 2 of a
///   commit of the session. A new commit is that commit, or binds it through
///   the parent checksums of its history, and the signatures of the new
///   commit cover these checksums. An attachment that only a staged commit
///   outside each history names is bound to no new commit. The session staged
///   each object under the checksum of its bytes.
///
/// # Before the update lock
///
/// After the checks, if `[ex-ostrya] keep-detached-related` of the repository
/// is `false`, this step drops `ostrya.related` from each incoming dict. Then
/// the staged objects become durable. At the same time, each new commit gets
/// a signature from each server key of its rules. No other commit gets a
/// server signature. Each other commit with a filtered incoming dict, a staged
/// attachment included, gets the merge of that dict alone. A key makes no
/// signature if it already signed the commit in one of these places:
///
/// - The merge of the filtered incoming dict into the stored dict.
/// - A signature that a key before it made.
///
/// The search of the merge fails with `signature-required` if the merge holds
/// more than
/// [`MAX_SIGNATURES_PER_ENGINE`](crate::sign::MAX_SIGNATURES_PER_ENGINE) blobs
/// under the metadata key of the engine of the server key. The merge holds no
/// signature of a server key of the session, so these signatures do not count
/// to the limit. The search checks them on their own.
///
/// If no `hooks` are given, this step also finds the size of each dict that
/// the commit writes. Then the fast-forward walk of each update reads the
/// parent chain as far as the ref tip that this function read before the
/// lock. If the client sent `force` and the rule allows a non-fast-forward
/// update, no walk runs. If the rule only creates its ref, no walk runs,
/// because the check under the lock refuses the update for a ref that is
/// present. The walk of a ref that the update creates does not run, so the
/// parent chain of its new commit can stop at any depth.
///
/// # Hooks
///
/// If `hooks` are given, [`ReceiveHooks::before_update`] runs next,
/// immediately before the update lock, with the canonical name of each ref.
/// If the hook refuses, the session ends with the code of the refusal. This
/// function then checks the plan of the hook. If the checks refuse the plan,
/// the failure is on the server side.
///
/// The entries of the host merge into the incoming dicts. Each commit with
/// host entries and no edit gets a new edit. Then this function finds the
/// size of each dict that the commit writes. If a dict with host entries is
/// over the size limit, the failure is `limit-exceeded`.
///
/// If a failure occurs after the hook, the carried value of the plan drops
/// once, after the release of the update lock. `after_update` does not run.
///
/// # Under the update lock
///
/// Under the lock, this function reads the refs again. These cases are
/// `ref-denied`:
///
/// - A ref that is an alias.
/// - A path that a ref write cannot replace.
/// - Two updates where one update names a directory of the other.
///
/// Each update then gets these checks:
///
/// - The ref is in the state that the update expects (`ref-mismatch`).
/// - A rule that only creates its ref refuses a commit for a ref that is
///   present (`ref-mismatch`).
/// - The rule allows the delete of a present ref (`delete-denied`).
/// - The new commit is a fast-forward (`non-fast-forward`): the parent chain
///   of the new commit reaches the commit of the ref before it stops at an
///   absent commit or a root commit.
///
/// This function then reads the stored detached metadata again. If it changed
/// after the plan, this function drops each prepared signature whose key
/// signed the commit in the new merge. The size is also found again, with the
/// keys of the host entries that keep a stored value. Then each dict over the
/// size limit is `limit-exceeded`. Only a dict with host entries can fail the
/// size check before the lock.
///
/// The merges, the signatures, and the refs that change go into the queue of
/// the transaction. If the repository has a collection id, the policy
/// regenerates the summary, and a ref changes, the anchor commit also goes
/// into the queue. Its parent is the anchor commit that this function reads
/// under the lock. A failure of the anchor is `internal`, and nothing is
/// published. Then the transaction commits.
///
/// After the transaction commit, this function removes the partial marker of
/// each commit of the session. If the policy regenerates the summary and a ref
/// changed, it builds, signs, and writes the root summary and the summary of
/// each auth item of the client groups of the config. A failure of these last steps is a warning of
/// the report.
///
/// # Failure of the transaction commit
///
/// The transaction commit is not atomic. These failures can leave the
/// detached metadata and some refs written:
///
/// - A failure of a detached-metadata write.
/// - A failure of a ref write.
/// - A failure of the `fsync` of a ref directory.
///
/// In this case, this function returns the error, and `after_update` does not
/// run.
///
/// # After the update lock
///
/// This function then releases the update lock. If `hooks` are given,
/// [`ReceiveHooks::after_update`] runs next with the report and the carried
/// value. It runs also when no ref changes.
///
/// An error of the hook is `internal`, with the message cut at 4096 bytes at a
/// character boundary. After an error of the hook, the refs and the detached
/// metadata stay written.
pub(super) async fn finish(
    repo: &Repo,
    policy: &dyn SessionPolicy,
    hooks: Option<&dyn ReceiveHooks>,
    txn: Transaction,
    named: Named<'_>,
    mut commit_meta: HashMap<Checksum, Vec<u8>>,
    request: CommitRequest,
) -> Checked<ReceiveCommit> {
    if request.server_commit.is_some() {
        // The future of a server commit is large. The box keeps it out of the
        // future of a session with ref updates.
        return Box::pin(super::server_commit::finish(
            repo,
            policy,
            hooks,
            txn,
            named,
            commit_meta,
            request,
        ))
        .await;
    }
    let CommitRequest { updates, force, .. } = request;
    let own = repo.config().collection_id();
    let indices = check_names(own, &named, &updates)?;
    let paths: Arc<[String]> = indices.iter().map(|&i| named.paths[i].clone()).collect();
    let names: Vec<&Ref> = indices.iter().map(|&i| &named.refs[i]).collect();
    drop(indices);
    check_reply_fits(&updates)?;
    // The box keeps the futures of the dict check and of the commit reads out
    // of the future of the session.
    let (
        rules,
        Loaded {
            targets,
            session_commits,
            roots,
            parents,
            staged,
            fields,
        },
    ) = Box::pin(async {
        let outside = check_commit_meta_commits(&txn, &updates, &commit_meta).await?;
        let rules = select_rules(repo, policy, &names, &updates)?;
        let loaded = load_commits(&txn, &updates).await?;
        drop_attachment_meta(
            &txn,
            outside,
            &loaded.session_commits,
            &loaded.fields,
            &mut commit_meta,
        )
        .await?;
        Ok::<_, Failure>((rules, loaded))
    })
    .await?;
    let missing = walk::completeness(&txn, roots).await?;
    if missing.total > 0 {
        return Err(missing_objects(missing, "the trees of the commits reach"));
    }
    check_attachments(&txn, &targets, &staged, &fields).await?;
    check_bindings(
        repo,
        policy.verifies_ref_bindings(),
        named.one_way,
        &names,
        &targets,
    )?;
    drop((staged, fields));
    let commit_meta: HashMap<Checksum, Bytes> = commit_meta
        .into_iter()
        .map(|(commit, bytes)| (commit, Arc::new(bytes)))
        .collect();
    let mut stored = read_stored_for(repo, &rules, &targets, &commit_meta).await?;
    check_signatures(repo, &rules, &commit_meta, &targets, &stored).await?;
    let incoming = filter_detached(repo, commit_meta).await?;
    let edits = plan(&rules, &targets, &mut stored, incoming);
    // The dicts that no edit took. The merge of the host entries takes them,
    // so they stay only where the session has hooks.
    let leftover = match hooks {
        Some(_) => stored,
        None => {
            drop(stored);
            HashMap::new()
        }
    };

    let (synced, edits) = futures_lite::future::zip(
        txn.sync_staged(),
        prepare_signatures(edits, hooks.is_none()),
    )
    .await;
    synced.map_err(Failure::Internal)?;
    let edits = edits?;
    let tips = repo
        .resolve_relpath_tips(Arc::clone(&paths))
        .await
        .map_err(Failure::Internal)?;
    let mut walks = Walks::new(parents);
    let mut chains = Vec::with_capacity(updates.len());
    for ((update, tip), rule) in updates.iter().zip(&tips).zip(&rules) {
        chains.push(match (update.new, tip) {
            // A forced update that the rule allows needs no walk.
            _ if force && rule.allow_non_fast_forward => None,
            // An update that only creates its ref needs no walk: the check
            // under the lock refuses it for a ref that is present.
            _ if rule.create_only => None,
            (Some(new), Some(tip)) if new != *tip => Some(walks.chain(&txn, new, *tip).await?),
            _ => None,
        });
    }

    // Declared before the update lock, so on each failure the carried value
    // drops after the lock is released. On success it goes to `after_update`,
    // after the lock is released.
    let mut carried: Option<Box<dyn Any + Send>> = None;
    let edits = match hooks {
        None => edits,
        Some(hooks) => {
            let UpdatePlan {
                metadata,
                carried: value,
            } = hooks
                .before_update(&hook_updates(&names, &updates))
                .await
                .map_err(HookRefusal::into_failure)?;
            carried = Some(value);
            add_host_entries(repo, &targets, edits, leftover, metadata).await?
        }
    };
    let held = repo.lock_update().await.map_err(Failure::Internal)?;
    let anchor = policy.regenerates_summary() && repo.config().collection_id().is_some();
    let (states, anchor_parent) = repo
        .read_ref_states(Arc::clone(&paths), anchor.then_some(OSTREE_METADATA_REF))
        .await
        .map_err(Failure::Internal)?;
    let refs: Vec<(&str, &str, bool)> = updates
        .iter()
        .zip(paths.iter())
        .map(|(update, path)| (update.name.as_str(), path.as_str(), update.new.is_some()))
        .collect();
    let current = check_ref_paths(&refs, &states)?;
    drop(refs);
    let mut changes = Vec::with_capacity(updates.len());
    for (i, update) in updates.iter().enumerate() {
        let changed = check_ref(
            &txn, update, &rules[i], force, current[i], chains[i], &mut walks,
        )
        .await?;
        changes.push(changed);
    }
    queue_detached(repo, &txn, edits).await?;
    for ((update, name), changed) in updates.iter().zip(&names).zip(&changes) {
        if !*changed {
            continue;
        }
        txn.set_ref(name, update.new.as_ref());
    }
    let changed = changes.contains(&true);
    // The future of the publication is large. The box keeps it out of the
    // future of the checks.
    let (stats, warnings) = Box::pin(publish(
        repo,
        policy,
        txn,
        held,
        changed,
        anchor_parent,
        session_commits,
    ))
    .await?;
    // The state of the checks is freed here, so it is not held while the
    // hook of the host runs.
    drop((walks, targets, chains, tips, paths, rules, states, changes));

    let refs = names
        .iter()
        .zip(&updates)
        .zip(&current)
        .map(|((&name, update), &old)| ReceiveRefOutcome {
            name: name.clone(),
            old,
            new: update.new,
        })
        .collect();
    let reply = updates
        .into_iter()
        .zip(current)
        .map(|(update, old)| RefOutcome {
            name: update.name,
            old,
            new: update.new,
        })
        .collect();
    let report = report(policy, refs, stats, warnings);
    if let (Some(hooks), Some(carried)) = (hooks, carried)
        && let Err(mut message) = hooks.after_update(&report, carried).await
    {
        hooks::cut(&mut message);
        return Err(Failure::Wire(remote::Error::Internal(message)));
    }
    Ok(ReceiveCommit { report, reply })
}

/// Returns the ref updates that [`ReceiveHooks::before_update`] gets: each
/// update of `updates` with the canonical name of its ref of `names`.
fn hook_updates(names: &[&Ref], updates: &[RefUpdate]) -> Vec<ReceiveRefUpdate> {
    names
        .iter()
        .zip(updates)
        .map(|(&name, update)| ReceiveRefUpdate {
            name: name.clone(),
            expected: update.expected,
            new: update.new,
        })
        .collect()
}

/// Publishes `txn`, whose ref writes are in its queue, under the update lock
/// `held`, and returns the statistics and the warnings of the commit.
///
/// `changed` is `true` if a ref changes. If the policy regenerates the
/// summary, a ref changes, and the repository has a collection id, the anchor
/// commit goes into the queue first. Its parent is `anchor_parent`, the tip
/// of the anchor ref that the caller read under the lock. A failure of the
/// anchor is `internal`, and nothing is published.
///
/// After the transaction commit, the call removes the partial marker of each
/// commit of `session_commits`, with the `fsync` rule of the transaction. If
/// the policy regenerates the summary and a ref changed, it writes each
/// summary. A failure of these two steps is a warning. Then the call releases
/// the update lock.
pub(super) async fn publish(
    repo: &Repo,
    policy: &dyn SessionPolicy,
    txn: Transaction,
    held: UpdateLockHeld,
    changed: bool,
    anchor_parent: Option<Result<Option<Checksum>>>,
    session_commits: Vec<Checksum>,
) -> Checked<(TransactionStats, Vec<ReceiveWarning>)> {
    let summary = policy.regenerates_summary() && changed;
    if summary && let Some(collection_id) = repo.config().collection_id().map(str::to_owned) {
        let parent = anchor_parent
            .transpose()
            .map_err(Failure::Internal)?
            .flatten();
        repo.stage_anchor_commit(&txn, &collection_id, parent, None)
            .await
            .map_err(Failure::Internal)?;
    }
    let marker_fsync = txn.fsync_flags().0;
    let stats = txn.commit_under(&held).await.map_err(Failure::Internal)?;
    let mut warnings: Vec<ReceiveWarning> = match repo
        .remove_partial_markers(session_commits, marker_fsync)
        .await
    {
        Ok(failed) => failed
            .into_iter()
            .map(|(commit, e)| ReceiveWarning {
                step: ReceiveStep::PartialMarker,
                message: format!("the partial marker of commit {commit}: {e}"),
            })
            .collect(),
        Err(e) => vec![ReceiveWarning {
            step: ReceiveStep::PartialMarker,
            message: format!("the partial markers: {e}"),
        }],
    };
    if summary && let Err(warning) = write_summary(repo, policy.summary_keys()).await {
        warnings.push(warning);
    }
    drop(held);
    Ok((stats, warnings))
}

/// Returns the report of a session that committed under `policy`, with the
/// outcomes `refs`.
pub(super) fn report(
    policy: &dyn SessionPolicy,
    refs: Vec<ReceiveRefOutcome>,
    stats: TransactionStats,
    warnings: Vec<ReceiveWarning>,
) -> ReceiveReport {
    ReceiveReport {
        refs,
        stats,
        warnings,
        group: policy.group().map(str::to_owned),
    }
}

/// Checks the ref names of the updates against the refs of `Hello`, and
/// returns the index in `named` of the ref of each update, in order.
///
/// - Each ref name is valid.
/// - No update writes a commit to a local ref of 64 lowercase hex characters,
///   after the map of `@ID:NAME` with `ID` the collection id `own` of the
///   repository to the local ref `NAME`.
/// - The message holds one update at least.
/// - Each update names a ref of `Hello`, with the text of `Hello`, once.
fn check_names(own: Option<&str>, named: &Named<'_>, updates: &[RefUpdate]) -> Checked<Vec<usize>> {
    // `Hello` holds the canonical ref of each of its names. Read the other
    // names here, so that an invalid name is `invalid-ref` before the
    // protocol check.
    let index = named.by_name();
    for update in updates {
        let writes = update.new.is_some();
        match index.get(update.name.as_str()) {
            Some(&i) => check_shape(&named.refs[i], &update.name, writes)?,
            None => {
                commit_ref(own, &update.name, writes)?;
            }
        }
    }
    if updates.is_empty() {
        return Err(protocol("the Commit message holds no ref update".into()));
    }
    Named::indices(&index, updates.iter().map(|u| u.name.as_str()), "updated")
}

/// Checks that the `CommitReply` of `updates` fits in a frame of
/// [`MAX_FRAME`].
///
/// The check uses the longest outcome that each update can get. That
/// outcome holds the name and the new commit of the update, and an old
/// commit. An update that expects its ref absent, or that takes any state,
/// does not state the old commit. Under the lock, the ref can still hold one.
///
/// A reply over the limit is `limit-exceeded`. The check runs before any ref
/// write.
fn check_reply_fits(updates: &[RefUpdate]) -> Checked<()> {
    let any_commit = Checksum::from_bytes([0; 32]);
    let longest = Message::CommitReply(
        updates
            .iter()
            .map(|u| RefOutcome {
                name: u.name.clone(),
                old: Some(any_commit),
                new: u.new,
            })
            .collect(),
    );
    let body = longest.encode_body().map_err(Failure::Wire)?;
    let len = body.len() as u64 + 1;
    if len > u64::from(MAX_FRAME) {
        return Err(Failure::Wire(remote::Error::LimitExceeded(format!(
            "the reply to the {} ref updates of Commit can need a frame of {len} bytes, over the \
             limit {MAX_FRAME}",
            updates.len()
        ))));
    }
    Ok(())
}

/// Returns the commits of the dicts of `commit_meta` that the session did
/// not stage and that no update names, in the order of their checksums.
fn outside_commits(
    txn: &Transaction,
    updates: &[RefUpdate],
    commit_meta: &HashMap<Checksum, Vec<u8>>,
) -> Vec<Checksum> {
    let new: HashSet<&Checksum> = updates.iter().filter_map(|u| u.new.as_ref()).collect();
    let mut outside: Vec<Checksum> = commit_meta
        .keys()
        .filter(|commit| !(new.contains(commit) || txn.is_staged(commit, ObjectType::Commit)))
        .copied()
        .collect();
    outside.sort_unstable();
    outside
}

/// Checks that each detached metadata dict of the session belongs to a commit
/// of the session or to a commit that the repository holds.
///
/// A commit of the session is a commit that the session staged, or the new
/// commit of an update. A dict for a held commit outside the session goes to
/// [`drop_attachment_meta`]. A dict for a commit that is neither is
/// `protocol`. The reads of the held commits run in one trip to the blocking
/// pool, and only if the session has a dict outside the session.
///
/// Returns the commits of the dicts outside the session, in the order of
/// their checksums. The repository holds each of them.
async fn check_commit_meta_commits(
    txn: &Transaction,
    updates: &[RefUpdate],
    commit_meta: &HashMap<Checksum, Vec<u8>>,
) -> Checked<Vec<Checksum>> {
    let outside = outside_commits(txn, updates, commit_meta);
    if outside.is_empty() {
        return Ok(outside);
    }
    let repo = txn.repo().clone();
    let held: Vec<(Checksum, bool)> = ostrya_rt::unblock(move || {
        outside
            .into_iter()
            .map(|commit| {
                repo.has_object_blocking(ObjectType::Commit, &commit)
                    .map(|held| (commit, held))
            })
            .collect::<Result<_>>()
    })
    .await
    .map_err(Failure::Internal)?;
    if let Some((commit, _)) = held.iter().find(|(_, held)| !held) {
        return Err(protocol(format!(
            "detached metadata for commit {commit}, which the session did not stage, no ref \
             update names, and the repository does not hold"
        )));
    }
    Ok(held.into_iter().map(|(commit, _)| commit).collect())
}

/// Drops the dict of each commit that the session did not stage and that no
/// update names, if an entry of field 2 of a commit of the session, or of a
/// held attachment below the session, names that commit.
///
/// `outside` is the list that [`check_commit_meta_commits`] returns: the
/// commits of `commit_meta` that the session did not stage and that no update
/// names. The repository holds each of them. A named commit is an attachment
/// that the repository holds. The repository held that commit and its dict
/// before the session, and no rule of the session covers a change to them. A
/// staged attachment is a commit that the repository did not hold before the
/// session, and its dict merges as the dict of each other staged commit.
/// `session_commits` lists the commits of the session, and `fields` holds
/// their field 2, as [`load_commits`] reads it. An entry with an empty name
/// or a checksum that is not 32 bytes names no commit.
///
/// If the entries of `fields` name each commit of `outside`, the function
/// reads nothing. Otherwise it reads field 2 of the held attachments, one
/// level at a time. The first level is each commit that an entry of `fields`
/// names and that is not a commit of the session. The next level is each
/// commit that an entry of field 2 of a commit of the level names, that is
/// not a commit of the session, and that no level before it holds. The walk
/// reads the commit objects alone, and each commit one time. The reads of
/// one level run in one trip to the blocking pool. The walk stops when the
/// entries name each commit of `outside`, also in the middle of a level, or
/// when a level is empty. A commit that the repository does not hold names
/// no commit. The walk reads no partial marker.
///
/// A dict for such a commit that no entry names is `protocol`. Without this
/// check, a dict can edit the detached metadata of a commit that no rule of
/// the message covers.
///
/// A commit of the walk whose field 2 does not decode is a failure on the
/// server side ([`Error::Core`]), as for a held attachment in
/// [`check_attachments`].
async fn drop_attachment_meta(
    txn: &Transaction,
    outside: Vec<Checksum>,
    session_commits: &[Checksum],
    fields: &HashMap<Checksum, Vec<(String, Vec<u8>)>>,
    commit_meta: &mut HashMap<Checksum, Vec<u8>>,
) -> Checked<()> {
    if outside.is_empty() {
        return Ok(());
    }
    let named: HashSet<Checksum> = fields
        .values()
        .flatten()
        .filter(|(name, _)| !name.is_empty())
        .filter_map(|(_, bytes)| Checksum::from_ay(bytes).ok())
        .collect();
    let mut unnamed: HashSet<Checksum> = outside
        .iter()
        .filter(|commit| !named.contains(commit))
        .copied()
        .collect();
    if !unnamed.is_empty() {
        let mut seen: HashSet<Checksum> = session_commits.iter().copied().collect();
        let mut level: Vec<Checksum> = named
            .into_iter()
            .filter(|commit| seen.insert(*commit))
            .collect();
        while !level.is_empty() && !unnamed.is_empty() {
            level.sort_unstable();
            let repo = txn.repo().clone();
            (level, seen, unnamed) = ostrya_rt::unblock(move || {
                let mut below = Vec::new();
                for commit in level {
                    let Some(bytes) =
                        repo.held_object_bytes_blocking(ObjectType::Commit, &commit)?
                    else {
                        continue;
                    };
                    for entry in related::parse_attachments(&bytes)? {
                        if entry.name.is_empty() {
                            continue;
                        }
                        let Ok(named) = entry.checksum else {
                            continue;
                        };
                        unnamed.remove(&named);
                        if seen.insert(named) {
                            below.push(named);
                        }
                    }
                    if unnamed.is_empty() {
                        break;
                    }
                }
                Ok::<_, Error>((below, seen, unnamed))
            })
            .await
            .map_err(Failure::Internal)?;
        }
    }
    for commit in outside {
        if unnamed.contains(&commit) {
            return Err(protocol(format!(
                "detached metadata for commit {commit}, which the session did not stage, no ref \
                 update names, and no commit of the session or held attachment below it names \
                 as an attachment"
            )));
        }
        commit_meta.remove(&commit);
    }
    Ok(())
}

/// Returns the rule of each update, in order.
///
/// In a repository with a collection id, an update of the local anchor ref
/// is `ref-denied`. `names` gives the canonical ref of each update. Then
/// `policy` gives the rule of each update, or its `ref-denied` refusal.
fn select_rules<'a>(
    repo: &Repo,
    policy: &'a dyn SessionPolicy,
    names: &[&Ref],
    updates: &[RefUpdate],
) -> Checked<Vec<UpdateRule<'a>>> {
    let own = repo.config().collection_id();
    names
        .iter()
        .zip(updates)
        .map(|(&name, update)| {
            check_anchor(own.is_some(), name)?;
            policy.rule(name, update, own)
        })
        .collect()
}

/// Refuses the local ref `ostree-metadata` with `ref-denied` if `collection`
/// is `true`: in a repository with a collection id, the ref holds the
/// collection anchor commit, which the server writes.
pub(super) fn check_anchor(collection: bool, name: &Ref) -> Checked<()> {
    match name {
        Ref::Local { name } if collection && name == OSTREE_METADATA_REF => Err(ref_denied(
            format!("ref '{name}' holds the collection anchor commit, which the server writes"),
        )),
        _ => Ok(()),
    }
}

/// The commits of the session, as [`load_commits`] reads them.
struct Loaded {
    /// The new commits of the updates, each once, in the order of the
    /// updates.
    targets: Vec<Target>,
    /// Every commit of the session: the staged commits and the new commits.
    session_commits: Vec<Checksum>,
    /// The root dirtree and root dirmeta of each commit of the session.
    roots: Vec<(Checksum, Checksum)>,
    /// The parent of each commit of the session.
    parents: Parents,
    /// The commits that the session staged, or none if `fields` is empty.
    staged: HashSet<Checksum>,
    /// The field 2 of each commit of the session whose field 2 is not empty.
    fields: HashMap<Checksum, Vec<(String, Vec<u8>)>>,
}

/// One commit as [`read_commits`] returns it.
enum ReadCommit {
    /// A new commit that neither the session nor the repository holds.
    Absent,
    /// A commit that does not parse.
    Unparsable(ostrya_core::Error),
    /// A new commit, with its bytes.
    Target(Vec<u8>, Commit),
    /// A staged commit that no update names: its root, its parent, and its
    /// field 2.
    Other(
        (Checksum, Checksum),
        Option<Checksum>,
        Vec<(String, Vec<u8>)>,
    ),
}

/// Reads and parses the commits of the session.
///
/// The commits of the session are the new commit of each update and each
/// staged commit. The reads and the parses run in one trip to the blocking
/// pool. The read of a commit tries the staging directory before `objects/`.
///
/// A new commit that is neither staged nor present is `missing-objects`. A
/// staged commit that does not parse is `protocol`. A stored commit that does
/// not parse is a failure on the server side.
async fn load_commits(txn: &Transaction, updates: &[RefUpdate]) -> Checked<Loaded> {
    let mut news: Vec<(Checksum, Vec<usize>)> = Vec::new();
    let mut index: HashMap<Checksum, usize> = HashMap::new();
    for (i, update) in updates.iter().enumerate() {
        let Some(new) = update.new else {
            continue;
        };
        match index.entry(new) {
            Entry::Occupied(at) => news[*at.get()].1.push(i),
            Entry::Vacant(at) => {
                at.insert(news.len());
                news.push((new, vec![i]));
            }
        }
    }
    let mut reads: Vec<(Checksum, bool)> = news
        .iter()
        .map(|(new, _)| (*new, txn.is_staged(new, ObjectType::Commit)))
        .collect();
    reads.extend(
        txn.staged_of_type(ObjectType::Commit)
            .into_iter()
            .filter(|commit| !index.contains_key(commit))
            .map(|commit| (commit, true)),
    );
    let count = news.len();
    let mut read = read_commits(txn, reads.clone(), count)
        .await
        .map_err(Failure::Internal)?;
    let others = read.split_off(count);

    let parse_failure = |checksum: &Checksum, staged: bool, e: ostrya_core::Error| {
        let message = format!("commit {checksum} does not parse: {e}");
        if staged {
            protocol(message)
        } else {
            Failure::Internal(Error::InvalidFormat(message))
        }
    };
    let mut loaded = Loaded {
        targets: Vec::with_capacity(count),
        session_commits: Vec::with_capacity(reads.len()),
        roots: Vec::with_capacity(reads.len()),
        parents: Parents::with_capacity(reads.len()),
        staged: HashSet::new(),
        fields: HashMap::new(),
    };
    let mut absent = Missing::default();
    for (((checksum, staged), read), (_, updates)) in reads.iter().zip(read).zip(news) {
        match read {
            ReadCommit::Absent => absent.add(ObjectName::new(*checksum, ObjectType::Commit)),
            ReadCommit::Unparsable(e) => return Err(parse_failure(checksum, *staged, e)),
            ReadCommit::Target(bytes, mut commit) => {
                loaded.session_commits.push(*checksum);
                loaded
                    .roots
                    .push((commit.root_dirtree, commit.root_dirmeta));
                loaded.parents.insert(*checksum, commit.parent);
                let related = std::mem::take(&mut commit.related);
                if !related.is_empty() {
                    loaded.fields.insert(*checksum, related);
                }
                loaded.targets.push(Target {
                    checksum: *checksum,
                    bytes: Arc::new(bytes),
                    commit,
                    updates,
                });
            }
            ReadCommit::Other(..) => unreachable!("a new commit is read with its bytes"),
        }
    }
    if absent.total > 0 {
        return Err(missing_objects(absent, "the ref updates name"));
    }
    for ((checksum, staged), read) in reads[count..].iter().zip(others) {
        match read {
            ReadCommit::Other(root, parent, related) => {
                loaded.session_commits.push(*checksum);
                loaded.roots.push(root);
                loaded.parents.insert(*checksum, parent);
                if !related.is_empty() {
                    loaded.fields.insert(*checksum, related);
                }
            }
            ReadCommit::Unparsable(e) => return Err(parse_failure(checksum, *staged, e)),
            ReadCommit::Absent | ReadCommit::Target(..) => {
                unreachable!("a staged commit is read without its bytes")
            }
        }
    }
    // Only the checks of field 2 read the staged commits.
    if !loaded.fields.is_empty() {
        loaded.staged = reads
            .iter()
            .filter(|(_, staged)| *staged)
            .map(|(checksum, _)| *checksum)
            .collect();
    }
    Ok(loaded)
}

/// Reads and parses `reads` on the blocking pool.
///
/// Each entry of `reads` is a commit and a flag that is `true` if the session
/// staged the commit. The first `targets` entries are new commits. A new
/// commit keeps its bytes, and it reads as absent if the repository does not
/// hold it.
async fn read_commits(
    txn: &Transaction,
    reads: Vec<(Checksum, bool)>,
    targets: usize,
) -> Result<Vec<ReadCommit>> {
    let mode = txn.repo().mode();
    let repo = txn.repo().clone();
    let staging = txn.staging_dir().clone();
    ostrya_rt::unblock(move || {
        reads
            .into_iter()
            .enumerate()
            .map(|(i, (checksum, staged))| {
                let bytes = if staged {
                    let name = flat_name(&checksum, ObjectType::Commit, mode);
                    staging.read_capped(&name, MAX_METADATA_SIZE)?
                } else {
                    match repo.held_object_bytes_blocking(ObjectType::Commit, &checksum)? {
                        Some(bytes) => bytes,
                        None => return Ok(ReadCommit::Absent),
                    }
                };
                if i < targets {
                    return Ok(match Commit::parse(&bytes) {
                        Err(e) => ReadCommit::Unparsable(e),
                        Ok(commit) => ReadCommit::Target(bytes, commit),
                    });
                }
                let read = parse_commit_links(&bytes).and_then(|links| {
                    let related = links
                        .related
                        .map(|item| {
                            item.map(|(name, bytes)| (name.to_owned(), bytes.to_vec()))
                                .map_err(ostrya_core::Error::from)
                        })
                        .collect::<ostrya_core::Result<Vec<_>>>()?;
                    Ok(ReadCommit::Other(links.root, links.parent, related))
                });
                Ok(read.unwrap_or_else(ReadCommit::Unparsable))
            })
            .collect()
    })
    .await
}

/// The type `a{sv}` of the metadata dict of a commit.
static METADATA_TYPE: LazyLock<Type> =
    LazyLock::new(|| Type::parse("a{sv}").expect("valid signature"));

/// A `(a{sv}aya(say)sstayay)` commit object, as its bytes hold it.
type CommitView<'a> = (
    &'a [u8],
    &'a [u8],
    ArrayIter<'a, (&'a str, &'a [u8])>,
    &'a str,
    &'a str,
    u64,
    &'a [u8],
    &'a [u8],
);

/// The parent, field 2, and the root of a commit object, as
/// [`parse_commit_links`] reads them.
pub(super) struct CommitLinks<'a> {
    /// The parent, or `None` for a root commit.
    pub(super) parent: Option<Checksum>,
    /// The entries of field 2, in the stored order. The iterator decodes
    /// each entry when it gets to it, and checks no entry.
    pub(super) related: ArrayIter<'a, (&'a str, &'a [u8])>,
    /// The root dirtree and the root dirmeta.
    pub(super) root: (Checksum, Checksum),
}

/// Parses the parent, field 2, and the root dirtree and root dirmeta of the
/// commit object `data`.
///
/// The call and a decode of each entry of [`CommitLinks::related`] accept
/// the input that [`Commit::parse`] accepts. For each input that
/// [`Commit::parse`] refuses, the call or the decode of an entry returns an
/// error of the same kind. The call checks the metadata dict with
/// [`validate`], and builds no value tree of the dict.
pub(super) fn parse_commit_links(data: &[u8]) -> ostrya_core::Result<CommitLinks<'_>> {
    let (metadata, _, related, ..): CommitView = GvDecode::decode(data)?;
    validate(&METADATA_TYPE, metadata)?;
    let link = Commit::parse_link(data)?;
    Ok(CommitLinks {
        parent: link.parent,
        related,
        root: (link.root_dirtree, link.root_dirmeta),
    })
}

/// Decodes and checks each entry of field 2 of the commit `commit`, in one
/// pass over `related`, and returns the entries as names and checksums, in
/// the stored order.
///
/// # Errors
///
/// - [`Error::Core`] for the first entry that does not decode. This error
///   comes before a defect of an entry that decodes.
/// - [`Error::InvalidRelations`] with `commit` and
///   [`RelationField::Attachments`] for the first entry with an empty name
///   or with a checksum that is not 32 bytes.
pub(super) fn checked_link_attachments(
    commit: &Checksum,
    related: ArrayIter<'_, (&str, &[u8])>,
) -> Result<Vec<(String, Checksum)>> {
    let mut entries = Vec::new();
    let mut defect = None;
    for (index, item) in related.enumerate() {
        let (name, bytes) = item.map_err(ostrya_core::Error::from)?;
        if defect.is_some() {
            continue;
        }
        match Checksum::from_ay(bytes) {
            Ok(checksum) if !name.is_empty() => entries.push((name.to_owned(), checksum)),
            checksum => {
                let entry = related::RelatedEntry {
                    name: name.to_owned(),
                    checksum: checksum.map_err(|_| bytes.len()),
                };
                defect = entry.defect(index);
            }
        }
    }
    match defect {
        Some(reason) => Err(Error::InvalidRelations {
            commit: Some(*commit),
            field: RelationField::Attachments,
            reason,
        }),
        None => Ok(entries),
    }
}

/// Returns the `missing-objects` failure for `missing`.
///
/// `what` completes the phrase "objects that ..." of the message.
pub(super) fn missing_objects(missing: Missing, what: &str) -> Failure {
    let mut message = format!(
        "{} objects that {what} are neither staged nor present",
        missing.total
    );
    if missing.listed.len() < missing.total {
        message.push_str(&format!(", the first {} listed", missing.listed.len()));
    }
    Failure::Wire(remote::Error::MissingObjects {
        message,
        missing: missing.listed,
    })
}

/// Checks the attachments of each commit of the session.
///
/// The checked commits are the staged commits, and each new commit that the
/// repository holds with a partial marker: the session completes the tree of
/// that commit, and the publication removes its marker. A new commit that
/// the repository holds with no partial marker is a held commit. The commits
/// of the session with a field 2 that is not empty are taken in order: the
/// new commits in the order of the updates, then the other staged commits in
/// the order of their checksums. These checks run in order, and the first
/// failure is the refusal:
///
/// - Each entry of field 2 of each commit of the session has a name that is
///   not empty and a 32-byte checksum, in the order of the commits
///   (`protocol` for a checked commit, `internal` for a held commit).
/// - Field 2 of each held attachment with no partial marker decodes, and
///   each of its entries has a name that is not empty and a 32-byte checksum
///   (`internal`).
/// - Each attachment is staged or held (`missing-objects`). The failure lists
///   each attachment that is neither, in level order, and in the order of the
///   commits that name them in a level.
/// - Each held attachment is complete (`missing-objects`, with no object
///   listed), in the same order.
///
/// An attachment that is a commit of the session is complete, because the
/// completeness walk ran over its tree. A new commit that the repository
/// marks partial is such an attachment too. A repository that the `ostree`
/// command wrote can hold a commit complete with its own attachments absent.
/// So the attachments of each commit of the session get these checks: the
/// first level is the attachments that field 2 of these commits names. For
/// each held attachment with no partial marker, the check reads field 2 from
/// its commit object, and each attachment that it names gets these checks,
/// one level at a time, until a level is empty. An entry that names a commit
/// of the session passes, and its own entries are in the first level. The
/// check takes field 2 of a commit of the session from `fields`, reads each
/// other commit object one time, and reads no tree. The reads of the partial
/// markers of the held new commits run in one trip to the blocking pool, and
/// the reads of the held attachments, at all levels, in one more trip.
async fn check_attachments(
    txn: &Transaction,
    targets: &[Target],
    staged: &HashSet<Checksum>,
    fields: &HashMap<Checksum, Vec<(String, Vec<u8>)>>,
) -> Checked<()> {
    if fields.is_empty() {
        return Ok(());
    }
    // The new commits that the repository holds with a field 2 that is not
    // empty. Of these, each commit with a partial marker is checked.
    let held: Vec<Checksum> = targets
        .iter()
        .map(|t| t.checksum)
        .filter(|c| !staged.contains(c) && fields.contains_key(c))
        .collect();
    let partial: HashSet<Checksum> = if held.is_empty() {
        HashSet::new()
    } else {
        let repo = txn.repo().clone();
        ostrya_rt::unblock(move || {
            held.into_iter()
                .filter_map(|commit| match repo.commit_state_blocking(&commit) {
                    Ok(CommitState::Partial) => Some(Ok(commit)),
                    Ok(CommitState::Normal) => None,
                    Err(e) => Some(Err(e)),
                })
                .collect::<Result<_>>()
        })
        .await
        .map_err(Failure::Internal)?
    };
    let news: HashSet<&Checksum> = targets.iter().map(|t| &t.checksum).collect();
    // Each commit of `fields` that no update names is a staged commit.
    let mut others: Vec<&Checksum> = fields.keys().filter(|c| !news.contains(c)).collect();
    others.sort_unstable();
    let naming = targets.iter().map(|t| &t.checksum).chain(others);
    // Each attachment, the commit that first names it, and the name of that
    // entry.
    let mut known = HashSet::new();
    let mut named: Vec<(Checksum, Option<Checksum>, Cow<'_, str>)> = Vec::new();
    for commit in naming {
        let Some(field) = fields.get(commit) else {
            continue;
        };
        // A new commit that the repository holds complete is a held commit,
        // so a defect in its field 2 is a failure on the server side.
        let checked = staged.contains(commit) || partial.contains(commit);
        let entries = related::borrowed_attachments(commit, field).map_err(|e| {
            if checked {
                protocol(e.to_string())
            } else {
                Failure::Internal(e)
            }
        })?;
        for (name, attachment) in entries {
            if known.insert(attachment) {
                named.push((attachment, Some(*commit), Cow::Borrowed(name)));
            }
        }
    }
    // The staged and the new commits. The walk reads none of them, and an
    // entry that names one of them passes: its own entries are in `named`.
    let stop: HashSet<Checksum> = staged.iter().chain(news.iter().copied()).copied().collect();
    let held: Vec<Checksum> = named
        .iter()
        .map(|(attachment, ..)| *attachment)
        .filter(|attachment| !stop.contains(attachment))
        .collect();
    let (states, deep) = if held.is_empty() {
        (HashMap::new(), Vec::new())
    } else {
        let repo = txn.repo().clone();
        ostrya_rt::unblock(move || held_levels_blocking(&repo, held, known, &stop))
            .await
            .map_err(Failure::Internal)?
    };
    named.extend(
        deep.into_iter()
            .map(|(attachment, naming, name)| (attachment, Some(naming), Cow::Owned(name))),
    );
    check_attachment_states(
        &named,
        &states,
        "the commits of the session and the held attachments below them name as attachments",
    )
}

/// Checks the states of the attachments `named`, in order.
///
/// Each entry of `named` is an attachment, the commit that names it, and the
/// name of the entry. The commit is `None` for an entry of a commit that the
/// server writes. `states` holds the state of each held attachment. An
/// attachment with no state passes.
///
/// - Each attachment is staged or held (`missing-objects`). The failure lists
///   each absent attachment, in the order of `named`. `what` completes the
///   phrase "objects that ..." of the message.
/// - Each held attachment is complete (`missing-objects`, with no object
///   listed). The first partial attachment in the order of `named` gives the
///   message.
pub(super) fn check_attachment_states(
    named: &[(Checksum, Option<Checksum>, Cow<'_, str>)],
    states: &HashMap<Checksum, HeldAttachment>,
    what: &str,
) -> Checked<()> {
    let mut absent = Missing::default();
    for (attachment, ..) in named {
        if states.get(attachment) == Some(&HeldAttachment::Absent) {
            absent.add(ObjectName::new(*attachment, ObjectType::Commit));
        }
    }
    if absent.total > 0 {
        return Err(missing_objects(absent, what));
    }
    match partial_attachment_failure(named, states) {
        Some(failure) => Err(failure),
        None => Ok(()),
    }
}

/// Returns the `missing-objects` failure, with no object listed, of the first
/// attachment of `named` that `states` marks partial, or `None` if no
/// attachment of `named` is partial.
///
/// `named` and `states` are as [`check_attachment_states`] states.
pub(super) fn partial_attachment_failure(
    named: &[(Checksum, Option<Checksum>, Cow<'_, str>)],
    states: &HashMap<Checksum, HeldAttachment>,
) -> Option<Failure> {
    named
        .iter()
        .find(|(attachment, ..)| states.get(attachment) == Some(&HeldAttachment::Partial))
        .map(|(attachment, naming, name)| {
            Failure::Wire(remote::Error::MissingObjects {
                message: related::partial_attachment(*naming, name, attachment).to_string(),
                missing: Vec::new(),
            })
        })
}

/// Reads the held attachments `held`, then the attachments below them, one
/// level at a time, on the calling thread.
///
/// `held` is the first level. For each attachment of a level, the call reads
/// its state. For an attachment with no partial marker, it also reads field 2
/// from the commit object. Each entry that names a commit that is not in
/// `known` adds that commit to `known`. If the commit is not in `stop`, the
/// entry also adds it to the next level. The walk stops at an empty level.
/// So the call reads each commit object one time, and reads no tree.
///
/// Returns the state of each attachment that the call read, and each entry
/// below the first level that added a commit to a level, as the commit, the
/// held attachment that names it, and the name of the entry, in level order.
///
/// # Errors
///
/// - [`Error::InvalidRelations`] with the held attachment, for the first entry
///   of its field 2 with an empty name or with a checksum that is not 32
///   bytes.
/// - Each error of [`related::held_attachment_blocking`].
fn held_levels_blocking(
    repo: &Repo,
    held: Vec<Checksum>,
    mut known: HashSet<Checksum>,
    stop: &HashSet<Checksum>,
) -> Result<HeldLevels> {
    let mut states = HashMap::new();
    let mut deep = Vec::new();
    let mut level = held;
    while !level.is_empty() {
        let mut next = Vec::new();
        for attachment in level {
            let state =
                related::held_attachment_blocking(repo, None, &attachment, |_, entries| {
                    related::checked_entries(RelationField::Attachments, Some(attachment), entries)
                })?;
            let state = match state {
                HeldAttachment::Absent => HeldAttachment::Absent,
                HeldAttachment::Partial => HeldAttachment::Partial,
                HeldAttachment::Complete { value } => {
                    for (name, below) in value {
                        if known.insert(below) && !stop.contains(&below) {
                            next.push(below);
                            deep.push((below, attachment, name));
                        }
                    }
                    HeldAttachment::Complete { value: () }
                }
            };
            states.insert(attachment, state);
        }
        level = next;
    }
    Ok((states, deep))
}

/// Checks the ref binding and the collection binding of each new commit,
/// for each ref that the commit is the new value of.
///
/// `names` holds the canonical ref of each update. A commit with the key
/// `ostree.ref-binding` must list the name of each of its refs, without the
/// remote part of a remote ref and without the `@ID:` part of a collection
/// ref. So a commit with an empty list fails. A commit without the key
/// passes. With `ref_bindings` `false`, this part of the check does not run.
///
/// The `ostree.collection-binding` of each new commit is the id of the
/// namespace of each of its refs:
///
/// - A local ref takes the collection id of the repository. In a repository
///   with no collection id, a commit with the key fails and a commit without
///   the key passes, but the check of a one-way stream does not read the key.
/// - A collection ref `@ID:NAME` takes `ID`. A commit without the key fails,
///   because a commit with no collection binding goes to the local refs
///   alone.
/// - A remote ref of a one-way stream takes the collection id of the
///   repository. In a repository with no collection id, the check does not
///   read the key. A commit without the key passes.
fn check_bindings(
    repo: &Repo,
    ref_bindings: bool,
    one_way: bool,
    names: &[&Ref],
    targets: &[Target],
) -> Checked<()> {
    let own = repo.config().collection_id();
    let mismatch = |message: String| Failure::Wire(remote::Error::BindingMismatch(message));
    for target in targets {
        let commit = &target.checksum;
        let listed = target.commit.metadata_value("ostree.ref-binding").is_some();
        let bindings = target.commit.ref_bindings();
        let bound = target.commit.collection_binding();
        for &i in &target.updates {
            let name = names[i];
            if ref_bindings && listed && !bindings.contains(&name.name()) {
                return Err(mismatch(format!(
                    "commit {commit} is bound to the refs {bindings:?}, which do not hold '{}'",
                    name.name()
                )));
            }
            let wanted = match name {
                Ref::Collection { id, .. } => Some(id.as_str()),
                // A one-way stream writes a local ref of a repository with
                // no collection id with no collection check.
                Ref::Local { .. } if one_way && own.is_none() => continue,
                Ref::Local { .. } => own,
                Ref::Remote { .. } if own.is_some() => own,
                Ref::Remote { .. } => continue,
            };
            match (bound, wanted) {
                (Some(bound), Some(id)) if id == bound => {}
                (Some(bound), Some(id)) => {
                    return Err(mismatch(format!(
                        "commit {commit} is bound to the collection '{bound}', not '{id}' of \
                         ref '{name}'"
                    )));
                }
                (Some(bound), None) => {
                    return Err(mismatch(format!(
                        "commit {commit} is bound to the collection '{bound}', and ref '{name}' \
                         is a local ref of a repository with no collection id"
                    )));
                }
                (None, _) if matches!(name, Ref::Collection { .. }) => {
                    return Err(mismatch(format!(
                        "commit {commit} has no collection binding, which a ref of the \
                         collection of ref '{name}' needs"
                    )));
                }
                (None, _) => {}
            }
        }
    }
    Ok(())
}

/// Returns the trusted keys of the rules of the updates `indices`, each set
/// once.
///
/// The flag of a set is `true` if each rule with the set accepts a commit
/// with no signature.
fn target_keys<'a>(
    rules: &[UpdateRule<'a>],
    indices: &[usize],
) -> Vec<(&'a Arc<TrustedKeys>, bool)> {
    let mut keys: Vec<(&Arc<TrustedKeys>, bool)> = Vec::new();
    for &i in indices {
        let rule = &rules[i];
        if let ReceiveVerify::Keys(held) = rule.verify {
            match keys.iter_mut().find(|(k, _)| Arc::ptr_eq(k, held)) {
                Some((_, unsigned)) => *unsigned &= rule.allow_unsigned,
                None => keys.push((held, rule.allow_unsigned)),
            }
        }
    }
    keys
}

/// Returns the union of the server keys of the rules of the updates
/// `indices`, each key once.
fn target_signers<'a>(rules: &[UpdateRule<'a>], indices: &[usize]) -> Vec<&'a Arc<SigningKey>> {
    let mut signers: Vec<&Arc<SigningKey>> = Vec::new();
    for &i in indices {
        for signer in rules[i].signers {
            if !signers.iter().any(|s| Arc::ptr_eq(s, signer)) {
                signers.push(signer);
            }
        }
    }
    signers
}

/// Reads the stored detached metadata of each commit whose dict a later step
/// reads.
///
/// These commits are each new commit with a signature verification or a
/// server key, and each commit with an incoming dict.
async fn read_stored_for(
    repo: &Repo,
    rules: &[UpdateRule<'_>],
    targets: &[Target],
    commit_meta: &HashMap<Checksum, Bytes>,
) -> Checked<HashMap<Checksum, Option<Bytes>>> {
    let mut commits: Vec<Checksum> = targets
        .iter()
        .filter(|t| {
            !target_keys(rules, &t.updates).is_empty()
                || !target_signers(rules, &t.updates).is_empty()
                || commit_meta.contains_key(&t.checksum)
        })
        .map(|t| t.checksum)
        .collect();
    let listed: HashSet<Checksum> = commits.iter().copied().collect();
    commits.extend(commit_meta.keys().filter(|c| !listed.contains(c)).copied());
    let stored = read_stored(repo, commits.clone()).await?;
    Ok(commits.into_iter().zip(stored).collect())
}

/// Signs the server commit `commit`, whose bytes are `payload`, with each key
/// of `signers` once, under the update lock, and queues the signatures in
/// `txn`.
///
/// The call reads the dict that the repository holds for the commit. A key
/// that signed the commit in that dict, or in a signature that a key before
/// it made, makes no signature. Each signature carries the X.509 chains and
/// CRLs of its key, as [`prepare_signatures`] states. A merged dict over the
/// size limit is `limit-exceeded`. The search for a signature gives
/// `payload` to each verifier with no copy.
pub(super) async fn sign_server_commit(
    repo: &Repo,
    txn: &Transaction,
    commit: Checksum,
    payload: &Arc<Vec<u8>>,
    signers: &[Arc<SigningKey>],
) -> Checked<()> {
    let mut unique: Vec<&Arc<SigningKey>> = Vec::with_capacity(signers.len());
    for signer in signers {
        if !unique.iter().any(|s| Arc::ptr_eq(s, signer)) {
            unique.push(signer);
        }
    }
    if unique.is_empty() {
        return Ok(());
    }
    let stored = read_stored(repo, vec![commit]).await?.pop().flatten();
    let edit = Edit {
        commit,
        payload: payload.into(),
        stored,
        incoming: None,
        keep: Arc::default(),
        signers: unique,
        signatures: Vec::new(),
        oversize: None,
    };
    // The read of the stored dict and the plan run under the update lock, so
    // the dict cannot change before the queue, and the queue reads it no
    // second time.
    let edits = prepare_signatures(vec![edit], true).await?;
    queue_edits(txn, edits)
}

/// Reads the detached metadata dict that the repository holds for each of
/// `commits`, in order.
///
/// The reads run in one trip to the blocking pool. The result is `None` for no
/// file and for the zero-length "no metadata" marker.
async fn read_stored(repo: &Repo, commits: Vec<Checksum>) -> Checked<Vec<Option<Bytes>>> {
    let repo = repo.clone();
    ostrya_rt::unblock(move || {
        commits
            .iter()
            .map(|commit| {
                let bytes = repo.held_object_bytes_blocking(ObjectType::CommitMeta, commit)?;
                Ok(bytes.filter(|b| !b.is_empty()).map(Arc::new))
            })
            .collect::<Result<Vec<_>>>()
    })
    .await
    .map_err(Failure::Internal)
}

/// Returns the merge of `incoming` into `stored`, each a serialized dict.
///
/// The result is `None` if neither holds a dict. Under a key of `keep` that
/// `stored` holds, the stored value stays.
fn merged_dict(
    stored: Option<&[u8]>,
    incoming: Option<&[u8]>,
    keep: &[String],
) -> Result<Option<Value>> {
    let stored = stored.map(parse_signature_dict).transpose()?.flatten();
    match incoming.map(parse_signature_dict).transpose()?.flatten() {
        Some(incoming) => merge_detached(stored, incoming, keep).map(Some),
        None => Ok(stored),
    }
}

/// Returns an empty `a{sv}` dict.
fn empty_dict() -> Value {
    Value::Array(Vec::new())
}

/// Verifies the signatures of each new commit against the rule of each of its
/// updates, once for each set of trusted keys.
///
/// The verification reads the union of the stored detached metadata of the
/// commit and the incoming dict, before the rule of `[ex-ostrya]
/// keep-detached-related` applies. This function builds the union on the
/// blocking pool.
///
/// A set whose rules accept a commit with no signature skips the commit if
/// the union holds no blob under a signature key. A commit with a blob must
/// pass the verification on each axis of the set. The message of a failure
/// names the commit. No other commit gets a verification.
///
/// The check reads the X.509 CRL cache of `repo`, and writes to it the CRLs
/// that the X.509 check selects, also for a commit that it refuses.
async fn check_signatures(
    repo: &Repo,
    rules: &[UpdateRule<'_>],
    commit_meta: &HashMap<Checksum, Bytes>,
    targets: &[Target],
    stored: &HashMap<Checksum, Option<Bytes>>,
) -> Checked<()> {
    let crls = CrlScope::caching(repo);
    for target in targets {
        let checksum = target.checksum;
        let keys = target_keys(rules, &target.updates);
        if keys.is_empty() {
            continue;
        }
        let stored = stored.get(&checksum).cloned().flatten();
        let incoming = commit_meta.get(&checksum).cloned();
        let dict = ostrya_rt::unblock(move || {
            merged_dict(
                stored.as_deref().map(Vec::as_slice),
                incoming.as_deref().map(Vec::as_slice),
                &[],
            )
        })
        .await
        .map_err(Failure::Internal)?;
        let subject = format!("commit {checksum}");
        let signed = keys.iter().any(|(_, allow_unsigned)| *allow_unsigned)
            && dict.as_ref().is_some_and(has_signature);
        for (held, allow_unsigned) in keys {
            if allow_unsigned && !signed {
                continue;
            }
            held.check(&subject, &target.bytes, dict.as_ref(), &crls)
                .await
                .map_err(|e| match e {
                    Error::Signature(message) => {
                        Failure::Wire(remote::Error::SignatureRequired(message))
                    }
                    other => Failure::Internal(other),
                })?;
        }
    }
    Ok(())
}

/// Returns `true` if the detached-metadata dict `dict` holds a blob under a
/// key of [`SIGNATURE_KEYS`].
///
/// The check copies no blob.
fn has_signature(dict: &Value) -> bool {
    SIGNATURE_KEYS.iter().any(|key| {
        let Some(value) = dict.dict_get(key) else {
            return false;
        };
        let array = match value.as_variant() {
            Some((_, inner)) => inner,
            None => value,
        };
        array
            .as_array()
            .is_some_and(|blobs| blobs.iter().any(|blob| blob.as_bytes().is_some()))
    })
}

/// Checks the ref paths under the lock and returns the commit that each ref
/// names.
///
/// These cases are `ref-denied`:
///
/// - A ref that is an alias.
/// - A path that a ref write cannot replace.
/// - Two refs that the message writes, where one ref names a directory of
///   the other.
///
/// In these cases no ref write can complete, so the check runs before any
/// write goes into the queue.
/// Each entry of `refs` is the name of a ref of the message, its path under
/// `refs/`, and `true` if the message writes a commit to it. `states` holds
/// the state of each path, in the same order.
pub(super) fn check_ref_paths(
    refs: &[(&str, &str, bool)],
    states: &[RefFileState],
) -> Checked<Vec<Option<Checksum>>> {
    let mut current = Vec::with_capacity(refs.len());
    for (&(name, _, _), state) in refs.iter().zip(states) {
        current.push(match state {
            RefFileState::Absent => None,
            RefFileState::Commit(commit) => Some(*commit),
            RefFileState::Alias => {
                return Err(ref_denied(format!(
                    "ref '{name}' is an alias of another ref"
                )));
            }
            RefFileState::NotARef(_) => {
                return Err(ref_denied(format!(
                    "ref '{name}' names a directory or a path below a ref file \
                     or an alias, which a ref write cannot replace"
                )));
            }
        });
    }
    let writes = || refs.iter().filter(|&&(_, _, writes)| writes);
    let entries: Vec<(&str, bool)> = writes().map(|&(_, relpath, _)| (relpath, true)).collect();
    if let Some((outer, inner)) = nested_ref_paths(&entries) {
        let write_name = |i| writes().nth(i).expect("an index of a write entry").0;
        let (name, other) = (write_name(inner), write_name(outer));
        return Err(ref_denied(format!(
            "ref '{name}' names a path below ref '{other}' of the same message"
        )));
    }
    Ok(current)
}

/// Checks one update against the state of its ref under the lock.
///
/// The result is `true` if the update changes the ref. A delete of an absent
/// ref and an update to the current commit change nothing.
///
/// - The ref must be in the state that the update expects, also for `Any`.
/// - A rule that only creates its ref refuses a commit for a ref that is
///   present, also the current commit (`ref-mismatch`).
/// - A delete of a ref that is present needs `allow_delete`.
/// - If a new commit differs from the current commit, the current commit must
///   be in the parent chain of the new commit. If the client sent `force` and
///   the rule has `allow_non_fast_forward`, this check does not apply.
///
/// `chain` is the walk made before the lock, if one was made.
async fn check_ref(
    txn: &Transaction,
    update: &RefUpdate,
    rule: &UpdateRule<'_>,
    force: bool,
    current: Option<Checksum>,
    chain: Option<usize>,
    walks: &mut Walks,
) -> Checked<bool> {
    let name = &update.name;
    let expected = match update.expected {
        Expected::Absent => current.is_none(),
        Expected::Commit(commit) => current == Some(commit),
        Expected::Any => true,
    };
    if !expected {
        let state = match current {
            Some(commit) => format!("at {commit}"),
            None => "absent".into(),
        };
        return Err(Failure::Wire(remote::Error::RefMismatch {
            message: format!("ref '{name}' is {state}"),
            name: name.clone(),
            current,
        }));
    }
    if let (Some(commit), Some(_)) = (current, update.new)
        && rule.create_only
    {
        return Err(Failure::Wire(remote::Error::RefMismatch {
            message: format!(
                "ref '{name}' is at {commit}, and the policy lets an update create the ref \
                 and not write to it"
            ),
            name: name.clone(),
            current,
        }));
    }
    match (current, update.new) {
        (None, None) => Ok(false),
        (Some(_), None) if !rule.allow_delete => Err(Failure::Wire(remote::Error::DeleteDenied(
            format!("the policy does not allow a delete of ref '{name}'"),
        ))),
        (Some(_), None) | (None, Some(_)) => Ok(true),
        (Some(current), Some(new)) if current == new => Ok(false),
        // A forced update that the rule allows needs no walk.
        (Some(_), Some(_)) if force && rule.allow_non_fast_forward => Ok(true),
        (Some(current), Some(new)) => {
            let chain = match chain {
                Some(chain) => chain,
                None => walks.chain(txn, new, current).await?,
            };
            if !walks.reaches(txn, chain, current).await? {
                return Err(Failure::Wire(remote::Error::NonFastForward(format!(
                    "commit {new} does not descend from {current}, the commit of ref '{name}'"
                ))));
            }
            Ok(true)
        }
    }
}

/// Drops `ostrya.related` from each incoming detached metadata dict if
/// `[ex-ostrya] keep-detached-related` of `repo` is `false`.
///
/// The result leaves out a dict that holds `ostrya.related` alone under that
/// rule, and the zero-length marker. Under `false`, the call parses the dicts
/// on the blocking pool. Under `true`, the call parses nothing, and the result
/// holds each other dict as it came in.
async fn filter_detached(
    repo: &Repo,
    mut commit_meta: HashMap<Checksum, Bytes>,
) -> Checked<HashMap<Checksum, Bytes>> {
    let rule = RelatedRule::of(repo.config()).map_err(Failure::Internal)?;
    if !rule.drop_related {
        commit_meta.retain(|_, bytes| !bytes.is_empty());
        return Ok(commit_meta);
    }
    ostrya_rt::unblock(move || -> Result<_> {
        let mut incoming = HashMap::with_capacity(commit_meta.len());
        for (commit, bytes) in commit_meta {
            let bytes = Arc::unwrap_or_clone(bytes);
            if let Some(bytes) = rule.apply(&commit, bytes)?
                && !bytes.is_empty()
            {
                incoming.insert(commit, Arc::new(bytes));
            }
        }
        Ok(incoming)
    })
    .await
    .map_err(Failure::Internal)
}

/// Returns the detached-metadata edits of the dicts `commit_meta` of the
/// staged attachments of a server commit.
///
/// The rule of `[ex-ostrya] keep-detached-related` applies to each dict, as
/// [`filter_detached`] states. Each filtered dict then gets an edit that
/// merges it into the stored dict of its commit, with no server signature.
/// The call reads the stored dict of each commit with a filtered dict, in one
/// trip to the blocking pool, and finds the size of each merged dict. A
/// merged dict over the size limit is `limit-exceeded`. With no dict, the
/// call reads nothing.
pub(super) async fn attachment_edits(
    repo: &Repo,
    commit_meta: HashMap<Checksum, Vec<u8>>,
) -> Checked<Vec<Edit<'static>>> {
    if commit_meta.is_empty() {
        return Ok(Vec::new());
    }
    let commit_meta = commit_meta
        .into_iter()
        .map(|(commit, bytes)| (commit, Arc::new(bytes)))
        .collect();
    let incoming = filter_detached(repo, commit_meta).await?;
    if incoming.is_empty() {
        return Ok(Vec::new());
    }
    let commits: Vec<Checksum> = incoming.keys().copied().collect();
    let read = read_stored(repo, commits.clone()).await?;
    let mut stored = commits.into_iter().zip(read).collect();
    let edits = prepare_signatures(plan(&[], &[], &mut stored, incoming), true).await?;
    if let Some((commit, size)) = edits
        .iter()
        .find_map(|edit| Some((edit.commit, edit.oversize?)))
    {
        return Err(oversize_failure(&commit, size));
    }
    Ok(edits)
}

/// Returns the detached-metadata edits of the session.
///
/// A new commit gets an edit if it has a server key or a filtered incoming
/// dict. Each other commit with a filtered incoming dict, a staged attachment
/// included, also gets an edit, with no server key. Each commit gets one edit
/// at most. Each edit takes its stored dict out of `stored`.
fn plan<'a>(
    rules: &[UpdateRule<'a>],
    targets: &'a [Target],
    stored: &mut HashMap<Checksum, Option<Bytes>>,
    mut incoming: HashMap<Checksum, Bytes>,
) -> Vec<Edit<'a>> {
    let mut edit = |commit: Checksum, payload, incoming, signers| Edit {
        commit,
        payload,
        stored: stored.remove(&commit).flatten(),
        incoming,
        keep: Arc::default(),
        signers,
        signatures: Vec::new(),
        oversize: None,
    };
    let mut edits = Vec::new();
    for target in targets {
        let signers = target_signers(rules, &target.updates);
        let dict = incoming.remove(&target.checksum);
        if dict.is_some() || !signers.is_empty() {
            edits.push(edit(target.checksum, (&target.bytes).into(), dict, signers));
        }
    }
    for (commit, dict) in incoming {
        edits.push(edit(commit, Payload::Borrowed(&[]), Some(dict), Vec::new()));
    }
    edits
}

/// Returns the keys of [`SIGNATURE_KEYS`] among `keys`, as the flags of
/// [`check_stored`].
fn flagged<'k>(keys: impl IntoIterator<Item = &'k str>) -> [bool; SIGNATURE_KEYS.len()] {
    let mut flags = [false; SIGNATURE_KEYS.len()];
    for key in keys {
        if let Some(i) = SIGNATURE_KEYS.iter().position(|k| *k == key) {
            flags[i] = true;
        }
    }
    flags
}

/// Checks on the blocking pool that an edit accepts `stored`, with signatures
/// appended under `keys`.
///
/// `server` holds the X.509 chains and CRLs of the server keys of the edit.
/// The union of the stored, the incoming, and the server chains or CRLs must
/// hold at most the limit of the dict, by the rule of [`check_x509_union`].
/// The check builds no value, and it comes before a server key signs.
///
/// If `build` is `true`, this function also returns the merge of `incoming`
/// into `stored`, with the stored value kept under each key of `keep`. If the
/// edit refuses a stored dict, the failure is on the server side.
async fn check_edit(
    stored: Option<Bytes>,
    incoming: Option<Bytes>,
    keys: [bool; SIGNATURE_KEYS.len()],
    server: Vec<X509Attachments>,
    build: bool,
    keep: Arc<Vec<String>>,
) -> Checked<Option<Value>> {
    // With no dict on either side and no server chain or CRL, the edit
    // accepts the absent stored dict and builds the empty dict, so no trip
    // to the blocking pool is needed.
    if stored.is_none() && incoming.is_none() && server.is_empty() {
        return Ok(build.then(empty_dict));
    }
    // With no stored dict, the edit checks nothing. With no build, it then
    // returns no dict, so no trip to the blocking pool is needed.
    if stored.is_none() && !build {
        return Ok(None);
    }
    ostrya_rt::unblock(move || -> Result<Option<Value>> {
        let incoming = incoming.as_deref().map(Vec::as_slice);
        let stored = stored.as_deref().map(Vec::as_slice);
        if let Some(stored) = stored {
            let mut touched = match incoming {
                Some(incoming) => signature_keys_in(incoming)?,
                None => [false; SIGNATURE_KEYS.len()],
            };
            for (touched, key) in touched.iter_mut().zip(keys) {
                *touched |= key;
            }
            check_stored(stored, touched)?;
            if let Some(incoming) = incoming {
                check_stored_x509(stored, incoming)?;
            }
        }
        if !server.is_empty() {
            check_x509_union(stored, incoming, &server)?;
        }
        if !build {
            return Ok(None);
        }
        Ok(Some(
            merged_dict(stored, incoming, &keep)?.unwrap_or_else(empty_dict),
        ))
    })
    .await
    .map_err(Failure::Internal)
}

/// Returns the size of the dict that an edit writes, if the size is over
/// `limit` bytes.
///
/// The dict is the merge of `incoming` into `stored`, each a serialized dict.
/// The stored value stays under each key of `keep`, and `signatures` are
/// appended, each with its X.509 chains and CRLs. If `merged` is given, it
/// is that merge, already built, with no signature of `signatures`.
///
/// # Bound
///
/// A bound from the sizes of the inputs skips the serialization if the bound
/// shows that the dict fits. Each entry and each blob of the written dict
/// comes from the stored dict, from the incoming dict, or from a new
/// signature.
///
/// Relative to its place in its source, an entry gains at most 7 bytes of
/// padding and 7 bytes of framing offset. A blob gains at most 7 bytes of
/// framing offset. Each such element holds at least one byte of framing
/// offset in its source. As a result, the copied elements come to at most 15
/// times the source bytes.
///
/// A new signature adds its bytes and at most 8 bytes of offset. A signature
/// list that no source holds adds its key, its type, and their padding and
/// offsets. That is at most 64 bytes for each of the four keys.
///
/// The X.509 chains and CRLs of a new signature add the bytes of each
/// certificate and each CRL, with at most 8 bytes of offset for each, and at
/// most 8 bytes of offset for each chain. An array of chains or of CRLs that
/// no source holds adds at most 64 bytes for each of its two keys.
///
/// The bound uses 16 times the source bytes, more than these 15 times. If the
/// bound is more than `limit`, this function builds and serializes the dict,
/// so the check is exact.
fn size_over(
    limit: u64,
    stored: Option<&[u8]>,
    incoming: Option<&[u8]>,
    signatures: &[(&str, &[u8], Option<&X509Attachments>)],
    merged: Option<Value>,
    keep: &[String],
) -> Result<Option<u64>> {
    let bound = size_bound(
        stored.map_or(0, <[u8]>::len),
        incoming.map_or(0, <[u8]>::len),
        signatures
            .iter()
            .map(|(_, signature, x509)| (signature.len(), *x509)),
    );
    if bound <= limit {
        return Ok(None);
    }
    let mut dict = match merged {
        Some(dict) => dict,
        None => merged_dict(stored, incoming, keep)?.unwrap_or_else(empty_dict),
    };
    for (key, signature, x509) in signatures {
        append_signed(&mut dict, key, signature.to_vec(), *x509)?;
    }
    let size = serialize_signature_dict(&dict)?.len() as u64;
    Ok((size > limit).then_some(size))
}

/// Returns the bound of [`size_over`] on the size of a written dict, from
/// the sizes of the stored dict and of the incoming dict, and the size of
/// each new signature with its X.509 chains and CRLs.
fn size_bound<'x>(
    stored: usize,
    incoming: usize,
    signatures: impl Iterator<Item = (usize, Option<&'x X509Attachments>)>,
) -> u64 {
    let mut x509_keys = 0;
    let mut added = 0;
    for (len, x509) in signatures {
        added += len as u64 + 8;
        if let Some(x509) = x509 {
            x509_keys = 2;
            let chains = x509
                .chains()
                .iter()
                .map(|chain| chain.iter().map(|der| der.len() as u64 + 8).sum::<u64>() + 8);
            let crls = x509.crls().iter().map(|der| der.len() as u64 + 8);
            added += chains.sum::<u64>() + crls.sum::<u64>();
        }
    }
    16 * (stored + incoming) as u64 + added + 64 * (SIGNATURE_KEYS.len() + x509_keys) as u64
}

/// Calls [`size_over`] for `edit` on the blocking pool.
///
/// The call uses `MAX_METADATA_SIZE`, the kept signatures, and the keys of the
/// edit that keep a stored value. `merged` is the merge of the edit, if the
/// caller built it, with no signature of the edit. If the bound of
/// [`size_over`] shows that the dict fits, the call returns `None` on the
/// calling thread, with no trip to the blocking pool.
async fn oversize(edit: &Edit<'_>, merged: Option<Value>) -> Checked<Option<u64>> {
    let bound = size_bound(
        edit.stored.as_ref().map_or(0, |bytes| bytes.len()),
        edit.incoming.as_ref().map_or(0, |bytes| bytes.len()),
        edit.signatures
            .iter()
            .map(|p| (p.signature.len(), p.signer.signer().x509_attachments())),
    );
    if bound <= MAX_METADATA_SIZE {
        return Ok(None);
    }
    let stored = edit.stored.clone();
    let incoming = edit.incoming.clone();
    let keep = edit.keep.clone();
    let signatures: Vec<(String, Vec<u8>, Option<X509Attachments>)> = edit
        .signatures
        .iter()
        .map(|p| {
            let signer = p.signer.signer();
            (
                signer.metadata_key().to_owned(),
                p.signature.clone(),
                signer.x509_attachments().cloned(),
            )
        })
        .collect();
    ostrya_rt::unblock(move || {
        let signatures: Vec<(&str, &[u8], Option<&X509Attachments>)> = signatures
            .iter()
            .map(|(key, signature, x509)| (key.as_str(), signature.as_slice(), x509.as_ref()))
            .collect();
        size_over(
            MAX_METADATA_SIZE,
            stored.as_deref().map(Vec::as_slice),
            incoming.as_deref().map(Vec::as_slice),
            &signatures,
            merged,
            &keep,
        )
    })
    .await
    .map_err(Failure::Internal)
}

/// Returns the `limit-exceeded` failure of a merged dict of `size` bytes for
/// `commit`.
fn oversize_failure(commit: &Checksum, size: u64) -> Failure {
    Failure::Wire(remote::Error::LimitExceeded(format!(
        "the merged detached metadata of commit {commit} is {size} bytes, larger than \
         {MAX_METADATA_SIZE} bytes"
    )))
}

/// Signs the commit of each edit with each server key of the edit, before the
/// update lock.
///
/// A key makes no signature if it already signed the commit. The signature
/// can be in the merge of the filtered incoming dict into the stored dict.
/// It can also be a signature that a key before it made. As a result, two
/// keys that hold one secret sign once. [`signed_before`] states the search,
/// and the limit that applies to the merge alone. A key that makes no
/// signature appends no X.509 chain and no CRL. Each new signature carries
/// the chains and the CRLs of its key, by the append rule of
/// [`append_x509`](crate::sign::append_x509).
///
/// Before the first signature, [`check_edit`] refuses a union of the stored,
/// the incoming, and the server chains or CRLs over the limit of the dict.
/// The server chains and CRLs are those of each key of the edit, also a key
/// that then makes no signature. The refusal is a failure on the server
/// side.
///
/// If `size` is `true`, this function then finds the size of the dict that
/// each edit writes. A session with hooks finds the size after the merge of
/// the host entries.
async fn prepare_signatures(mut edits: Vec<Edit<'_>>, size: bool) -> Checked<Vec<Edit<'_>>> {
    for edit in &mut edits {
        let signers = std::mem::take(&mut edit.signers);
        let keys = flagged(signers.iter().map(|s| s.signer().metadata_key()));
        let server = signers
            .iter()
            .filter_map(|s| s.signer().x509_attachments().cloned())
            .collect();
        let merged = check_edit(
            edit.stored.clone(),
            edit.incoming.clone(),
            keys,
            server,
            !signers.is_empty(),
            edit.keep.clone(),
        )
        .await?;
        if let Some(dict) = &merged {
            for signer in signers {
                if signed_before(signer, edit.payload, dict, &edit.signatures).await? {
                    continue;
                }
                let signature = signer
                    .signer()
                    .sign(edit.payload.bytes())
                    .await
                    .map_err(|e| Failure::Internal(e.into()))?;
                edit.signatures.push(Prepared {
                    signer: signer.as_ref(),
                    signature,
                });
            }
        }
        if size {
            edit.oversize = oversize(edit, merged).await?;
        }
    }
    Ok(edits)
}

/// Returns `true` if `signer` signed `payload` in `dict` or in `kept`.
///
/// `dict` is the merge of the filtered incoming dict into the stored dict,
/// with no signature of this session. The search of `dict` applies the limit
/// of [`signatures_for`](crate::sign::signatures_for), and an error of it is
/// the failure of [`search_failure`]. `kept` holds the signatures of the keys
/// before `signer` in this session. The call checks the signatures of `kept`
/// under the key of the engine of `signer` directly, with no limit, so the
/// signatures of this session do not count to the limit.
async fn signed_before(
    signer: &SigningKey,
    payload: Payload<'_>,
    dict: &Value,
    kept: &[Prepared<'_>],
) -> Checked<bool> {
    if signer
        .has_signed_payload(payload, Some(dict))
        .await
        .map_err(search_failure)?
    {
        return Ok(true);
    }
    let key = signer.signer().metadata_key();
    let own: Vec<Vec<u8>> = kept
        .iter()
        .filter(|p| p.signer.signer().metadata_key() == key)
        .map(|p| p.signature.clone())
        .collect();
    Ok(signer.signed_one_of(payload, own).await)
}

/// Returns the failure for an error of the search for the signature of a
/// server key.
///
/// The search refuses a dict with more than
/// [`MAX_SIGNATURES_PER_ENGINE`](crate::sign::MAX_SIGNATURES_PER_ENGINE) blobs
/// under the key of the engine with [`Error::Signature`]. The blobs come from
/// the client or from the stored dict. The stored dict of a server commit that
/// the host makes is one example, in [`sign_server_commit`]. That error is
/// `signature-required` in each case, as in the verification of a rule. Each
/// other error is a failure on the server side.
fn search_failure(error: Error) -> Failure {
    match error {
        Error::Signature(message) => Failure::Wire(remote::Error::SignatureRequired(message)),
        other => Failure::Internal(other),
    }
}

/// Returns the failure for a refusal of the plan of the host, a failure on
/// the server side.
///
/// This function cuts the message to the length of a hook refusal message, at
/// a character boundary.
fn invalid_plan(mut message: String) -> Failure {
    hooks::cut(&mut message);
    Failure::Internal(Error::InvalidInput(message))
}

/// Returns a key of the host in the form that a refusal quotes.
///
/// This function cuts the key to the length of a hook refusal message, at a
/// character boundary.
fn quoted(key: &str) -> String {
    let mut key = key.to_owned();
    hooks::cut(&mut key);
    key
}

/// Checks the detached-metadata entries of the host, with no encode and no
/// I/O.
///
/// The result holds the entries of each tuple with the index of its target in
/// `targets`, the new commits of the updates. The result leaves out a tuple
/// with no entry.
///
/// The checks of each tuple run in order. Its commit must be the new commit
/// of an update, and no tuple before it can name the commit. Then the checks
/// of each entry of the tuple run in order:
///
/// - Its key is not a signature key.
/// - Its key is not a key of the X.509 chains or CRLs.
/// - No entry before it in the tuple has the key.
/// - Its value is a variant.
///
/// The first failure is the refusal.
fn check_plan(
    targets: &[Checksum],
    metadata: Vec<(Checksum, Vec<HostEntry>)>,
) -> Checked<Vec<(usize, Vec<HostEntry>)>> {
    let index: HashMap<Checksum, usize> = targets
        .iter()
        .enumerate()
        .map(|(i, target)| (*target, i))
        .collect();
    let mut seen = HashSet::with_capacity(metadata.len());
    let mut plan = Vec::with_capacity(metadata.len());
    for (commit, entries) in metadata {
        let Some(&target) = index.get(&commit) else {
            return Err(invalid_plan(format!(
                "the host gives detached metadata for commit {commit}, which no ref update \
                 names as its new commit"
            )));
        };
        if !seen.insert(commit) {
            return Err(invalid_plan(format!(
                "the host gives the detached metadata of commit {commit} in two tuples"
            )));
        }
        let mut keys = HashSet::with_capacity(entries.len());
        for entry in &entries {
            let key = entry.key.as_str();
            if SIGNATURE_KEYS.contains(&key) {
                return Err(invalid_plan(format!(
                    "the host gives the signature key '{}' for commit {commit}",
                    quoted(key)
                )));
            }
            if X509_KEYS.iter().any(|(k, _)| *k == key) {
                return Err(invalid_plan(format!(
                    "the host gives the X.509 key '{}' for commit {commit}",
                    quoted(key)
                )));
            }
            if !keys.insert(key) {
                return Err(invalid_plan(format!(
                    "the host gives the key '{}' two times for commit {commit}",
                    quoted(key)
                )));
            }
            if !matches!(entry.value, Value::Variant(_)) {
                return Err(invalid_plan(format!(
                    "the host gives the key '{}' for commit {commit} a value that is not a \
                     variant",
                    quoted(key)
                )));
            }
        }
        if !entries.is_empty() {
            plan.push((target, entries));
        }
    }
    Ok(plan)
}

/// Takes the key of the one entry of `dict`, a dict built from one host
/// entry.
fn into_key(dict: Value) -> String {
    if let Value::Array(entries) = dict
        && let Some(Value::Tuple(fields)) = entries.into_iter().next()
        && let Some(Value::Str(key)) = fields.into_iter().next()
    {
        return key;
    }
    String::new()
}

/// One commit with host entries.
///
/// The tuple holds these values:
///
/// - the index of the target of the commit
/// - its incoming dict with the host entries merged in
/// - the keys whose stored value stays
type HostMerge = (usize, Vec<u8>, Arc<Vec<String>>);

/// Adds the host entries of the plan to `edits` and finds the size of each
/// dict.
///
/// One trip to the blocking pool runs the checks of [`check_plan`] over the
/// whole plan. The same trip then drops each dict of `leftover` whose commit
/// the plan does not name. It serializes each entry as a dict of one entry and
/// checks it as an `a{sv}` in normal form. It refuses an entry that does not
/// encode.
///
/// Each commit with entries then gets the merge of its incoming dict with the
/// host entries. A host entry replaces each client entry of the same key. The
/// merge builds no value tree.
///
/// A commit that has an edit takes the merged dict as its incoming dict. A
/// commit with no edit gets a new edit with no signer. Its stored dict comes
/// from `leftover`, the dicts that the plan read and no edit took. For a
/// commit that `leftover` does not hold, this function reads the stored dict.
///
/// This function checks the stored dict of each new edit. Then it finds the
/// size of the dict of each edit, once. The plan of a session with hooks
/// leaves this step to this function. A dict with host entries over the size
/// limit is `limit-exceeded`, before the update lock.
///
/// An empty plan adds no host entry and reads no stored dict. This function
/// still finds the size of the dict of each edit.
async fn add_host_entries<'a>(
    repo: &Repo,
    targets: &'a [Target],
    mut edits: Vec<Edit<'a>>,
    leftover: HashMap<Checksum, Option<Bytes>>,
    metadata: Vec<(Checksum, Vec<HostEntry>)>,
) -> Checked<Vec<Edit<'a>>> {
    let commits: Vec<Checksum> = targets.iter().map(|target| target.checksum).collect();
    let at: HashMap<Checksum, usize> = edits
        .iter()
        .enumerate()
        .map(|(i, edit)| (edit.commit, i))
        .collect();
    // The incoming dict of each edit that the plan gives entries. A plan the
    // checks refuse ends the commit, so each dict taken here is merged.
    let mut incoming: HashMap<Checksum, Bytes> = metadata
        .iter()
        .filter(|(_, entries)| !entries.is_empty())
        .filter_map(|(commit, _)| {
            let &i = at.get(commit)?;
            Some((*commit, edits[i].incoming.take()?))
        })
        .collect();
    let (merged, mut leftover) = ostrya_rt::unblock(move || {
        let plan = check_plan(&commits, metadata)?;
        let named: HashSet<Checksum> = plan.iter().map(|(target, _)| commits[*target]).collect();
        let mut leftover = leftover;
        leftover.retain(|commit, _| named.contains(commit));
        let ty = Type::parse("a{sv}")
            .map_err(|e| Failure::Internal(ostrya_core::Error::from(e).into()))?;
        let mut encoded = Vec::with_capacity(plan.len());
        for (target, entries) in plan {
            let commit = commits[target];
            let mut host = Vec::with_capacity(entries.len());
            let mut keep = Vec::new();
            for HostEntry {
                key,
                value,
                keep_existing,
            } in entries
            {
                let dict = Value::Array(vec![Value::Tuple(vec![Value::Str(key), value])]);
                // The serializer writes the signature of a variant as the
                // type gives it. As a result, the check of the bytes refuses
                // a type that the parser does not read.
                let bytes = match to_bytes(&ty, &dict)
                    .and_then(|bytes| validate(&ty, &bytes).map(|()| bytes))
                {
                    Ok(bytes) => bytes,
                    Err(e) => {
                        return Err(invalid_plan(format!(
                            "the host entry '{}' for commit {commit} does not encode: {e}",
                            quoted(&into_key(dict))
                        )));
                    }
                };
                if keep_existing {
                    keep.push(into_key(dict));
                }
                host.push(bytes);
            }
            encoded.push((target, host, keep));
        }
        let merged = encoded
            .into_iter()
            .map(|(target, host, keep)| {
                let incoming = incoming.remove(&commits[target]);
                let merged = replace_entries(incoming.as_deref().map(Vec::as_slice), &host)
                    .map_err(Failure::Internal)?;
                Ok((target, merged, Arc::new(keep)))
            })
            .collect::<Checked<Vec<HostMerge>>>()?;
        Ok((merged, leftover))
    })
    .await?;

    let reads: Vec<Checksum> = merged
        .iter()
        .map(|(target, ..)| targets[*target].checksum)
        .filter(|commit| !at.contains_key(commit) && !leftover.contains_key(commit))
        .collect();
    if !reads.is_empty() {
        let read = read_stored(repo, reads.clone()).await?;
        leftover.extend(reads.into_iter().zip(read));
    }
    let mut host = vec![false; edits.len()];
    let mut fresh = Vec::new();
    for (target, bytes, keep) in merged {
        let target = &targets[target];
        let incoming = Some(Arc::new(bytes));
        match at.get(&target.checksum) {
            Some(&i) => {
                edits[i].incoming = incoming;
                edits[i].keep = keep;
                host[i] = true;
            }
            None => {
                let stored = leftover.remove(&target.checksum).flatten();
                if let Some(stored) = &stored {
                    fresh.push(stored.clone());
                }
                host.push(true);
                edits.push(Edit {
                    commit: target.checksum,
                    payload: (&target.bytes).into(),
                    stored,
                    incoming,
                    keep,
                    signers: Vec::new(),
                    signatures: Vec::new(),
                    oversize: None,
                });
            }
        }
    }
    drop(leftover);
    if !fresh.is_empty() {
        ostrya_rt::unblock(move || {
            fresh
                .iter()
                .try_for_each(|stored| check_stored(stored, [false; SIGNATURE_KEYS.len()]))
        })
        .await
        .map_err(Failure::Internal)?;
    }
    for (edit, host) in edits.iter_mut().zip(host) {
        edit.oversize = match &edit.incoming {
            // If no stored dict and no signature exist, the written dict is
            // the merged dict less some blobs. It drops each blob of a
            // signature list that is byte-equal to a blob before it. As a
            // result, a merged dict that fits gives a written dict that fits.
            Some(merged)
                if host
                    && edit.stored.is_none()
                    && edit.signatures.is_empty()
                    && merged.len() as u64 <= MAX_METADATA_SIZE =>
            {
                None
            }
            _ => oversize(edit, None).await?,
        };
        if host && let Some(size) = edit.oversize {
            return Err(oversize_failure(&edit.commit, size));
        }
    }
    Ok(edits)
}

/// Queues the detached metadata of the session under the update lock.
///
/// This function reads the stored dict of each edit again, in one trip to the
/// blocking pool. If the dict holds the bytes that the plan read, the plan
/// stands. The kept signatures and the size then need no second check.
///
/// If the dict changed, this function drops some prepared signatures. It
/// drops each one whose key signed the commit in the new merge, or in a
/// signature kept before it, as [`signed_before`] states. It then finds the
/// size again.
///
/// Last, [`queue_edit`] queues each edit.
pub(super) async fn queue_detached(
    repo: &Repo,
    txn: &Transaction,
    edits: Vec<Edit<'_>>,
) -> Checked<()> {
    let stored = read_stored(repo, edits.iter().map(|e| e.commit).collect()).await?;
    for (mut edit, stored) in edits.into_iter().zip(stored) {
        if stored != edit.stored {
            edit.stored = stored;
            let prepared = std::mem::take(&mut edit.signatures);
            let keys = flagged(prepared.iter().map(|p| p.signer.signer().metadata_key()));
            let server = prepared
                .iter()
                .filter_map(|p| p.signer.signer().x509_attachments().cloned())
                .collect();
            let merged = check_edit(
                edit.stored.clone(),
                edit.incoming.clone(),
                keys,
                server,
                !prepared.is_empty(),
                edit.keep.clone(),
            )
            .await?;
            if let Some(dict) = &merged {
                for prepared in prepared {
                    if signed_before(prepared.signer, edit.payload, dict, &edit.signatures).await? {
                        continue;
                    }
                    edit.signatures.push(prepared);
                }
            }
            edit.oversize = oversize(&edit, merged).await?;
        }
        queue_edit(txn, edit)?;
    }
    Ok(())
}

/// Queues `edits`, which a plan under the update lock made, in `txn`, with
/// no second read of the stored dicts.
///
/// [`queue_edit`] queues each edit.
fn queue_edits(txn: &Transaction, edits: Vec<Edit<'_>>) -> Checked<()> {
    for edit in edits {
        queue_edit(txn, edit)?;
    }
    Ok(())
}

/// Queues one edit of the detached metadata in `txn`.
///
/// A dict over the size limit is `limit-exceeded`. Else the call queues the
/// merge of the filtered incoming dict, with the keys of the host entries
/// that keep a stored value, and then the kept signatures, each with the
/// X.509 chains and CRLs of its signer.
fn queue_edit(txn: &Transaction, edit: Edit<'_>) -> Checked<()> {
    if let Some(size) = edit.oversize {
        return Err(oversize_failure(&edit.commit, size));
    }
    if let Some(incoming) = edit.incoming {
        txn.merge_commit_detached(
            &edit.commit,
            Arc::unwrap_or_clone(incoming),
            Arc::unwrap_or_clone(edit.keep),
        );
    }
    for prepared in edit.signatures {
        txn.append_signature_of(&edit.commit, prepared.signer.signer(), prepared.signature);
    }
    Ok(())
}

/// Writes each summary again and signs each one with `signers`, GPG keys
/// first.
///
/// The call reads the client groups of the config of `repo`, and writes the
/// root summary and the summary of each auth item as
/// [`regenerate_summaries`](Repo::regenerate_summaries) does, under the
/// update lock that the caller holds. Each summary gets the new signatures
/// alone. A failure of one summary leaves the summaries after it as they
/// were, and its step goes into the warning.
async fn write_summary(
    repo: &Repo,
    signers: &[Arc<SigningKey>],
) -> std::result::Result<(), ReceiveWarning> {
    let warning = |step, what: &str, e: Error| ReceiveWarning {
        step,
        message: format!("{what}: {e}"),
    };
    let access = ClientAccess::from_config(repo.config())
        .map_err(|e| warning(ReceiveStep::SummaryBuild, "the summary build", e))?;
    let ordered = gpg_first(signers.iter().map(Arc::as_ref));
    repo.write_summaries(Arc::new(access), &SummaryOptions::default(), &ordered)
        .await
        .map(drop)
        .map_err(|failure| match failure.step {
            SummaryStep::Build => warning(
                ReceiveStep::SummaryBuild,
                "the summary build",
                failure.error,
            ),
            SummaryStep::Sign => {
                let what = match &failure.key {
                    Some(key) => format!("the summary signature with the {key} key"),
                    None => "the summary signature".to_owned(),
                };
                warning(ReceiveStep::SummarySign, &what, failure.error)
            }
            SummaryStep::Write => warning(
                ReceiveStep::SummaryWrite,
                "the summary write",
                failure.error,
            ),
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sign::append_signature;

    const KEY: &str = "ostree.sign.ed25519";

    /// A temporary directory that is removed on drop.
    struct Scratch(std::path::PathBuf);

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!(
                "ostrya-finish-{tag}-{}-{}",
                std::process::id(),
                crate::write::unique()
            ));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch(dir)
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// Returns `count` updates that expect their refs absent. The request does
    /// not state an old commit, and the reply can.
    fn absent_updates(count: usize) -> Vec<RefUpdate> {
        (0..count)
            .map(|i| RefUpdate {
                name: format!("refs-{i:015}"),
                expected: Expected::Absent,
                new: Some(Checksum::from_bytes([1; 32])),
            })
            .collect()
    }

    /// The check refuses a `Commit` that fits in a frame if its reply, with an
    /// old commit for each ref, does not fit (`limit-exceeded`). A reply that
    /// fits passes, and the check is exact at the limit.
    #[test]
    fn a_commit_whose_reply_cannot_fit_is_refused() {
        let updates = absent_updates(15_000);
        let request = Message::Commit(CommitRequest {
            updates: updates.clone(),
            force: false,
            server_commit: None,
        });
        let request_len = request.encode_body().unwrap().len() + 1;
        assert!(request_len <= MAX_FRAME as usize, "{request_len}");
        match check_reply_fits(&updates) {
            Err(Failure::Wire(remote::Error::LimitExceeded(m))) => {
                assert!(m.contains("15000 ref updates"), "{m}")
            }
            Err(Failure::Wire(e)) => panic!("expected limit-exceeded, got {e}"),
            Err(_) => panic!("expected limit-exceeded, got another failure"),
            Ok(()) => panic!("a reply over the limit passed"),
        }
        assert!(check_reply_fits(&absent_updates(100)).is_ok());

        // The longest reply of the largest count that passes fits.
        let (mut low, mut high) = (100, 15_000);
        while high - low > 1 {
            let mid = (low + high) / 2;
            if check_reply_fits(&absent_updates(mid)).is_ok() {
                low = mid;
            } else {
                high = mid;
            }
        }
        let longest = |count| {
            Message::CommitReply(
                absent_updates(count)
                    .into_iter()
                    .map(|u| RefOutcome {
                        name: u.name,
                        old: Some(Checksum::from_bytes([2; 32])),
                        new: u.new,
                    })
                    .collect(),
            )
            .encode_body()
            .unwrap()
            .len()
                + 1
        };
        assert!(longest(low) <= MAX_FRAME as usize);
        assert!(longest(high) > MAX_FRAME as usize);
    }

    fn serialized(dict: &Value) -> Vec<u8> {
        serialize_signature_dict(dict).unwrap()
    }

    /// Returns a dict with the blobs `blobs` under [`KEY`].
    fn signed(blobs: &[&[u8]]) -> Value {
        let mut dict = Value::Array(Vec::new());
        for blob in blobs {
            append_signature(&mut dict, KEY, blob.to_vec()).unwrap();
        }
        dict
    }

    /// The size check is exact at its limit. A dict of `n` bytes is over a
    /// limit of `n - 1` and not over a limit of `n`. The dict it measures is
    /// the merge with the appended signatures. A limit more than the bound of
    /// the input sizes needs no serialization.
    #[test]
    fn the_size_check_is_exact_at_the_limit() {
        let stored = serialized(&signed(&[b"one"]));
        let incoming = serialized(&signed(&[b"one", b"two"]));
        let signatures: [(&str, &[u8], Option<&X509Attachments>); 1] = [(KEY, b"three", None)];
        let written = serialized(&signed(&[b"one", b"two", b"three"]));
        let n = written.len() as u64;
        let over = |limit| {
            size_over(
                limit,
                Some(&stored),
                Some(&incoming),
                &signatures,
                None,
                &[],
            )
            .unwrap()
        };
        assert_eq!(over(n - 1), Some(n));
        assert_eq!(over(n), None);
        assert_eq!(over(0), Some(n));
        assert_eq!(over(u64::MAX), None);
        // A merge built already is measured with the signatures appended.
        assert_eq!(
            size_over(
                n - 1,
                None,
                None,
                &signatures,
                Some(signed(&[b"one", b"two"])),
                &[],
            )
            .unwrap(),
            Some(n)
        );
    }

    /// The size check applies the keys that keep a stored value: the dict it
    /// measures holds the stored value under each such key.
    #[test]
    fn the_size_check_keeps_the_stored_value() {
        let blob = |len| Value::variant(Type::parse("ay").unwrap(), Value::Bytes(vec![7; len]));
        let dict = |len| {
            let mut dict = empty_dict();
            crate::commit::append_dict_entry(&mut dict, "k", blob(len)).unwrap();
            dict
        };
        let stored = serialized(&dict(100));
        let incoming = serialized(&dict(10));
        let keep = ["k".to_owned()];
        let over = |keep: &[String]| {
            size_over(0, Some(&stored), Some(&incoming), &[], None, keep).unwrap()
        };
        assert_eq!(over(&keep), Some(stored.len() as u64));
        assert_eq!(over(&[]), Some(incoming.len() as u64));
    }

    fn entry(key: &str, value: Value) -> HostEntry {
        HostEntry {
            key: key.into(),
            value,
            keep_existing: false,
        }
    }

    fn text(value: &str) -> Value {
        Value::variant(Type::Str, Value::Str(value.into()))
    }

    /// The checks of the plan of the host, in order, and the first failure
    /// is the refusal. A tuple with no entry is checked and left out.
    #[test]
    fn the_plan_checks_run_in_order() {
        let (a, b, c) = (
            Checksum::from_bytes([1; 32]),
            Checksum::from_bytes([2; 32]),
            Checksum::from_bytes([3; 32]),
        );
        let targets = [a, b];
        let sig = || entry("ostree.gpgsigs", text("x"));
        let bare = |key: &str| entry(key, Value::U32(1));
        let refused = |metadata: Vec<(Checksum, Vec<HostEntry>)>, needle: &str| match check_plan(
            &targets, metadata,
        ) {
            Err(Failure::Internal(Error::InvalidInput(m))) => {
                assert!(m.contains(needle), "{needle}: {m}")
            }
            Err(_) => panic!("{needle}: another failure"),
            Ok(_) => panic!("{needle}: the plan passed"),
        };

        let passed = |metadata| match check_plan(&targets, metadata) {
            Ok(plan) => plan,
            Err(_) => panic!("the plan was refused"),
        };
        let plan = passed(vec![
            (b, Vec::new()),
            (a, vec![entry("", text("empty key"))]),
        ]);
        assert_eq!(plan.len(), 1);
        assert_eq!(plan[0].0, 0);
        assert_eq!(plan[0].1, [entry("", text("empty key"))]);
        assert!(passed(Vec::new()).is_empty());

        // The checks of a tuple come before the checks of its entries.
        refused(vec![(c, vec![sig()])], "no ref update names");
        refused(vec![(c, Vec::new())], "no ref update names");
        refused(vec![(a, Vec::new()), (a, Vec::new())], "in two tuples");
        refused(vec![(a, Vec::new()), (a, vec![sig()])], "in two tuples");
        // The tuples are checked in order.
        refused(vec![(a, vec![sig()]), (c, Vec::new())], "signature key");
        refused(
            vec![(c, Vec::new()), (a, vec![sig()])],
            "no ref update names",
        );
        // The entries are checked in order, and each entry in the order of
        // its checks.
        refused(vec![(a, vec![bare("k"), sig()])], "not a variant");
        refused(vec![(a, vec![sig(), bare("k")])], "signature key");
        refused(
            vec![(a, vec![entry("k", text("x")), bare("k")])],
            "two times",
        );
        refused(vec![(a, vec![bare("ostree.sign.dummy")])], "signature key");
        for key in SIGNATURE_KEYS {
            refused(vec![(b, vec![entry(key, text("x"))])], "signature key");
        }
        for (key, _) in X509_KEYS {
            refused(vec![(b, vec![entry(key, text("x"))])], "X.509 key");
        }
        refused(
            vec![(a, vec![sig(), entry(X509_KEYS[0].0, text("x"))])],
            "signature key",
        );
        refused(
            vec![(a, vec![entry(X509_KEYS[1].0, text("x")), bare("k")])],
            "X.509 key",
        );
    }

    /// The bound of the input sizes is not less than the written size, for
    /// dicts whose framing offsets grow in the merge.
    #[test]
    fn the_size_bound_holds_when_the_offsets_grow() {
        let blobs: Vec<Vec<u8>> = (0..200u32).map(|i| i.to_le_bytes().to_vec()).collect();
        let half = blobs.len() / 2;
        let refs: Vec<&[u8]> = blobs.iter().map(Vec::as_slice).collect();
        let stored = serialized(&signed(&refs[..half]));
        let incoming = serialized(&signed(&refs[half..]));
        let signature = vec![7u8; 300];
        let signatures: [(&str, &[u8], Option<&X509Attachments>); 1] = [(KEY, &signature, None)];
        let mut all = refs.clone();
        all.push(&signature);
        let written = serialized(&signed(&all)).len() as u64;
        let bound = 16 * (stored.len() + incoming.len()) as u64
            + signature.len() as u64
            + 8
            + 64 * SIGNATURE_KEYS.len() as u64;
        assert!(bound >= written, "bound {bound} < written {written}");
        assert_eq!(
            size_over(
                written - 1,
                Some(&stored),
                Some(&incoming),
                &signatures,
                None,
                &[],
            )
            .unwrap(),
            Some(written)
        );
    }

    /// The bound of the input sizes is not less than the written size for a
    /// signature with X.509 chains and CRLs, and the size check measures the
    /// dict with the chains and the CRLs.
    #[test]
    fn the_size_bound_holds_with_x509_attachments() {
        let x509 = X509Attachments::new(
            vec![vec![vec![1; 300], vec![2; 500]], vec![vec![3; 100]]],
            vec![vec![4; 700], vec![5; 20]],
        )
        .unwrap();
        let signature = vec![7u8; 64];
        let signatures: [(&str, &[u8], Option<&X509Attachments>); 1] =
            [(KEY, &signature, Some(&x509))];
        let mut dict = empty_dict();
        append_signed(&mut dict, KEY, signature.clone(), Some(&x509)).unwrap();
        let written = serialized(&dict).len() as u64;
        let bound = size_bound(0, 0, [(signature.len(), Some(&x509))].into_iter());
        assert!(bound >= written, "bound {bound} < written {written}");
        assert_eq!(
            size_over(written - 1, None, None, &signatures, None, &[]).unwrap(),
            Some(written)
        );
        assert_eq!(
            size_over(written, None, None, &signatures, None, &[]).unwrap(),
            None
        );
    }

    /// A union of the stored chains and the chain of a server key over the
    /// limit of the dict is refused before the key signs.
    #[test]
    fn a_server_chain_over_the_limit_is_refused_before_a_signature() {
        use crate::sign::{DummyVerifier, SignFuture, Signer, append_x509};

        /// A signer that fails the test if it signs.
        struct Unused(X509Attachments);
        impl Signer for Unused {
            fn name(&self) -> &str {
                "dummy"
            }
            fn metadata_key(&self) -> &str {
                "ostree.sign.dummy"
            }
            fn sign<'a>(&'a self, _data: &'a [u8]) -> SignFuture<'a> {
                panic!("the key signed")
            }
            fn x509_attachments(&self) -> Option<&X509Attachments> {
                Some(&self.0)
            }
        }

        let chain = |i: u8| vec![vec![i; 4]];
        let mut stored = empty_dict();
        append_x509(
            &mut stored,
            &X509Attachments::new((0..16).map(chain).collect(), Vec::new()).unwrap(),
        )
        .unwrap();
        let key = Arc::new(
            SigningKey::new(
                Box::new(Unused(
                    X509Attachments::new(vec![chain(16)], Vec::new()).unwrap(),
                )),
                Box::new(DummyVerifier::new(Vec::<Vec<u8>>::new())),
            )
            .unwrap(),
        );
        let edit = Edit {
            commit: Checksum::from_bytes([1; 32]),
            payload: Payload::Borrowed(b"commit"),
            stored: Some(Arc::new(serialized(&stored))),
            incoming: None,
            keep: Arc::default(),
            signers: vec![&key],
            signatures: Vec::new(),
            oversize: None,
        };
        match ostrya_rt::block_on(prepare_signatures(vec![edit], true)) {
            Err(Failure::Internal(Error::InvalidFormat(m))) => assert_eq!(
                m,
                "the merged detached metadata holds more than 16 different elements under \
                 'ostrya.x509.chains'"
            ),
            Err(_) => panic!("another failure"),
            Ok(_) => panic!("the edit passed"),
        }
    }

    /// The signature of a server commit gives the commit bytes to the
    /// verifier of each key with no copy. The second key reads the signature
    /// of the first key, so its verifier runs.
    #[test]
    fn the_server_commit_search_gets_the_bytes_with_no_copy() {
        use crate::sign::DummySigner;
        use crate::verify::trust::tests::ThreadRecorder;

        let scratch = Scratch::new("server-commit");
        let recorder = ThreadRecorder::new("ostree.sign.dummy");
        let server = || {
            Arc::new(
                SigningKey::new(
                    Box::new(DummySigner::new(b"k".to_vec())),
                    Box::new(recorder.clone()),
                )
                .unwrap(),
            )
        };
        let signers = [server(), server()];
        let payload = Arc::new(b"commit".to_vec());
        ostrya_rt::block_on(async {
            let repo = Repo::create(
                &scratch.0.join("repo"),
                crate::CreateOptions::new(crate::RepoMode::Archive),
            )
            .await
            .unwrap();
            let txn = repo.transaction().await.unwrap();
            let commit = Checksum::from_bytes([1; 32]);
            assert!(
                sign_server_commit(&repo, &txn, commit, &payload, &signers)
                    .await
                    .is_ok()
            );
            txn.abort().await.unwrap();
        });
        drop(scratch);
        recorder.assert_one_foreign_call();
        recorder.assert_no_copy_of(&payload);
    }
}
