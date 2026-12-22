//! The paths of the revision chain operands of a pull from a local
//! repository.
//!
//! The local pull walks the path of each revision chain operand before its
//! transaction opens. The walk reads the commit object of each step from this
//! repository or from the first source that holds it, checks it, and gives it
//! to the callback of [`PullOptions::on_step`](super::PullOptions::on_step).
//! The pull then takes each step as a commit object, and completes the final
//! commit of each path unless it is commit-only.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use ostrya_core::{Checksum, ObjectType, Value};

use crate::error::{Error, Result};
use crate::read::CommitState;
use crate::related;
use crate::repo::Repo;
use crate::rev_chain::{self, ResolvedRevChain, RevChainBase, RevChainStep};

use super::http::{OperandPath, call_step, check_step_blocking};
use super::{CheckedDetached, RefPlace, StepFn, detached_bytes_from_blocking};

/// The revision chain operands of a local pull.
#[derive(Default)]
pub(super) struct Paths {
    /// The path of each revision chain operand, one time for each operand
    /// text, in the order of the operands.
    pub(super) paths: Vec<LocalPath>,
    /// The base commits that the pull takes as commit objects alone: the
    /// base commit of each path, unless a name with no `#` gives the same
    /// commit.
    pub(super) alone: HashSet<Checksum>,
}

impl Paths {
    /// Returns the paths of `operands`, the revision chain operands of a pull
    /// that reads the names of a remote, or of the pull from one candidate of
    /// a collection pull. `targets` holds the targets of the pull, and the
    /// position of each operand in it.
    ///
    /// A base commit is alone if no target outside the positions of the
    /// operands with [`alone`](OperandPath::alone) set names it.
    pub(super) fn of_operands(targets: &[(String, Checksum)], operands: Vec<OperandPath>) -> Paths {
        if operands.is_empty() {
            return Paths::default();
        }
        let bases: HashSet<usize> = operands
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
        let alone = bases
            .iter()
            .map(|index| targets[*index].1)
            .filter(|commit| !whole.contains(commit))
            .collect();
        let paths = operands
            .into_iter()
            .map(|path| LocalPath {
                base: targets[path.tip].1,
                operand: path.operand,
                target: path.target,
                bare: path.bare,
                entries: path.entries,
            })
            .collect();
        Paths { paths, alone }
    }
}

/// One revision chain operand of a local pull.
pub(super) struct LocalPath {
    /// The operand as given.
    pub(super) operand: String,
    /// The target of its head. The pull writes the ref of this target at the
    /// base commit.
    pub(super) target: String,
    /// The base commit.
    pub(super) base: Checksum,
    /// `true` if the head is a `CHECKSUM` with no ref.
    pub(super) bare: bool,
    /// The entries of the operand, in the order of the path.
    pub(super) entries: Vec<String>,
}

/// A commit of a step that the walk read.
pub(super) struct WalkedStep {
    /// The commit.
    pub(super) commit: Checksum,
    /// The commit object as the walk read it.
    pub(super) bytes: Arc<Vec<u8>>,
    /// The position in the sources of the source that gave the commit
    /// object, or `None` if this repository holds it. The pull stages the
    /// bytes of a commit object from a source.
    pub(super) source: Option<usize>,
    /// `true` if this repository holds the commit complete. The pull keeps
    /// its detached metadata, unless the pull also takes the commit as a
    /// requested tip.
    pub(super) held_complete: bool,
    /// The root dirtree of the commit.
    pub(super) root_dirtree: Checksum,
    /// The root dirmeta of the commit.
    pub(super) root_dirmeta: Checksum,
    /// What the walk read of the `.commitmeta` of the sources for the
    /// callback. The import of the detached metadata fails on other bytes.
    pub(super) detached: CheckedDetached,
    /// The checked entries of field 2 of the commit, as names and checksums
    /// in the stored order.
    entries: Vec<(String, Checksum)>,
    /// `true` if the first source that holds the commit object marks the
    /// commit partial, or `None` if the walk did not read the marker.
    source_partial: Option<bool>,
    /// The parsed detached metadata that the callback gets. With one path,
    /// the walk drops it after the call.
    dict: Option<Value>,
}

/// What the walk of the paths of a local pull gives.
pub(super) struct Walk {
    /// The path of each operand, in the order of the operands. Each state is
    /// [`CommitState::Partial`]: the pull sets the states after its
    /// transaction commits.
    pub(super) chains: Vec<(String, ResolvedRevChain)>,
    /// Each commit of a step, one time, in the order of the walk.
    pub(super) steps: Vec<WalkedStep>,
    /// The final commit of each path, one time, in the order of the
    /// operands.
    pub(super) finals: Vec<Checksum>,
}

/// Walks the path of each of `paths`, one after the other, and gives each
/// step to `on_step`.
///
/// `bases` holds the checked entries of field 2 of each base commit, which
/// the pull read as a tip from the source. `place` gives the ref of a named
/// head. `sources` holds the source and the localcache repositories, in the
/// order of the reads. `taken` holds the commits that the pull also takes as
/// requested tips, with the `.commitmeta` of the sources. The walk needs it
/// only with a callback.
///
/// The walk reads each commit of a step one time. A commit that this
/// repository holds comes from this repository. Each other commit comes
/// from the first of `sources` that holds it, and the walk hashes its bytes.
/// The walk checks the parse and the format of field 2 of each commit, and
/// no signature and no binding. With a callback, it reads the `.commitmeta`
/// of the first of `sources` that holds one, else the copy of this
/// repository for a commit that this repository holds. For a commit that
/// this repository holds complete and that is not in `taken`, it reads the
/// copy of this repository. The callback gets the commit object and the
/// parsed detached metadata of each step, also for a step that two operands
/// share.
///
/// With one path, the walk drops the parsed detached metadata of a step after
/// its call, so it holds the metadata of one step at a time. With two or more
/// paths, it keeps the parsed metadata of each step until it ends, because a
/// later path can reach the same commit. A `.commitmeta` has at most
/// `MAX_METADATA_SIZE` bytes, and their sum has no limit. The walk keeps the
/// commit object of each step, which the pull stages.
///
/// The select of an entry, the read, and the checks of a step run in one
/// call on the blocking pool, because a commit object can be as large as
/// `MAX_METADATA_SIZE` and field 2 can hold many entries.
///
/// If `completes` is `true`, the final commit of each path must be complete
/// in the first source that holds it, unless this repository holds it
/// complete.
///
/// # Errors
///
/// - [`Error::RevChainEntryNotFound`] or [`Error::RevChainDuplicateEntry`]
///   for an entry that its commit does not name one time. The error holds
///   the operand.
/// - [`Error::ObjectNotFound`] for a commit of a step that neither this
///   repository nor a source holds.
/// - [`Error::InvalidRelations`] if `completes` is `true` and the first
///   source that holds a final commit marks it partial. The error names the
///   commit before the final commit and the entry.
/// - The errors of [`check_step_blocking`] and of [`call_step`].
#[allow(clippy::too_many_arguments)]
pub(super) async fn walk(
    repo: &Repo,
    sources: &[&Repo],
    paths: &[LocalPath],
    place: RefPlace<'_>,
    bases: &HashMap<Checksum, Arc<Vec<(String, Checksum)>>>,
    taken: HashSet<Checksum>,
    completes: bool,
    mut on_step: Option<&mut StepFn>,
) -> Result<Walk> {
    let reader = Arc::new(StepReader {
        repo: repo.clone(),
        sources: sources.iter().map(|src| (*src).clone()).collect(),
        taken,
        calls: on_step.is_some(),
        completes,
    });
    let mut walked = Walked::default();
    let mut chains = Vec::with_capacity(paths.len());
    let mut finals: Vec<Checksum> = Vec::new();
    for path in paths {
        let mut from = Above::Base(Arc::clone(&bases[&path.base]));
        let mut current = path.base;
        let mut out = Vec::with_capacity(path.entries.len());
        for (index, entry) in path.entries.iter().enumerate() {
            let last = index + 1 == path.entries.len();
            let state = std::mem::take(&mut walked);
            let reader = Arc::clone(&reader);
            let name = entry.clone();
            let above = current;
            let (state, slot) = ostrya_rt::unblock(move || {
                let mut state = state;
                let slot = state.step_blocking(&reader, above, from, index, &name, last);
                (state, slot)
            })
            .await;
            walked = state;
            let slot = slot.map_err(|err| rev_chain::with_chain_text(err, &path.operand))?;
            let step = &mut walked.steps[slot];
            call_step(
                on_step.as_deref_mut(),
                &path.operand,
                index,
                entry,
                step.commit,
                &step.bytes,
                step.dict.as_ref(),
            )?;
            // A path names each commit one time, because field 2 cannot make
            // a cycle. So with one path, no later call gets the metadata.
            if paths.len() == 1 {
                step.dict = None;
            }
            out.push(RevChainStep {
                entry: entry.clone(),
                commit: step.commit,
                state: CommitState::Partial,
            });
            current = step.commit;
            from = Above::Step(slot);
        }
        if !path.entries.is_empty() && !finals.contains(&current) {
            finals.push(current);
        }
        let base = if path.bare {
            RevChainBase::Checksum(path.base)
        } else {
            RevChainBase::Ref(place.named(&path.target))
        };
        chains.push((
            path.operand.clone(),
            ResolvedRevChain {
                base,
                base_commit: path.base,
                base_state: CommitState::Partial,
                steps: out,
                commit: current,
            },
        ));
    }
    Ok(Walk {
        chains,
        steps: walked.steps,
        finals,
    })
}

/// What the walk reads each step with.
struct StepReader {
    repo: Repo,
    /// The source and the localcache repositories, in the order of the reads.
    sources: Vec<Repo>,
    /// The commits that the pull also takes as requested tips.
    taken: HashSet<Checksum>,
    /// `true` if the pull has a callback.
    calls: bool,
    /// `true` if the pull completes the final commit of each path.
    completes: bool,
}

/// The commit before a step: the base commit, with the checked entries of
/// its field 2, or a step that the walk read.
enum Above {
    Base(Arc<Vec<(String, Checksum)>>),
    Step(usize),
}

/// The commits of the steps that the walk read.
#[derive(Default)]
struct Walked {
    /// Each commit of a step, one time, in the order of the walk.
    steps: Vec<WalkedStep>,
    /// The position of each commit in `steps`.
    slots: HashMap<Checksum, usize>,
}

impl Walked {
    /// Selects the entry `entry` of `from`, the commit `above`, as the step
    /// `index` of a path, and returns the position of its commit in
    /// [`steps`](Walked::steps). `last` is `true` for the final step.
    ///
    /// A commit that an earlier step read is not read again. For the final
    /// step of a pull that completes the path, the call reads the marker of
    /// the first source that holds the commit, if no earlier step read it.
    ///
    /// The function reads on the calling thread. The caller calls it on the
    /// blocking pool.
    ///
    /// # Errors
    ///
    /// The errors of [`walk`], with an empty text of the revision chain.
    fn step_blocking(
        &mut self,
        reader: &StepReader,
        above: Checksum,
        from: Above,
        index: usize,
        entry: &str,
        last: bool,
    ) -> Result<usize> {
        let next = match &from {
            Above::Base(entries) => select_attachment(index, &above, entries, entry)?,
            Above::Step(at) => select_attachment(index, &above, &self.steps[*at].entries, entry)?,
        };
        let final_check = reader.completes && last;
        if let Some(&slot) = self.slots.get(&next) {
            let step = &mut self.steps[slot];
            if final_check {
                let partial = match step.source_partial {
                    Some(partial) => partial,
                    None => {
                        let partial = source_partial_blocking(&reader.sources, &next, step.source)?;
                        step.source_partial = Some(partial);
                        partial
                    }
                };
                if partial {
                    return Err(partial_final(above, entry, &next));
                }
            }
            return Ok(slot);
        }
        let read = read_step_blocking(reader, &next, final_check)?;
        if final_check && read.source_partial == Some(true) {
            return Err(partial_final(above, entry, &next));
        }
        let (mut parsed, dict) = check_step_blocking(
            &next,
            &read.bytes,
            read.detached.as_deref(),
            read.source.is_some(),
            reader.calls,
        )?;
        let entries = related::checked_attachments(&next, std::mem::take(&mut parsed.related))?;
        let slot = self.steps.len();
        self.slots.insert(next, slot);
        self.steps.push(WalkedStep {
            commit: next,
            bytes: Arc::new(read.bytes),
            source: read.source,
            held_complete: read.held_complete,
            root_dirtree: parsed.root_dirtree,
            root_dirmeta: parsed.root_dirmeta,
            detached: read.guard,
            entries,
            source_partial: read.source_partial,
            dict,
        });
        Ok(slot)
    }
}

/// Returns the commit of the attachment `entry` in `entries`, the checked
/// entries of field 2 of the commit `checksum`. `step` is the index of the
/// entry in the revision chain.
///
/// # Errors
///
/// [`Error::RevChainEntryNotFound`] or [`Error::RevChainDuplicateEntry`] if
/// `entries` does not name `entry` one time. The error holds an empty text of
/// the revision chain.
fn select_attachment(
    step: usize,
    checksum: &Checksum,
    entries: &[(String, Checksum)],
    entry: &str,
) -> Result<Checksum> {
    let mut named = entries
        .iter()
        .filter(|(name, _)| name == entry)
        .map(|(_, attachment)| *attachment);
    match (named.next(), named.next()) {
        (Some(attachment), None) => Ok(attachment),
        (Some(_), Some(_)) => Err(Error::RevChainDuplicateEntry {
            chain: String::new(),
            step,
            commit: *checksum,
            entry: entry.to_owned(),
        }),
        (None, _) => Err(Error::RevChainEntryNotFound {
            chain: String::new(),
            step,
            commit: *checksum,
            entry: entry.to_owned(),
            available: entries.iter().map(|(name, _)| name.clone()).collect(),
        }),
    }
}

/// Returns the error of a final commit that the first source that holds it
/// marks partial. The error names `from`, the commit before the final
/// commit `commit`, and the entry `entry` of `from` that names it.
fn partial_final(from: Checksum, entry: &str, commit: &Checksum) -> Error {
    Error::InvalidRelations {
        commit: Some(from),
        field: related::RelationField::Attachments,
        reason: related::attachment_reason(entry, commit, related::PARTIAL_REASON),
    }
}

/// What the walk read of the commit of one step.
struct StepRead {
    /// The commit object.
    bytes: Vec<u8>,
    /// The position of the source that gave the commit object, or `None` if
    /// this repository holds it.
    source: Option<usize>,
    /// `true` if this repository holds the commit complete.
    held_complete: bool,
    /// `true` if the first source that holds the commit object marks the
    /// commit partial, or `None` if the read did not read the marker.
    source_partial: Option<bool>,
    /// The detached metadata for the callback.
    detached: Option<Vec<u8>>,
    /// What the read took of the `.commitmeta` of the sources.
    guard: CheckedDetached,
}

/// Reads the commit object `commit` of a step, and, with a callback, its
/// detached metadata for the callback.
///
/// A commit whose commit object this repository holds comes from this
/// repository. Each other commit comes from the first source that holds it.
/// For a commit that this repository holds complete, the callback gets the
/// `.commitmeta` of this repository, unless the pull also takes the commit as
/// a requested tip. For each other commit, the callback gets the
/// `.commitmeta` of the first source that holds one, which the import of the
/// pull stores. If no source holds one, it gets the copy of this repository
/// for a commit whose commit object this repository holds, and else none.
///
/// The read takes the marker of the first source that holds the commit
/// object if `final_check` is `true`. For a commit that this repository
/// holds complete, the result is `false` with no read.
///
/// The function reads on the calling thread. A caller on the executor calls
/// it on the blocking pool.
///
/// # Errors
///
/// [`Error::ObjectNotFound`] if neither this repository nor a source holds
/// the commit object.
fn read_step_blocking(
    reader: &StepReader,
    commit: &Checksum,
    final_check: bool,
) -> Result<StepRead> {
    let StepReader {
        repo,
        sources,
        taken,
        calls,
        ..
    } = reader;
    let held = repo.held_object_bytes_blocking(ObjectType::Commit, commit)?;
    let held_complete =
        held.is_some() && repo.commit_state_blocking(commit)? == CommitState::Normal;
    let (bytes, source) = match held {
        Some(bytes) => (bytes, None),
        None => {
            let mut found = None;
            for (at, src) in sources.iter().enumerate() {
                if let Some(bytes) = src.held_object_bytes_blocking(ObjectType::Commit, commit)? {
                    found = Some((bytes, Some(at)));
                    break;
                }
            }
            found.ok_or(Error::ObjectNotFound {
                checksum: *commit,
                ty: ObjectType::Commit,
            })?
        }
    };
    let source_partial = if held_complete {
        Some(false)
    } else if final_check {
        Some(source_partial_blocking(sources, commit, source)?)
    } else {
        None
    };
    let (detached, guard) = if !calls {
        (None, CheckedDetached::Unchecked)
    } else if held_complete && !taken.contains(commit) {
        (
            repo.held_object_bytes_blocking(ObjectType::CommitMeta, commit)?,
            CheckedDetached::Unchecked,
        )
    } else {
        match detached_bytes_from_blocking(sources, commit)? {
            Some((at, held)) => {
                let guard = CheckedDetached::Read {
                    at,
                    len: held.len() as u64,
                    digest: Checksum::sha256(&held),
                };
                (Some(held), guard)
            }
            None if source.is_none() => (
                repo.held_object_bytes_blocking(ObjectType::CommitMeta, commit)?,
                CheckedDetached::Absent,
            ),
            None => (None, CheckedDetached::Absent),
        }
    };
    Ok(StepRead {
        bytes,
        source,
        held_complete,
        source_partial,
        detached,
        guard,
    })
}

/// Returns `true` if the first of `sources` that holds the commit object
/// `commit` marks the commit partial. `source` is the position of that
/// source if the walk read the commit object from it, or `None` if the walk
/// read it from this repository. If no source holds the commit object, the
/// result is `false`.
///
/// The function reads on the calling thread. A caller on the executor calls
/// it on the blocking pool.
fn source_partial_blocking(
    sources: &[Repo],
    commit: &Checksum,
    source: Option<usize>,
) -> Result<bool> {
    let first = match source {
        Some(at) => Some(&sources[at]),
        None => {
            let mut first = None;
            for src in sources {
                if src.has_object_blocking(ObjectType::Commit, commit)? {
                    first = Some(src);
                    break;
                }
            }
            first
        }
    };
    match first {
        Some(src) => Ok(src.commit_state_blocking(commit)? == CommitState::Partial),
        None => Ok(false),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;
    use crate::CreateOptions;
    use crate::commit::CommitOptions;
    use crate::mtree::MutableTree;
    use ostrya_core::{DirMeta, RepoMode};

    /// Writes a commit of an empty tree with `attachments` and with detached
    /// metadata, and returns it.
    async fn commit_with(repo: &Repo, attachments: Vec<(String, Checksum)>) -> Checksum {
        let txn = repo.transaction().await.unwrap();
        let dirmeta = DirMeta {
            uid: 0,
            gid: 0,
            mode: 0o40755,
            xattrs: Default::default(),
        };
        let dirmeta = txn
            .write_metadata(ObjectType::DirMeta, None, &dirmeta.serialize().unwrap())
            .await
            .unwrap();
        let mut mtree = MutableTree::new();
        mtree.set_metadata_checksum(dirmeta);
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let options = CommitOptions {
            parent: None,
            subject: None,
            body: None,
            timestamp: Some(1_700_000_000),
            metadata: None,
            attachments,
        };
        let commit = txn.write_commit(options, &root).await.unwrap();
        txn.commit().await.unwrap();
        let entry = Value::Tuple(vec![
            Value::Str("test.note".to_owned()),
            Value::variant(ostrya_core::Type::Str, Value::Str("note".to_owned())),
        ]);
        repo.write_commit_detached_metadata(&commit, Some(&Value::Array(vec![entry])))
            .await
            .unwrap();
        commit
    }

    /// The walk gives the callback the detached metadata at each call. With
    /// one path, no step keeps it after the call. With two paths, each step
    /// keeps it until the walk ends, so the second call for the shared step
    /// `a` gets it too.
    #[test]
    fn a_walk_of_one_path_keeps_no_detached_metadata() {
        ostrya_rt::block_on(async {
            let dir =
                std::env::temp_dir().join(format!("ostrya-local-chain-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let archive = || CreateOptions::new(RepoMode::Archive);
            let src = Repo::create(&dir.join("src"), archive()).await.unwrap();
            let dest = Repo::create(&dir.join("dest"), archive()).await.unwrap();
            let last = commit_with(&src, Vec::new()).await;
            let mid = commit_with(&src, vec![("b".to_owned(), last)]).await;
            let base = commit_with(&src, vec![("a".to_owned(), mid)]).await;
            let bases = HashMap::from([(base, Arc::new(vec![("a".to_owned(), mid)]))]);
            let path = |entries: &[&str]| LocalPath {
                operand: format!("main#{}", entries.join("#")),
                target: "main".to_owned(),
                base,
                bare: false,
                entries: entries.iter().map(|entry| (*entry).to_owned()).collect(),
            };
            for (paths, calls, kept) in [
                (vec![path(&["a", "b"])], 2, false),
                (vec![path(&["a", "b"]), path(&["a"])], 3, true),
            ] {
                let got = Arc::new(Mutex::new(Vec::new()));
                let log = Arc::clone(&got);
                let mut on_step: Box<StepFn> = Box::new(move |step| {
                    log.lock().unwrap().push(step.detached.is_some());
                    Ok(())
                });

                let walk = walk(
                    &dest,
                    &[&src],
                    &paths,
                    RefPlace::Heads,
                    &bases,
                    HashSet::new(),
                    true,
                    Some(&mut *on_step),
                )
                .await
                .unwrap();

                assert_eq!(*got.lock().unwrap(), vec![true; calls]);
                assert_eq!(walk.steps.len(), 2);
                assert!(walk.steps.iter().all(|step| step.dict.is_some() == kept));
            }
            let _ = std::fs::remove_dir_all(&dir);
        });
    }
}
