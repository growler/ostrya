//! Revision chains: a revision, then the names of attachments to follow.
//!
//! A revision chain selects a commit through the attachments of other
//! commits. Its text is a revision, then zero or more entries. A `#` comes
//! before each entry:
//!
//! ```text
//! REV-CHAIN = REV *( "#" ENTRY )
//! REV       = a revision that Repo::resolve_rev reads: a full checksum, an
//!             abbreviated checksum, NAME, REMOTE:NAME, or @ID:NAME, then
//!             zero or more "^"
//! ENTRY     = an attachment name that passes is_ref_name
//! ```
//!
//! The base of a revision chain gives the first commit. Each entry is the
//! name of an attachment in field 2 of the commit before it, and selects the
//! commit of that attachment. The path of a revision chain is the base commit
//! and the commit of each entry. The last commit of the path is the result. A
//! revision chain with no entry selects the base commit.
//!
//! The entry points are:
//!
//! - [`RevChain`] holds a parsed revision chain. [`RevChain::base`] gives its
//!   base as a [`RevChainBase`], and [`RevChain::entries`] gives its entries.
//! - [`Repo::resolve_rev_chain`] resolves a revision chain and accepts a
//!   partial commit on the path.
//! - [`Repo::resolve_rev_chain_strict`] resolves a revision chain and refuses
//!   a partial commit on the path.
//! - [`ResolvedRevChain`] holds the result: the base commit, each step as a
//!   [`RevChainStep`], and the final commit.
//! - [`Repo::resolve_rev`] reads a revision chain with metadata resolution,
//!   and returns the final commit alone.
//!
//! # Parse
//!
//! The parse reads the whole text before it reads the repository. The text
//! splits at the first `#`. The part before it is the base. Each later `#`
//! starts one entry.
//!
//! - The base is a revision of [`Repo::resolve_rev`]. The parse removes the
//!   trailing `^` characters, and the rest must be a text form of [`Ref`]. A
//!   full checksum and an abbreviated checksum are valid ref names, so each
//!   revision of `resolve_rev` passes. A base that fails gives
//!   [`Error::InvalidRefspec`] with the whole text. So an empty base, a base
//!   with `@` after a name (`main@CHECKSUM`), and a base with an invalid
//!   collection id fail.
//! - A base of 64 lowercase hex characters with no `^` is
//!   [`RevChainBase::Checksum`]. Each other base is
//!   [`RevChainBase::Revision`].
//! - Each entry must pass [`is_ref_name`]. An empty entry, an entry with `^`
//!   after it, and an entry with a character that the ref-name rule refuses
//!   give [`Error::InvalidRevChain`]. A `/` in an entry is a part of its name.
//!   An entry of 64 hex characters is a name.
//!
//! Examples:
//!
//! - `main` is the local ref `main`, with no entry.
//! - `main^^#role/mp` selects the attachment `role/mp` of the grandparent of
//!   the commit of `main`.
//! - `origin:main#role/mp#boot/uki` follows two entries from the remote ref
//!   `origin:main`.
//! - `@com.example.Os:main#role/mp` follows one entry from a collection ref.
//! - `main#role/mp^`, `main##role/mp`, and `main#` are refused.
//!
//! # Resolution
//!
//! The resolution first resolves the base. A [`RevChainBase::Revision`]
//! resolves by the rules of [`Repo::resolve_rev`]: a full checksum, an
//! abbreviated checksum, then a ref, then one parent for each `^`. A
//! [`RevChainBase::Ref`] reads the ref store alone, as
//! [`Repo::resolve_ref_tip`] does. A [`RevChainBase::Checksum`] is the base
//! commit.
//!
//! Then the resolution reads each commit of the path, from the base commit
//! on. In each commit before the last, it looks up the next entry:
//!
//! - It reads field 2 of the commit object alone. It does not read a
//!   supplement, which is in the key `ostrya.related` of the detached
//!   metadata.
//! - The name of an attachment must be equal to the entry, byte for byte.
//!   The lookup uses no glob, no prefix, and no path rule.
//! - Each entry of the field must have a name and a checksum of 32 bytes,
//!   also an entry with another name. Else the resolution fails with
//!   [`Error::InvalidRelations`].
//! - If no attachment has the name, the resolution fails with
//!   [`Error::RevChainEntryNotFound`]. If two or more attachments have the
//!   name, it fails with [`Error::RevChainDuplicateEntry`]. Two attachments
//!   with another name do not cause an error.
//! - The resolution does not check field 2 of the final commit.
//!
//! A stored name that fails the ref-name rule, for example `a=b`, is not a
//! valid entry. So a revision chain cannot select such an attachment.
//!
//! [`Repo::resolve_rev_chain`] is metadata resolution: each commit object of
//! the path must be in the repository, and each commit can be partial.
//! [`Repo::resolve_rev_chain_strict`] is strict resolution: the base commit
//! and the commit of each entry must also have no `.commitpartial` marker. It
//! does not check the commits that a `^` of the base steps through, and it
//! does not walk a tree.
//!
//! # Cost
//!
//! The base resolution reads what [`Repo::resolve_rev`] reads for the base.
//! Then, for each commit of the path, the resolution reads the commit object
//! one time, with the size cap of a metadata object, and checks if its
//! `.commitpartial` marker exists. It reads no detached metadata, no dirtree,
//! no dirmeta, and no file object. It does not verify the checksum of an
//! object, writes no file, and changes no marker.
//!
//! The resolution takes no lock. A concurrent pull or prune can change a ref,
//! an object, or the state of a commit between two reads of one resolution.
//!
//! # Text form
//!
//! The [`Display`](fmt::Display) form of a revision chain is the base, then
//! `#` and the name of each entry. The text of a parsed revision chain parses
//! to an equal revision chain.
//!
//! A revision chain from [`RevChain::from_ref`] has a [`RevChainBase::Ref`]
//! base. Its text is the text of the ref, and that text parses to a
//! [`RevChainBase::Revision`] or a [`RevChainBase::Checksum`] base. The parsed
//! revision chain selects the same commit, unless the ref name is lowercase
//! hex. `resolve_rev` reads such a name as a checksum or an abbreviated
//! checksum before it reads the ref store.

use std::fmt;
use std::str::FromStr;

use ostrya_core::{Checksum, Commit, ObjectType, Ref, is_ref_name};

use crate::error::{Error, Result};
use crate::read::CommitState;
use crate::related;
use crate::repo::Repo;

/// A parsed revision chain: a base, then zero or more attachment names.
///
/// [`FromStr`] reads the text form of the [module docs](self).
/// [`from_ref`](RevChain::from_ref) and [`From<Checksum>`] make a revision
/// chain with a ref base or a checksum base, and
/// [`with_entry`](RevChain::with_entry) adds an entry. Each constructor checks
/// its input, so each value is a valid revision chain.
///
/// # Examples
///
/// ```
/// use ostrya::rev_chain::{RevChain, RevChainBase};
/// use ostrya::Ref;
///
/// let chain: RevChain = "origin:main^#role/mp#boot/uki".parse()?;
/// assert_eq!(
///     chain.base(),
///     &RevChainBase::Revision {
///         name: "origin:main".to_owned(),
///         ancestry: 1,
///     }
/// );
/// assert_eq!(chain.entries(), ["role/mp", "boot/uki"]);
/// assert_eq!(chain.to_string(), "origin:main^#role/mp#boot/uki");
///
/// let exact = RevChain::from_ref(Ref::local("main"))?.with_entry("role/mp")?;
/// assert_eq!(exact.base(), &RevChainBase::Ref(Ref::local("main")));
///
/// assert!("main#role/mp^".parse::<RevChain>().is_err());
/// # Ok::<(), ostrya::Error>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RevChain {
    base: RevChainBase,
    entries: Vec<String>,
}

/// The base of a [`RevChain`]: the part before the first entry.
///
/// A later release can add a kind of base, so a `match` needs a wildcard
/// arm.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RevChainBase {
    /// A revision that [`Repo::resolve_rev`] reads.
    ///
    /// The resolution reads `name` as a full checksum, an abbreviated
    /// checksum, or a ref, in that order, and then steps back `ancestry`
    /// parents. A parsed revision chain has this base for each base text
    /// except 64 lowercase hex characters with no `^`.
    Revision {
        /// The base text without its trailing `^` characters.
        name: String,
        /// The number of trailing `^` characters.
        ancestry: usize,
    },
    /// A ref, read from the ref store as [`Repo::resolve_ref_tip`] reads it.
    ///
    /// The resolution reads no checksum, no abbreviated checksum, and no
    /// ancestry. [`RevChain::from_ref`] makes a revision chain with this
    /// base.
    Ref(Ref),
    /// A commit checksum.
    ///
    /// The resolution reads the commit object of the checksum, so the object
    /// must be in the repository.
    Checksum(Checksum),
}

impl RevChain {
    /// Makes a revision chain with the ref `r` as its base and no entry.
    ///
    /// The resolution reads `r` from the ref store alone, so a ref with a
    /// name of 64 hex characters or a shorter run of hex characters is a
    /// ref. The text of such a revision chain parses to another base, as the
    /// [module docs](self#text-form) state.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRefspec`] with the text of the ref if `r` fails
    /// [`Ref::validate`].
    pub fn from_ref(r: Ref) -> Result<RevChain> {
        r.validate()?;
        Ok(RevChain {
            base: RevChainBase::Ref(r),
            entries: Vec::new(),
        })
    }

    /// Adds the entry `entry` after the last entry of the revision chain.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidRevChain`] if `entry` fails [`is_ref_name`]. The error
    /// holds the text of the revision chain with the entry.
    pub fn with_entry(mut self, entry: impl Into<String>) -> Result<RevChain> {
        let entry = entry.into();
        if let Err(reason) = check_entry(&entry) {
            return Err(Error::InvalidRevChain {
                chain: format!("{self}#{entry}"),
                reason,
            });
        }
        self.entries.push(entry);
        Ok(self)
    }

    /// Returns the base of the revision chain.
    pub fn base(&self) -> &RevChainBase {
        &self.base
    }

    /// Returns the entries of the revision chain, in the order of the path.
    pub fn entries(&self) -> &[String] {
        &self.entries
    }
}

impl From<Checksum> for RevChain {
    /// Makes a revision chain with the commit `checksum` as its base and no
    /// entry.
    fn from(checksum: Checksum) -> RevChain {
        RevChain {
            base: RevChainBase::Checksum(checksum),
            entries: Vec::new(),
        }
    }
}

impl FromStr for RevChain {
    type Err = Error;

    /// Reads the text form of a revision chain. The parse reads no file.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidRefspec`] with the whole text if the base, without
    ///   its `^` characters, is empty or is not a text form of [`Ref`].
    /// - [`Error::InvalidRevChain`] with the text if an entry is empty, has
    ///   `^` after it, or fails [`is_ref_name`].
    fn from_str(text: &str) -> Result<RevChain> {
        let (head, rest) = match text.split_once('#') {
            Some((head, rest)) => (head, Some(rest)),
            None => (text, None),
        };
        let name = head.trim_end_matches('^');
        let ancestry = head.len() - name.len();
        name.parse::<Ref>()
            .map_err(|_| Error::InvalidRefspec(text.to_owned()))?;
        let base = match Checksum::from_hex_lower(name) {
            Ok(checksum) if ancestry == 0 => RevChainBase::Checksum(checksum),
            _ => RevChainBase::Revision {
                name: name.to_owned(),
                ancestry,
            },
        };
        let entries = match rest {
            Some(rest) => parse_entries(text, rest)?,
            None => Vec::new(),
        };
        Ok(RevChain { base, entries })
    }
}

impl fmt::Display for RevChain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.base {
            RevChainBase::Revision { name, ancestry } => {
                f.write_str(name)?;
                for _ in 0..*ancestry {
                    f.write_str("^")?;
                }
            }
            RevChainBase::Ref(r) => write!(f, "{r}")?,
            RevChainBase::Checksum(checksum) => write!(f, "{checksum}")?,
        }
        for entry in &self.entries {
            write!(f, "#{entry}")?;
        }
        Ok(())
    }
}

/// Reads the entries of a revision chain from `rest`, the text after the
/// first `#` of `chain`, and checks each entry.
///
/// Each `#` of `rest` starts one more entry.
///
/// # Errors
///
/// [`Error::InvalidRevChain`] with `chain` for the first entry that is empty,
/// that has `^` after it, or that fails [`is_ref_name`].
pub(crate) fn parse_entries(chain: &str, rest: &str) -> Result<Vec<String>> {
    rest.split('#')
        .map(|entry| match check_entry(entry) {
            Ok(()) => Ok(entry.to_owned()),
            Err(reason) => Err(Error::InvalidRevChain {
                chain: chain.to_owned(),
                reason,
            }),
        })
        .collect()
}

/// Checks one entry of a revision chain.
///
/// # Errors
///
/// The reason of the refusal, if the entry fails [`is_ref_name`].
fn check_entry(entry: &str) -> std::result::Result<(), String> {
    if is_ref_name(entry) {
        Ok(())
    } else if entry.is_empty() {
        Err("an entry is empty".to_owned())
    } else if entry.ends_with('^') && is_ref_name(entry.trim_end_matches('^')) {
        Err(format!(
            "the entry {entry} has ^ after it, and an entry takes no ^"
        ))
    } else {
        Err(format!("the entry {entry} is not a valid attachment name"))
    }
}

/// The result of [`Repo::resolve_rev_chain`] and
/// [`Repo::resolve_rev_chain_strict`]: the path of a revision chain.
///
/// The result holds checksums and states alone. A caller that needs a commit
/// object loads it, for example with [`Repo::load_commit`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ResolvedRevChain {
    /// The base of the revision chain, as the revision chain holds it.
    pub base: RevChainBase,
    /// The commit that the base resolved to.
    pub base_commit: Checksum,
    /// The state of the base commit at the time of its read.
    pub base_state: CommitState,
    /// One step for each entry of the revision chain. `steps[i]` is the step
    /// of `entries()[i]`.
    pub steps: Vec<RevChainStep>,
    /// The final commit: the commit of the last step, or the base commit if
    /// the revision chain has no entry.
    pub commit: Checksum,
}

/// One step of a [`ResolvedRevChain`]: an entry and the commit it selected.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RevChainStep {
    /// The name of the entry.
    pub entry: String,
    /// The commit of the attachment with that name.
    pub commit: Checksum,
    /// The state of the commit at the time of its read.
    pub state: CommitState,
}

/// Checks at compile time that the revision chain types are `Send + Sync`,
/// so they move across tasks and threads.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<RevChain>();
    assert_send_sync::<ResolvedRevChain>();
    assert_send_sync::<RevChainStep>();
};

/// Methods that resolve a revision chain.
impl Repo {
    /// Resolves a revision chain with metadata resolution, and returns its
    /// path.
    ///
    /// Each commit object of the path must be in the repository. A commit of
    /// the path can be partial: its state is in the result. The [module
    /// docs](crate::rev_chain) give the rules of the resolution and its
    /// cost.
    ///
    /// # Errors
    ///
    /// - [`Error::RefNotFound`] if the base names no ref.
    /// - [`Error::AmbiguousRefspec`] if more than one commit checksum starts
    ///   with the abbreviated checksum of the base.
    /// - [`Error::NoParentCommit`] if a `^` of the base steps back from a
    ///   commit with no parent.
    /// - [`Error::ObjectNotFound`] if a commit of the path, or a commit that
    ///   a `^` of the base reads, is not in the repository.
    /// - [`Error::RevChainEntryNotFound`] if a commit of the path has no
    ///   attachment with the name of the next entry. The error holds the
    ///   step, the commit, the entry, and the names of the attachments of
    ///   the commit.
    /// - [`Error::RevChainDuplicateEntry`] if a commit of the path has two or
    ///   more attachments with the name of the next entry.
    /// - [`Error::InvalidRelations`] if an entry of field 2 of a commit
    ///   before the final commit has an empty name or a checksum that is not
    ///   32 bytes.
    /// - [`Error::NotARef`] and [`Error::InvalidFormat`] if a ref path of the
    ///   base names an entry that is not a ref file, as
    ///   [`resolve_ref_tip`](Repo::resolve_ref_tip) states.
    /// - [`Error::InvalidFormat`] if a commit object is larger than the cap
    ///   of a metadata object or is not a regular file, or if a symlink is on
    ///   its path.
    /// - [`Error::InvalidFormat`] if `state` is a symlink or is not a
    ///   directory. The resolution reads `state` when it checks the
    ///   `.commitpartial` marker of a commit of the path.
    /// - [`Error::Core`] if a ref file holds no checksum, or a commit object
    ///   does not parse.
    /// - [`Error::Io`] if a read from the file system fails.
    pub async fn resolve_rev_chain(&self, chain: &RevChain) -> Result<ResolvedRevChain> {
        self.resolve_rev_chain_with(chain, false, false)
            .await
            .map(|resolved| resolved.expect("an absent base ref fails without allow_noent"))
    }

    /// Resolves a revision chain with strict resolution, and returns its
    /// path.
    ///
    /// The call resolves the revision chain as
    /// [`resolve_rev_chain`](Repo::resolve_rev_chain) does. The base commit
    /// and the commit of each entry must also have no `.commitpartial`
    /// marker. The call does not check the commits that a `^` of the base
    /// steps through, and does not walk a tree. So each state in the result
    /// is [`CommitState::Normal`].
    ///
    /// # Errors
    ///
    /// - [`Error::PartialCommit`] if the base commit or the commit of an
    ///   entry has a `.commitpartial` marker. The step is `None` for the base
    ///   commit.
    /// - [`Error::InvalidFormat`] if `state` is a symlink or is not a
    ///   directory. The call reads `state` when it checks the
    ///   `.commitpartial` marker of a commit of the path.
    /// - Each error of [`resolve_rev_chain`](Repo::resolve_rev_chain).
    pub async fn resolve_rev_chain_strict(&self, chain: &RevChain) -> Result<ResolvedRevChain> {
        self.resolve_rev_chain_with(chain, true, false)
            .await
            .map(|resolved| resolved.expect("an absent base ref fails without allow_noent"))
    }

    /// Resolves a revision chain, with strict resolution if `strict` is
    /// `true`.
    ///
    /// If the base names no ref, `allow_noent` selects the result: `Ok(None)`
    /// if it is `true`, and [`Error::RefNotFound`] if it is `false`. No other
    /// failure depends on `allow_noent`.
    pub(crate) async fn resolve_rev_chain_with(
        &self,
        chain: &RevChain,
        strict: bool,
        allow_noent: bool,
    ) -> Result<Option<ResolvedRevChain>> {
        let Some(base_commit) = self.resolve_chain_base(&chain.base, allow_noent).await? else {
            return Ok(None);
        };
        let repo = self.clone();
        let entries = chain.entries.clone();
        // A commit object can be as large as `MAX_METADATA_SIZE`, so the
        // reads and the parse of each commit of the path run in one call on
        // the blocking pool.
        let (base_state, steps) =
            ostrya_rt::unblock(move || repo.walk_rev_chain_blocking(entries, base_commit, strict))
                .await
                .map_err(|err| with_chain_text(err, &chain.to_string()))?;
        Ok(Some(ResolvedRevChain {
            base: chain.base.clone(),
            base_commit,
            base_state,
            commit: steps.last().map_or(base_commit, |step| step.commit),
            steps,
        }))
    }

    /// Returns the commit that the base of a revision chain resolves to, or
    /// `None` for an absent ref if `allow_noent` is `true`.
    async fn resolve_chain_base(
        &self,
        base: &RevChainBase,
        allow_noent: bool,
    ) -> Result<Option<Checksum>> {
        match base {
            RevChainBase::Checksum(checksum) => Ok(Some(*checksum)),
            RevChainBase::Ref(r) => match self.resolve_ref_tip(r).await? {
                Some(checksum) => Ok(Some(checksum)),
                None if allow_noent => Ok(None),
                None => Err(Error::RefNotFound(r.to_string())),
            },
            RevChainBase::Revision { name, ancestry } => {
                let rev = format!("{name}{}", "^".repeat(*ancestry));
                Ok(self
                    .resolve_rev_kind(&rev, allow_noent)
                    .await?
                    .map(|(checksum, _)| checksum))
            }
        }
    }

    /// Reads each commit of the path from `base_commit` on, on the calling
    /// thread. Returns the state of the base commit and one step for each
    /// name of `entries`.
    ///
    /// The walk does not have the text of the revision chain. So an error of
    /// a missing or a duplicate entry holds an empty text, and the caller
    /// puts the text in with [`with_chain_text`].
    fn walk_rev_chain_blocking(
        &self,
        entries: Vec<String>,
        base_commit: Checksum,
        strict: bool,
    ) -> Result<(CommitState, Vec<RevChainStep>)> {
        let (mut commit, base_state) = self.read_path_commit_blocking(&base_commit)?;
        if strict && base_state == CommitState::Partial {
            return Err(Error::PartialCommit {
                commit: base_commit,
                step: None,
            });
        }
        let mut current = base_commit;
        let mut steps = Vec::with_capacity(entries.len());
        for (step, entry) in entries.into_iter().enumerate() {
            let next = select_entry(step, &current, commit, &entry)?;
            let (next_commit, state) = self.read_path_commit_blocking(&next)?;
            if strict && state == CommitState::Partial {
                return Err(Error::PartialCommit {
                    commit: next,
                    step: Some(step),
                });
            }
            steps.push(RevChainStep {
                entry,
                commit: next,
                state,
            });
            current = next;
            commit = next_commit;
        }
        Ok((base_state, steps))
    }

    /// Reads and parses the commit object `checksum`, and returns the commit
    /// with its state.
    fn read_path_commit_blocking(&self, checksum: &Checksum) -> Result<(Commit, CommitState)> {
        let bytes = self.load_object_bytes_blocking(ObjectType::Commit, checksum)?;
        let commit = Commit::parse(&bytes)?;
        let state = self.commit_state_blocking(checksum)?;
        Ok((commit, state))
    }
}

/// Returns the commit of the attachment `entry` of `commit`, the commit
/// object of `checksum`. `step` is the index of the entry in the revision
/// chain.
///
/// The call checks each entry of field 2 of the commit, also the entries
/// after a match. An error of a missing or a duplicate entry holds an empty
/// text of the revision chain.
pub(crate) fn select_entry(
    step: usize,
    checksum: &Checksum,
    commit: Commit,
    entry: &str,
) -> Result<Checksum> {
    let mut selected = None;
    let mut duplicate = false;
    for (index, (name, bytes)) in commit.related.iter().enumerate() {
        let attachment = related::checked_attachment(checksum, index, name, bytes)?;
        if name == entry {
            duplicate |= selected.is_some();
            selected = Some(attachment);
        }
    }
    match selected {
        Some(_) if duplicate => Err(Error::RevChainDuplicateEntry {
            chain: String::new(),
            step,
            commit: *checksum,
            entry: entry.to_owned(),
        }),
        Some(selected) => Ok(selected),
        None => Err(Error::RevChainEntryNotFound {
            chain: String::new(),
            step,
            commit: *checksum,
            entry: entry.to_owned(),
            available: commit.related.into_iter().map(|(name, _)| name).collect(),
        }),
    }
}

/// Puts the text `chain` of a revision chain into an error of
/// [`select_entry`]. Each other error stays as it is.
pub(crate) fn with_chain_text(mut err: Error, chain: &str) -> Error {
    if let Error::RevChainEntryNotFound { chain: text, .. }
    | Error::RevChainDuplicateEntry { chain: text, .. } = &mut err
    {
        chain.clone_into(text);
    }
    err
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A checksum of 64 lowercase hex characters.
    const HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn parse(text: &str) -> RevChain {
        text.parse()
            .unwrap_or_else(|err| panic!("{text} does not parse: {err}"))
    }

    fn revision(name: &str, ancestry: usize) -> RevChainBase {
        RevChainBase::Revision {
            name: name.to_owned(),
            ancestry,
        }
    }

    fn refused_chain(text: &str) -> String {
        match text.parse::<RevChain>() {
            Err(Error::InvalidRevChain { chain, reason }) => {
                assert_eq!(chain, text);
                reason
            }
            other => panic!("expected InvalidRevChain for {text}, got {other:?}"),
        }
    }

    fn refused_base(text: &str) -> String {
        match text.parse::<RevChain>() {
            Err(Error::InvalidRefspec(base)) => base,
            other => panic!("expected InvalidRefspec for {text}, got {other:?}"),
        }
    }

    #[test]
    fn a_chain_with_no_entry_is_its_base() {
        let chain = parse("main");
        assert_eq!(chain.base(), &revision("main", 0));
        assert!(chain.entries().is_empty());
    }

    #[test]
    fn each_hash_starts_one_entry() {
        let chain = parse("main#role/mp");
        assert_eq!(chain.base(), &revision("main", 0));
        assert_eq!(chain.entries(), ["role/mp"]);

        let chain = parse("main#release/appliance#role/mp#boot/uki");
        assert_eq!(
            chain.entries(),
            ["release/appliance", "role/mp", "boot/uki"]
        );
    }

    #[test]
    fn a_remote_and_a_collection_base_parse() {
        let chain = parse("origin:main#role/mp#boot/uki");
        assert_eq!(chain.base(), &revision("origin:main", 0));
        assert_eq!(chain.entries(), ["role/mp", "boot/uki"]);

        let chain = parse("@com.example.Os:main#role/mp");
        assert_eq!(chain.base(), &revision("@com.example.Os:main", 0));
        assert_eq!(chain.entries(), ["role/mp"]);
    }

    #[test]
    fn the_ancestry_belongs_to_the_base() {
        let chain = parse("main^^#role/mp");
        assert_eq!(chain.base(), &revision("main", 2));
        assert_eq!(chain.entries(), ["role/mp"]);
    }

    #[test]
    fn a_full_checksum_base_is_a_checksum() {
        let checksum = Checksum::from_hex_lower(HEX).unwrap();
        assert_eq!(
            parse(&format!("{HEX}#x")).base(),
            &RevChainBase::Checksum(checksum)
        );
        assert_eq!(parse(&format!("{HEX}^#x")).base(), &revision(HEX, 1));
    }

    #[test]
    fn an_abbreviated_base_is_a_revision() {
        assert_eq!(parse("0123abc#x").base(), &revision("0123abc", 0));
        let upper = HEX.to_uppercase();
        assert_eq!(parse(&upper).base(), &revision(&upper, 0));
    }

    #[test]
    fn a_checksum_shaped_entry_is_a_name() {
        let chain = parse(&format!("main#{HEX}"));
        assert_eq!(chain.entries(), [HEX]);
    }

    #[test]
    fn an_entry_takes_no_ancestry() {
        let reason = refused_chain("main#role/mp^");
        assert!(reason.contains("role/mp^ has ^ after it"), "{reason}");
        refused_chain("main#a#b^^");
    }

    #[test]
    fn an_empty_entry_is_refused() {
        for text in ["main#", "main##role/mp", "main#role/mp#"] {
            let reason = refused_chain(text);
            assert_eq!(reason, "an entry is empty", "{text}");
        }
    }

    #[test]
    fn an_entry_that_fails_the_name_rule_is_refused() {
        for text in [
            "main#a=b",
            "main#a/../b",
            "main#.x",
            "main#a b",
            "main#a:b",
            "main#a@b",
            "main#/x",
            "main#^",
        ] {
            let reason = refused_chain(text);
            assert!(
                reason.contains("is not a valid attachment name"),
                "{text}: {reason}"
            );
        }
    }

    #[test]
    fn a_base_that_resolve_rev_refuses_is_refused() {
        let pinned = format!("main@{HEX}#x");
        for text in [
            "#x",
            "^#x",
            pinned.as_str(),
            "@bad:main#x",
            "@a..b:main^#x",
            "origin:a:b",
            "ma:x:y#z",
        ] {
            assert_eq!(refused_base(text), text);
        }
    }

    #[test]
    fn the_base_is_checked_before_the_entries() {
        let text = format!("main@{HEX}#");
        assert_eq!(refused_base(&text), text);
    }

    #[test]
    fn a_parsed_chain_round_trips_through_its_text() {
        let checksum_entry = format!("{HEX}#{HEX}");
        let checksum_ancestry = format!("{HEX}^^");
        for text in [
            "main",
            "main^",
            "main^^#role/mp",
            "origin:main#role/mp#boot/uki",
            "@com.example.Os:main#role/mp",
            "0123abc#x",
            checksum_entry.as_str(),
            checksum_ancestry.as_str(),
            "release/appliance#role/mp#Ümlaut",
        ] {
            let chain = parse(text);
            assert_eq!(chain.to_string(), text);
            assert_eq!(parse(&chain.to_string()), chain);
        }
    }

    #[test]
    fn from_ref_checks_the_ref() {
        let chain = RevChain::from_ref(Ref::remote("origin", "main")).unwrap();
        assert_eq!(
            chain.base(),
            &RevChainBase::Ref(Ref::remote("origin", "main"))
        );
        assert!(chain.entries().is_empty());
        assert_eq!(chain.to_string(), "origin:main");

        match RevChain::from_ref(Ref::local("a b")) {
            Err(Error::InvalidRefspec(text)) => assert_eq!(text, "a b"),
            other => panic!("expected InvalidRefspec, got {other:?}"),
        }
        assert!(matches!(
            RevChain::from_ref(Ref::collection("bad", "main")),
            Err(Error::InvalidRefspec(_))
        ));
    }

    #[test]
    fn with_entry_checks_the_name() {
        let chain = RevChain::from_ref(Ref::local("main"))
            .unwrap()
            .with_entry("role/mp")
            .unwrap()
            .with_entry(HEX)
            .unwrap();
        assert_eq!(chain.entries(), ["role/mp", HEX]);
        assert_eq!(chain.to_string(), format!("main#role/mp#{HEX}"));

        match chain.clone().with_entry("a=b") {
            Err(Error::InvalidRevChain {
                chain: text,
                reason,
            }) => {
                assert_eq!(text, format!("main#role/mp#{HEX}#a=b"));
                assert!(reason.contains("a=b"), "{reason}");
            }
            other => panic!("expected InvalidRevChain, got {other:?}"),
        }
        for bad in ["", "x^", "a#b"] {
            assert!(
                matches!(
                    chain.clone().with_entry(bad),
                    Err(Error::InvalidRevChain { .. })
                ),
                "{bad}"
            );
        }
    }

    #[test]
    fn a_checksum_chain_round_trips_through_its_text() {
        let checksum = Checksum::from_hex_lower(HEX).unwrap();
        let chain = RevChain::from(checksum).with_entry("role/mp").unwrap();
        assert_eq!(chain.base(), &RevChainBase::Checksum(checksum));
        assert_eq!(parse(&chain.to_string()), chain);
    }

    #[test]
    fn a_hex_shaped_ref_base_parses_to_another_base() {
        let full = RevChain::from_ref(Ref::local(HEX)).unwrap();
        assert_eq!(full.to_string(), HEX);
        assert_eq!(
            parse(&full.to_string()).base(),
            &RevChainBase::Checksum(Checksum::from_hex_lower(HEX).unwrap())
        );

        let short = RevChain::from_ref(Ref::local("abc")).unwrap();
        assert_eq!(parse(&short.to_string()).base(), &revision("abc", 0));
        assert_ne!(parse(&short.to_string()), short);
    }

    /// A scratch directory that the drop removes.
    struct Scratch {
        dir: std::path::PathBuf,
    }

    impl Scratch {
        fn new(tag: &str) -> Scratch {
            let dir =
                std::env::temp_dir().join(format!("ostrya-rev-chain-{}-{tag}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Scratch { dir }
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Stores a commit with field 2 set to `related`, with no check of the
    /// entries, and returns its checksum. The commit has no tree.
    async fn store(repo: &Repo, related: &[(&str, &Checksum)]) -> Checksum {
        let commit = Commit {
            metadata: ostrya_core::Value::Array(Vec::new()),
            parent: None,
            related: related
                .iter()
                .map(|(name, checksum)| ((*name).to_owned(), checksum.as_bytes().to_vec()))
                .collect(),
            subject: String::new(),
            body: String::new(),
            timestamp: 0,
            root_dirtree: Checksum::from_ay(&[1; 32]).unwrap(),
            root_dirmeta: Checksum::from_ay(&[2; 32]).unwrap(),
        };
        let txn = repo.transaction().await.unwrap();
        let written = txn
            .write_metadata(ObjectType::Commit, None, &commit.serialize().unwrap())
            .await
            .unwrap();
        txn.commit().await.unwrap();
        written
    }

    /// With `allow_noent`, an absent base ref gives `Ok(None)`. Each other
    /// failure of the resolution stays an error: a missing entry, a
    /// duplicate entry, and an absent commit of the path.
    #[test]
    fn allow_noent_covers_an_absent_base_ref_alone() {
        let scratch = Scratch::new("allow-noent");
        ostrya_rt::block_on(async {
            let repo = Repo::create(
                &scratch.dir.join("repo"),
                crate::CreateOptions::new(crate::RepoMode::Archive),
            )
            .await
            .unwrap();
            let absent = Checksum::from_ay(&[0x5a; 32]).unwrap();
            let leaf = store(&repo, &[]).await;
            let top = store(
                &repo,
                &[
                    ("one", &leaf),
                    ("two", &leaf),
                    ("two", &leaf),
                    ("gone", &absent),
                ],
            )
            .await;
            repo.set_ref_immediate(&Ref::local("main"), Some(&top))
                .await
                .unwrap();
            let resolve = |chain: RevChain, strict: bool| {
                let repo = repo.clone();
                async move { repo.resolve_rev_chain_with(&chain, strict, true).await }
            };

            for strict in [false, true] {
                assert_eq!(resolve(parse("absent#one"), strict).await.unwrap(), None);
                let by_ref = RevChain::from_ref(Ref::local("absent"))
                    .unwrap()
                    .with_entry("one")
                    .unwrap();
                assert_eq!(resolve(by_ref, strict).await.unwrap(), None);

                let resolved = resolve(parse("main#one"), strict).await.unwrap().unwrap();
                assert_eq!(resolved.commit, leaf);

                match resolve(parse("main#nope"), strict).await {
                    Err(Error::RevChainEntryNotFound {
                        chain, available, ..
                    }) => {
                        assert_eq!(chain, "main#nope");
                        assert_eq!(available, ["one", "two", "two", "gone"]);
                    }
                    other => panic!("expected RevChainEntryNotFound, got {other:?}"),
                }
                match resolve(parse("main#two"), strict).await {
                    Err(Error::RevChainDuplicateEntry { chain, entry, .. }) => {
                        assert_eq!(chain, "main#two");
                        assert_eq!(entry, "two");
                    }
                    other => panic!("expected RevChainDuplicateEntry, got {other:?}"),
                }
                match resolve(parse("main#gone"), strict).await {
                    Err(Error::ObjectNotFound { checksum, ty }) => {
                        assert_eq!(checksum, absent);
                        assert_eq!(ty, ObjectType::Commit);
                    }
                    other => panic!("expected ObjectNotFound, got {other:?}"),
                }
            }
        });
    }

    #[test]
    fn the_entry_parser_splits_at_each_hash() {
        assert_eq!(parse_entries("h#a#b/c", "a#b/c").unwrap(), ["a", "b/c"]);
        assert!(matches!(
            parse_entries("h#a#", "a#"),
            Err(Error::InvalidRevChain { .. })
        ));
    }
}
