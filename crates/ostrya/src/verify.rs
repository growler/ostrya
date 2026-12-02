//! The trusted keys, the trust of one pull, and the verifiers of one remote.
//!
//! [`TrustedKeys`] holds a set of verifiers and the signature axes that the set
//! requires. The axes are GPG and the sign api. The axes are ANDed: each axis
//! of a set must find a valid signature. The engines of the sign-api axis are
//! ORed: one valid signature from one engine is enough.
//!
//! [`PullTrust`] holds the trusted keys of one pull: one set for the commits
//! and one set for the summary of the remote. [`PullTrust::from_remote`] reads
//! the trust from the configuration of a remote, as [`Repo::pull`] does.
//! [`PullTrust::commits`] and [`PullTrust::with_summary`] take keys that the
//! caller holds.
//!
//! [`RemoteKeys`] holds the verifiers of one remote for its commits or for its
//! summary, from the keys of the remote alone, with one verifier for each
//! engine.

// The module also builds the policy of a target from a key source: the
// configuration section of a remote, or a trust group.
// The pull and the receive path share this build.

use std::os::fd::BorrowedFd;
use std::path::Path;
use std::sync::Arc;

use ostrya_core::{Type, Value, base64};

use crate::config::{
    ConfigPath, DottedOid, Group, Key, KeyPath, Section, SectionExt as _, SignVerify,
    X509Identities, io_of, remote, valid_remote_name,
};
use crate::error::{Error, Result};
use crate::pull::PullVerify;
use crate::repo::Repo;
use crate::repo_fs::{FsError, Named, Reason, open_named};
use crate::sign::{
    Ed25519Verifier, MAX_KEY_FILE, SYSTEM_KEY_ROOTS, SignKeys, Verifier, X509Check,
    capped_signatures, key_text, load_sign_keys_from, read_key_source,
};

pub(crate) mod trust;

/// The detached-metadata key of the dummy engine.
const DUMMY_METADATA_KEY: &str = "ostree.sign.dummy";

/// The detached-metadata key of the spki engine.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
const SPKI_METADATA_KEY: &str = "ostree.sign.spki";

/// A set of trusted keys and the signature axes that it requires.
///
/// A set with a GPG axis and a sign-api axis needs a valid signature on each
/// axis. On the sign-api axis, one valid signature from one engine is enough.
/// The set holds its verifiers, so the verification of a commit reads no key
/// source.
///
/// [`TrustedKeys::new`] takes verifiers that the caller holds, and so does
/// `TrustedKeys::with_gpg` with the `verify-gpg` feature.
/// [`TrustedKeys::from_trust_group`] reads the keys of a trust group of the
/// repository config.
///
/// [`PullTrust`] holds a set for the commits and a set for the summary of one
/// pull. With the `receive` feature, the policy of a client group and a rule
/// of a one-way stream can each hold a set, in `ReceiveVerify::Keys`, for the
/// commits that they accept.
#[derive(Clone)]
pub struct TrustedKeys {
    /// The built axes. At least one axis applies.
    policy: Policy,
}

impl TrustedKeys {
    /// Creates trusted keys with a sign-api axis over `sign`.
    ///
    /// `sign` holds one verifier for each engine. The call refuses a verifier
    /// of the dummy engine, because its signature is its key and proves
    /// nothing about the signer.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidFormat`] if `sign` is empty, because an empty set
    ///   trusts no key.
    /// - [`Error::InvalidFormat`] if `sign` holds a verifier of the dummy
    ///   engine.
    pub fn new(sign: Vec<Arc<dyn Verifier>>) -> Result<TrustedKeys> {
        if sign.is_empty() {
            return Err(Error::InvalidFormat(
                "the trusted keys name no verifier".into(),
            ));
        }
        refuse_dummy(&sign)?;
        Ok(TrustedKeys {
            policy: Policy::from_axes(None, Some(sign)),
        })
    }

    /// Creates trusted keys with a GPG axis over `gpg`.
    ///
    /// If `sign` is not empty, the set also gets a sign-api axis over `sign`.
    ///
    /// # Errors
    ///
    /// [`Error::InvalidFormat`] if `sign` holds a verifier of the dummy engine,
    /// as [`new`](TrustedKeys::new) refuses it.
    #[cfg(feature = "verify-gpg")]
    pub fn with_gpg(
        gpg: crate::gpg::GpgVerifier,
        sign: Vec<Arc<dyn Verifier>>,
    ) -> Result<TrustedKeys> {
        refuse_dummy(&sign)?;
        let sign = (!sign.is_empty()).then_some(sign);
        Ok(TrustedKeys {
            policy: Policy::from_axes(Some(Arc::new(gpg)), sign),
        })
    }

    /// Creates trusted keys over a built policy.
    ///
    /// The policy must apply: it holds at least one axis.
    pub(crate) fn from_policy(policy: Policy) -> TrustedKeys {
        debug_assert!(policy.applies(), "trusted keys need at least one axis");
        TrustedKeys { policy }
    }

    /// Returns the policy of this set.
    #[cfg(any(feature = "receive", feature = "s3"))]
    pub(crate) fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Returns the policy of this set, and drops the set.
    pub(crate) fn into_policy(self) -> Policy {
        self.policy
    }
}

/// Refuses a verifier of the dummy engine in `sign`.
fn refuse_dummy(sign: &[Arc<dyn Verifier>]) -> Result<()> {
    if sign.iter().any(|v| v.metadata_key() == DUMMY_METADATA_KEY) {
        return Err(Error::InvalidFormat(
            "the trusted keys name a dummy verifier, whose signature is its key".into(),
        ));
    }
    Ok(())
}

impl std::fmt::Debug for TrustedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign: Option<Vec<&str>> = self
            .policy
            .sign_axis()
            .map(|engines| engines.iter().map(|v| v.metadata_key()).collect());
        f.debug_struct("TrustedKeys")
            .field("gpg", &self.policy.gpg_axis())
            .field("sign", &sign)
            .finish()
    }
}

/// The trusted keys of one pull: a set for the commits, and a set for the
/// summary of the remote.
///
/// A pull checks each target, each parent that its depth takes, and each
/// commit of a chain of static deltas against the commit set, and the summary
/// against the summary set. An attachment in no other role gets no check. The
/// pull does not check a target that has no set. If the commit set has a
/// sign-api axis and the static delta of a target or of a step of a chain
/// carries signatures that this axis reads, one of them must be valid. The
/// pull checks no other signature of a static delta, and no signature of the
/// static delta of an attachment.
///
/// The X.509 check of an spki verifier with anchors reads the X.509 CRL
/// cache of the destination, and the pull writes to the cache the CRLs that
/// the check selects, also for a commit that it refuses
/// (`Repo::x509_crl_context`). After a summary check that passes, each
/// commit check and each delta check of the pull also reads the CRLs of
/// `summary.sig`. A pull of collection refs gives the dict of the
/// `summary.sig` that its probe checked to the checks of the pull from the
/// selected remote. The admission check reports no warning.
///
/// [`PullTrust::from_remote`] reads the trust that [`Repo::pull`] uses.
/// [`PullTrust::commits`] and [`PullTrust::with_summary`] take keys that the
/// caller holds. [`PullTrust::unverified`] checks nothing.
///
/// # Examples
///
/// The trust of a pull that checks its commits against one ed25519 key:
///
/// ```
/// use std::sync::Arc;
///
/// use ostrya::base64;
/// use ostrya::sign::Ed25519Verifier;
/// use ostrya::verify::{PullTrust, TrustedKeys};
///
/// # fn main() -> ostrya::Result<()> {
/// let public = base64::decode("wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=")?;
/// let verifier = Ed25519Verifier::new([public], Vec::<Vec<u8>>::new())?;
/// let trust = PullTrust::commits(TrustedKeys::new(vec![Arc::new(verifier)])?);
/// # let _ = trust;
/// # Ok(()) }
/// ```
#[derive(Clone, Debug)]
pub struct PullTrust {
    /// The keys of the commits, or `None` if the pull does not check them.
    commit: Option<TrustedKeys>,
    /// The keys of the summary, or `None` if the pull does not check it.
    summary: Option<TrustedKeys>,
}

impl PullTrust {
    /// Creates the trust of a pull that checks no signature.
    pub fn unverified() -> PullTrust {
        PullTrust {
            commit: None,
            summary: None,
        }
    }

    /// Creates the trust of a pull that checks its commits against `keys`.
    ///
    /// The pull does not check the summary. `keys` is the whole trusted set of
    /// the commits: the pull reads no system key store and no keyring of the
    /// repository for them.
    pub fn commits(keys: TrustedKeys) -> PullTrust {
        PullTrust {
            commit: Some(keys),
            summary: None,
        }
    }

    /// Sets the keys that the pull checks the summary of the remote against.
    ///
    /// `keys` replaces the summary keys that this trust held before. The
    /// commit keys do not change. `keys` is the whole trusted set of the
    /// summary: the pull reads no system key store and no keyring of the
    /// repository for it.
    pub fn with_summary(self, keys: TrustedKeys) -> PullTrust {
        PullTrust {
            summary: Some(keys),
            ..self
        }
    }

    /// Returns the keys that the pull checks the summary of the remote
    /// against, or `None` if the pull does not check the summary.
    ///
    /// With the `s3` feature, `BucketRepo::fsck` takes these keys in
    /// `BucketFsckOptions::summary_keys`.
    pub fn summary_keys(&self) -> Option<&TrustedKeys> {
        self.summary.as_ref()
    }

    /// Returns true if the pull checks the signatures of the commits or of
    /// the summary.
    pub(crate) fn checks_signatures(&self) -> bool {
        self.commit.is_some() || self.summary.is_some()
    }

    /// Reads the trust that [`Repo::pull`] uses for a pull from `remote`.
    ///
    /// The keys come from the `[remote "NAME"]` section of the repository
    /// config and from these key sources:
    ///
    /// - `gpgkeypath`
    /// - the repository keyring `<repo>/NAME.trustedkeys.gpg`, or, only when
    ///   that file is absent, `NAME.trustedkeys.gpg` in the remotes directory
    ///   of the handle ([`Repo::remotes_dir`])
    /// - the global GPG trusted directory, only when neither keyring of the
    ///   remote exists
    /// - the `verification-*` keys
    /// - the system sign-api key store, minus its revoked set
    /// - the X.509 anchors of the system key store, `trusted.x509` and the
    ///   files of `trusted.x509.d/`, when the section sets
    ///   [`verification-spki-identity`](crate::config::remote::VerificationSpkiIdentity)
    /// - the X.509 CRLs of the system key store, `crl.x509` and the files of
    ///   `crl.x509.d/`, when the section sets
    ///   [`verification-spki-ca-file`](crate::config::remote::VerificationSpkiCaFile)
    ///   or `verification-spki-identity`
    ///
    /// The spki engine checks the X.509 certificate chains of a signature
    /// with [`X509Check::Admission`]: the check time is the system clock, and
    /// an expired certificate refuses the commit. The refusal of a commit
    /// names the certificate, its date, and the system time. A pull reports
    /// no warning.
    ///
    /// Each field of `verify` that is set overrides the config key of the
    /// same name (see [`PullVerify`]). If the config has no section for
    /// `remote`, the trust takes the defaults of a described remote: the GPG
    /// verification of the commits is on, and the other checks are off.
    ///
    /// The call reads each key source before it returns. The trust that it
    /// gives reads no key source again.
    ///
    /// # Trust groups
    ///
    /// If the section holds the key [`trust`](crate::config::remote::Trust),
    /// the trust group `[ex-ostrya trust "NAME"]` that the key names sets the
    /// commit policy. The commit keys come from the group alone: no system
    /// key store, no repository keyring `<repo>/NAME.trustedkeys.gpg`, no
    /// keyring of the remotes directory, and no global GPG trusted directory.
    /// The keys `gpg-verify-summary` and `sign-verify-summary` of the section
    /// and the key sources that they read set the summary policy, as without
    /// a trust group. The two policies share no verifier.
    ///
    /// The call checks the group as the receive side does, and builds only
    /// the axes that stay on. `Some(false)` in `verify.gpg` or `verify.sign`
    /// turns off that commit axis of the group. The summary fields of
    /// `verify` override the summary keys of the section.
    ///
    /// The section must not turn on a commit check: the call refuses
    /// `gpg-verify=true` and a `sign-verify` value other than false. It
    /// accepts `gpg-verify=false` and an absent `gpg-verify`, and both give no
    /// GPG check of the commits. The call also refuses a key source of the
    /// section that no summary check reads: `gpgkeypath` when
    /// `gpg-verify-summary` is not true, and a `verification-ENGINE-key` or a
    /// `verification-ENGINE-file` of an engine that `sign-verify-summary` does
    /// not select. `sign-verify-summary=true` selects `ed25519` and `spki`.
    /// This rule reads the summary keys of the section, and not the fields of
    /// `verify`.
    ///
    /// Each refusal of a trust group comes before the call reads a key
    /// source.
    ///
    /// This call reads the key `trust` alone. [`Repo::pull`] and
    /// [`Repo::pull_collection`] also read
    /// [`PullOptions::trust_group`](crate::PullOptions::trust_group). The field
    /// names a trust group that wins over the key, and the rules of this
    /// section apply to that group.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `remote`.
    ///   The call refuses the name before it reads a key source.
    /// - [`Error::InvalidFormat`] if the `trust` value is empty or holds a `"`
    ///   or a control character, if it names no trust group, if the group
    ///   fails the check of a trust group, or if the section breaks a rule of
    ///   a trust group above.
    /// - [`Error::InvalidInput`] if the section holds `trust`, and
    ///   `verify.gpg` or `verify.sign` is `Some(true)`.
    /// - [`Error::Core`] if `gpg-verify` or `gpg-verify-summary` is not a
    ///   boolean, if a value holds a malformed escape sequence, or if a
    ///   sign-api key is not valid base64.
    /// - [`Error::Signature`] if `sign-verify` or `sign-verify-summary` names
    ///   an engine that has no trusted key, or if a check of every engine finds
    ///   no engine with a trusted key.
    /// - [`Error::Signature`] if a keyring or a key file cannot be read, or if
    ///   its content is not valid for its engine.
    /// - [`Error::Unsupported`] if `sign-verify` or `sign-verify-summary` names
    ///   an engine that this build does not verify with.
    /// - [`Error::Unsupported`] if the trust asks for GPG verification and the
    ///   build has no `verify-gpg` feature. Also if a trust group sets
    ///   `gpg-verify=true` in such a build, or names the spki engine in a
    ///   build with no `sign-spki` feature, whatever the fields of `verify`.
    /// - [`Error::Io`] if a directory of keys cannot be listed.
    pub async fn from_remote(repo: &Repo, remote: &str, verify: &PullVerify) -> Result<PullTrust> {
        PullTrust::for_pull(repo, remote, verify, None).await
    }

    /// Reads the trust of a pull from `remote`, as
    /// [`from_remote`](PullTrust::from_remote) does, with the trust group
    /// `group` of [`PullOptions::trust_group`](crate::PullOptions::trust_group).
    ///
    /// The call refuses a name that [`valid_remote_name`] refuses with
    /// [`Error::InvalidInput`], before it reads a key source.
    pub(crate) async fn for_pull(
        repo: &Repo,
        remote: &str,
        verify: &PullVerify,
        group: Option<&mut trust::FieldGroup<'_>>,
    ) -> Result<PullTrust> {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        PullTrust::resolve(repo, Some(remote), verify, group, Defaults::Config, false).await
    }

    /// Reads the trust of a media import whose matched remote is `remote`,
    /// as [`for_pull`](PullTrust::for_pull) does with no trust group, with
    /// one change: the X.509 trust of the remote, or of the trust group that
    /// its key `trust` names, reads its CRLs as
    /// [`X509Revocation::BestEffort`](crate::sign::X509Revocation::BestEffort)
    /// whatever `verification-spki-revocation` says. The CRLs of carried
    /// media are fixed when the media is made.
    pub(crate) async fn for_media(
        repo: &Repo,
        remote: &str,
        verify: &PullVerify,
    ) -> Result<PullTrust> {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        PullTrust::resolve(repo, Some(remote), verify, None, Defaults::Config, true).await
    }

    /// Reads the summary policy of a pull from `remote`, as
    /// [`from_remote`](PullTrust::from_remote) reads it, and no commit
    /// policy.
    ///
    /// The keys `gpg-verify-summary` and `sign-verify-summary` of the section
    /// of `remote` and the key sources that they read set the policy. A
    /// section that holds the key `trust` takes the same policy. The call
    /// reads no switch of the commits, no key `trust`, and no trust group. If
    /// the config has no section for `remote`, the trust checks no signature.
    ///
    /// The call refuses a name that [`valid_remote_name`] refuses with
    /// [`Error::InvalidInput`], before it reads a key source.
    pub(crate) async fn for_summary(repo: &Repo, remote: &str) -> Result<PullTrust> {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        let section = repo.config().section::<remote::Group>(remote);
        // `Some(false)` turns off each commit check, so the call reads no
        // switch of the commits and no commit key source.
        let verify = PullVerify {
            gpg: Some(false),
            sign: Some(false),
            ..PullVerify::default()
        };
        PullTrust::from_section(
            repo,
            Some(remote),
            section.as_ref(),
            &verify,
            Defaults::Config,
            false,
        )
        .await
    }

    /// Resolves the trust of a pull of `remote` from its config in `repo` and
    /// the overrides in `verify`.
    ///
    /// The config section of `remote` supplies the policy and the keys.
    /// `defaults` gives the policy of a remote that has no section. If a
    /// local pull names no remote and asks for a verification, this function
    /// fails with [`Error::Pull`]. The failure comes before the pull imports
    /// an object.
    ///
    /// `group` is the trust group that the options of the pull name. It wins
    /// over the key `trust` of the section, and the call then does not read
    /// that key. With a trust group, the group sets the commit policy, and the
    /// call ignores `defaults`. A pull with a trust group that names no remote
    /// checks no summary. The call keeps the commit policy of the group in
    /// `group`, and a later call with the same `group` and the same `verify`
    /// reads no key source of the group again.
    ///
    /// With `best_effort`, the X.509 trust of the remote, and the X.509 trust
    /// of the trust group that the key `trust` or `group` names, read their
    /// CRLs as
    /// [`X509Revocation::BestEffort`](crate::sign::X509Revocation::BestEffort)
    /// whatever `verification-spki-revocation` says.
    pub(crate) async fn resolve(
        repo: &Repo,
        remote: Option<&str>,
        verify: &PullVerify,
        group: Option<&mut trust::FieldGroup<'_>>,
        defaults: Defaults,
        best_effort: bool,
    ) -> Result<PullTrust> {
        let section = remote.and_then(|name| repo.config().section::<remote::Group>(name));
        // A trust group that the options of the pull name, or else the trust
        // group that the key `trust` of the remote names, supplies the commit
        // keys.
        if let Some(group) = group {
            let name = trust::GroupName::Field(group.name);
            return trust::pull_trust(
                repo,
                remote,
                section.as_ref(),
                name,
                verify,
                &mut group.commit,
                best_effort,
            )
            .await;
        }
        if let (Some(remote), Some(section)) = (remote, &section)
            && let Some(value) = section.get::<remote::Trust>()?
        {
            let name = trust::GroupName::Key {
                remote,
                value: value.group().name(),
            };
            return trust::pull_trust(
                repo,
                Some(remote),
                Some(section),
                name,
                verify,
                &mut None,
                best_effort,
            )
            .await;
        }
        PullTrust::from_section(
            repo,
            remote,
            section.as_ref(),
            verify,
            defaults,
            best_effort,
        )
        .await
    }

    /// Resolves the trust of a pull of `remote` from `section`, its config
    /// section, and the overrides in `verify`, with no trust group.
    ///
    /// The commit policy and the summary policy share each verifier that both
    /// ask for. `defaults` gives the commit policy of a remote that has no
    /// section. If the pull names no remote and asks for a check, the call
    /// fails with [`Error::Pull`]. `best_effort` is the switch of
    /// [`resolve`](PullTrust::resolve).
    async fn from_section(
        repo: &Repo,
        remote: Option<&str>,
        section: Option<&Section<'_, remote::Group>>,
        verify: &PullVerify,
        defaults: Defaults,
        best_effort: bool,
    ) -> Result<PullTrust> {
        let gpg_commit = switch(verify.gpg, || match section {
            Some(section) => Ok(section.get::<remote::GpgVerify>()?),
            // If an HTTP pull names a remote that the config does not
            // describe, the remote takes the default of a described remote.
            None => Ok(defaults == Defaults::Config),
        })?;
        let sign_commit = engines(verify.sign, || match section {
            Some(section) => Ok(section.get::<remote::SignVerify>()?),
            None => Ok(SignVerify::Off),
        })?;
        let (gpg_summary, sign_summary) = summary_switches(section, verify)?;

        let asks_for_a_check = gpg_commit
            || gpg_summary
            || sign_commit != SignVerify::Off
            || sign_summary != SignVerify::Off;
        let Some(name) = remote else {
            if asks_for_a_check {
                return Err(no_remote());
            }
            return Ok(PullTrust::unverified());
        };

        let source = KeySource::Remote {
            name,
            section,
            repo_keyring: true,
            system_keys: true,
            roots: &SYSTEM_KEY_ROOTS,
            check: X509Check::Admission,
            best_effort,
        };
        let mut cache = Verifiers::default();
        let commit = build_policy(repo, &source, &mut cache, gpg_commit, &sign_commit).await?;
        let summary = build_policy(repo, &source, &mut cache, gpg_summary, &sign_summary).await?;
        Ok(PullTrust {
            commit: commit.applies().then(|| TrustedKeys::from_policy(commit)),
            summary: summary.applies().then(|| TrustedKeys::from_policy(summary)),
        })
    }

    /// Returns the commit policy and the summary policy of this trust. A
    /// target with no keys gets a policy that holds no axis.
    pub(crate) fn into_policies(self) -> (Policy, Policy) {
        (
            self.commit
                .map(TrustedKeys::into_policy)
                .unwrap_or_default(),
            self.summary
                .map(TrustedKeys::into_policy)
                .unwrap_or_default(),
        )
    }
}

/// The verifiers of a remote, built from the configuration of the remote and
/// from the keys of the remote alone.
///
/// [`RemoteKeys::commits`] reads the keys that check the commits of a remote.
/// [`RemoteKeys::summary`] reads the keys that check its summary. Each call
/// reads the switches that a pull reads, and builds one verifier for each
/// engine that the switches turn on:
///
/// - For the commits: `gpg-verify` and `sign-verify`, or the trust group that
///   the key [`trust`](crate::config::remote::Trust) names.
/// - For the summary: `gpg-verify-summary` and `sign-verify-summary`.
///
/// The keys are the keys of the remote alone:
///
/// - the repository keyring `<repo>/NAME.trustedkeys.gpg`, or, only when that
///   file is absent, `NAME.trustedkeys.gpg` in the remotes directory of the
///   handle ([`Repo::remotes_dir`])
/// - each `gpgkeypath` entry
/// - the `verification-ENGINE-key` and `verification-ENGINE-file` keys
///
/// With a trust group, the commit keys come from the group alone, as in a
/// pull. The calls read no global GPG trusted directory and no raw key of the
/// system sign-api key store. [`PullTrust::from_remote`] also reads these two
/// sources.
///
/// The X.509 files and the revoked set `revoked.spki` of the system key store
/// are the system sources that the calls read. The calls read them only for
/// a remote that sets
/// [`verification-spki-ca-file`](crate::config::remote::VerificationSpkiCaFile)
/// or
/// [`verification-spki-identity`](crate::config::remote::VerificationSpkiIdentity).
/// A remote that sets `verification-spki-identity` trusts the anchors of the
/// system key store, `trusted.x509` and the files of `trusted.x509.d/`, as in
/// a pull, so a verify trusts the anchors that a pull of the remote trusts. A
/// remote that sets one of the two keys reads the CRLs of the system key
/// store, `crl.x509` and the files of `crl.x509.d/`, as in a pull, and the
/// system revoked set `revoked.spki`. The system revoked set applies to the
/// anchors, the intermediate certificates, and the leaf certificates, and to
/// no raw key of the remote. The verifiers check the X.509 chains with [`X509Check::Existing`], and a
/// pull checks them with [`X509Check::Admission`].
///
/// A caller can select engines. The call then builds the selected engines
/// alone, and reads no key source of an engine that it does not select.
///
/// A pull accepts a valid signature of any one sign-api engine. Each verifier
/// of a `RemoteKeys` is available on its own, so a caller can require a valid
/// signature of each engine.
#[derive(Clone)]
pub struct RemoteKeys {
    /// The GPG verifier, if the switches turn on the GPG check.
    gpg: Option<Arc<dyn Verifier>>,
    /// One verifier for each sign-api engine that the switches turn on, in the
    /// order of the switch value or of the selection.
    sign: Vec<Arc<dyn Verifier>>,
}

impl RemoteKeys {
    /// Reads the verifiers that check the commits of `remote`.
    ///
    /// If the section of `remote` holds the key `trust`, the trust group that
    /// the key names gives the commit verifiers. The call checks the group as
    /// [`PullTrust::from_remote`] does.
    ///
    /// `engines` selects the engines to build. With `None`, the call builds
    /// each engine that the switches turn on. With `Some(names)`, it builds
    /// the engines of `names` alone: `gpg` names the GPG engine, and each
    /// other name names a sign-api engine, as in the value of `sign-verify`.
    /// A selected sign-api engine must have a trusted key, also under
    /// `sign-verify=true`.
    ///
    /// # Errors
    ///
    /// - [`Error::InvalidInput`] if [`valid_remote_name`] refuses `remote`.
    /// - [`Error::RemoteNotFound`] if the config has no section for `remote`.
    /// - [`Error::InvalidFormat`] if the trust group fails a check of
    ///   [`PullTrust::from_remote`].
    /// - [`Error::Signature`] if the switches turn on no check, if they do not
    ///   turn on an engine of `engines`, if a GPG check finds no certificate
    ///   in the keyrings of the remote, or if a sign-api check finds no
    ///   trusted key, as [`PullTrust::from_remote`] states.
    /// - The other errors of [`PullTrust::from_remote`], for a value that
    ///   does not parse, a key source that cannot be read, or an engine that
    ///   this build does not have.
    ///
    /// Each refusal of the name, of the section, of the trust group, and of the
    /// switches comes before the call reads a key source.
    pub async fn commits(
        repo: &Repo,
        remote: &str,
        engines: Option<&[&str]>,
    ) -> Result<RemoteKeys> {
        RemoteKeys::read(repo, remote, true, engines).await
    }

    /// Reads the verifiers that check the summary of `remote`.
    ///
    /// If the section of `remote` holds the key `trust`, the call checks the
    /// trust group as [`PullTrust::from_remote`] does, and reads no key of the
    /// group. `engines` selects the engines as in
    /// [`commits`](RemoteKeys::commits).
    ///
    /// # Errors
    ///
    /// The errors of [`commits`](RemoteKeys::commits).
    pub async fn summary(
        repo: &Repo,
        remote: &str,
        engines: Option<&[&str]>,
    ) -> Result<RemoteKeys> {
        RemoteKeys::read(repo, remote, false, engines).await
    }

    /// Returns the GPG verifier, or `None` if the switches do not turn on the
    /// GPG check or the selection does not name it.
    pub fn gpg(&self) -> Option<&Arc<dyn Verifier>> {
        self.gpg.as_ref()
    }

    /// Returns one verifier for each sign-api engine that the call builds.
    /// With a selection, the engines are in the order of the selection. With
    /// no selection, a switch that names engines gives them in the order of
    /// its value, and `true` gives each engine of this build that has a
    /// trusted key.
    pub fn sign(&self) -> &[Arc<dyn Verifier>] {
        &self.sign
    }

    /// Reads the verifiers of the commits of `remote` if `commits` is `true`,
    /// or of its summary, for the engines of `engines`.
    async fn read(
        repo: &Repo,
        remote: &str,
        commits: bool,
        engines: Option<&[&str]>,
    ) -> Result<RemoteKeys> {
        RemoteKeys::read_at(repo, remote, commits, engines, &SYSTEM_KEY_ROOTS).await
    }

    /// Reads the verifiers as [`read`](RemoteKeys::read) does, with the
    /// directories `roots` of the system key store in place of
    /// `/etc/ostree` and `/usr/share/ostree`.
    async fn read_at(
        repo: &Repo,
        remote: &str,
        commits: bool,
        engines: Option<&[&str]>,
        roots: &[&str],
    ) -> Result<RemoteKeys> {
        if !valid_remote_name(remote) {
            return Err(Error::InvalidInput(format!(
                "invalid remote name: {remote}"
            )));
        }
        let Some(section) = repo.config().section::<remote::Group>(remote) else {
            return Err(Error::RemoteNotFound(remote.to_owned()));
        };
        let value = section.get::<remote::Trust>()?;
        let group = match &value {
            Some(value) => {
                let name = value.group().name();
                let group = trust::check_remote_group(repo, remote, &section, name)?;
                Some((name, group))
            }
            None => None,
        };
        let target = if commits { "commits" } else { "summary" };
        let (gpg, sign) = match &group {
            Some((_, group)) if commits => trust::trust_group_switches(group)?,
            _ if commits => (
                section.get::<remote::GpgVerify>()?,
                section.get::<remote::SignVerify>()?,
            ),
            _ => (
                section.get::<remote::GpgVerifySummary>()?,
                section.get::<remote::SignVerifySummary>()?,
            ),
        };
        let (gpg, sign) = match engines {
            Some(names) => select_engines(remote, target, gpg, &sign, names)?,
            None => (gpg, sign),
        };
        if !gpg && sign == SignVerify::Off {
            return Err(no_check(remote, target));
        }
        let policy = match &group {
            Some((name, group)) if commits => {
                trust::trust_group_build(repo, name, group, gpg, &sign, X509Check::Existing, false)
                    .await?
            }
            _ => {
                let source = KeySource::Remote {
                    name: remote,
                    section: Some(&section),
                    repo_keyring: true,
                    system_keys: false,
                    roots,
                    check: X509Check::Existing,
                    best_effort: false,
                };
                build_policy(repo, &source, &mut Verifiers::default(), gpg, &sign).await?
            }
        };
        if !policy.applies() {
            return Err(no_check(remote, target));
        }
        Ok(RemoteKeys {
            gpg: policy.gpg,
            sign: policy.sign.unwrap_or_default(),
        })
    }
}

/// Returns the switches of the engines `names` of a remote whose switches are
/// `gpg` and `sign`. `gpg` names the GPG engine, and each other name names a
/// sign-api engine. A name that the switches do not turn on is refused. The
/// sign-api engines are in the order of `names`, each one once, and each one
/// must have a trusted key.
fn select_engines(
    remote: &str,
    target: &str,
    gpg: bool,
    sign: &SignVerify,
    names: &[&str],
) -> Result<(bool, SignVerify)> {
    let mut gpg_selected = false;
    let mut selected: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        let on = match (*name, sign) {
            ("gpg", _) => gpg,
            (_, SignVerify::Off) => false,
            (_, SignVerify::All) => ALL_ENGINES.contains(name),
            (_, SignVerify::Engines(held)) => held.iter().any(|held| held == name),
        };
        if !on {
            return Err(Error::Signature(format!(
                "remote '{remote}' turns on no {name} check of its {target}"
            )));
        }
        if *name == "gpg" {
            gpg_selected = true;
        } else if !selected.iter().any(|held| held == name) {
            selected.push((*name).to_owned());
        }
    }
    let sign = if selected.is_empty() {
        SignVerify::Off
    } else {
        SignVerify::Engines(selected)
    };
    Ok((gpg_selected, sign))
}

/// Returns the refusal of a remote whose switches turn on no check of
/// `target`.
fn no_check(remote: &str, target: &str) -> Error {
    Error::Signature(format!(
        "remote '{remote}' turns on no signature check of its {target}"
    ))
}

impl std::fmt::Debug for RemoteKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let sign: Vec<&str> = self.sign.iter().map(|v| v.metadata_key()).collect();
        f.debug_struct("RemoteKeys")
            .field("gpg", &self.gpg.is_some())
            .field("sign", &sign)
            .finish()
    }
}

/// The trust types move freely across tasks and threads, so one trust can
/// serve pulls on many tasks.
const _: fn() = || {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<TrustedKeys>();
    assert_send_sync::<PullTrust>();
    assert_send_sync::<RemoteKeys>();
};

/// Returns the refusal of a check that takes its keys from the section of a
/// remote, in a pull that names no remote.
fn no_remote() -> Error {
    Error::Pull(
        "a signature check takes its keys from a remote's configuration, so the pull \
         has to name a remote"
            .into(),
    )
}

/// The source of the policy when the options of a pull state no policy.
///
/// A trust group of the pull sets the commit policy whatever the source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Defaults {
    /// Read the config of the remote. A remote with no section takes the
    /// defaults of a described remote, so the GPG check of the commits is on.
    /// [`Repo::pull`] uses this source.
    Config,
    /// Read the config of the remote if the config has a section for it. A
    /// remote with no section, or no remote, gives no check.
    /// [`Repo::pull_local`] uses this source.
    Section,
}

/// Resolves the summary switches of a pull: the overrides in `verify`, or else
/// the summary keys of `section`. A remote with no section checks no summary.
fn summary_switches(
    section: Option<&Section<'_, remote::Group>>,
    verify: &PullVerify,
) -> Result<(bool, SignVerify)> {
    let gpg = switch(verify.gpg_summary, || match section {
        Some(section) => Ok(section.get::<remote::GpgVerifySummary>()?),
        None => Ok(false),
    })?;
    let sign = engines(verify.sign_summary, || match section {
        Some(section) => Ok(section.get::<remote::SignVerifySummary>()?),
        None => Ok(SignVerify::Off),
    })?;
    Ok((gpg, sign))
}

/// Resolves one boolean switch: the override of the pull, or else the config.
fn switch(override_: Option<bool>, configured: impl FnOnce() -> Result<bool>) -> Result<bool> {
    match override_ {
        Some(value) => Ok(value),
        None => configured(),
    }
}

/// Resolves one sign-api switch: the override of the pull, or else the config.
///
/// An override of `true` selects each engine of this build.
fn engines(
    override_: Option<bool>,
    configured: impl FnOnce() -> Result<SignVerify>,
) -> Result<SignVerify> {
    match override_ {
        Some(true) => Ok(SignVerify::All),
        Some(false) => Ok(SignVerify::Off),
        None => configured(),
    }
}

/// The sign-api engines that `sign-verify=true` selects: every engine of this
/// build.
///
/// The list does not hold the dummy engine, because its signature is its key.
/// Any writer can make a dummy signature, so a dummy verification proves
/// nothing. If a configuration names `dummy` by hand, `dummy` resolves to no
/// verifier here. The pull then fails as for any other unknown name.
///
/// The `ostree` command has the dummy engine and accepts
/// `sign-verify=ed25519;dummy`.
pub(crate) const ALL_ENGINES: &[&str] = &[
    "ed25519",
    #[cfg(feature = "sign-spki")]
    "spki",
];

/// The signature policy of one target. Each axis of the policy must find a
/// valid signature.
///
/// The policy holds each verifier in an [`Arc`], so the two targets of one pull
/// share the verifiers that both ask for, and a check can run each verifier on
/// the blocking pool. The default policy holds no axis.
#[derive(Clone, Default)]
pub(crate) struct Policy {
    /// The GPG axis, if it applies.
    gpg: Option<Arc<dyn Verifier>>,
    /// The sign-api axis, if it applies, with one verifier for each engine that
    /// the policy names. A valid signature from any one verifier satisfies it.
    sign: Option<Vec<Arc<dyn Verifier>>>,
}

impl Policy {
    /// Returns `true` if this policy holds at least one axis.
    pub(crate) fn applies(&self) -> bool {
        self.gpg.is_some() || self.sign.is_some()
    }

    /// Returns the verifiers of the sign-api axis, or `None` if the axis does
    /// not apply.
    pub(crate) fn sign_axis(&self) -> Option<&[Arc<dyn Verifier>]> {
        self.sign.as_deref()
    }

    /// Creates a policy from the given axes, each present if it applies.
    pub(crate) fn from_axes(
        gpg: Option<Arc<dyn Verifier>>,
        sign: Option<Vec<Arc<dyn Verifier>>>,
    ) -> Policy {
        Policy { gpg, sign }
    }

    /// Returns `true` if the GPG axis applies.
    pub(crate) fn gpg_axis(&self) -> bool {
        self.gpg.is_some()
    }

    /// Refuses `signatures` if it holds more than
    /// [`MAX_SIGNATURES_PER_ENGINE`](crate::sign::MAX_SIGNATURES_PER_ENGINE)
    /// blobs under the key of a verifier of this policy, with the error of
    /// [`signatures_for`](crate::sign::signatures_for). The call reads the
    /// verifiers of each axis, and no verifier runs.
    #[cfg(feature = "s3")]
    pub(crate) fn check_signature_count(&self, signatures: Option<&Value>) -> Result<()> {
        let Some(dict) = signatures else {
            return Ok(());
        };
        for verifier in self.gpg.iter().chain(self.sign.iter().flatten()) {
            capped_signatures(dict, verifier.metadata_key())?;
        }
        Ok(())
    }

    /// Verifies the signatures over `payload` on every axis of this policy.
    ///
    /// `signatures` is the detached-metadata dict that holds the signatures. It
    /// is `None` if the payload carries no signatures. `subject` names the
    /// payload in an error message. `crls` gives the X.509 CRLs of the check
    /// beside those of `signatures`, as [`examine`] states.
    ///
    /// The verifiers run on the blocking pool, because a verifier does its
    /// work in the call. The verifiers of one axis run in one call. The axes
    /// share one copy of `payload` on the pool. [`Payload`] states when the
    /// check makes this copy.
    pub(crate) async fn check<'p>(
        &self,
        subject: &str,
        payload: impl Into<Payload<'p>>,
        signatures: Option<&Value>,
        crls: &CrlScope,
    ) -> Result<()> {
        let mut payload = PoolCopy::new(payload.into());
        if let Some(gpg) = &self.gpg {
            check_axis(
                subject,
                "GPG",
                std::slice::from_ref(gpg),
                &mut payload,
                signatures,
                crls,
            )
            .await?;
        }
        if let Some(engines) = &self.sign {
            check_axis(subject, "sign-api", engines, &mut payload, signatures, crls).await?;
        }
        Ok(())
    }
}

/// The X.509 CRLs of a policy check beside the CRLs of the payload: the
/// X.509 CRL cache of a repository, and the context dicts of the operation.
///
/// The default reads no cache and holds no context dict.
#[derive(Clone, Default)]
#[cfg_attr(
    not(all(feature = "sign-spki", feature = "sign-x509")),
    allow(dead_code)
)]
pub(crate) struct CrlScope {
    /// The repository whose CRL cache the check reads.
    repo: Option<Repo>,
    /// `true` if the check writes the CRLs that the X.509 check selects to
    /// the cache of `repo`.
    write: bool,
    /// The context dicts, for example the `summary.sig` of a pull.
    context: Vec<Arc<Value>>,
}

#[cfg_attr(
    not(all(feature = "sign-spki", feature = "sign-x509")),
    allow(dead_code)
)]
impl CrlScope {
    /// Returns the scope of a check that reads the CRL cache of `repo` and
    /// writes nothing: a check of an admission path that brings nothing into
    /// `repo`.
    pub(crate) fn reading(repo: &Repo) -> CrlScope {
        CrlScope {
            repo: Some(repo.clone()),
            ..CrlScope::default()
        }
    }

    /// Returns the scope of an admission into `repo`: the check reads the CRL
    /// cache of `repo`, and writes to it the CRLs that the X.509 check
    /// selects, also when the check fails.
    pub(crate) fn caching(repo: &Repo) -> CrlScope {
        CrlScope {
            repo: Some(repo.clone()),
            write: true,
            context: Vec::new(),
        }
    }

    /// Returns this scope with the context dict `dict` after its other
    /// context dicts.
    pub(crate) fn with_context(mut self, dict: Arc<Value>) -> CrlScope {
        self.context.push(dict);
        self
    }

    /// Runs `jobs` over `payload` with the dict `dict` as [`first_valid`]
    /// does, with the CRL cache of the scope and the context dicts. Writes
    /// the CRLs that the verifiers give to the cache, if the scope writes it.
    ///
    /// The cache read opens only the issuer directories of the candidate CRL
    /// signers that the jobs name for `dict`, so a job with no X.509 trust
    /// reads no directory.
    ///
    /// The call blocks: it runs in the pool job of the check.
    fn run(&self, jobs: &[Arc<dyn Verifier>], payload: &[u8], dict: &Value) -> Result<Found> {
        #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
        let cache = match &self.repo {
            Some(repo) => {
                let dirs = crate::sign::crl_cache::cache_dirs(
                    jobs.iter().map(|job| -> &dyn Verifier { job.as_ref() }),
                    Some(dict),
                );
                crate::sign::crl_cache::read(repo.root_dir(), &dirs)
                    .map(crate::sign::crl_cache::dicts)?
            }
            None => Vec::new(),
        };
        #[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
        let cache: Vec<Value> = Vec::new();
        let context: Vec<&Value> = cache
            .iter()
            .chain(self.context.iter().map(|dict| dict.as_ref()))
            .collect();
        let (found, crls) = first_valid(jobs, payload, dict, &context)?;
        #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
        if self.write
            && !crls.is_empty()
            && let Some(repo) = &self.repo
        {
            let fsync = repo.config().get::<crate::config::repo::Fsync>()?;
            crate::sign::crl_cache::write(repo.root_dir(), &crls, fsync)?;
        }
        #[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
        let _ = crls;
        Ok(found)
    }
}

/// The payload of a signature check, as the caller holds it.
///
/// The verifiers of a check run on the blocking pool, and the pool gets the
/// payload in an [`Arc`]. If the caller holds the payload in an `Arc`, it
/// gives [`Payload::Shared`], and the pool gets no copy. The check copies a
/// [`Payload::Borrowed`] payload one time, when the first axis with a
/// signature goes to the pool.
#[derive(Clone, Copy)]
pub(crate) enum Payload<'a> {
    /// A payload that the caller borrows.
    Borrowed(&'a [u8]),
    /// A payload that the caller holds in an [`Arc`].
    Shared(&'a Arc<Vec<u8>>),
}

impl<'a> Payload<'a> {
    /// Returns the bytes of the payload.
    #[cfg_attr(not(feature = "receive"), allow(dead_code))]
    pub(crate) fn bytes(self) -> &'a [u8] {
        match self {
            Payload::Borrowed(bytes) => bytes,
            Payload::Shared(bytes) => bytes,
        }
    }

    /// Returns the payload in an [`Arc`] for the blocking pool. A shared
    /// payload gives a clone of its `Arc`, and a borrowed payload gives a
    /// copy.
    pub(crate) fn to_shared(self) -> Arc<Vec<u8>> {
        match self {
            Payload::Borrowed(bytes) => Arc::new(bytes.to_vec()),
            Payload::Shared(bytes) => Arc::clone(bytes),
        }
    }
}

impl<'a> From<&'a [u8]> for Payload<'a> {
    fn from(bytes: &'a [u8]) -> Payload<'a> {
        Payload::Borrowed(bytes)
    }
}

impl<'a> From<&'a Arc<Vec<u8>>> for Payload<'a> {
    fn from(bytes: &'a Arc<Vec<u8>>) -> Payload<'a> {
        Payload::Shared(bytes)
    }
}

/// The payload of one check, with the copy that its verifiers share on the
/// blocking pool.
struct PoolCopy<'a> {
    payload: Payload<'a>,
    /// The copy of a borrowed payload, made when the first axis goes to the
    /// pool.
    copy: Option<Arc<Vec<u8>>>,
}

impl<'a> PoolCopy<'a> {
    fn new(payload: Payload<'a>) -> PoolCopy<'a> {
        PoolCopy {
            payload,
            copy: None,
        }
    }

    /// Returns the payload for the verifiers of one axis on the pool. The first
    /// call for a borrowed payload copies it.
    fn shared(&mut self) -> Arc<Vec<u8>> {
        match self.payload {
            Payload::Shared(bytes) => Arc::clone(bytes),
            Payload::Borrowed(_) => {
                Arc::clone(self.copy.get_or_insert_with(|| self.payload.to_shared()))
            }
        }
    }
}

/// The result of the verification of a payload on one axis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    /// One of the verifiers accepted a signature.
    Valid,
    /// The payload carries signatures that the axis reads, and no verifier
    /// accepted one. The value holds the
    /// [`detail`](crate::sign::SignatureInfo::detail) of each blob that has
    /// one, at most [`MAX_DETAILS`], in the order of the verifiers and of
    /// the blobs.
    Untrusted(Vec<String>),
    /// The payload carries no signature that a verifier of the axis reads.
    Nothing,
}

/// Verifies `payload` on one axis and reports what it found.
///
/// The result tells if any of `verifiers` reports a valid signature over the
/// payload, and if a signature was there to verify. The callers keep the last
/// two cases apart, as the `ostree` command does. For a commit or a summary,
/// [`Found::Nothing`] is a refusal. An unsigned static delta gives
/// [`Found::Nothing`], and the delta check accepts it.
///
/// The search reads the blobs of each verifier before the verifiers run. The
/// verifiers that have a blob then run in one call on the blocking pool, in
/// order, with the payload that they share. Each verifier gets the dict in a
/// call to [`Verifier::verify_metadata`]. The pool job gets a dict with a
/// copy of the blobs that each verifier reads. If a verifier reads the key of
/// the spki engine, and the build has the features `sign-spki` and
/// `sign-x509`, the dict also holds a copy of the X.509 certificate chains
/// that `ostrya_sign::x509_chains_in` gives. The call stops at the first
/// valid signature. [`Payload`] states when the check copies the payload.
///
/// If the dict of the pool job holds a chain, it also holds a copy of the
/// X.509 CRL array of `signatures`, under the rules of
/// `ostrya_sign::x509_crls_in` but with each CRL at its index, and the pool
/// job uses `crls`: it reads the CRL cache of the repository of `crls`, and
/// gives its CRLs to each verifier as context dicts, before the context
/// dicts of `crls`. The read opens only the issuer directories that
/// [`Verifier::x509_crl_cache_dirs`] of the verifiers names. If `crls`
/// writes the cache, the pool job writes to it the CRLs of
/// [`VerifyOutcome::crls`](crate::sign::VerifyOutcome::crls) of each
/// verifier that ran, also when no signature is valid. A dict with no chain
/// reads no cache. A read or a write of the cache that fails fails the
/// call.
///
/// If `signatures` holds more than
/// [`MAX_SIGNATURES_PER_ENGINE`](crate::sign::MAX_SIGNATURES_PER_ENGINE) blobs
/// under the key of a verifier, the call fails with [`Error::Signature`], with
/// the message of [`signatures_for`](crate::sign::signatures_for), before a
/// verifier of `verifiers` runs. The call reads and counts the blobs of all of
/// `verifiers` before it copies a blob. A [`Policy::check`] runs one axis
/// after the other, so the verifiers of an axis can run before the call for
/// the next axis counts its blobs.
pub(crate) async fn examine<'p>(
    verifiers: &[Arc<dyn Verifier>],
    payload: impl Into<Payload<'p>>,
    signatures: Option<&Value>,
    crls: &CrlScope,
) -> Result<Found> {
    examine_pooled(
        verifiers,
        &mut PoolCopy::new(payload.into()),
        signatures,
        crls,
    )
    .await
}

/// Verifies `payload` on one axis as [`examine`] does. The verifiers get the
/// shared copy of `payload` in one call on the blocking pool. An axis with no
/// blob gets no copy.
async fn examine_pooled(
    verifiers: &[Arc<dyn Verifier>],
    payload: &mut PoolCopy<'_>,
    signatures: Option<&Value>,
    crls: &CrlScope,
) -> Result<Found> {
    let Some(dict) = signatures else {
        return Ok(Found::Nothing);
    };
    let capped = verifiers
        .iter()
        .map(|verifier| capped_signatures(dict, verifier.metadata_key()))
        .collect::<Result<Vec<_>>>()?;
    let mut jobs: Vec<Arc<dyn Verifier>> = Vec::new();
    let mut entries: Vec<Value> = Vec::new();
    for (verifier, blobs) in verifiers.iter().zip(capped) {
        if blobs.is_empty() {
            continue;
        }
        jobs.push(Arc::clone(verifier));
        let key = verifier.metadata_key();
        if !jobs[..jobs.len() - 1]
            .iter()
            .any(|job| job.metadata_key() == key)
        {
            let blobs = blobs
                .iter()
                .map(|blob| Value::Bytes(blob.to_vec()))
                .collect();
            let ty = Type::array(Type::array(Type::Byte));
            entries.push(entry(key, ty, Value::Array(blobs)));
        }
    }
    if jobs.is_empty() {
        return Ok(Found::Nothing);
    }
    // The CRLs of the cache and of the context dicts take part only for a
    // dict with a chain.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    let mut chained = false;
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    if jobs
        .iter()
        .any(|job| job.metadata_key() == SPKI_METADATA_KEY)
    {
        let chains: Vec<Value> = ostrya_sign::x509_chains_in(dict)
            .into_iter()
            .map(|chain| {
                Value::Array(
                    chain
                        .into_iter()
                        .map(|der| Value::Bytes(der.to_vec()))
                        .collect(),
                )
            })
            .collect();
        if !chains.is_empty() {
            let ty = Type::array(Type::array(Type::array(Type::Byte)));
            entries.push(entry(
                crate::sign::X509_CHAINS_KEY,
                ty,
                Value::Array(chains),
            ));
            // The pool dict takes the CRL array as the dict holds it, so a
            // warning names a CRL by its index in the dict.
            if let Some((ty, crls)) = dict
                .dict_get(crate::sign::X509_CRLS_KEY)
                .and_then(Value::as_variant)
                && ty.signature() == "aay"
                && crls.as_array().is_some_and(|crls| {
                    !crls.is_empty() && crls.len() <= crate::sign::MAX_X509_CRLS
                })
            {
                entries.push(entry(crate::sign::X509_CRLS_KEY, ty.clone(), crls.clone()));
            }
            chained = true;
        }
    }
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    let scope = if chained {
        crls.clone()
    } else {
        CrlScope::default()
    };
    #[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
    let scope = {
        let _ = crls;
        CrlScope::default()
    };
    let dict = Value::Array(entries);
    let payload = payload.shared();
    ostrya_rt::unblock(move || scope.run(&jobs, &payload, &dict)).await
}

/// The number of details that the refusal of an axis holds at most.
///
/// The blobs and the chains are unsigned input, so the cap limits the length
/// of the refusal.
pub(crate) const MAX_DETAILS: usize = 4;

/// Returns the dict entry of the key `key` with a variant of the type `ty`
/// that holds `value`.
fn entry(key: &str, ty: Type, value: Value) -> Value {
    Value::Tuple(vec![Value::Str(key.to_owned()), Value::variant(ty, value)])
}

/// Runs each verifier of `jobs` over `payload` with the dict `dict` and the
/// context dicts `context`, in order. Returns [`Found::Valid`] at the first
/// valid signature, and the verifiers after it do not run. Otherwise returns
/// [`Found::Untrusted`] with the details of the first [`MAX_DETAILS`] blobs
/// that have one. Returns the first error of a verifier.
///
/// The result also holds the CRLs of
/// [`VerifyOutcome::crls`](crate::sign::VerifyOutcome::crls) of each verifier
/// that ran, each one time.
fn first_valid(
    jobs: &[Arc<dyn Verifier>],
    payload: &[u8],
    dict: &Value,
    context: &[&Value],
) -> ostrya_sign::Result<(Found, Vec<crate::sign::X509KeptCrl>)> {
    let mut details = Vec::new();
    let mut crls: Vec<crate::sign::X509KeptCrl> = Vec::new();
    for verifier in jobs {
        let outcome = verifier.verify_metadata(payload, Some(dict), context)?;
        for crl in outcome.crls {
            if !crls.contains(&crl) {
                crls.push(crl);
            }
        }
        if outcome.valid {
            return Ok((Found::Valid, crls));
        }
        for info in outcome.signatures {
            if details.len() < MAX_DETAILS
                && let Some(detail) = info.detail
            {
                details.push(detail);
            }
        }
    }
    Ok((Found::Untrusted(details), crls))
}

/// Returns the text `head`, with `: ` and the details `details` joined by
/// `; ` if `details` is not empty.
pub(crate) fn with_details(head: String, details: &[String]) -> String {
    if details.is_empty() {
        head
    } else {
        format!("{head}: {}", details.join("; "))
    }
}

/// Verifies `payload` on one axis, and refuses it if no key of the axis signed
/// it or if it carries no signature. The verifiers run on the blocking pool.
///
/// The refusal of a payload whose signatures no key accepts holds the
/// [`detail`](crate::sign::SignatureInfo::detail) of the first
/// [`MAX_DETAILS`] blobs that have one, in the order of the verifiers and of
/// the blobs. The check reports no warning.
async fn check_axis(
    subject: &str,
    axis: &str,
    verifiers: &[Arc<dyn Verifier>],
    payload: &mut PoolCopy<'_>,
    signatures: Option<&Value>,
    crls: &CrlScope,
) -> Result<()> {
    match examine_pooled(verifiers, payload, signatures, crls).await? {
        Found::Valid => Ok(()),
        Found::Untrusted(details) => Err(Error::Signature(with_details(
            format!("{subject}: no {axis} signature is from a trusted key"),
            &details,
        ))),
        Found::Nothing => Err(Error::Signature(format!(
            "{subject}: {axis} verification is enabled, but it carries no signature"
        ))),
    }
}

/// The origin of the trusted keys of a policy.
pub(crate) enum KeySource<'a> {
    /// The configuration section of a remote, as a pull reads it. `section` is
    /// `None` for a remote that the configuration does not describe.
    Remote {
        /// The name of the remote, which names its keyrings.
        name: &'a str,
        /// The configuration section of the remote.
        section: Option<&'a Section<'a, remote::Group>>,
        /// If `true`, the keyring of the remote adds to the GPG trusted set:
        /// the `<remote>.trustedkeys.gpg` file of the repository, or, only
        /// when that file is absent, the file of that name in the remotes
        /// directory of the handle. If `false`, the call reads neither file.
        #[cfg_attr(not(feature = "verify-gpg"), allow(dead_code))]
        repo_keyring: bool,
        /// If `true`, the system sign-api key store adds to the keys of the
        /// remote, as in a pull. The global GPG trusted directory also adds
        /// its keys, but only when no keyring of the remote takes part. If
        /// `false`, the keys are
        /// the keys of the remote alone, and a GPG axis whose keyrings hold no
        /// certificate is refused.
        system_keys: bool,
        /// The directories of the system key store: `/etc/ostree` and
        /// `/usr/share/ostree`, or the directories of a test.
        roots: &'a [&'a str],
        /// The check of the X.509 chains of the spki engine.
        #[cfg_attr(
            not(all(feature = "sign-spki", feature = "sign-x509")),
            allow(dead_code)
        )]
        check: X509Check,
        /// If `true`, the X.509 trust reads its CRLs as
        /// [`X509Revocation::BestEffort`](crate::sign::X509Revocation::BestEffort)
        /// whatever `verification-spki-revocation` says, as a media import
        /// does.
        #[cfg_attr(
            not(all(feature = "sign-spki", feature = "sign-x509")),
            allow(dead_code)
        )]
        best_effort: bool,
    },
    /// A trust group, `[ex-ostrya trust "NAME"]`.
    Trust {
        /// The name of the group, which a refusal names.
        name: &'a str,
        /// The section of the group.
        section: &'a Section<'a, crate::config::trust::Group>,
        /// The check of the X.509 chains of the spki engine.
        #[cfg_attr(
            not(all(feature = "sign-spki", feature = "sign-x509")),
            allow(dead_code)
        )]
        check: X509Check,
        /// If `true`, the X.509 trust reads its CRLs as
        /// [`X509Revocation::BestEffort`](crate::sign::X509Revocation::BestEffort)
        /// whatever `verification-spki-revocation` says, as a media import
        /// does.
        #[cfg_attr(
            not(all(feature = "sign-spki", feature = "sign-x509")),
            allow(dead_code)
        )]
        best_effort: bool,
    },
}

impl KeySource<'_> {
    /// Returns the inline trusted key for one sign-api engine.
    fn verification_key(&self, engine: &str) -> Result<Option<String>> {
        match self {
            KeySource::Remote { section, .. } => match section {
                Some(section) => section.verification_key(engine),
                None => Ok(None),
            },
            KeySource::Trust { section, .. } => section.verification_key(engine),
        }
    }

    /// Returns the path of a file of trusted keys for one sign-api engine,
    /// with the source of the section.
    fn verification_file(&self, engine: &str) -> Result<Option<KeyPath>> {
        match self {
            KeySource::Remote { section, .. } => match section {
                Some(section) => section.verification_file(engine),
                None => Ok(None),
            },
            KeySource::Trust { section, .. } => section.verification_file(engine),
        }
    }

    /// Returns `true` if the system key store and its revoked set add to the
    /// keys that this source names.
    fn system_store(&self) -> bool {
        match self {
            KeySource::Remote { system_keys, .. } => *system_keys,
            KeySource::Trust { .. } => false,
        }
    }

    /// Returns the directories of the system key store. A trust group reads
    /// no directory of the system key store, so the list is empty for it.
    fn roots(&self) -> Vec<String> {
        match self {
            KeySource::Remote { roots, .. } => roots.iter().map(|r| (*r).to_owned()).collect(),
            KeySource::Trust { .. } => Vec::new(),
        }
    }

    /// Returns the X.509 keys of the spki engine of this source, or `None`
    /// if the source sets no such key: a remote or a trust group with no
    /// anchor source, or a remote that the configuration does not describe.
    ///
    /// The call refuses the rules of
    /// [`SectionExt::check_x509`](crate::config::SectionExt::check_x509)
    /// before it reads a value.
    fn x509_source(&self) -> Result<Option<X509Source>> {
        match self {
            KeySource::Remote {
                name,
                section: Some(section),
                check,
                best_effort,
                ..
            } => x509_source_of(section, format!("remote '{name}'"), *check, *best_effort),
            KeySource::Remote { section: None, .. } => Ok(None),
            KeySource::Trust {
                section,
                check,
                best_effort,
                ..
            } => x509_source_of(
                section,
                format!("[{}]", section.header()),
                *check,
                *best_effort,
            ),
        }
    }
}

/// Returns the X.509 keys of the spki engine of `section`, or `None` if the
/// section sets no anchor source, as [`KeySource::x509_source`] states.
///
/// `subject` names the source in a refusal. If `best_effort` is `true`, the
/// CRLs are read as
/// [`X509Revocation::BestEffort`](crate::sign::X509Revocation::BestEffort)
/// whatever `verification-spki-revocation` says.
fn x509_source_of<G: Group>(
    section: &Section<'_, G>,
    subject: String,
    check: X509Check,
    best_effort: bool,
) -> Result<Option<X509Source>>
where
    remote::VerificationSpkiCaFile: Key<G, Value = ConfigPath>,
    remote::VerificationSpkiIntermediatesFile: Key<G, Value = ConfigPath>,
    remote::VerificationSpkiEku: Key<G, Output = Option<DottedOid>>,
    remote::VerificationSpkiIdentity: Key<G, Output = Option<X509Identities>>,
    remote::VerificationSpkiCrlFile: Key<G, Value = ConfigPath>,
    remote::VerificationSpkiRevocation: Key<G, Output = crate::sign::X509Revocation>,
{
    section.check_x509()?;
    let revocation = match best_effort {
        true => crate::sign::X509Revocation::BestEffort,
        false => section.get::<remote::VerificationSpkiRevocation>()?,
    };
    let source = X509Source {
        subject,
        ca_file: section.key_path::<remote::VerificationSpkiCaFile>()?,
        intermediates_file: section.key_path::<remote::VerificationSpkiIntermediatesFile>()?,
        eku: section
            .get::<remote::VerificationSpkiEku>()?
            .map(|oid| oid.as_str().to_owned()),
        identities: section
            .get::<remote::VerificationSpkiIdentity>()?
            .map(X509Identities::into_items),
        crl_file: section.key_path::<remote::VerificationSpkiCrlFile>()?,
        revocation,
        check,
    };
    if source.ca_file.is_none() && source.identities.is_none() {
        return Ok(None);
    }
    Ok(Some(source))
}

/// The X.509 keys of the spki engine of a remote or of a trust group.
struct X509Source {
    /// The name of the source, which a refusal names: `remote 'NAME'` or
    /// `[ex-ostrya trust "NAME"]`.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    subject: String,
    /// `verification-spki-ca-file`.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    ca_file: Option<KeyPath>,
    /// `verification-spki-intermediates-file`.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    intermediates_file: Option<KeyPath>,
    /// `verification-spki-eku`.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    eku: Option<String>,
    /// The items of `verification-spki-identity`. With the key, the remote
    /// also trusts the anchors of the system key store.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    identities: Option<Vec<String>>,
    /// `verification-spki-crl-file`.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    crl_file: Option<KeyPath>,
    /// `verification-spki-revocation`, or best-effort for a media import.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    revocation: crate::sign::X509Revocation,
    /// The check of the chains.
    #[cfg_attr(
        not(all(feature = "sign-spki", feature = "sign-x509")),
        allow(dead_code)
    )]
    check: X509Check,
}

/// The verifiers that one policy build makes, each from one read of its key
/// sources.
///
/// Both targets of a pull take their keys from the same remote. If the commit
/// policy and the summary policy ask for the same verifier, the build makes it
/// once and both policies hold it. A pull from a remote with a trust group
/// takes its commit keys from the group, so each target gets its own set.
#[derive(Default)]
pub(crate) struct Verifiers {
    /// The GPG verifier, built for the first target that asks for it.
    gpg: Option<Arc<dyn Verifier>>,
    /// One entry for each sign-api engine that a target asks for. An entry is
    /// `None` if no source holds a key for that engine.
    sign: Vec<(String, Option<Arc<dyn Verifier>>)>,
}

impl Verifiers {
    /// Returns the GPG verifier for `source`, from one read of its keyrings.
    async fn gpg(&mut self, repo: &Repo, source: &KeySource<'_>) -> Result<Arc<dyn Verifier>> {
        match &self.gpg {
            Some(verifier) => Ok(Arc::clone(verifier)),
            None => {
                let verifier = gpg_verifier(repo, source).await?;
                self.gpg = Some(Arc::clone(&verifier));
                Ok(verifier)
            }
        }
    }

    /// Returns the verifier for one sign-api engine, from one read of its key
    /// sources.
    ///
    /// `None` means that the engine has no key to verify with.
    async fn sign(
        &mut self,
        repo: &Repo,
        engine: &str,
        source: &KeySource<'_>,
    ) -> Result<Option<Arc<dyn Verifier>>> {
        if let Some((_, verifier)) = self.sign.iter().find(|(name, _)| name == engine) {
            return Ok(verifier.clone());
        }
        let verifier = sign_verifier(repo, engine, source).await?;
        self.sign.push((engine.to_owned(), verifier.clone()));
        Ok(verifier)
    }
}

/// Builds the policy of one target from the two resolved switches.
///
/// Each verifier comes from `cache`, so the policy of the other target shares
/// it.
pub(crate) async fn build_policy(
    repo: &Repo,
    source: &KeySource<'_>,
    cache: &mut Verifiers,
    gpg: bool,
    sign: &SignVerify,
) -> Result<Policy> {
    let mut policy = Policy::default();
    if gpg {
        policy.gpg = Some(cache.gpg(repo, source).await?);
    }
    // If the configuration names an engine by hand, the engine must have a key.
    // The configuration asks for it, and an engine with no key refuses every
    // signature. `sign-verify=true` names every engine of this build. Under it,
    // the build skips an engine with no key, and refuses only a policy that
    // ends with no engine. The `ostree` command reports the two cases
    // separately too.
    let (names, required): (Vec<String>, bool) = match sign {
        SignVerify::Off => (Vec::new(), false),
        SignVerify::All => (
            ALL_ENGINES.iter().map(|name| (*name).to_owned()).collect(),
            false,
        ),
        SignVerify::Engines(names) => (each_engine_once(names), true),
    };
    if !names.is_empty() {
        let mut verifiers: Vec<Arc<dyn Verifier>> = Vec::with_capacity(names.len());
        for name in &names {
            match cache.sign(repo, name, source).await? {
                Some(verifier) => verifiers.push(verifier),
                None if required => {
                    return Err(Error::Signature(format!(
                        "no trusted key for signature engine '{name}'"
                    )));
                }
                None => {}
            }
        }
        if verifiers.is_empty() {
            return Err(Error::Signature(
                "signature verification is enabled, but no engine of this build \
                 has a trusted key"
                    .into(),
            ));
        }
        policy.sign = Some(verifiers);
    }
    Ok(policy)
}

/// Returns the engine names of a `sign-verify` value, each name once, at the
/// place where the value first names it.
///
/// `ostrya remote add` writes `sign-verify=ed25519,ed25519` for an engine
/// given twice.
/// With one verifier for each name, the build verifies each signature against
/// the keys of that engine as many times as the value names it.
fn each_engine_once(names: &[String]) -> Vec<String> {
    let mut kept: Vec<String> = Vec::with_capacity(names.len());
    for name in names {
        if !kept.iter().any(|held| held == name) {
            kept.push(name.clone());
        }
    }
    kept
}

/// Builds the GPG verifier for a key source.
///
/// For a remote, the trusted set has these parts:
///
/// - the keyring of the remote, if the source asks for it: the keyring of the
///   repository, read through the repository descriptor, or, only when that
///   file is absent, the keyring of the remotes directory of the handle
/// - the global trusted set, if the source asks for the system keys and no
///   keyring of the remote takes part
/// - the keyrings that `gpgkeypath` names
///
/// The keyring of the remote and the global keyring files must be binary
/// OpenPGP packet streams. The rules are those of
/// [`for_remote_keyrings`](crate::gpg::FromOstreeKeyrings::for_remote_keyrings).
///
/// A remote source without the system keys refuses a trusted set that holds
/// no certificate.
///
/// For a trust group, the trusted set is the keyrings that its `gpgkeypath`
/// names, and nothing else.
#[cfg(feature = "verify-gpg")]
async fn gpg_verifier(repo: &Repo, source: &KeySource<'_>) -> Result<Arc<dyn Verifier>> {
    let verifier = match source {
        KeySource::Remote {
            name,
            section,
            repo_keyring,
            system_keys,
            ..
        } => {
            let keypath = match section {
                Some(section) => section.gpgkeypath_paths()?,
                None => Vec::new(),
            };
            let repo = repo.clone();
            let remote = (*name).to_owned();
            let read_keyring = *repo_keyring;
            let global = *system_keys;
            // The names resolve through descriptors on the blocking pool, in
            // one job with the load. A keyring on a slow file system holds a
            // pool thread and cannot hold an executor thread.
            let verifier = ostrya_rt::unblock(move || {
                let keyring = if read_keyring {
                    crate::gpg::read_remote_keyring(repo.root_dir(), repo.remotes_dir(), &remote)?
                } else {
                    None
                };
                crate::gpg::remote_keyrings(keyring, &remote, Some(&repo), &keypath, global)
            })
            .await?;
            if !global && verifier.is_empty() {
                return Err(Error::Signature(format!(
                    "remote '{name}' asks for GPG verification, and its keyrings hold no \
                     certificate"
                )));
            }
            verifier
        }
        KeySource::Trust { name, section, .. } => {
            let keypath = section.gpgkeypath_paths()?;
            let key = format!("[ex-ostrya trust \"{name}\"] gpgkeypath");
            let repo = repo.clone();
            ostrya_rt::unblock(move || crate::gpg::from_keypath(&key, &repo, &keypath)).await?
        }
    };
    Ok(Arc::new(verifier))
}

/// Returns [`Error::Unsupported`], because a build without the GPG engine
/// cannot verify a GPG axis.
///
/// The build refuses, so it never passes a commit that it did not verify.
#[cfg(not(feature = "verify-gpg"))]
async fn gpg_verifier(_repo: &Repo, source: &KeySource<'_>) -> Result<Arc<dyn Verifier>> {
    match source {
        KeySource::Remote { name, .. } => Err(Error::Unsupported(format!(
            "remote '{name}' asks for GPG verification, which this build has no \
             engine for; build with the verify-gpg feature or set gpg-verify=false"
        ))),
        KeySource::Trust { name, .. } => Err(Error::Unsupported(format!(
            "[ex-ostrya trust \"{name}\"] asks for GPG verification, which this \
             build has no engine for; build with the verify-gpg feature"
        ))),
    }
}

/// The engines that this build verifies with.
///
/// The build resolves a name to one of these engines before it reads a key
/// source.
enum Engine {
    Ed25519,
    #[cfg(feature = "sign-spki")]
    Spki,
}

/// Builds the verifier for one sign-api engine from the keys that `source`
/// names.
///
/// For a remote, the keys of the system key store add to these keys.
///
/// `None` means that the engine has no key to verify with. The policy decides
/// the result. It refuses an engine that it names by hand. It skips an engine
/// that it reached through a value that names every engine.
async fn sign_verifier(
    repo: &Repo,
    engine: &str,
    source: &KeySource<'_>,
) -> Result<Option<Arc<dyn Verifier>>> {
    let kind = match engine {
        "ed25519" => Engine::Ed25519,
        #[cfg(feature = "sign-spki")]
        "spki" => Engine::Spki,
        _ => {
            return Err(Error::Unsupported(format!(
                "signature engine '{engine}' is not one this build verifies with"
            )));
        }
    };
    let Some(keys) = sign_keys(repo, engine, source).await? else {
        return Ok(None);
    };
    build_verifier(kind, keys)
}

/// The keys of one engine: the trusted and the revoked raw keys, and the
/// X.509 trust of the spki engine with its check.
struct EngineKeys {
    /// The raw keys.
    keys: SignKeys,
    /// The X.509 trust and its check, if the source sets an anchor source.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    x509: Option<(crate::spki::X509Trust, X509Check)>,
}

/// Builds the verifier of one engine over the keys of its sources, or returns
/// `None` if the engine has no key left.
///
/// The engine applies the revoked set when it matches keys. Each engine uses
/// its own key equality. The set of keys that is left after this step decides.
///
/// If the store revokes the only key that the sources hold, the engine has no
/// key, and the function returns `None`. A verifier with no key refuses every
/// commit with an error about the signature of the commit. That error does not
/// name the cause, the revocation.
///
/// An X.509 trust anchor of the spki engine counts as a key. The revoked set
/// removes an anchor as it removes a raw key.
fn build_verifier(kind: Engine, keys: EngineKeys) -> Result<Option<Arc<dyn Verifier>>> {
    Ok(match kind {
        Engine::Ed25519 => {
            let verifier = Ed25519Verifier::from_sign_keys(keys.keys)?;
            (!verifier.is_empty()).then(|| Arc::new(verifier) as Arc<dyn Verifier>)
        }
        #[cfg(feature = "sign-spki")]
        Engine::Spki => {
            let verifier = crate::spki::SpkiVerifier::from_sign_keys(keys.keys)?;
            #[cfg(feature = "sign-x509")]
            let verifier = match keys.x509 {
                Some((trust, check)) => verifier.with_x509(trust, check),
                None => verifier,
            };
            (!verifier.is_empty()).then(|| Arc::new(verifier) as Arc<dyn Verifier>)
        }
    })
}

/// Returns the trusted and revoked keys for one engine.
///
/// The keys come from the inline key and the key file of the source. For a
/// remote, the system key store adds its keys, and its revoked set applies to
/// all of them.
///
/// This function reads the configuration. The blocking pool reads the paths
/// that the configuration names, so a slow path holds a pool thread and cannot
/// hold an executor thread. A relative path of the key file resolves against
/// the base that its source and `repo` give, as [`KeyPath::locate`] states.
///
/// For the spki engine of a remote or of a trust group, the X.509 keys of
/// the source add an X.509 trust, as [`read_x509`] states.
///
/// `None` means that no source holds a key for the engine.
async fn sign_keys(
    repo: &Repo,
    engine: &str,
    source: &KeySource<'_>,
) -> Result<Option<EngineKeys>> {
    let inline = source.verification_key(engine)?;
    let path = source.verification_file(engine)?;
    let system = source.system_store();
    let x509 = if engine == "spki" {
        source.x509_source()?
    } else {
        None
    };
    let roots = source.roots();
    let engine = engine.to_owned();
    let repo = repo.clone();
    ostrya_rt::unblock(move || {
        let roots: Vec<&Path> = roots.iter().map(Path::new).collect();
        let keys = read_raw_keys(&engine, inline, path, Some(&repo), system, &roots)?;
        let x509 = x509
            .map(|x509| read_x509(x509, &repo, &roots, system))
            .transpose()?;
        if keys.trusted.is_empty() && x509.is_none() {
            return Ok(None);
        }
        Ok(Some(engine_keys(keys, x509)))
    })
    .await
}

/// The X.509 trust of [`read_x509`], or nothing in a build with no path
/// check.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
type ReadTrust = (crate::spki::X509Trust, X509Check);
/// The X.509 trust of [`read_x509`], or nothing in a build with no path
/// check.
#[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
type ReadTrust = std::convert::Infallible;

/// Returns the keys of an engine with the raw keys `keys` and the X.509
/// trust `x509`.
fn engine_keys(keys: SignKeys, x509: Option<ReadTrust>) -> EngineKeys {
    #[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
    let _ = x509;
    EngineKeys {
        keys,
        #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
        x509,
    }
}

/// Reads the X.509 trust of the remote or the trust group that `source`
/// names.
///
/// The anchors are the certificates of `verification-spki-ca-file`. With
/// `verification-spki-identity`, the anchors of the system key store in
/// `roots` add to them. `roots` is empty for a trust group, so a trust group
/// reads no file of the system key store. The system anchors are read as
/// [`load_x509_anchors_from`](crate::sign::load_x509_anchors_from) reads
/// them. The intermediate certificates are the certificates of
/// `verification-spki-intermediates-file`. Each file of the config is read
/// with [`read_key_file_at`], and the CRL file with the cap
/// [`MAX_X509_CRL_FILE`](crate::sign::MAX_X509_CRL_FILE).
///
/// The CRLs are those of `verification-spki-crl-file`, then those of the
/// system key store in `roots`, as
/// [`load_x509_crls_from`](crate::sign::load_x509_crls_from) reads them. The
/// trust takes the revocation of the source.
///
/// If `system` is `false`, the revoked set `revoked.spki` of the system key
/// store applies to the X.509 trust alone. If `system` is `true`, the caller
/// adds the revoked set to the raw keys, and the verifier applies it to both.
///
/// # Errors
///
/// - [`Error::Unsupported`] in a build with no `sign-x509` feature.
/// - [`Error::Signature`] if a file cannot be read, if `x509_certificates`
///   or `x509_crls` refuses it, if a CRL of the CRL file is one that the
///   path check does not use, or if no source holds an anchor.
#[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
fn read_x509(source: X509Source, repo: &Repo, roots: &[&Path], system: bool) -> Result<ReadTrust> {
    let read = |path: KeyPath, what: &str| -> Result<Vec<Vec<u8>>> {
        let (base, at, shown) = path.locate(Some(repo));
        let subject = format!("the 'spki' {what} file '{}'", shown.display());
        let bytes = read_key_file_at(base, &at, &subject)?;
        Ok(crate::spki::x509_certificates(&bytes, &subject)?)
    };
    let mut anchors = match source.ca_file {
        Some(path) => read(path, "CA")?,
        None => Vec::new(),
    };
    if source.identities.is_some() {
        anchors.extend(crate::sign::load_x509_anchors_from(roots)?);
    }
    let identities = source.identities.unwrap_or_default();
    if anchors.is_empty() {
        return Err(Error::Signature(format!(
            "{} sets verification-spki-identity, and no anchor source holds an anchor: \
             verification-spki-ca-file and the trusted.x509 files of the system key store \
             hold none",
            source.subject
        )));
    }
    let mut trust = crate::spki::X509Trust::new(anchors, identities)?;
    if let Some(path) = source.intermediates_file {
        trust = trust.with_intermediates(read(path, "intermediates")?)?;
    }
    if let Some(eku) = &source.eku {
        trust = trust.with_eku(eku)?;
    }
    if let Some(path) = source.crl_file {
        let (base, at, shown) = path.locate(Some(repo));
        let subject = format!("the 'spki' CRL file '{}'", shown.display());
        let bytes = read_capped_file_at(base, &at, &subject, crate::sign::MAX_X509_CRL_FILE)?;
        let crls = crate::spki::x509_crls(&bytes, &subject)?;
        trust = crate::sign::with_file_crls(trust, crls, &subject)?;
    }
    trust = crate::sign::load_x509_crls_from(trust, roots)?.with_revocation(source.revocation);
    if !system {
        trust = trust.with_revoked(crate::sign::load_revoked_keys_from(roots, "spki")?)?;
    }
    Ok((trust, source.check))
}

/// Refuses the X.509 keys of the spki engine in a build with no path check.
///
/// The build refuses, so it never passes a commit that it did not verify.
#[cfg(not(all(feature = "sign-spki", feature = "sign-x509")))]
fn read_x509(
    source: X509Source,
    _repo: &Repo,
    _roots: &[&Path],
    _system: bool,
) -> Result<ReadTrust> {
    Err(Error::Unsupported(format!(
        "{} sets an X.509 trust of the spki engine, which this build has no path check \
         for; build with the sign-x509 feature",
        source.subject
    )))
}

/// Reads the raw keys of one engine as [`read_raw_keys`] does, with the
/// directories `/etc/ostree` and `/usr/share/ostree` of the system key
/// store. `None` means that no key is trusted.
///
/// The function decodes the inline key and reads the key file. If `system` is
/// `true`, it adds the keys of the system key store.
///
/// The inline key is base64. For the spki engine, the function removes each
/// white space character of the key before the decode, so the key can hold
/// the line breaks of a PEM body. White space is space, horizontal tab, LF,
/// form feed, and CR. For the other engines, the function removes the leading
/// and trailing white space alone. Then it decodes the key with
/// `base64::decode`.
#[cfg(test)]
fn read_sign_keys(
    engine: &str,
    inline: Option<String>,
    path: Option<KeyPath>,
    repo: Option<&Repo>,
    system: bool,
) -> Result<Option<SignKeys>> {
    let roots: Vec<&Path> = SYSTEM_KEY_ROOTS.iter().map(Path::new).collect();
    let keys = read_raw_keys(engine, inline, path, repo, system, &roots)?;
    Ok((!keys.trusted.is_empty()).then_some(keys))
}

/// Runs the blocking half of [`sign_keys`] for the raw keys: the inline key,
/// the key file, and, if `system` is `true`, the keys of the system key store
/// in the directories `roots`. The call returns the keys also when no key is
/// trusted, so the revoked set of the system key store reaches the X.509
/// trust. `read_sign_keys` states the decode of the inline key.
fn read_raw_keys(
    engine: &str,
    inline: Option<String>,
    path: Option<KeyPath>,
    repo: Option<&Repo>,
    system: bool,
    roots: &[&Path],
) -> Result<SignKeys> {
    let mut keys = SignKeys::default();
    if let Some(mut inline) = inline {
        if engine == "spki" {
            inline.retain(|c| !c.is_ascii_whitespace());
        }
        keys.trusted.push(base64::decode(inline.trim())?);
    }
    if let Some(path) = path {
        let (base, at, shown) = path.locate(repo);
        keys.trusted
            .extend(read_verification_file(engine, base, &at, &shown)?);
    }
    if system {
        let store = load_sign_keys_from(roots, engine)?;
        keys.trusted.extend(store.trusted);
        keys.revoked.extend(store.revoked);
    }
    Ok(keys)
}

/// Reads the whole key file at `at` relative to `base`, up to
/// [`MAX_KEY_FILE`] bytes, under the rule that [`read_key_source`] states.
/// `subject` names the file in a refusal.
///
/// The open follows a symlink at each component of the path, and uses
/// `O_NONBLOCK`. The type check after the open refuses each file that is not
/// a regular file, so a FIFO does not block the read.
pub(crate) fn read_key_file_at(base: BorrowedFd<'_>, at: &Path, subject: &str) -> Result<Vec<u8>> {
    read_capped_file_at(base, at, subject, MAX_KEY_FILE)
}

/// Reads the whole file at `at` relative to `base`, up to `ceiling` bytes,
/// by the rules of [`read_key_file_at`].
pub(crate) fn read_capped_file_at(
    base: BorrowedFd<'_>,
    at: &Path,
    subject: &str,
    ceiling: u64,
) -> Result<Vec<u8>> {
    let refuse = |what: String| Err(Error::Signature(format!("{subject} {what}")));
    let fd = match open_named(base, at, Named::File) {
        Ok(fd) => fd,
        Err(FsError::Absent { .. }) => return refuse("does not exist".into()),
        Err(FsError::Invalid {
            reason: Reason::NotRegular(_),
            ..
        }) => return refuse("is not a regular file".into()),
        Err(
            err @ (FsError::Io(_)
            | FsError::Invalid {
                reason: Reason::NotDirectory,
                ..
            }),
        ) => return refuse(format!("cannot be opened: {}", io_of(err))),
        Err(other) => return Err(other.into()),
    };
    Ok(read_key_source(std::fs::File::from(fd), subject, ceiling)?)
}

/// Reads the keys of one `verification-<engine>-file` at `at` relative to
/// `base`, with [`read_key_file_at`]. `shown` names the file in a message.
///
/// Each error names the file, so an operator can find the entry that names
/// it.
///
/// A file of the spki engine holds PEM `PUBLIC KEY` blocks, which
/// `spki_public_keys` reads. An empty file adds no keys. A file of another
/// engine holds one base64 key on each line, and the function skips a line of
/// white space only.
fn read_verification_file(
    engine: &str,
    base: BorrowedFd<'_>,
    at: &Path,
    shown: &Path,
) -> Result<Vec<Vec<u8>>> {
    let subject = format!("the '{engine}' key file '{}'", shown.display());
    let bytes = read_key_file_at(base, at, &subject)?;
    #[cfg(feature = "sign-spki")]
    if engine == "spki" {
        return Ok(crate::spki::spki_public_keys(&bytes, &subject)?);
    }
    let mut keys = Vec::new();
    for line in key_text(bytes, &subject)?.lines() {
        let line = line.trim();
        if !line.is_empty() {
            keys.push(base64::decode(line)?);
        }
    }
    Ok(keys)
}

#[cfg(test)]
mod tests {
    use rustix::fs::{FileType, Mode};

    use super::*;

    /// Runs `f` with the handle of a new repository in a temp directory, and
    /// removes the directory after.
    fn with_repo<T>(f: impl AsyncFnOnce(&Repo) -> T) -> T {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-repo-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = Repo::create(&root, crate::CreateOptions::new(crate::RepoMode::Archive))
                .await
                .unwrap();
            f(&repo).await
        });
        std::fs::remove_dir_all(&dir).unwrap();
        outcome
    }

    /// Reads the keys of the key file at the caller path `path`.
    fn key_file(engine: &str, path: &Path) -> Result<Vec<Vec<u8>>> {
        read_verification_file(engine, rustix::fs::CWD, path, path)
    }

    /// A remote that the configuration does not describe.
    const NO_SECTION: KeySource<'static> = KeySource::Remote {
        name: "origin",
        section: None,
        repo_keyring: true,
        system_keys: true,
        roots: &SYSTEM_KEY_ROOTS,
        check: X509Check::Admission,
        best_effort: false,
    };

    /// The base64 of a 64-byte ed25519 secret key (seed, then public key).
    const SECRET_B64: &str =
        "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
    /// The matching 32-byte ed25519 public key.
    const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";

    const PAYLOAD: &[u8] = b"the commit bytes";

    /// A P-256 secret key, base64 of the PKCS#8 DER.
    #[cfg(feature = "sign-spki")]
    const SPKI_SECRET_A: &str = concat!(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2L708EsnnzHER0SYasMNIUcG",
        "v63QapC/3kVsoPerzKGhRANCAATxfzfHKUPeJtyLTGMUoxHhvBS1NT9guWhUQPGiZRLZIcB8Wc3",
        "csdVU1iOiTRmbZGKJTtekOdEAbVRrx5HxIpst",
    );
    /// A second P-256 secret key, base64 of the PKCS#8 DER.
    #[cfg(feature = "sign-spki")]
    const SPKI_SECRET_B: &str = concat!(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgU5tYPz/hTTxfsSTPOxD/H9U+",
        "IkBj5qWV4/H3D1NBfRChRANCAAQPyTr9rh2d6WiYOi3oxNiE3ppTP2g5JP2xX9D7rEKnzixp",
        "MqVuqA9XnzQr5GlCYd71m/D7BnYIqS4MytNawYrR",
    );

    /// The ed25519 signature of `secret` over [`PAYLOAD`], in its dict.
    fn ed25519_signed(secret: &str) -> Value {
        use crate::sign::{Ed25519Signer, Signer, append_signature};

        let signer = Ed25519Signer::from_base64(secret).unwrap();
        let blob = ostrya_rt::block_on(signer.sign(PAYLOAD)).unwrap();
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, signer.metadata_key(), blob).unwrap();
        dict
    }

    /// An override takes precedence over the config. With no override, the
    /// config applies.
    #[test]
    fn switches_resolve_the_override_first() {
        assert!(switch(Some(true), || Ok(false)).unwrap());
        assert!(!switch(Some(false), || Ok(true)).unwrap());
        assert!(switch(None, || Ok(true)).unwrap());

        assert_eq!(
            engines(Some(true), || Ok(SignVerify::Off)).unwrap(),
            SignVerify::All
        );
        assert_eq!(
            engines(Some(false), || Ok(SignVerify::All)).unwrap(),
            SignVerify::Off
        );
        assert_eq!(
            engines(None, || Ok(SignVerify::Engines(vec!["ed25519".to_owned()]))).unwrap(),
            SignVerify::Engines(vec!["ed25519".to_owned()])
        );
    }

    /// `TrustedKeys::new` refuses an empty set, and a set with one verifier
    /// verifies a signature from its key.
    #[test]
    fn explicit_keys_need_a_verifier() {
        let err = TrustedKeys::new(Vec::new()).unwrap_err();
        assert!(matches!(err, Error::InvalidFormat(_)), "{err}");
        let verifier =
            Ed25519Verifier::new([base64::decode(PUBLIC_B64).unwrap()], Vec::<Vec<u8>>::new())
                .unwrap();
        let keys = TrustedKeys::new(vec![Arc::new(verifier)]).unwrap();
        ostrya_rt::block_on(keys.policy.check(
            "commit",
            PAYLOAD,
            Some(&ed25519_signed(SECRET_B64)),
            &CrlScope::default(),
        ))
        .unwrap();
    }

    /// A trust checks signatures when it holds the commit keys, the summary
    /// keys, or both.
    #[test]
    fn a_trust_with_keys_checks_signatures() {
        let keys = || {
            let verifier =
                Ed25519Verifier::new([base64::decode(PUBLIC_B64).unwrap()], Vec::<Vec<u8>>::new())
                    .unwrap();
            TrustedKeys::new(vec![Arc::new(verifier)]).unwrap()
        };
        assert!(!PullTrust::unverified().checks_signatures());
        assert!(PullTrust::commits(keys()).checks_signatures());
        assert!(
            PullTrust::unverified()
                .with_summary(keys())
                .checks_signatures()
        );
        assert!(
            PullTrust::commits(keys())
                .with_summary(keys())
                .checks_signatures()
        );
    }

    /// A policy check runs the verifier of each axis on the blocking pool, so
    /// a verifier that works in the call does not hold the async executor.
    #[test]
    fn each_axis_verifies_on_the_blocking_pool() {
        use crate::sign::append_signature;
        use crate::verify::trust::tests::ThreadRecorder;

        let gpg = ThreadRecorder::new("ostree.gpgsigs");
        let sign = ThreadRecorder::new("ostree.sign.ed25519");
        let policy = Policy::from_axes(
            Some(Arc::new(gpg.clone())),
            Some(vec![Arc::new(sign.clone())]),
        );
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.gpgsigs", vec![1; 8]).unwrap();
        append_signature(&mut dict, "ostree.sign.ed25519", vec![7; 64]).unwrap();
        ostrya_rt::block_on(policy.check("commit", PAYLOAD, Some(&dict), &CrlScope::default()))
            .unwrap();
        gpg.assert_one_foreign_call();
        sign.assert_one_foreign_call();
        // The two axes share one copy of a borrowed payload.
        let (gpg, sign) = (gpg.payloads(), sign.payloads());
        assert_eq!(gpg, sign);
        assert_eq!(gpg[0].1, PAYLOAD);
        assert_ne!(gpg[0].0, PAYLOAD.as_ptr() as usize);
    }

    /// A policy check gives a payload in an [`Arc`] to the verifier of each
    /// axis with no copy.
    #[test]
    fn a_shared_payload_reaches_each_axis_with_no_copy() {
        use crate::sign::append_signature;
        use crate::verify::trust::tests::ThreadRecorder;

        let gpg = ThreadRecorder::new("ostree.gpgsigs");
        let sign = ThreadRecorder::new("ostree.sign.ed25519");
        let policy = Policy::from_axes(
            Some(Arc::new(gpg.clone())),
            Some(vec![Arc::new(sign.clone())]),
        );
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.gpgsigs", vec![1; 8]).unwrap();
        append_signature(&mut dict, "ostree.sign.ed25519", vec![7; 64]).unwrap();
        let payload = Arc::new(PAYLOAD.to_vec());
        ostrya_rt::block_on(policy.check("commit", &payload, Some(&dict), &CrlScope::default()))
            .unwrap();
        gpg.assert_no_copy_of(&payload);
        sign.assert_no_copy_of(&payload);
    }

    /// The verifiers of an axis stop at the first valid signature. A verifier
    /// after it does not run, though the payload carries its blobs.
    #[test]
    fn an_axis_stops_at_the_first_valid_signature() {
        use crate::sign::append_signature;
        use crate::verify::trust::tests::ThreadRecorder;

        let first = ThreadRecorder::new("ostree.sign.ed25519");
        let second = ThreadRecorder::new("ostree.sign.spki");
        let policy = Policy::from_axes(
            None,
            Some(vec![Arc::new(first.clone()), Arc::new(second.clone())]),
        );
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.ed25519", vec![7; 64]).unwrap();
        append_signature(&mut dict, "ostree.sign.spki", vec![9; 64]).unwrap();
        ostrya_rt::block_on(policy.check("commit", PAYLOAD, Some(&dict), &CrlScope::default()))
            .unwrap();
        first.assert_one_foreign_call();
        assert!(second.threads().is_empty());
    }

    /// A verifier of the key of the spki engine that keeps the dict and the
    /// context dicts of its call, refuses each blob, and gives the CRLs
    /// `crls`. It names the issuer directory of each CRL of `crls` as a
    /// candidate of the CRL cache.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    #[derive(Default)]
    struct Keeping {
        dict: std::sync::Mutex<Option<Value>>,
        context: std::sync::Mutex<Vec<Value>>,
        crls: Vec<crate::sign::X509KeptCrl>,
    }

    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    impl Verifier for Keeping {
        fn metadata_key(&self) -> &str {
            SPKI_METADATA_KEY
        }

        fn verify(
            &self,
            _data: &[u8],
            _signatures: &[Vec<u8>],
        ) -> ostrya_sign::Result<crate::sign::VerifyOutcome> {
            unreachable!("the check calls verify_metadata")
        }

        fn verify_metadata(
            &self,
            _data: &[u8],
            metadata: Option<&Value>,
            context: &[&Value],
        ) -> ostrya_sign::Result<crate::sign::VerifyOutcome> {
            *self.dict.lock().unwrap() = metadata.cloned();
            *self.context.lock().unwrap() = context.iter().map(|d| (*d).clone()).collect();
            let mut outcome = crate::sign::VerifyOutcome::default();
            outcome.crls = self.crls.clone();
            Ok(outcome)
        }

        fn x509_crl_cache_dirs(&self, _metadata: Option<&Value>) -> Vec<String> {
            self.crls
                .iter()
                .filter_map(|crl| Some(ostrya_sign::x509_crl_cache_name(crl)?.0))
                .collect()
        }
    }

    /// Returns a dict with two spki blobs, the chains `chains`, and the CRLs
    /// `crls`.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    fn chained_dict(chains: Vec<Value>, crls: Vec<Vec<u8>>) -> Value {
        use crate::sign::{X509_CHAINS_KEY, X509_CRLS_KEY, append_signature};

        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, SPKI_METADATA_KEY, vec![9; 64]).unwrap();
        append_signature(&mut dict, SPKI_METADATA_KEY, vec![8; 64]).unwrap();
        let Value::Array(entries) = &mut dict else {
            unreachable!()
        };
        if !chains.is_empty() {
            entries.push(Value::Tuple(vec![
                Value::Str(X509_CHAINS_KEY.into()),
                Value::variant(
                    Type::array(Type::array(Type::array(Type::Byte))),
                    Value::Array(chains),
                ),
            ]));
        }
        entries.push(Value::Tuple(vec![
            Value::Str(X509_CRLS_KEY.into()),
            Value::variant(
                Type::array(Type::array(Type::Byte)),
                Value::Array(crls.into_iter().map(Value::Bytes).collect()),
            ),
        ]));
        dict
    }

    /// Returns the DER of the CRL of the X.509 fixture file `name`.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    fn fixture_crl(name: &str) -> Vec<u8> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/x509")
            .join(name);
        crate::spki::x509_crls(&std::fs::read(path).unwrap(), name)
            .unwrap()
            .remove(0)
    }

    /// The pool job of a dict with a chain gets the CRLs of the dict, the
    /// CRLs of the cache, and the context dicts of the scope, and writes the
    /// CRLs of the verifier to the cache of a caching scope alone. A dict
    /// with no chain reads no cache and writes nothing. A verifier that names
    /// no candidate directory gets no CRL of the cache.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    #[test]
    fn the_pool_job_reads_and_writes_the_crl_cache_for_a_chain() {
        let newer = crate::sign::X509KeptCrl {
            der: fixture_crl("intermediate-2.crl.pem"),
            signer: b"the key of the intermediate".to_vec(),
        };
        let dirs = [ostrya_sign::x509_crl_cache_name(&newer).unwrap().0];
        let newer_der = newer.der.clone();
        let older = fixture_crl("intermediate.crl.pem");
        let root = fixture_crl("root.crl.pem");
        with_repo(async |repo| {
            let keeping = Arc::new(Keeping {
                crls: vec![newer.clone()],
                ..Keeping::default()
            });
            let policy = Policy::from_axes(None, Some(vec![keeping.clone()]));
            let chain = Value::Array(vec![Value::Bytes(vec![1, 2])]);
            let dict = chained_dict(vec![chain], vec![older.clone()]);
            let context = Arc::new(crate::sign::crl_cache::dicts(vec![root.clone()]).remove(0));

            // A scope that reads alone writes nothing.
            let reading = CrlScope::reading(repo).with_context(Arc::clone(&context));
            let _ = policy.check("commit", PAYLOAD, Some(&dict), &reading).await;
            let kept = keeping.dict.lock().unwrap().take().unwrap();
            assert_eq!(ostrya_sign::x509_crls_in(&kept), [&older[..]]);
            assert_eq!(*keeping.context.lock().unwrap(), [(*context).clone()]);
            assert!(
                crate::sign::crl_cache::read(repo.root_dir(), &dirs)
                    .unwrap()
                    .is_empty()
            );

            // A caching scope writes the CRLs of the verifier, also for a
            // refused commit, and the next check reads them before the
            // context dicts.
            let err = policy
                .check("commit", PAYLOAD, Some(&dict), &CrlScope::caching(repo))
                .await
                .unwrap_err();
            assert!(matches!(err, Error::Signature(_)), "{err}");
            assert_eq!(
                crate::sign::crl_cache::read(repo.root_dir(), &dirs).unwrap(),
                std::slice::from_ref(&newer_der)
            );
            let _ = policy.check("commit", PAYLOAD, Some(&dict), &reading).await;
            assert_eq!(
                *keeping.context.lock().unwrap(),
                [
                    crate::sign::crl_cache::dicts(vec![newer_der.clone()]).remove(0),
                    (*context).clone()
                ]
            );
            let unnamed = Arc::new(Keeping::default());
            let unnamed_policy = Policy::from_axes(None, Some(vec![unnamed.clone()]));
            let _ = unnamed_policy
                .check("commit", PAYLOAD, Some(&dict), &reading)
                .await;
            assert_eq!(*unnamed.context.lock().unwrap(), [(*context).clone()]);

            // A dict with no chain gets no CRL and no context dict.
            let plain = chained_dict(Vec::new(), vec![older.clone()]);
            let _ = policy
                .check("commit", PAYLOAD, Some(&plain), &reading)
                .await;
            let kept = keeping.dict.lock().unwrap().take().unwrap();
            assert!(ostrya_sign::x509_crls_in(&kept).is_empty());
            assert!(keeping.context.lock().unwrap().is_empty());
        });
    }

    /// The pool job of an axis gets the blobs of its verifiers and the
    /// chains that `x509_chains_in` gives, in the types of a signature dict.
    /// A verifier reads the same blobs and chains from it as from the dict
    /// of the payload.
    #[cfg(all(feature = "sign-spki", feature = "sign-x509"))]
    #[test]
    fn the_dict_of_the_pool_job_holds_the_blobs_and_the_chains_it_reads() {
        use crate::sign::{X509_CHAINS_KEY, append_signature};

        let keeping = Arc::new(Keeping::default());
        let policy = Policy::from_axes(None, Some(vec![keeping.clone()]));
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, SPKI_METADATA_KEY, vec![9; 64]).unwrap();
        append_signature(&mut dict, SPKI_METADATA_KEY, vec![8; 64]).unwrap();
        append_signature(&mut dict, "ostree.sign.other", vec![7; 64]).unwrap();
        let chain = |n: usize| Value::Array(vec![Value::Bytes(vec![1, 2]); n]);
        let Value::Array(entries) = &mut dict else {
            unreachable!()
        };
        entries.push(Value::Tuple(vec![
            Value::Str(X509_CHAINS_KEY.into()),
            Value::variant(
                Type::array(Type::array(Type::array(Type::Byte))),
                Value::Array(vec![chain(1), chain(9), chain(2)]),
            ),
        ]));
        let _ =
            ostrya_rt::block_on(policy.check("commit", PAYLOAD, Some(&dict), &CrlScope::default()));
        let kept = keeping.dict.lock().unwrap().take().unwrap();
        assert_eq!(
            ostrya_sign::signatures_in(&kept, SPKI_METADATA_KEY).unwrap(),
            [&[9; 64][..], &[8; 64][..]]
        );
        assert!(kept.dict_get("ostree.sign.other").is_none());
        let (ty, _) = kept
            .dict_get(SPKI_METADATA_KEY)
            .unwrap()
            .as_variant()
            .unwrap();
        assert_eq!(ty.signature(), "aay");
        let chains = ostrya_sign::x509_chains_in(&kept);
        assert_eq!(chains.len(), 2);
        assert_eq!(chains, ostrya_sign::x509_chains_in(&dict));
    }

    /// A verifier that refuses each blob, with the detail `<key> <n>` for
    /// the blob `n`.
    struct Detailing {
        key: &'static str,
    }

    impl Verifier for Detailing {
        fn metadata_key(&self) -> &str {
            self.key
        }

        fn verify(
            &self,
            _data: &[u8],
            signatures: &[Vec<u8>],
        ) -> ostrya_sign::Result<crate::sign::VerifyOutcome> {
            let mut outcome = crate::sign::VerifyOutcome::default();
            for n in 0..signatures.len() {
                let mut info = crate::sign::SignatureInfo::default();
                info.key_missing = true;
                info.detail = Some(format!("{} {n}", self.key));
                outcome.signatures.push(info);
            }
            Ok(outcome)
        }
    }

    /// The refusal of an axis holds the details of the first 4 blobs that
    /// have one, across the verifiers of the axis, in order. A refusal with
    /// no detail keeps its text.
    #[test]
    fn the_refusal_of_an_axis_holds_at_most_four_details() {
        use crate::sign::append_signature;

        let policy = Policy::from_axes(
            None,
            Some(vec![
                Arc::new(Detailing {
                    key: "ostree.sign.ed25519",
                }),
                Arc::new(Detailing {
                    key: "ostree.sign.spki",
                }),
            ]),
        );
        let mut dict = Value::Array(Vec::new());
        for blob in 0..3 {
            append_signature(&mut dict, "ostree.sign.ed25519", vec![blob]).unwrap();
            append_signature(&mut dict, "ostree.sign.spki", vec![blob]).unwrap();
        }
        let err = ostrya_rt::block_on(policy.check(
            "commit c",
            PAYLOAD,
            Some(&dict),
            &CrlScope::default(),
        ))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: commit c: no sign-api signature is from a trusted key: \
             ostree.sign.ed25519 0; ostree.sign.ed25519 1; ostree.sign.ed25519 2; \
             ostree.sign.spki 0"
        );
        let policy = Policy::from_axes(
            None,
            Some(vec![Arc::new(
                Ed25519Verifier::new([base64::decode(PUBLIC_B64).unwrap()], Vec::<&[u8]>::new())
                    .unwrap(),
            )]),
        );
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.ed25519", vec![7; 64]).unwrap();
        let err = ostrya_rt::block_on(policy.check(
            "commit c",
            PAYLOAD,
            Some(&dict),
            &CrlScope::default(),
        ))
        .unwrap_err();
        assert_eq!(
            err.to_string(),
            "signature: commit c: no sign-api signature is from a trusted key"
        );
    }

    /// An axis whose verifiers find no blob calls no verifier, and the check
    /// refuses the payload as unsigned.
    #[test]
    fn an_axis_with_no_blob_calls_no_verifier() {
        use crate::verify::trust::tests::{ThreadRecorder, dict_with};

        let first = ThreadRecorder::new("ostree.sign.ed25519");
        let second = ThreadRecorder::new("ostree.sign.spki");
        let policy = Policy::from_axes(
            None,
            Some(vec![Arc::new(first.clone()), Arc::new(second.clone())]),
        );
        let dict = dict_with("ostree.sign.other", vec![7; 64]);
        let err =
            ostrya_rt::block_on(policy.check("commit", PAYLOAD, Some(&dict), &CrlScope::default()))
                .unwrap_err();
        assert!(
            err.to_string()
                .contains("sign-api verification is enabled, but it carries no signature"),
            "{err}"
        );
        assert!(first.threads().is_empty());
        assert!(second.threads().is_empty());
    }

    /// The verifiers of an axis run in one call on the blocking pool. One poll
    /// of the check gives a verifier that rejects its blobs and the verifier
    /// after it to the pool.
    #[test]
    fn the_verifiers_of_an_axis_run_in_one_call() {
        use std::task::Poll;
        use std::time::{Duration, Instant};

        use crate::sign::append_signature;
        use crate::verify::trust::tests::ThreadRecorder;

        let rejecting = ThreadRecorder::rejecting("ostree.sign.ed25519");
        let accepting = ThreadRecorder::new("ostree.sign.spki");
        let policy = Policy::from_axes(
            None,
            Some(vec![
                Arc::new(rejecting.clone()),
                Arc::new(accepting.clone()),
            ]),
        );
        let mut dict = Value::Array(Vec::new());
        append_signature(&mut dict, "ostree.sign.ed25519", vec![7; 64]).unwrap();
        append_signature(&mut dict, "ostree.sign.spki", vec![9; 64]).unwrap();
        let crls = CrlScope::default();
        ostrya_rt::block_on(async {
            let mut check = std::pin::pin!(policy.check("commit", PAYLOAD, Some(&dict), &crls));
            // The test does not poll the check again before the accepting
            // verifier runs. Thus the one poll gives each verifier of the
            // axis to the pool.
            let first = std::future::poll_fn(|cx| Poll::Ready(check.as_mut().poll(cx))).await;
            match first {
                Poll::Ready(result) => {
                    result.unwrap();
                    assert_eq!(accepting.threads().len(), 1);
                }
                Poll::Pending => {
                    let deadline = Instant::now() + Duration::from_secs(5);
                    while accepting.threads().is_empty() && Instant::now() < deadline {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    assert_eq!(accepting.threads().len(), 1);
                    check.await.unwrap();
                }
            }
        });
        rejecting.assert_one_foreign_call();
        accepting.assert_one_foreign_call();
    }

    /// `TrustedKeys::new` refuses a dummy verifier, alone and next to a real
    /// engine.
    #[test]
    fn explicit_keys_refuse_the_dummy_engine() {
        let dummy = || -> Arc<dyn Verifier> { Arc::new(crate::sign::DummyVerifier::new([b"k"])) };
        let ed25519: Arc<dyn Verifier> = Arc::new(
            Ed25519Verifier::new([base64::decode(PUBLIC_B64).unwrap()], Vec::<Vec<u8>>::new())
                .unwrap(),
        );
        for sign in [vec![dummy()], vec![ed25519, dummy()]] {
            let err = TrustedKeys::new(sign).unwrap_err();
            assert!(
                matches!(&err, Error::InvalidFormat(m) if m.contains("dummy verifier")),
                "{err}"
            );
        }
    }

    /// `sign-verify=true` names the engines of this build. It never names the
    /// dummy engine, because the dummy signature is its key.
    #[test]
    fn all_engines_excludes_the_dummy_engine() {
        assert!(ALL_ENGINES.contains(&"ed25519"));
        assert!(!ALL_ENGINES.contains(&"dummy"));
    }

    /// `sign_verifier` refuses by name an engine that no build verifies with.
    /// For an engine that no source holds a key for, it reports no key. The
    /// policy reads that report to refuse an engine that it names by hand.
    #[test]
    fn unknown_engines_and_empty_key_sets_are_told_apart() {
        with_repo(async |repo| {
            let Err(err) = sign_verifier(repo, "nosuchengine", &NO_SECTION).await else {
                panic!("an engine this build has no verifier for is refused");
            };
            assert!(
                err.to_string().contains("not one this build verifies with"),
                "{err}"
            );
            // There is no remote section. On a host with no key store of its
            // own, the engine has no key at all.
            if crate::sign::load_sign_keys("ed25519")
                .unwrap()
                .trusted
                .is_empty()
            {
                assert!(
                    sign_verifier(repo, "ed25519", &NO_SECTION)
                        .await
                        .unwrap()
                        .is_none()
                );
            }
        });
    }

    /// `sign_verifier` refuses a configuration that names the dummy engine, by
    /// that name. The dummy signature is the bytes of the dummy key. A commit
    /// verified against it passes a verification that reads no key.
    #[test]
    fn the_dummy_engine_is_refused_by_name() {
        with_repo(async |repo| {
            let Err(err) = sign_verifier(repo, "dummy", &NO_SECTION).await else {
                panic!("a configuration naming the dummy engine is refused");
            };
            assert!(
                err.to_string().contains("not one this build verifies with"),
                "{err}"
            );
        });
    }

    /// If the store revokes the only key of an engine, the engine has no key at
    /// all. The set of keys that is left after the revoked set applies decides.
    ///
    /// The policy then reports the engine. It refuses an engine that the
    /// configuration names by hand. It skips an engine that it reached through
    /// a value that names every engine. No commit goes to a verifier that
    /// trusts nothing.
    ///
    /// The test makes the decision at this level because the revoked set comes
    /// from the system key store. The store is under `/etc/ostree` and
    /// `/usr/share/ostree`, and a test cannot write there.
    #[test]
    fn a_revoked_key_leaves_the_engine_without_a_key() {
        const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
        let key = base64::decode(PUBLIC_B64).unwrap();

        let held = SignKeys {
            trusted: vec![key.clone()],
            revoked: Vec::new(),
        };
        assert!(
            build_verifier(Engine::Ed25519, engine_keys(held, None))
                .unwrap()
                .is_some(),
            "a key no source revokes builds a verifier"
        );

        let revoked = SignKeys {
            trusted: vec![key.clone()],
            revoked: vec![key],
        };
        assert!(
            build_verifier(Engine::Ed25519, engine_keys(revoked, None))
                .unwrap()
                .is_none(),
            "the engine's only key is revoked, so the engine has no key"
        );
    }

    /// A build without the path check refuses the X.509 keys of the spki
    /// engine of a remote, before it reads a file, so it never passes a
    /// commit that it did not check. A build with the path check builds the
    /// engine from an anchor alone.
    #[cfg(feature = "sign-spki")]
    #[test]
    fn the_x509_keys_of_a_remote_need_the_path_check() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-x509-build-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let ca = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/x509/root.pem");
        let config = crate::config::RepoConfig::parse(&format!(
            "[core]\nrepo_version=1\nmode=archive\n\
             [remote \"origin\"]\nurl=http://localhost/\nsign-verify=spki\n\
             verification-spki-ca-file={}\nverification-spki-identity=*\n",
            ca.display()
        ))
        .unwrap();
        let section = config.section::<remote::Group>("origin");
        let roots = [dir.to_str().unwrap()];
        let result = ostrya_rt::block_on(async {
            let repo = Repo::create(
                &dir.join("repo"),
                crate::CreateOptions::new(crate::RepoMode::Archive),
            )
            .await
            .unwrap();
            let source = KeySource::Remote {
                name: "origin",
                section: section.as_ref(),
                repo_keyring: true,
                system_keys: true,
                roots: &roots,
                check: X509Check::Admission,
                best_effort: false,
            };
            let sign = SignVerify::Engines(vec!["spki".to_owned()]);
            build_policy(&repo, &source, &mut Verifiers::default(), false, &sign)
                .await
                .map(|policy| policy.sign_axis().map(<[_]>::len))
        });
        std::fs::remove_dir_all(&dir).unwrap();
        #[cfg(feature = "sign-x509")]
        assert_eq!(result.unwrap(), Some(1));
        #[cfg(not(feature = "sign-x509"))]
        assert!(
            matches!(&result, Err(Error::Unsupported(m))
                if m == "remote 'origin' sets an X.509 trust of the spki engine, which this \
                         build has no path check for; build with the sign-x509 feature"),
            "{result:?}"
        );
    }

    /// An engine that the value names twice builds one verifier, so each
    /// signature gets one verification against the keys of that engine.
    /// `ostrya remote add` writes such a value for an engine given twice.
    #[test]
    fn a_repeated_engine_name_builds_one_verifier() {
        use crate::{CreateOptions, RepoMode};

        const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
        let config = crate::config::RepoConfig::parse(&format!(
            "[core]\nrepo_version=1\nmode=archive\n\
             [remote \"origin\"]\nurl=http://localhost/\n\
             sign-verify=ed25519,ed25519\nverification-ed25519-key={PUBLIC_B64}\n"
        ))
        .unwrap();
        let section = config.section::<remote::Group>("origin");
        let sign = section
            .as_ref()
            .unwrap()
            .get::<remote::SignVerify>()
            .unwrap();
        assert_eq!(
            sign,
            SignVerify::Engines(vec!["ed25519".to_owned(), "ed25519".to_owned()]),
            "the configured value names the engine twice"
        );

        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-repeat-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            let mut cache = Verifiers::default();
            let source = KeySource::Remote {
                name: "origin",
                section: section.as_ref(),
                repo_keyring: true,
                system_keys: true,
                roots: &SYSTEM_KEY_ROOTS,
                check: X509Check::Admission,
                best_effort: false,
            };
            build_policy(&repo, &source, &mut cache, false, &sign).await
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let policy = outcome.expect("the configured key builds a policy");
        let verifiers = policy.sign.expect("the sign-api axis applies");
        assert_eq!(verifiers.len(), 1, "the repeated name holds one verifier");
    }

    /// The two targets of one pull share the verifier that both ask for. The
    /// cache reads the key sources of an engine once and hands out the same
    /// verifier again.
    #[test]
    fn an_engine_is_read_once_for_both_targets() {
        const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";
        let config = crate::config::RepoConfig::parse(&format!(
            "[core]\nrepo_version=1\nmode=archive\n\
             [remote \"origin\"]\nurl=http://localhost/\n\
             verification-ed25519-key={PUBLIC_B64}\n"
        ))
        .unwrap();
        let section = config.section::<remote::Group>("origin");
        with_repo(async |repo| {
            let source = KeySource::Remote {
                name: "origin",
                section: section.as_ref(),
                repo_keyring: true,
                system_keys: true,
                roots: &SYSTEM_KEY_ROOTS,
                check: X509Check::Admission,
                best_effort: false,
            };
            let mut cache = Verifiers::default();
            let first = cache.sign(repo, "ed25519", &source).await.unwrap();
            let second = cache.sign(repo, "ed25519", &source).await.unwrap();
            let (Some(first), Some(second)) = (first, second) else {
                panic!("the configured key builds a verifier");
            };
            assert!(Arc::ptr_eq(&first, &second));
            assert_eq!(cache.sign.len(), 1);
        });
    }

    /// A pull from a remote with a trust group builds the commit policy from
    /// the group and the summary policy from the remote, and the two share no
    /// verifier. The group trusts key A, and the remote trusts key B for the
    /// summary: the commit policy refuses B, and the summary policy refuses A.
    #[test]
    fn a_trust_group_and_the_remote_share_no_verifier() {
        use crate::{CreateOptions, RepoMode};

        const OTHER_SECRET_B64: &str = "5ILWxT+l9G/u3h0BptRpmSi35C9uog7YDdD+Fp1Xk+Hz52p0NlYh6xBA73kJEJKhKbbnjcE0rsWA5XA/K5Sq5Q==";
        const OTHER_PUBLIC_B64: &str = "8+dqdDZWIesQQO95CRCSoSm2543BNK7FgOVwPyuUquU=";
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-trust-split-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let group_key = ed25519_signed(SECRET_B64);
        let remote_key = ed25519_signed(OTHER_SECRET_B64);
        let outcome = ostrya_rt::block_on(async {
            drop(
                Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                    .await
                    .unwrap(),
            );
            let config = root.join("config");
            let mut text = std::fs::read_to_string(&config).unwrap();
            text.push_str(&format!(
                "\n[remote \"origin\"]\nurl=http://localhost/\ngpg-verify=false\ntrust=t\n\
                 sign-verify-summary=ed25519\nverification-ed25519-key={OTHER_PUBLIC_B64}\n\
                 [ex-ostrya trust \"t\"]\nsign-verify=ed25519\n\
                 verification-ed25519-key={PUBLIC_B64}\n"
            ));
            std::fs::write(&config, text).unwrap();
            let repo = Repo::open(&root).await.unwrap();
            let trust = PullTrust::from_remote(&repo, "origin", &PullVerify::default())
                .await
                .unwrap();
            let (commit, summary) = trust.into_policies();
            (
                commit
                    .check("commit", PAYLOAD, Some(&group_key), &CrlScope::default())
                    .await,
                commit
                    .check("commit", PAYLOAD, Some(&remote_key), &CrlScope::default())
                    .await,
                summary
                    .check("summary", PAYLOAD, Some(&remote_key), &CrlScope::default())
                    .await,
                summary
                    .check("summary", PAYLOAD, Some(&group_key), &CrlScope::default())
                    .await,
            )
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let (commit_a, commit_b, summary_b, summary_a) = outcome;
        commit_a.expect("the commit policy trusts the key of the group");
        let err = commit_b.expect_err("the commit policy does not trust the remote key");
        assert!(err.to_string().contains("is from a trusted key"), "{err}");
        summary_b.expect("the summary policy trusts the key of the remote");
        let err = summary_a.expect_err("the summary policy does not trust the group key");
        assert!(err.to_string().contains("is from a trusted key"), "{err}");
    }

    /// A relative `verification-ed25519-file` in `config` is relative to the
    /// repository root, and not to the working directory.
    #[test]
    fn a_relative_key_file_is_relative_to_the_repository_root() {
        let keyfile = ostrya_core::KeyFile::parse(
            "[remote \"o\"]\nverification-ed25519-file=keys/o.ed25519\n",
        )
        .unwrap();
        let section = Section::<remote::Group>::from_parts(&keyfile, "remote \"o\"", None);
        let source = KeySource::Remote {
            name: "o",
            section: Some(&section),
            repo_keyring: false,
            system_keys: false,
            roots: &SYSTEM_KEY_ROOTS,
            check: X509Check::Admission,
            best_effort: false,
        };
        let (absent, present) = with_repo(async |repo| {
            let absent = sign_keys(repo, "ed25519", &source).await;
            std::fs::create_dir(repo.path().join("keys")).unwrap();
            std::fs::write(
                repo.path().join("keys/o.ed25519"),
                format!("{PUBLIC_B64}\n"),
            )
            .unwrap();
            (absent, sign_keys(repo, "ed25519", &source).await)
        });
        assert!(
            matches!(&absent, Err(Error::Signature(m))
                if m.starts_with("the 'ed25519' key file 'keys/o.ed25519' does not exist")),
            "{:?}",
            absent.err()
        );
        let keys = present.unwrap().expect("the key file holds a key");
        assert_eq!(keys.keys.trusted, [base64::decode(PUBLIC_B64).unwrap()]);
    }

    /// `read_verification_file` refuses a key file over the ceiling by its own
    /// name, so the size of the file cannot decide an allocation.
    #[test]
    fn an_oversized_key_file_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-keyfile-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.ed25519");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(MAX_KEY_FILE + 1)
            .unwrap();
        let outcome = key_file("ed25519", &path);
        std::fs::remove_dir_all(&dir).unwrap();
        let err = outcome.expect_err("a key file over the ceiling has to be refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("keys.ed25519") && m.contains("ceiling")),
            "{err}"
        );
    }

    /// `gpg_verifier` refuses a repository keyring over the ceiling by its own
    /// name. A read of the part that the ceiling admits gives the pull a
    /// trusted set that the operator never put there. No message reports it.
    #[cfg(feature = "verify-gpg")]
    #[test]
    fn an_oversized_repository_keyring_is_refused_by_name() {
        use crate::{CreateOptions, RepoMode};
        use ostrya_sign::MAX_KEYRING;

        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-keyring-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            std::fs::File::create(root.join("origin.trustedkeys.gpg"))
                .unwrap()
                .set_len(MAX_KEYRING + 1)
                .unwrap();
            gpg_verifier(&repo, &NO_SECTION).await.map(|_| ())
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let err = outcome.expect_err("a keyring over the ceiling has to be refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("origin.trustedkeys.gpg")
                && m.contains("ceiling")),
            "{err}"
        );
    }

    /// `gpg_verifier` refuses a fifo at the name of a repository keyring, by
    /// that name. A read of a fifo returns what its writers sent, so a pull
    /// that reads one takes its trusted set from them. The open uses
    /// `NONBLOCK`, so it does not wait for a writer. The read refuses the file
    /// kind before it reads a byte.
    #[cfg(feature = "verify-gpg")]
    #[test]
    fn a_fifo_repository_keyring_is_refused_by_name() {
        use crate::{CreateOptions, RepoMode};

        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-keyfifo-repo-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            rustix::fs::mknodat(
                rustix::fs::CWD,
                root.join("origin.trustedkeys.gpg"),
                FileType::Fifo,
                Mode::from_raw_mode(0o600),
                0,
            )
            .unwrap();
            gpg_verifier(&repo, &NO_SECTION).await.map(|_| ())
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let err = outcome.expect_err("a fifo at a keyring's name has to be refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("origin.trustedkeys.gpg")
                && m.contains("regular file")),
            "{err}"
        );
    }

    /// `read_verification_file` refuses a fifo at the name of a key file, by
    /// that name. A blocking read of a fifo holds the thread until a writer
    /// opens it. The length that a fifo reports is not the length of its
    /// content. The open uses `NONBLOCK`, so it does not wait for a writer. The
    /// read refuses the file kind before it reads a byte.
    #[test]
    fn a_fifo_key_file_is_refused_by_name() {
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-keyfifo-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("keys.ed25519");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &path,
            FileType::Fifo,
            Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let outcome = key_file("ed25519", &path);
        std::fs::remove_dir_all(&dir).unwrap();
        let err = outcome.expect_err("a fifo at a key file's name has to be refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("keys.ed25519")
                && m.contains("regular file")),
            "{err}"
        );
    }

    /// An empty `verification-ed25519-file` in a `.conf` file names no file,
    /// as the same value in `config` does, so the read gives the same refusal
    /// of an absent file. The case runs for each form of the remotes
    /// directory.
    #[test]
    fn an_empty_key_file_of_a_remotes_file_is_absent_as_in_config() {
        use crate::config::tests::repos_with_remotes_file;

        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-emptyfile-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let section = |name: &str| {
            format!("[remote \"{name}\"]\nurl=http://h/\nverification-ed25519-file=\n")
        };
        let repos = repos_with_remotes_file(&dir.join("repo"), &section("c"), &section("o"));
        let mut results = Vec::new();
        for repo in &repos {
            let read = |name: &str| {
                let remote = repo.config().section::<remote::Group>(name).unwrap();
                let path = remote
                    .key_path::<remote::VerificationEd25519File>()
                    .unwrap();
                read_sign_keys("ed25519", None, path, Some(repo), false).map(|_| ())
            };
            results.push((read("c"), read("o"), repo.remotes_dir().cloned()));
        }
        drop(repos);
        std::fs::remove_dir_all(&dir).unwrap();
        let expected = "the 'ed25519' key file '' does not exist";
        for (in_config, in_file, remotes_dir) in results {
            assert!(
                matches!(&in_config, Err(Error::Signature(m)) if m.starts_with(expected)),
                "{in_config:?}"
            );
            assert_eq!(
                in_file.map_err(|e| e.to_string()),
                in_config.map_err(|e| e.to_string()),
                "{remotes_dir:?}"
            );
        }
    }

    /// A `verification-spki-file` holds PEM `PUBLIC KEY` blocks. A file of
    /// base64 lines is refused by its name. An empty file adds no keys, so the
    /// engine has no key.
    #[cfg(feature = "sign-spki")]
    #[test]
    fn an_spki_key_file_holds_pem_blocks() {
        const SPKI_B64: &str = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE8X83xylD3ibci0xjFKMR4bwUtTU/\
                                YLloVEDxomUS2SHAfFnN3LHVVNYjok0Zm2RiiU7XpDnRAG1Ua8eR8SKbLQ==";
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-spkifile-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let write = |name: &str, text: &str| {
            let path = dir.join(name);
            std::fs::write(&path, text).unwrap();
            path.display().to_string()
        };
        let pem = write(
            "pem",
            &format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n{}\n-----END PUBLIC KEY-----\n",
                &SPKI_B64[..64],
                &SPKI_B64[64..]
            ),
        );
        let lines = write("lines", &format!("{SPKI_B64}\n"));
        let empty = write("empty", "");
        let read =
            |path: &str| read_sign_keys("spki", None, Some(KeyPath::caller(path)), None, false);
        let by_pem = read(&pem);
        let by_lines = read(&lines);
        let by_empty = read(&empty);
        std::fs::remove_dir_all(&dir).unwrap();

        let keys = by_pem.unwrap().expect("the PEM file holds a key");
        assert_eq!(keys.trusted, [base64::decode(SPKI_B64).unwrap()]);
        let err = by_lines.expect_err("a file of base64 lines has to be refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.ends_with(&format!(
                "the 'spki' key file '{lines}' holds no PEM PUBLIC KEY block"
            ))),
            "{err}"
        );
        assert!(by_empty.unwrap().is_none());
    }

    /// An inline `verification-spki-key` and a PEM `verification-spki-file`
    /// add their keys together. A signature of each key verifies.
    #[cfg(feature = "sign-spki")]
    #[test]
    fn an_spki_inline_key_and_key_file_are_both_trusted() {
        use crate::sign::Signer;
        use crate::spki::SpkiSigner;

        let inline = SpkiSigner::from_base64(SPKI_SECRET_A).unwrap();
        let in_file = SpkiSigner::from_base64(SPKI_SECRET_B).unwrap();
        let b64 = base64::encode(&in_file.public_key_der());
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-spkiboth-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pem");
        std::fs::write(
            &path,
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                lines.join("\n")
            ),
        )
        .unwrap();
        let read = read_sign_keys(
            "spki",
            Some(base64::encode(&inline.public_key_der())),
            Some(KeyPath::caller(&path)),
            None,
            false,
        );
        std::fs::remove_dir_all(&dir).unwrap();

        let keys = read.unwrap().expect("both sources hold a key");
        assert_eq!(
            keys.trusted,
            [inline.public_key_der(), in_file.public_key_der()]
        );
        let verifier = build_verifier(Engine::Spki, engine_keys(keys, None))
            .unwrap()
            .unwrap();
        for signer in [&inline, &in_file] {
            let signature = ostrya_rt::block_on(signer.sign(PAYLOAD)).unwrap();
            let outcome = verifier.verify(PAYLOAD, &[signature]).unwrap();
            assert!(outcome.valid);
        }
    }

    /// An inline `verification-spki-key` is the base64 of a
    /// SubjectPublicKeyInfo DER, and it can hold line breaks. A SEC1 point,
    /// the base64 of the PEM text, and a PKCS#8 secret key are refused when
    /// the verifier is built.
    #[cfg(feature = "sign-spki")]
    #[test]
    fn an_spki_inline_key_is_a_subject_public_key_info() {
        use crate::spki::SpkiSigner;

        let der = SpkiSigner::from_base64(SPKI_SECRET_A)
            .unwrap()
            .public_key_der();
        let b64 = base64::encode(&der);
        let (head, tail) = b64.split_at(64);
        for inline in [
            b64.clone(),
            format!("{head}\n{tail}\n"),
            format!("{head}\r\n{tail}\r\n"),
            format!(" {head}\t{tail} "),
        ] {
            let keys = read_sign_keys("spki", Some(inline), None, None, false)
                .unwrap()
                .expect("the inline key is a key");
            assert_eq!(keys.trusted, std::slice::from_ref(&der));
            assert!(
                build_verifier(Engine::Spki, engine_keys(keys, None))
                    .unwrap()
                    .is_some()
            );
        }

        let pem = format!("-----BEGIN PUBLIC KEY-----\n{head}\n{tail}\n-----END PUBLIC KEY-----\n");
        let point = der[der.len() - 65..].to_vec();
        let secret = base64::decode(SPKI_SECRET_A).unwrap();
        for bytes in [point, pem.into_bytes(), secret] {
            let keys = read_sign_keys("spki", Some(base64::encode(&bytes)), None, None, false)
                .unwrap()
                .expect("the inline key decodes");
            match build_verifier(Engine::Spki, engine_keys(keys, None)) {
                Err(Error::Signature(m)) => {
                    assert_eq!(m, "spki public key: expected SubjectPublicKeyInfo DER");
                }
                Err(other) => panic!("not a signature error: {other}"),
                Ok(_) => panic!("the key has to be refused"),
            }
        }

        // An ed25519 inline key keeps its strict decode, with no white space
        // inside the key.
        let (a, b) = PUBLIC_B64.split_at(20);
        assert!(read_sign_keys("ed25519", Some(format!("{a}\n{b}")), None, None, false).is_err());
    }

    /// The trust source reads the `verification-*` keys of its group. The
    /// remote keys of the same name do not reach it. The trust source has no
    /// X.509 keys, and reads no directory of the system key store. A remote
    /// source reads the system key store.
    #[test]
    fn trust_source_reads_its_own_group() {
        let keyfile = ostrya_core::KeyFile::parse(
            "[remote \"t\"]\nverification-ed25519-key=REMOTE\n\
             [ex-ostrya trust \"t\"]\nverification-ed25519-key=INLINE\n\
             verification-ed25519-file=/keys.ed25519\n",
        )
        .unwrap();
        let section = Section::<crate::config::trust::Group>::from_parts(
            &keyfile,
            "ex-ostrya trust \"t\"",
            None,
        );
        assert_eq!(section.name(), "t");
        let source = KeySource::Trust {
            name: "t",
            section: &section,
            check: X509Check::Admission,
            best_effort: false,
        };
        assert_eq!(
            source.verification_key("ed25519").unwrap().as_deref(),
            Some("INLINE")
        );
        assert_eq!(
            source.verification_file("ed25519").unwrap(),
            Some(KeyPath {
                value: "/keys.ed25519".into(),
                origin: crate::config::KeyOrigin::Config,
            })
        );
        assert_eq!(source.verification_key("spki").unwrap(), None);
        assert!(source.x509_source().unwrap().is_none());
        assert!(!source.system_store());
        assert!(source.roots().is_empty());
        assert!(NO_SECTION.system_store());
    }

    /// A remote source without the repository keyring does not open
    /// `<repo>/<remote>.trustedkeys.gpg`. A keyring there over the ceiling,
    /// which the pull refuses, does not reach the build.
    #[cfg(feature = "verify-gpg")]
    #[test]
    fn a_source_without_the_repository_keyring_does_not_read_it() {
        use crate::{CreateOptions, RepoMode};
        use ostrya_sign::MAX_KEYRING;

        let dir = std::env::temp_dir().join(format!(
            "ostrya-verify-nokeyring-{}-{}",
            std::process::id(),
            crate::write::unique()
        ));
        let root = dir.join("repo");
        std::fs::create_dir_all(&dir).unwrap();
        let outcome = ostrya_rt::block_on(async {
            let repo = Repo::create(&root, CreateOptions::new(RepoMode::Archive))
                .await
                .unwrap();
            std::fs::File::create(root.join("origin.trustedkeys.gpg"))
                .unwrap()
                .set_len(MAX_KEYRING + 1)
                .unwrap();
            let without = KeySource::Remote {
                name: "origin",
                section: None,
                repo_keyring: false,
                system_keys: true,
                roots: &SYSTEM_KEY_ROOTS,
                check: X509Check::Admission,
                best_effort: false,
            };
            (
                gpg_verifier(&repo, &without).await.map(|_| ()),
                gpg_verifier(&repo, &NO_SECTION).await.map(|_| ()),
            )
        });
        std::fs::remove_dir_all(&dir).unwrap();
        let (without, with) = outcome;
        without.expect("the repository keyring is not read");
        let err = with.expect_err("the repository keyring is read, and refused");
        assert!(
            matches!(&err, Error::Signature(m) if m.contains("origin.trustedkeys.gpg")),
            "{err}"
        );
    }
}
