//! The engine-agnostic signing surface.

use std::future::Future;
use std::pin::Pin;

use crate::{Result, X509Attachments};

/// The boxed future that [`Signer::sign`] returns.
///
/// The future is boxed so that `Signer` stays dyn-compatible. As a result,
/// `Repo::sign_commit` of the `ostrya` crate can take `&dyn Signer`. Each
/// engine decides internally if it moves heavy work to the blocking pool.
pub type SignFuture<'a> = Pin<Box<dyn Future<Output = Result<Vec<u8>>> + Send + 'a>>;

/// An engine that produces a detached signature over an opaque payload.
pub trait Signer: Send + Sync {
    /// Returns the short name of the engine.
    ///
    /// The engines of this crate use the names `"ed25519"`, `"spki"`,
    /// `"gpg"`, and `"dummy"`.
    fn name(&self) -> &str;

    /// Returns the key of the engine in the detached-metadata dict.
    ///
    /// The signatures of the engine go under this key, for example
    /// `"ostree.sign.dummy"`. A caller passes the key to [`append_signature`].
    ///
    /// [`append_signature`]: crate::append_signature
    fn metadata_key(&self) -> &str;

    /// Signs `data` and returns one signature blob.
    ///
    /// For a commit, `data` is the serialized commit object. These bytes are
    /// the normal-form GVariant bytes that give the commit checksum.
    ///
    /// # Errors
    ///
    /// - [`Error::Signature`] if the engine cannot make a signature.
    ///
    /// The dummy and ed25519 engines never return an error. The spki engine
    /// returns an error for an RSA key if the check of the private-key
    /// operation fails. The `GpgSigner` type states its failure conditions.
    ///
    /// [`Error::Signature`]: crate::Error::Signature
    fn sign<'a>(&'a self, data: &'a [u8]) -> SignFuture<'a>;

    /// Returns the X.509 certificate chains and the CRLs that each signature
    /// of this signer carries.
    ///
    /// A writer appends the signature of [`sign`](Self::sign) under
    /// [`metadata_key`](Self::metadata_key) with [`append_signature`], and
    /// then appends these attachments with [`append_x509`]. The default gives
    /// `None`. With the features `x509` and `spki`, `X509ChainSigner` gives
    /// its chains and its CRLs.
    ///
    /// [`append_signature`]: crate::append_signature
    /// [`append_x509`]: crate::append_x509
    fn x509_attachments(&self) -> Option<&X509Attachments> {
        None
    }
}

/// An engine that verifies detached signatures over an opaque payload.
pub trait Verifier: Send + Sync {
    /// Returns the key in the detached-metadata dict that holds the signatures.
    ///
    /// The value of this key is an `aay`, and each `ay` element is one
    /// signature blob for this verifier.
    fn metadata_key(&self) -> &str;

    /// Verifies the blobs in `signatures` against `data`.
    ///
    /// The outcome is valid if at least one blob verifies. The outcome holds
    /// at least one [`SignatureInfo`] for each blob in
    /// [`VerifyOutcome::signatures`]. [`VerifyOutcome::signatures`] is empty
    /// only if `signatures` is empty.
    ///
    /// The verifier does its work in the call, and the call holds its thread
    /// for the time of the verification. The number of blobs and the length of
    /// `data` set this time. A caller on an async executor that verifies
    /// untrusted input runs the call on the blocking pool of its runtime. A
    /// program with no async runtime calls this method directly.
    ///
    /// # Errors
    ///
    /// - [`Error::Signature`] if the engine cannot do the verification.
    ///
    /// The dummy, ed25519, and spki engines never return an error. A blob that
    /// does not verify is an entry with `valid` set to `false` in the outcome.
    ///
    /// [`Error::Signature`]: crate::Error::Signature
    fn verify(&self, data: &[u8], signatures: &[Vec<u8>]) -> Result<VerifyOutcome>;
}

/// The result of the verification of a payload.
#[derive(Debug, Clone, Default)]
pub struct VerifyOutcome {
    /// `true` if at least one signature verified.
    ///
    /// [`Verifier::verify`] states the rule.
    pub valid: bool,
    /// At least one entry for each signature blob, in the order of the blobs.
    ///
    /// [`Verifier::verify`] states the rule.
    pub signatures: Vec<SignatureInfo>,
}

/// The result of the verification of one signature.
///
/// The fields mirror the documented GPG verify result. If an engine has no
/// value for a field, it leaves the field unset.
#[derive(Debug, Clone, Default)]
pub struct SignatureInfo {
    /// `true` if this signature verified.
    pub valid: bool,
    /// The fingerprint of the signing key, if the engine gives one.
    ///
    /// The GPG engine gives the fingerprint of the key in uppercase hex. The
    /// ed25519 engine and the spki engine give the SHA-256 of the
    /// SubjectPublicKeyInfo DER of the key in lowercase hex, for a valid
    /// signature alone. The two engines give the same value for one Ed25519
    /// key.
    pub fingerprint: Option<String>,
    /// The fingerprint of the primary key of the certificate of the signer.
    ///
    /// The GPG engine sets this field. If a subkey made the signature, this is
    /// the fingerprint of the primary key of the subkey. If the primary key
    /// made the signature, this value is equal to
    /// [`fingerprint`](Self::fingerprint). The other engines leave it unset.
    pub primary_fingerprint: Option<String>,
    /// The creation time of the signature in seconds since the Unix epoch.
    ///
    /// The value is `None` if the engine does not know the time.
    pub created: Option<u64>,
    /// The expiry time of the signature in seconds since the Unix epoch.
    ///
    /// The value is `None` if the signature has no expiry time.
    pub expires: Option<u64>,
    /// The expiry time of the signing key in seconds since the Unix epoch.
    ///
    /// An engine sets the value only if the key has an expiry time and this time
    /// is in the past. A verifier that skips the time checks also sets the
    /// value for a valid signature, as `GpgVerifier::with_ignore_time` states.
    pub key_expires: Option<u64>,
    /// `true` if the signing key is expired.
    ///
    /// An expired key makes the signature not valid, except in a verifier that
    /// skips the time checks (`GpgVerifier::with_ignore_time`). There, the
    /// field can be `true` for a valid signature.
    pub expired: bool,
    /// `true` if the signing key is revoked.
    pub revoked: bool,
    /// `true` if the signing key is not in the trusted set.
    ///
    /// The dummy, ed25519, and spki verifiers set this field to the opposite
    /// of [`valid`](Self::valid) for each blob. This also applies to a
    /// malformed blob.
    pub key_missing: bool,
    /// The name of the public-key algorithm, if the engine gives one.
    ///
    /// The GPG engine gives the algorithm of the key. The spki engine gives
    /// the key type, `p256`, `p384`, `ed25519`, or `rsa`, for a valid
    /// signature alone.
    pub pubkey_algorithm: Option<String>,
    /// The name of the digest algorithm, if the engine gives one (GPG).
    pub hash_algorithm: Option<String>,
    /// The user name of the signer, if the engine gives one.
    pub user_name: Option<String>,
    /// The email address of the signer, if the engine gives one.
    pub user_email: Option<String>,
}
