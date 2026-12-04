//! The engine-agnostic signing surface.

use std::future::Future;
use std::pin::Pin;

use ostrya_core::Value;
use ostrya_core::config::{ValueError, decode_string};

use crate::{Error, Result, X509Attachments};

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
    /// operation fails, and for an ML-DSA key or an SLH-DSA key if the random
    /// source of the operating system fails. The `GpgSigner` type states its failure
    /// conditions.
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

    /// Verifies the blobs of a detached-metadata dict against `data`.
    ///
    /// `metadata` is the `a{sv}` dict of the payload: the detached metadata
    /// of a commit, the `summary.sig` file, or the signatures of a signed
    /// static delta. `None` means that the payload carries no dict. The
    /// verifier reads its blobs under its
    /// [`metadata_key`](Self::metadata_key), with the rules and the cap of
    /// [`signatures_in`].
    ///
    /// `context` holds the dicts of other signed objects of the same
    /// operation, for example the `summary.sig` of a pull. A verifier reads
    /// no signature from them.
    ///
    /// The default reads the blobs with [`signatures_in`], copies them,
    /// calls [`verify`](Self::verify) with the copies, and ignores
    /// `context`. The ed25519, spki, and GPG verifiers of this crate override
    /// the method. They verify the blobs in the dict with no copy, and give
    /// the result of the default. The X.509 verifier of the spki engine,
    /// which `SpkiVerifier::with_x509` makes with the features `x509` and
    /// `spki`, also reads the X.509 certificate chains of the dict, under
    /// [`X509_CHAINS_KEY`](crate::X509_CHAINS_KEY), and the CRLs of the dict
    /// and of each dict of `context`, under
    /// [`X509_CRLS_KEY`](crate::X509_CRLS_KEY).
    ///
    /// The call holds its thread for the time of the verification, as
    /// [`verify`](Self::verify) states.
    ///
    /// # Errors
    ///
    /// - [`Error::Signature`] with the message of [`signatures_in`] if
    ///   `metadata` holds more than [`MAX_SIGNATURES_PER_ENGINE`] blobs under
    ///   the key of the verifier. The verifier then verifies no blob.
    /// - The errors of [`verify`](Self::verify).
    fn verify_metadata(
        &self,
        data: &[u8],
        metadata: Option<&Value>,
        context: &[&Value],
    ) -> Result<VerifyOutcome> {
        let _ = context;
        let blobs: Vec<Vec<u8>> = match metadata {
            Some(dict) => signatures_in(dict, self.metadata_key())?
                .into_iter()
                .map(<[u8]>::to_vec)
                .collect(),
            None => Vec::new(),
        };
        self.verify(data, &blobs)
    }

    /// Returns the names of the issuer directories in an X.509 CRL cache of
    /// the CRLs that a [`verify_metadata`](Self::verify_metadata) of
    /// `metadata` can select, each one time.
    ///
    /// Each name is the name of the CRLs of one candidate CRL signer, as
    /// `x509_crl_cache_name` gives it with the features `x509` and `spki`. A
    /// caller that keeps a CRL cache reads only these directories for the
    /// context dicts of the verify.
    ///
    /// The default gives no name. The X.509 verifier of the spki engine,
    /// which `SpkiVerifier::with_x509` makes with the features `x509` and
    /// `spki`, gives the name of each anchor and of each intermediate
    /// certificate of its trust, and of each certificate below the leaf
    /// certificate of each X.509 chain of `metadata`.
    fn x509_crl_cache_dirs(&self, metadata: Option<&Value>) -> Vec<String> {
        let _ = metadata;
        Vec::new()
    }
}

/// The number of signature blobs that a signature dict holds at most under
/// the key of one engine.
///
/// [`signatures_in`] refuses a dict with more blobs under the key, and so
/// does the default of [`Verifier::verify_metadata`]. The time of a
/// verification grows with the number of blobs, the number of trusted keys,
/// and the size of the payload, and the party that writes the dict sets the
/// number of blobs.
///
/// A GPG blob counts as one blob, also when it holds more than one signature
/// packet. The GPG verifier also reads at most 64 signature packets in all
/// blobs of one verification together, and it refuses more before it
/// verifies a signature.
pub const MAX_SIGNATURES_PER_ENGINE: usize = 64;

/// Returns the signature blobs under `metadata_key` in the `a{sv}` dict
/// `dict`, as slices of `dict`.
///
/// `dict` is a signature dict: the detached metadata of a commit, the
/// `summary.sig` file, or the signatures of a signed static delta. Each
/// engine owns one key of the dict, the
/// [`metadata_key`](Verifier::metadata_key) of its verifier. The value of the
/// key is an `aay`, with one `ay` element for each signature blob. If a
/// variant holds the value, the call reads the value in the variant. The
/// result holds the blobs in stored order. The call copies no blob.
///
/// If the key is absent or its value is not an array, the result is empty.
/// If `dict` is not an array, the result is also empty. The result skips each
/// element that is not a byte string. A malformed entry of another writer does
/// not cause an error, so it cannot fail a verification.
///
/// The call reads at most [`MAX_SIGNATURES_PER_ENGINE`] blobs. Only the byte
/// strings count. The call stops the scan at the first byte string over the
/// limit.
///
/// # Errors
///
/// - [`Error::Signature`] with the message
///   `the signature dict holds more than 64 signatures under '<metadata_key>'`
///   if the value of the key holds more than [`MAX_SIGNATURES_PER_ENGINE`]
///   byte strings.
///
/// # Examples
///
/// ```
/// use ostrya_core::Value;
/// use ostrya_sign::{append_signature, signatures_in};
///
/// let mut dict = Value::Array(Vec::new());
/// append_signature(&mut dict, "ostree.sign.dummy", b"one".to_vec())?;
/// append_signature(&mut dict, "ostree.sign.dummy", b"two".to_vec())?;
///
/// let blobs = signatures_in(&dict, "ostree.sign.dummy")?;
/// assert_eq!(blobs, [&b"one"[..], &b"two"[..]]);
/// assert!(signatures_in(&dict, "ostree.sign.ed25519")?.is_empty());
/// # Ok::<(), ostrya_sign::Error>(())
/// ```
pub fn signatures_in<'a>(dict: &'a Value, metadata_key: &str) -> Result<Vec<&'a [u8]>> {
    let Some(value) = dict.dict_get(metadata_key) else {
        return Ok(Vec::new());
    };
    let array = match value.as_variant() {
        Some((_, inner)) => inner,
        None => value,
    };
    let Some(elements) = array.as_array() else {
        return Ok(Vec::new());
    };
    let blobs: Vec<&[u8]> = elements
        .iter()
        .filter_map(Value::as_bytes)
        .take(MAX_SIGNATURES_PER_ENGINE + 1)
        .collect();
    if blobs.len() > MAX_SIGNATURES_PER_ENGINE {
        return Err(Error::Signature(format!(
            "the signature dict holds more than {MAX_SIGNATURES_PER_ENGINE} signatures under \
             '{metadata_key}'"
        )));
    }
    Ok(blobs)
}

/// The check of an X.509 certificate chain that a verifier applies.
///
/// The operation selects the check. A verifier of the spki engine takes the
/// check when it gets its trust anchors, with `SpkiVerifier::with_x509` and
/// the features `x509` and `spki`.
///
/// # The boot and the deploy of a library user
///
/// The library user holds the rule of its boot and deploy paths:
///
/// - At the boot of an installed deployment, it verifies with
///   [`X509Check::Existing`], logs a failed verdict, and boots.
/// - At a deploy or an upgrade, it verifies with [`X509Check::Existing`],
///   and refuses a failed verdict.
///
/// The verdict of the existing check does not depend on the clock, so a
/// boot with a lost real-time clock gets the verdict of the deploy.
///
/// The existing check reads the CRLs that the caller gives. The
/// `Repo::verify_commit` of the `ostrya` crate gives the CRL cache of the
/// repository, so a deploy refuses a commit whose certificate a CRL revokes
/// after an admission learns the CRL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum X509Check {
    /// The check of an object that comes into a repository from outside: a
    /// pull, a local pull, a media import, an offline delta apply, and a
    /// receive.
    ///
    /// The check time is the system clock. Only the anchors that are valid
    /// at the check time take part. An expired certificate of the path, or a
    /// certificate that is not valid yet, fails the check, and the
    /// [`detail`](SignatureInfo::detail) of the signature names it with its
    /// dates and the system time. A host whose clock is wrong cannot admit
    /// an object.
    Admission,
    /// The check of an object that is in a repository: a verify of a commit,
    /// a summary, or a static delta.
    ///
    /// The check time is the `notBefore` of the leaf certificate. Each anchor
    /// takes part, an expired anchor too. The check takes first a path with
    /// no certificate that the system clock finds expired. If it finds no
    /// such path, it takes another path. A certificate of the path that the
    /// system clock finds expired, or not valid yet, gives a warning in
    /// [`warnings`](SignatureInfo::warnings), and the check passes. An
    /// expired certificate also sets [`expired`](SignatureInfo::expired).
    Existing,
}

/// The use of the CRLs in the check of an X.509 certificate chain.
///
/// A verifier of the spki engine takes it with `X509Trust::with_revocation`
/// and the features `x509` and `spki`. The default is
/// [`BestEffort`](Self::BestEffort).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum X509Revocation {
    /// The check uses each CRL that it knows, and ignores the `nextUpdate`
    /// of a CRL. A certificate with no known CRL passes this part of the
    /// check.
    #[default]
    BestEffort,
    /// In the [`X509Check::Admission`] check, each certificate of the path
    /// below the anchor has a known CRL whose `nextUpdate` is after the
    /// system time. Otherwise the chain fails. The [`X509Check::Existing`]
    /// check reads the CRLs as [`BestEffort`](Self::BestEffort).
    Required,
}

/// The value of the key `verification-spki-revocation`: the use of the
/// X.509 CRLs at the admission of an object.
///
/// The text is decoded, and is `best-effort` or `required`, with no other
/// bytes. The parse refuses each other text with
/// [`ValueError::malformed_value`].
///
/// # Examples
///
/// ```
/// use ostrya_core::config::Value;
/// use ostrya_sign::X509Revocation;
///
/// assert_eq!(X509Revocation::parse("required")?, X509Revocation::Required);
/// assert_eq!(X509Revocation::BestEffort.format(), "best-effort");
/// assert!(X509Revocation::parse("Required").is_err());
/// # Ok::<(), ostrya_core::config::ValueError>(())
/// ```
impl ostrya_core::config::Value for X509Revocation {
    fn parse(raw: &str) -> std::result::Result<X509Revocation, ValueError> {
        let text = decode_string(raw)?;
        match text.as_str() {
            "best-effort" => Ok(X509Revocation::BestEffort),
            "required" => Ok(X509Revocation::Required),
            _ => Err(ValueError::malformed_value(
                text,
                "the value is best-effort or required",
            )),
        }
    }

    fn format(&self) -> String {
        match self {
            X509Revocation::BestEffort => "best-effort",
            X509Revocation::Required => "required",
        }
        .to_owned()
    }
}

/// The result of the verification of a payload.
///
/// The struct is `#[non_exhaustive]`: code outside this crate makes it with
/// [`Default`] and sets its fields.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct VerifyOutcome {
    /// `true` if at least one signature verified.
    ///
    /// [`Verifier::verify`] states the rule.
    pub valid: bool,
    /// At least one entry for each signature blob, in the order of the blobs.
    ///
    /// [`Verifier::verify`] states the rule.
    pub signatures: Vec<SignatureInfo>,
    /// Each X.509 CRL that the check of a certificate chain used, with the
    /// key of its signer, each one time, in the order of its first use.
    ///
    /// The X.509 verifier of the spki engine gives the CRLs that it selects
    /// for a chain that it checks, also when the chain fails. A caller can
    /// keep these CRLs for a later check: the `ostrya` crate writes them to
    /// the CRL cache of a repository at the admission of an object. The
    /// other verifiers give no CRL.
    pub crls: Vec<X509KeptCrl>,
    /// The warnings of the verification that belong to no one signature,
    /// each a message for a human, each one time.
    ///
    /// The X.509 verifier of the spki engine gives a warning for a CRL of the
    /// payload or of a context dict that it does not use, for example
    /// `x509 CRL 1 of the payload is not used: it has no cRLNumber`, and for
    /// two different CRLs of one issuer with the same `cRLNumber`.
    pub warnings: Vec<String>,
}

/// An X.509 CRL that the check of a certificate chain used, with the key of
/// the trusted CRL signer whose key verifies its signature.
///
/// The X.509 verifier of the spki engine gives these items in
/// [`VerifyOutcome::crls`]. The signer is an anchor of the trust, or an
/// intermediate certificate of a path that reaches an anchor, whose subject
/// is the issuer of the CRL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct X509KeptCrl {
    /// The DER of the CRL.
    pub der: Vec<u8>,
    /// The DER of the SubjectPublicKeyInfo of the signer, with its outer
    /// `SEQUENCE` header.
    pub signer: Vec<u8>,
}

/// The result of the verification of one signature.
///
/// The fields mirror the documented GPG verify result. If an engine has no
/// value for a field, it leaves the field unset.
///
/// The struct is `#[non_exhaustive]`: code outside this crate makes it with
/// [`Default`] and sets its fields.
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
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
    /// The GPG engine sets the value only if the key has an expiry time and
    /// this time is in the past. A verifier that skips the time checks also
    /// sets the value for a valid signature, as
    /// `GpgVerifier::with_ignore_time` states. The spki engine sets the
    /// `notAfter` of the leaf certificate for a valid signature of a key that
    /// an X.509 certificate chain gives.
    pub key_expires: Option<u64>,
    /// `true` if the signing key is expired.
    ///
    /// An expired key makes the signature not valid, except in a verifier that
    /// skips the time checks (`GpgVerifier::with_ignore_time`). There, the
    /// field can be `true` for a valid signature. In the
    /// [`X509Check::Existing`] check of the spki engine, a certificate of the
    /// path that the system clock finds expired sets the field for a valid
    /// signature.
    pub expired: bool,
    /// `true` if the signing key is revoked.
    ///
    /// The spki engine sets the field when a known CRL revokes the serial of
    /// a certificate of an X.509 certificate chain, or a certificate below
    /// the leaf certificate holds a revoked key, and that chain gives the
    /// [`detail`](Self::detail) of the signature. A chain that fails for
    /// another reason on one of its paths does not set the field.
    pub revoked: bool,
    /// `true` if the signing key is not in the trusted set.
    ///
    /// The dummy, ed25519, and spki verifiers set this field to the opposite
    /// of [`valid`](Self::valid) for each blob. This also applies to a
    /// malformed blob, and to a blob whose X.509 certificate chain fails the
    /// path check of the spki engine. In the spki engine, a revoked serial of
    /// a certificate of the chain, or a revoked key of a certificate below
    /// the leaf certificate, sets [`revoked`](Self::revoked) and not this
    /// field. A revoked key of the leaf certificate sets this field.
    pub key_missing: bool,
    /// The name of the public-key algorithm, if the engine gives one.
    ///
    /// The GPG engine gives the algorithm of the key. The spki engine gives
    /// the key type, `p256`, `p384`, `ed25519`, `rsa`, `ml-dsa-44`,
    /// `ml-dsa-65`, `ml-dsa-87`, or the name of an SLH-DSA set, from
    /// `slh-dsa-sha2-128s` to `slh-dsa-shake-256f`, for a valid signature
    /// alone.
    pub pubkey_algorithm: Option<String>,
    /// The name of the digest algorithm, if the engine gives one (GPG).
    pub hash_algorithm: Option<String>,
    /// The user name of the signer, if the engine gives one.
    pub user_name: Option<String>,
    /// The email address of the signer, if the engine gives one.
    pub user_email: Option<String>,
    /// The warnings of the verification of this signature, each a message
    /// for a human.
    ///
    /// The [`X509Check::Existing`] check of the spki engine gives a warning
    /// for each certificate of the path that the system clock finds expired
    /// or not valid yet, for example `certificate "CN=leaf" expired at
    /// 2001-01-01T00:00:00Z; system time 2026-12-01T10:00:00Z`.
    pub warnings: Vec<String>,
    /// A message for a human that states why a blob with an X.509
    /// certificate chain did not verify, or `None`.
    ///
    /// The spki engine sets it when the key of the leaf certificate of a
    /// chain verifies the blob and the chain fails the path check, for
    /// example `certificate "CN=leaf" expired at 2001-01-01T00:00:00Z;
    /// system time 2026-12-01T10:00:00Z`. A blob with no chain has no
    /// detail.
    pub detail: Option<String>,
}
