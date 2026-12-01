//! The path check of the X.509 certificate chains that an spki signature
//! carries.
//!
//! The module reads the leaf certificate of a chain with `x509-cert` for the
//! EKU, the `keyUsage`, and the identity. Then `rustls-webpki` builds the
//! certification path from the leaf certificate to a trust anchor. The
//! module gives it the certificate signature algorithms of the key types of
//! the engine, over the crates that the engine uses.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use der::Decode;
use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use der::referenced::OwnedToRef;
use ostrya_core::{Checksum, Value};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, Der, InvalidSignature, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime, alg_id,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use webpki::{
    EndEntityCert, ExtendedKeyUsageValidator, KeyPurposeId, KeyPurposeIdIter, VerifiedPath,
};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectAltName};

use super::{
    Prehash, Public, SPKI_METADATA_KEY, SignatureForms, SpkiVerifier, decode_public_key_info,
    public_key,
};
use crate::{
    Error, MAX_X509_CERTIFICATE, MAX_X509_CHAIN_CERTIFICATES, MAX_X509_CHAINS, Result,
    SignatureInfo, VerifyOutcome, X509_CHAINS_KEY, X509Check, signatures_in,
};

/// The default EKU of a leaf certificate: codeSigning, 1.3.6.1.5.5.7.3.3.
const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");

/// The GVariant type of the chains in the detached-metadata dict.
const CHAINS_SIGNATURE: &str = "aaay";

/// The trust anchors and the policy of the X.509 certificate chains of an
/// spki verifier.
///
/// [`SpkiVerifier::with_x509`] gives the trust to a verifier. The verifier
/// then trusts the key of the leaf certificate of a chain that the detached
/// metadata carries, when the chain passes the path check:
///
/// - The leaf certificate has an `extKeyUsage` extension that holds the EKU
///   of [`with_eku`](Self::with_eku).
/// - If the leaf certificate has a `keyUsage` extension, it holds
///   `digitalSignature`.
/// - An identity of the trust matches a `subjectAltName` of the leaf
///   certificate, unless the identity is `*`.
/// - webpki builds a path from the leaf certificate to an anchor, through the
///   intermediate certificates of the chain and of
///   [`with_intermediates`](Self::with_intermediates). webpki checks the
///   signature of each certificate, the validity period of each certificate
///   below the anchor at the check time, `basicConstraints`, and the name
///   constraints. The check time and the anchors that take part come from the
///   [`X509Check`] of the verifier.
/// - Each certificate below the anchor that has an `extKeyUsage` extension
///   holds the EKU. A certificate with no such extension passes this step.
///
/// The check reads the leaf certificate before the path build. A chain whose
/// leaf certificate fails a check gets the reason of that check, also when
/// the chain has no path.
///
/// The certificate signatures that the check verifies are ECDSA P-256 and
/// P-384 with SHA-256 and SHA-384, RSA PKCS#1 v1.5 with SHA-256, SHA-384, and
/// SHA-512, and Ed25519. An RSA key has a modulus of 2048 to 16384 bits, and
/// its `AlgorithmIdentifier` has `NULL` parameters. A certificate with
/// another signature algorithm, RSA-PSS too, ends its path.
///
/// A key in the revoked set of the trust, or in the revoked set of the
/// verifier, removes each anchor and each intermediate certificate of the
/// trust that holds it. A leaf certificate that holds such a key fails the
/// check. A certificate of the chain below the leaf certificate that holds
/// such a key also fails the check, and sets the `revoked` flag of the
/// result.
///
/// A clone shares the anchors and the intermediate certificates.
#[derive(Clone)]
pub struct X509Trust {
    /// The anchors and the intermediates.
    inner: Arc<TrustInner>,
}

/// The data of an [`X509Trust`].
#[derive(Clone)]
struct TrustInner {
    /// The trust anchors of webpki, in the order of the anchors.
    anchors: Vec<TrustAnchor<'static>>,
    /// The data of each anchor, at the index of its anchor in `anchors`.
    anchor_data: Vec<Anchor>,
    /// The intermediate certificates of the trust.
    intermediates: Vec<Intermediate>,
    /// The EKU of the leaf certificate.
    eku: ObjectIdentifier,
    /// The identities, or `None` for `*`.
    identities: Option<Vec<Identity>>,
    /// The canonical SubjectPublicKeyInfo DER of each revoked key.
    revoked: Vec<Vec<u8>>,
}

/// The data of one trust anchor.
#[derive(Clone)]
struct Anchor {
    /// The subject and the validity period of the certificate.
    about: About,
    /// The canonical SubjectPublicKeyInfo DER of the key of the anchor.
    key: Vec<u8>,
}

/// One intermediate certificate of a trust.
#[derive(Clone)]
struct Intermediate {
    /// The DER of the certificate.
    der: CertificateDer<'static>,
    /// The subject and the validity period of the certificate.
    about: About,
    /// The canonical SubjectPublicKeyInfo DER of the key.
    key: Vec<u8>,
}

/// The subject and the validity period of a certificate.
#[derive(Clone, Debug)]
struct About {
    /// The subject in the string form of RFC 4514.
    subject: String,
    /// The `notBefore` in seconds since the Unix epoch.
    not_before: u64,
    /// The `notAfter` in seconds since the Unix epoch.
    not_after: u64,
}

impl About {
    /// Reads the subject and the validity period of `certificate`.
    fn of(certificate: &Certificate) -> About {
        let validity = &certificate.tbs_certificate.validity;
        About {
            subject: certificate.tbs_certificate.subject.to_string(),
            not_before: validity.not_before.to_unix_duration().as_secs(),
            not_after: not_after(certificate),
        }
    }

    /// Returns the message of this certificate at the system time `now` if
    /// it is not valid at `now`, and whether it is expired.
    fn invalid_at(&self, now: u64) -> Option<(String, bool)> {
        if self.not_after < now {
            Some((
                format!(
                    "certificate \"{}\" expired at {}; system time {}",
                    self.subject,
                    time_text(self.not_after),
                    time_text(now)
                ),
                true,
            ))
        } else if self.not_before > now {
            Some((
                format!(
                    "certificate \"{}\" is not valid before {}; system time {}",
                    self.subject,
                    time_text(self.not_before),
                    time_text(now)
                ),
                false,
            ))
        } else {
            None
        }
    }
}

/// Returns the `notAfter` of `certificate` in seconds since the Unix epoch.
fn not_after(certificate: &Certificate) -> u64 {
    certificate
        .tbs_certificate
        .validity
        .not_after
        .to_unix_duration()
        .as_secs()
}

/// An identity of a trust: an exact match against one `subjectAltName` of
/// the leaf certificate.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Identity {
    /// `uri:VALUE`, a `uniformResourceIdentifier`.
    Uri(String),
    /// `email:VALUE`, an `rfc822Name`.
    Email(String),
    /// `dns:VALUE`, a `dNSName`.
    Dns(String),
}

impl X509Trust {
    /// Creates the trust of the anchors `anchors` and the identities
    /// `identities`.
    ///
    /// Each item of `anchors` is the DER of one X.509 certificate, for
    /// example from [`x509_certificates`](crate::x509_certificates). The key
    /// of each anchor is of a key type of the engine, as
    /// [`SpkiVerifier::new`] states. An empty `anchors` gives a trust that
    /// admits no chain.
    ///
    /// Each item of `identities` is one identity:
    ///
    /// - `uri:VALUE` matches a `uniformResourceIdentifier` of the leaf
    ///   certificate.
    /// - `email:VALUE` matches an `rfc822Name`.
    /// - `dns:VALUE` matches a `dNSName`.
    /// - `*` turns the identity check off. It is valid as the only item.
    ///
    /// A match compares the bytes of `VALUE` and of the name. It applies no
    /// case rule and no normalization. A chain passes when one identity
    /// matches one name of the leaf certificate.
    ///
    /// The trust holds one copy of a certificate that `anchors` holds more
    /// than one time: it keeps the first of the byte-equal DER items.
    ///
    /// The trust takes the EKU codeSigning, 1.3.6.1.5.5.7.3.3, and no
    /// intermediate certificate. [`with_eku`](Self::with_eku) and
    /// [`with_intermediates`](Self::with_intermediates) change them.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] in these conditions. `<n>` counts the items from
    /// 1.
    ///
    /// - An anchor is not an X.509 certificate DER. The message is
    ///   `x509 anchor <n>: expected X.509 certificate DER`.
    /// - The engine refuses the key of an anchor. The message is
    ///   `x509 anchor <n>: <reason>`, with the reason of
    ///   [`SpkiVerifier::new`].
    /// - webpki does not read an anchor. The message starts with
    ///   `x509 anchor <n>: `.
    /// - `identities` is empty. The message is
    ///   `x509 identity: the list is empty`.
    /// - An identity is not in a form above, or its `VALUE` is empty. The
    ///   message is `x509 identity '<item>': expected uri:VALUE, email:VALUE,
    ///   dns:VALUE, or *`.
    /// - `*` is with another identity. The message is
    ///   `x509 identity: * is valid as the only identity`.
    pub fn new<A, I>(anchors: A, identities: I) -> Result<X509Trust>
    where
        A: IntoIterator,
        A::Item: AsRef<[u8]>,
        I: IntoIterator,
        I::Item: AsRef<str>,
    {
        let anchors: Vec<A::Item> = anchors.into_iter().collect();
        let mut read = Vec::new();
        let mut anchor_data = Vec::new();
        for (index, der) in anchors.iter().enumerate() {
            let what = format!("x509 anchor {}", index + 1);
            let der = der.as_ref();
            if anchors[..index].iter().any(|before| before.as_ref() == der) {
                continue;
            }
            let (certificate, key) = certificate_and_key(der, &what)?;
            let anchor = webpki::anchor_from_trusted_cert(&CertificateDer::from(der))
                .map_err(|e| Error::Signature(format!("{what}: webpki refuses the anchor: {e}")))?
                .to_owned();
            read.push(anchor);
            anchor_data.push(Anchor {
                about: About::of(&certificate),
                key: key.canonical_der(),
            });
        }
        Ok(X509Trust {
            inner: Arc::new(TrustInner {
                anchors: read,
                anchor_data,
                intermediates: Vec::new(),
                eku: CODE_SIGNING,
                identities: read_identities(identities)?,
                revoked: Vec::new(),
            }),
        })
    }

    /// Adds the intermediate certificates `certificates` to the path build.
    ///
    /// Each item is the DER of one X.509 certificate. The key of each
    /// certificate is of a key type of the engine. webpki builds a path
    /// through these certificates and the intermediate certificates of each
    /// chain.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if an item is not an X.509 certificate DER, with
    /// the message `x509 intermediate <n>: expected X.509 certificate DER`,
    /// or if the engine refuses its key, with the message
    /// `x509 intermediate <n>: <reason>`.
    pub fn with_intermediates<I>(self, certificates: I) -> Result<X509Trust>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        for (index, der) in certificates.into_iter().enumerate() {
            let what = format!("x509 intermediate {}", index + 1);
            let der = der.as_ref();
            let (certificate, key) = certificate_and_key(der, &what)?;
            inner.intermediates.push(Intermediate {
                der: CertificateDer::from(der.to_vec()),
                about: About::of(&certificate),
                key: key.canonical_der(),
            });
        }
        Ok(X509Trust {
            inner: Arc::new(inner),
        })
    }

    /// Sets the EKU that the leaf certificate holds, in dotted form, for
    /// example `1.3.6.1.5.5.7.3.3`.
    ///
    /// The OID follows these rules:
    ///
    /// - It has 3 or more arcs, with a `.` between two arcs.
    /// - Each arc is 1 or more ASCII digits. An arc other than `0` does not
    ///   start with `0`.
    /// - The first arc is 0, 1, or 2. The second arc is 39 or less.
    /// - Each arc after the second is less than 268435456 (2^28). It is not
    ///   128, not in the range 16384 to 16511, and not in the range 2097152
    ///   to 2113535.
    /// - The DER content of the OID is 3 to 38 bytes. The first two arcs
    ///   take 1 byte. Each other arc takes 1 byte below 128, 2 bytes below
    ///   16384, 3 bytes below 2097152, and 4 bytes from 2097152.
    ///
    /// The OID type of the certificate decoder cannot hold another OID
    /// exactly.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] with the message `x509 EKU '<oid>' is not a
    /// dotted OID` if `oid` does not follow the rules.
    pub fn with_eku(self, oid: &str) -> Result<X509Trust> {
        let eku = parse_oid(oid)?;
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.eku = eku;
        Ok(X509Trust {
            inner: Arc::new(inner),
        })
    }

    /// Adds the revoked keys `keys` to the trust.
    ///
    /// Each key is a SubjectPublicKeyInfo DER, in a form that
    /// [`SpkiVerifier::new`] reads, and the match is the match of that
    /// function. The keys apply to the anchors, the intermediate
    /// certificates, and the leaf certificates alone: they remove no raw key
    /// of a verifier.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if the engine refuses a key, with the messages of
    /// [`SpkiVerifier::new`].
    pub fn with_revoked<R>(self, keys: R) -> Result<X509Trust>
    where
        R: IntoIterator,
        R::Item: AsRef<[u8]>,
    {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        for key in keys {
            inner
                .revoked
                .push(public_key(key.as_ref())?.canonical_der());
        }
        Ok(X509Trust {
            inner: Arc::new(inner),
        })
    }

    /// Returns `true` if the trust holds no anchor.
    pub fn is_empty(&self) -> bool {
        self.inner.anchors.is_empty()
    }

    /// Returns the subject of each anchor, in the string form of RFC 4514,
    /// in the order of the anchors.
    pub fn anchor_subjects(&self) -> impl Iterator<Item = &str> {
        self.inner
            .anchor_data
            .iter()
            .map(|a| a.about.subject.as_str())
    }

    /// Returns this trust with each anchor and each intermediate certificate
    /// removed that holds a key of the revoked set of the trust or of
    /// `revoked`.
    ///
    /// The trust does not take the keys of `revoked`. The check of a leaf
    /// certificate and of the certificates of a chain reads them from the
    /// verifier. If no anchor and no intermediate certificate holds a revoked
    /// key, the call returns this trust with no copy.
    fn applied(self, revoked: &[Vec<u8>]) -> X509Trust {
        let gone = |own: &[Vec<u8>], key: &[u8]| own.iter().chain(revoked).any(|r| r == key);
        let held = &self.inner;
        let keys = held.anchor_data.iter().map(|a| &a.key);
        if !keys
            .chain(held.intermediates.iter().map(|i| &i.key))
            .any(|key| gone(&held.revoked, key))
        {
            return self;
        }
        let mut inner = Arc::unwrap_or_clone(self.inner);
        let TrustInner {
            anchors,
            anchor_data,
            intermediates,
            revoked: own,
            ..
        } = &mut inner;
        let mut kept = anchor_data
            .iter()
            .map(|a| !gone(own, &a.key))
            .collect::<Vec<_>>()
            .into_iter();
        anchors.retain(|_| kept.next() == Some(true));
        anchor_data.retain(|a| !gone(own, &a.key));
        intermediates.retain(|i| !gone(own, &i.key));
        X509Trust {
            inner: Arc::new(inner),
        }
    }
}

impl std::fmt::Debug for X509Trust {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("X509Trust")
            .field("anchors", &self.anchor_subjects().collect::<Vec<_>>())
            .field("intermediates", &self.inner.intermediates.len())
            .field("eku", &self.inner.eku)
            .field("identities", &self.inner.identities)
            .finish()
    }
}

/// Decodes the certificate `der` and its key, and refuses the certificate
/// as `what`.
fn certificate_and_key(der: &[u8], what: &str) -> Result<(Certificate, Public)> {
    let certificate = Certificate::from_der(der)
        .map_err(|_| Error::Signature(format!("{what}: expected X.509 certificate DER")))?;
    let info = certificate
        .tbs_certificate
        .subject_public_key_info
        .owned_to_ref();
    let key = decode_public_key_info(info)
        .map_err(|refusal| refusal.into_error(what, "the certificate holds no valid public key"))?;
    Ok((certificate, key))
}

/// Reads the identities of [`X509Trust::new`]. `None` means `*`.
fn read_identities<I>(identities: I) -> Result<Option<Vec<Identity>>>
where
    I: IntoIterator,
    I::Item: AsRef<str>,
{
    let items: Vec<String> = identities
        .into_iter()
        .map(|i| i.as_ref().to_owned())
        .collect();
    if items.is_empty() {
        return Err(Error::Signature("x509 identity: the list is empty".into()));
    }
    if items.iter().any(|i| i == "*") {
        if items.len() > 1 {
            return Err(Error::Signature(
                "x509 identity: * is valid as the only identity".into(),
            ));
        }
        return Ok(None);
    }
    let mut read = Vec::with_capacity(items.len());
    for item in items {
        let identity = match item.split_once(':') {
            Some(("uri", value)) if !value.is_empty() => Identity::Uri(value.to_owned()),
            Some(("email", value)) if !value.is_empty() => Identity::Email(value.to_owned()),
            Some(("dns", value)) if !value.is_empty() => Identity::Dns(value.to_owned()),
            _ => {
                return Err(Error::Signature(format!(
                    "x509 identity '{item}': expected uri:VALUE, email:VALUE, dns:VALUE, or *"
                )));
            }
        };
        read.push(identity);
    }
    Ok(Some(read))
}

/// Parses the dotted OID `oid` by the rules of [`X509Trust::with_eku`].
///
/// `const-oid` 0.9.6 holds an arc in a `u32`, and its parser overflows on a
/// larger arc. Its encoder writes a wrong DER for an arc whose base-128
/// digits start with the value 128. Its decoder refuses an arc of 5 base-128
/// digits whose last digit has one of the bits 0x70 set, and a DER content
/// of fewer than 3 bytes. Its encoder refuses a DER content of more than 38
/// bytes, a first arc above 2, and a second arc above 39. The rules refuse
/// each of these OIDs before the call to `const-oid`.
fn parse_oid(oid: &str) -> Result<ObjectIdentifier> {
    let refused = || Error::Signature(format!("x509 EKU '{oid}' is not a dotted OID"));
    let mut arcs = Vec::new();
    for arc in oid.split('.') {
        let canonical = !arc.is_empty()
            && arc.bytes().all(|b| b.is_ascii_digit())
            && (arc == "0" || !arc.starts_with('0'));
        if !canonical {
            return Err(refused());
        }
        arcs.push(arc.parse::<u32>().map_err(|_| refused())?);
    }
    let [first, second, rest @ ..] = arcs.as_slice() else {
        return Err(refused());
    };
    if *first > 2 || *second > 39 {
        return Err(refused());
    }
    let mut length = 1;
    for &arc in rest {
        if arc >= 1 << 28 || [0, 7, 14].iter().any(|shift| arc >> shift == 128) {
            return Err(refused());
        }
        length += match arc {
            0..0x80 => 1,
            0x80..0x4000 => 2,
            0x4000..0x20_0000 => 3,
            _ => 4,
        };
    }
    if !(3..=38).contains(&length) {
        return Err(refused());
    }
    ObjectIdentifier::new(oid).map_err(|_| refused())
}

impl SpkiVerifier {
    /// Gives this verifier the trust anchors and the policy of `trust`, with
    /// the check `check`.
    ///
    /// The revoked keys of this verifier, which [`new`](Self::new) took, also
    /// apply to `trust`: they remove each anchor and each intermediate
    /// certificate that holds one of them, and a leaf certificate that holds
    /// one of them fails the check. The keys of the revoked set of `trust`
    /// remove no raw key of the verifier.
    ///
    /// [`Verifier::verify_metadata`](crate::Verifier::verify_metadata) of the
    /// verifier then reads the X.509 certificate chains of the detached
    /// metadata. A blob that a raw key of the verifier verifies is valid, as
    /// without the trust. For each other blob, the verifier tries each chain
    /// whose leaf key verifies the blob. The blob is valid if one of these
    /// chains passes the check that [`X509Trust`] states. The
    /// [`SignatureInfo`] of such a blob gives the fingerprint and the key
    /// type of the leaf key, and the `notAfter` of the leaf certificate in
    /// `key_expires`.
    ///
    /// [`Verifier::verify`](crate::Verifier::verify) of the verifier takes
    /// no dict, so it verifies with the raw keys alone.
    ///
    /// # Chains
    ///
    /// The verifier reads the chains that [`x509_chains_in`] gives: the
    /// value of the key `ostrya.x509.chains`, a variant of type `aaay`. Each
    /// element is one chain: the DER of each certificate, the leaf
    /// certificate first. The anchor can be in the chain. The verifier
    /// ignores:
    ///
    /// - each chain, if the value is of another type or holds more than
    ///   [`MAX_X509_CHAINS`](crate::MAX_X509_CHAINS) chains;
    /// - a chain with no certificate, with more than
    ///   [`MAX_X509_CHAIN_CERTIFICATES`](crate::MAX_X509_CHAIN_CERTIFICATES)
    ///   certificates, or with a certificate larger than
    ///   [`MAX_X509_CERTIFICATE`](crate::MAX_X509_CERTIFICATE) bytes;
    /// - a chain whose leaf certificate does not decode, or holds a key of a
    ///   type outside the engine.
    ///
    /// The payload is not refused for a chain that the verifier ignores.
    /// Two equal chains give one result. For each blob, the verifier tries
    /// each leaf key one time.
    ///
    /// # Results
    ///
    /// - A blob that no chain key verifies has `key_missing` set and no
    ///   `detail`.
    /// - A blob whose chain fails the check has a `detail` that states the
    ///   reason of the first chain that fails, and `key_missing` set. A leaf
    ///   certificate that holds a revoked key gives the detail
    ///   `certificate "<subject>" holds a revoked key`. A certificate below
    ///   the leaf certificate that does not decode fails the chain, with the
    ///   detail `certificate <n> of the chain of "<subject>" does not
    ///   decode`, where `<n>` counts the certificates of the chain from 1.
    /// - A certificate below the leaf certificate that holds a revoked key
    ///   fails the chain, with the detail `certificate "<certificate>" of
    ///   the chain of "<subject>" holds a revoked key`. If this chain gives
    ///   the detail of the blob, the blob has `revoked` set and not
    ///   `key_missing`. The check reads the leaf certificate first, so a
    ///   leaf certificate that fails a check gives its own detail.
    /// - In the [`X509Check::Existing`] check, a certificate of the path that
    ///   the system clock finds expired gives a warning and sets `expired`,
    ///   and a certificate that is not valid yet gives a warning.
    pub fn with_x509(self, trust: X509Trust, check: X509Check) -> SpkiVerifier {
        let trust = trust.applied(&self.revoked);
        SpkiVerifier {
            x509: Some(Arc::new(PathCheck { trust, check })),
            ..self
        }
    }

    /// Returns the subject of each anchor of the X.509 trust of this
    /// verifier, in the string form of RFC 4514, in the order of the anchors.
    ///
    /// The list holds no anchor that a revoked key of the verifier removes.
    /// A verifier with no X.509 trust gives no subject.
    pub fn anchor_subjects(&self) -> impl Iterator<Item = &str> {
        self.x509
            .iter()
            .flat_map(|check| check.trust.anchor_subjects())
    }
}

/// The X.509 trust of a verifier and its check.
pub(super) struct PathCheck {
    /// The trust, with no anchor and no intermediate certificate of a key
    /// that the verifier revokes.
    trust: X509Trust,
    /// The check.
    check: X509Check,
}

impl PathCheck {
    /// Returns `true` if the trust holds no anchor.
    pub(super) fn is_empty(&self) -> bool {
        self.trust.is_empty()
    }

    /// Verifies the blobs of `metadata` against `data` with the raw keys of
    /// `verifier` and the chains of `metadata`, at the system time `now` in
    /// seconds since the Unix epoch.
    pub(super) fn verify(
        &self,
        verifier: &SpkiVerifier,
        data: &[u8],
        metadata: Option<&Value>,
        now: u64,
    ) -> Result<VerifyOutcome> {
        let blobs = match metadata {
            Some(dict) => signatures_in(dict, SPKI_METADATA_KEY)?,
            None => Vec::new(),
        };
        let mut chains: Vec<Vec<&[u8]>> = Vec::new();
        for chain in metadata.map(x509_chains_in).unwrap_or_default() {
            if !chains.contains(&chain) {
                chains.push(chain);
            }
        }
        // The leaf certificate of each chain, read when a blob first needs
        // it, in the order of the chains.
        let mut leaves: Vec<ChainLeaf> = Vec::with_capacity(chains.len());
        let mut verdicts: Vec<Option<std::result::Result<Pass, Failure>>> =
            vec![None; chains.len()];
        let prehash = Prehash::new(data);
        let mut outcome = VerifyOutcome::default();
        for blob in blobs {
            let forms = SignatureForms::parse(blob);
            let info = if let Some(trusted) = verifier
                .trusted
                .iter()
                .find(|t| t.key.verifies(&prehash, &forms))
            {
                SignatureInfo {
                    valid: true,
                    fingerprint: Some(trusted.fingerprint.clone()),
                    pubkey_algorithm: Some(trusted.key.algorithm().into()),
                    ..SignatureInfo::default()
                }
            } else {
                let mut info = SignatureInfo {
                    key_missing: true,
                    ..SignatureInfo::default()
                };
                // Whether the key of a leaf verifies this blob, at the index
                // of the first chain with that key.
                let mut verifies: Vec<Option<bool>> = vec![None; chains.len()];
                for (index, chain) in chains.iter().enumerate() {
                    if leaves.len() == index {
                        let read = ChainLeaf::read(chain[0], &leaves);
                        leaves.push(read);
                    }
                    let read = &leaves[index];
                    let Some(leaf) = &read.leaf else {
                        continue;
                    };
                    if !*verifies[read.first]
                        .get_or_insert_with(|| leaf.key.verifies(&prehash, &forms))
                    {
                        continue;
                    }
                    let verdict = verdicts[index].get_or_insert_with(|| {
                        self.check_chain(chain, leaf, &verifier.revoked, now)
                    });
                    match verdict {
                        Ok(pass) => {
                            info = SignatureInfo {
                                valid: true,
                                fingerprint: Some(leaf.fingerprint.clone()),
                                pubkey_algorithm: Some(leaf.key.algorithm().into()),
                                key_expires: Some(leaf.about.not_after),
                                expired: pass.expired,
                                warnings: pass.warnings.clone(),
                                ..SignatureInfo::default()
                            };
                            break;
                        }
                        Err(failure) => {
                            if info.detail.is_none() {
                                info.detail = Some(failure.detail.clone());
                                info.revoked = failure.revoked;
                                info.key_missing = !failure.revoked;
                            }
                        }
                    }
                }
                info
            };
            outcome.valid |= info.valid;
            outcome.signatures.push(info);
        }
        Ok(outcome)
    }

    /// Checks the chain `chain`, whose leaf certificate is `leaf`, at the
    /// system time `now`. `revoked` holds the revoked keys of the verifier.
    fn check_chain(
        &self,
        chain: &[&[u8]],
        leaf: &Leaf,
        revoked: &[Vec<u8>],
        now: u64,
    ) -> std::result::Result<Pass, Failure> {
        let trust = &self.trust.inner;
        let subject = &leaf.about.subject;
        let is_revoked = |key: &[u8]| trust.revoked.iter().chain(revoked).any(|r| r == key);
        if is_revoked(&leaf.key_der) {
            return Err(format!("certificate \"{subject}\" holds a revoked key").into());
        }
        self.leaf_checks(leaf)?;
        let leaf_der = CertificateDer::from(chain[0]);
        let end_entity = EndEntityCert::try_from(&leaf_der)
            .map_err(|e| format!("certificate \"{subject}\" does not parse: {e}"))?;
        // The certificates of the chain below the leaf. A certificate of a
        // revoked key fails the chain.
        let mut below = Vec::with_capacity(chain.len() - 1);
        for (index, der) in chain.iter().enumerate().skip(1) {
            let certificate = Certificate::from_der(der).map_err(|_| {
                format!(
                    "certificate {} of the chain of \"{subject}\" does not decode",
                    index + 1
                )
            })?;
            let key = decode_public_key_info(
                certificate
                    .tbs_certificate
                    .subject_public_key_info
                    .owned_to_ref(),
            )
            .ok()
            .map(|key| key.canonical_der());
            if key.is_some_and(|key| is_revoked(&key)) {
                return Err(Failure {
                    detail: format!(
                        "certificate \"{}\" of the chain of \"{subject}\" holds a revoked key",
                        certificate.tbs_certificate.subject
                    ),
                    revoked: true,
                });
            }
            below.push((*der, certificate));
        }
        let held = Held {
            chain: below,
            trust: &trust.intermediates,
        };
        let intermediates: Vec<CertificateDer<'_>> = held
            .chain
            .iter()
            .map(|(der, _)| CertificateDer::from(*der))
            .chain(
                trust
                    .intermediates
                    .iter()
                    .map(|i| CertificateDer::from(i.der.as_ref())),
            )
            .collect();
        let eku = Eku {
            oid: trust.eku.as_bytes(),
        };
        match self.check {
            X509Check::Admission => {
                let valid: Vec<TrustAnchor<'_>> = trust
                    .anchors
                    .iter()
                    .zip(&trust.anchor_data)
                    .filter(|(_, a)| a.about.not_before <= now && now <= a.about.not_after)
                    .map(|(anchor, _)| TrustAnchor {
                        subject: Der::from(anchor.subject.as_ref()),
                        subject_public_key_info: Der::from(anchor.subject_public_key_info.as_ref()),
                        name_constraints: anchor
                            .name_constraints
                            .as_ref()
                            .map(|n| Der::from(n.as_ref())),
                    })
                    .collect();
                let error = match end_entity.verify_for_usage(
                    ALGORITHMS,
                    &valid,
                    &intermediates,
                    unix_time(now),
                    &eku,
                    None,
                    None,
                ) {
                    Ok(_) => return Ok(Pass::default()),
                    Err(error) => error,
                };
                // webpki does not name the certificate of a time error. A
                // path at the notBefore of the leaf, with each anchor, names
                // it. Only a time error and an anchor that is not valid now
                // have such a certificate.
                if (time_error(&error) || valid.len() < trust.anchors.len())
                    && let Ok(path) = end_entity.verify_for_usage(
                        ALGORITHMS,
                        &trust.anchors,
                        &intermediates,
                        unix_time(leaf.about.not_before),
                        &eku,
                        None,
                        None,
                    )
                    && let Some((message, _)) = self
                        .path_abouts(&path, leaf, &held)
                        .iter()
                        .find_map(|about| about.invalid_at(now))
                {
                    return Err(message.into());
                }
                Err(no_path(subject, &error).into())
            }
            X509Check::Existing => {
                let at = unix_time(leaf.about.not_before);
                let unexpired = |path: &VerifiedPath<'_>| {
                    if self.path_expired(path, leaf, &held, now) {
                        Err(webpki::Error::CertExpired {
                            time: unix_time(now),
                            not_after: unix_time(now),
                        })
                    } else {
                        Ok(())
                    }
                };
                let path = match end_entity.verify_for_usage(
                    ALGORITHMS,
                    &trust.anchors,
                    &intermediates,
                    at,
                    &eku,
                    None,
                    Some(&unexpired),
                ) {
                    Ok(path) => path,
                    // The callback refuses a path with a time error. A
                    // refusal also makes webpki search on, so the search can
                    // end at a limit of webpki. A path with an expired
                    // certificate then counts.
                    Err(error) if time_error(&error) || limit_error(&error) => end_entity
                        .verify_for_usage(
                            ALGORITHMS,
                            &trust.anchors,
                            &intermediates,
                            at,
                            &eku,
                            None,
                            None,
                        )
                        .map_err(|error| no_path(subject, &error))?,
                    Err(error) => return Err(no_path(subject, &error).into()),
                };
                let mut pass = Pass::default();
                for about in self.path_abouts(&path, leaf, &held) {
                    if let Some((message, expired)) = about.invalid_at(now) {
                        pass.warnings.push(message);
                        pass.expired |= expired;
                    }
                }
                Ok(pass)
            }
        }
    }

    /// Returns the index in the anchors of the trust of the anchor of
    /// `path`. The path build took the anchors of the trust.
    fn anchor_index(&self, path: &VerifiedPath<'_>) -> Option<usize> {
        let anchor = path.anchor();
        self.trust
            .inner
            .anchors
            .iter()
            .position(|a| std::ptr::eq(a, anchor))
    }

    /// Returns `true` if a certificate of `path` has a `notAfter` before
    /// `now`. `leaf` is the leaf certificate of the path, and `held` holds
    /// its intermediate certificates.
    fn path_expired(
        &self,
        path: &VerifiedPath<'_>,
        leaf: &Leaf,
        held: &Held<'_>,
        now: u64,
    ) -> bool {
        leaf.about.not_after < now
            || path
                .intermediate_certificates()
                .any(|cert| held.not_after(cert.der().as_ref()).is_some_and(|t| t < now))
            || self
                .anchor_index(path)
                .is_some_and(|index| self.trust.inner.anchor_data[index].about.not_after < now)
    }

    /// Returns the subject and the validity period of each certificate of
    /// `path`: the leaf `leaf`, the intermediates in order, and the anchor.
    /// `held` holds the intermediate certificates.
    fn path_abouts(&self, path: &VerifiedPath<'_>, leaf: &Leaf, held: &Held<'_>) -> Vec<About> {
        let mut found = vec![leaf.about.clone()];
        found.extend(
            path.intermediate_certificates()
                .filter_map(|cert| held.about(cert.der().as_ref())),
        );
        if let Some(index) = self.anchor_index(path) {
            found.push(self.trust.inner.anchor_data[index].about.clone());
        }
        found
    }

    /// Checks the EKU, the `keyUsage`, and the identity of the leaf
    /// certificate `leaf`.
    fn leaf_checks(&self, leaf: &Leaf) -> std::result::Result<(), String> {
        let trust = &self.trust.inner;
        let subject = &leaf.about.subject;
        if !leaf.ekus.contains(&trust.eku) {
            return Err(format!(
                "certificate \"{subject}\" has no extKeyUsage {}",
                trust.eku
            ));
        }
        if leaf.digital_signature == Some(false) {
            return Err(format!(
                "certificate \"{subject}\" has a keyUsage without digitalSignature"
            ));
        }
        if let Some(identities) = &trust.identities
            && !identities.iter().any(|i| leaf.names.contains(i))
        {
            return Err(format!(
                "certificate \"{subject}\" matches no identity of the verifier"
            ));
        }
        Ok(())
    }
}

/// The intermediate certificates of the path build of one chain.
struct Held<'a> {
    /// Each certificate of the chain below the leaf certificate, with its
    /// DER, except a certificate of a revoked key.
    chain: Vec<(&'a [u8], Certificate)>,
    /// The intermediate certificates of the trust.
    trust: &'a [Intermediate],
}

impl Held<'_> {
    /// Returns the `notAfter` of the intermediate certificate `der`.
    fn not_after(&self, der: &[u8]) -> Option<u64> {
        match self.chain.iter().find(|(held, _)| *held == der) {
            Some((_, certificate)) => Some(not_after(certificate)),
            None => self
                .trust
                .iter()
                .find(|i| i.der.as_ref() == der)
                .map(|i| i.about.not_after),
        }
    }

    /// Returns the subject and the validity period of the intermediate
    /// certificate `der`.
    fn about(&self, der: &[u8]) -> Option<About> {
        match self.chain.iter().find(|(held, _)| *held == der) {
            Some((_, certificate)) => Some(About::of(certificate)),
            None => self
                .trust
                .iter()
                .find(|i| i.der.as_ref() == der)
                .map(|i| i.about.clone()),
        }
    }
}

/// The result of a chain that passes the check.
#[derive(Clone, Default)]
struct Pass {
    /// The warnings of the existing check.
    warnings: Vec<String>,
    /// `true` if a certificate of the path is expired by the system clock.
    expired: bool,
}

/// The reason that a chain fails the check.
#[derive(Clone)]
struct Failure {
    /// The detail of the chain.
    detail: String,
    /// `true` if a certificate below the leaf certificate holds a revoked
    /// key.
    revoked: bool,
}

impl From<String> for Failure {
    fn from(detail: String) -> Failure {
        Failure {
            detail,
            revoked: false,
        }
    }
}

/// The leaf certificate of one chain of a dict.
struct ChainLeaf {
    /// The leaf certificate, or `None` if it does not decode or its key is
    /// not of a key type of the engine.
    leaf: Option<Leaf>,
    /// The index of the first chain whose leaf certificate holds the same
    /// key.
    first: usize,
}

impl ChainLeaf {
    /// Reads the leaf certificate `der` of the chain after the chains of
    /// `before`.
    fn read(der: &[u8], before: &[ChainLeaf]) -> ChainLeaf {
        let leaf = Leaf::read(der);
        let first = leaf
            .as_ref()
            .and_then(|leaf| {
                before.iter().position(|other| {
                    other
                        .leaf
                        .as_ref()
                        .is_some_and(|other| other.key_der == leaf.key_der)
                })
            })
            .unwrap_or(before.len());
        ChainLeaf { leaf, first }
    }
}

/// The leaf certificate of a chain, as the check reads it.
struct Leaf {
    /// The key of the leaf.
    key: Public,
    /// The canonical SubjectPublicKeyInfo DER of the key.
    key_der: Vec<u8>,
    /// The lowercase hex SHA-256 of `key_der`.
    fingerprint: String,
    /// The subject and the validity period.
    about: About,
    /// The EKUs of the `extKeyUsage` extension. Empty if the extension is
    /// absent.
    ekus: Vec<ObjectIdentifier>,
    /// The `digitalSignature` bit of the `keyUsage` extension, or `None` if
    /// the extension is absent.
    digital_signature: Option<bool>,
    /// The URI, email, and DNS names of the `subjectAltName` extension.
    names: Vec<Identity>,
}

impl Leaf {
    /// Reads the leaf certificate `der`, or `None` if it does not decode or
    /// its key is not of a key type of the engine.
    fn read(der: &[u8]) -> Option<Leaf> {
        let certificate = Certificate::from_der(der).ok()?;
        let key = decode_public_key_info(
            certificate
                .tbs_certificate
                .subject_public_key_info
                .owned_to_ref(),
        )
        .ok()?;
        let key_der = key.canonical_der();
        let mut leaf = Leaf {
            fingerprint: Checksum::sha256(&key_der).to_hex(),
            key_der,
            key,
            about: About::of(&certificate),
            ekus: Vec::new(),
            digital_signature: None,
            names: Vec::new(),
        };
        for extension in certificate.tbs_certificate.extensions.iter().flatten() {
            let value = extension.extn_value.as_bytes();
            if extension.extn_id == ExtendedKeyUsage::OID {
                leaf.ekus = ExtendedKeyUsage::from_der(value).ok()?.0;
            } else if extension.extn_id == KeyUsage::OID {
                leaf.digital_signature = Some(KeyUsage::from_der(value).ok()?.digital_signature());
            } else if extension.extn_id == SubjectAltName::OID {
                for name in SubjectAltName::from_der(value).ok()?.0 {
                    leaf.names.push(match name {
                        GeneralName::UniformResourceIdentifier(v) => Identity::Uri(v.to_string()),
                        GeneralName::Rfc822Name(v) => Identity::Email(v.to_string()),
                        GeneralName::DnsName(v) => Identity::Dns(v.to_string()),
                        _ => continue,
                    });
                }
            }
        }
        Some(leaf)
    }
}

/// Returns the X.509 certificate chains of the detached-metadata dict `dict`
/// that an spki verifier reads.
///
/// The function reads the value of the key
/// [`X509_CHAINS_KEY`](crate::X509_CHAINS_KEY). The result is empty if the
/// key is absent, if its value is not a variant of type `aaay`, or if the
/// value holds more than [`MAX_X509_CHAINS`](crate::MAX_X509_CHAINS) chains.
/// The result does not hold a chain with no certificate, with more than
/// [`MAX_X509_CHAIN_CERTIFICATES`](crate::MAX_X509_CHAIN_CERTIFICATES)
/// certificates, or with a certificate larger than
/// [`MAX_X509_CERTIFICATE`](crate::MAX_X509_CERTIFICATE) bytes. It holds each
/// other chain in the order of the dict, the DER of the leaf certificate
/// first, as slices of `dict`. The call copies no certificate.
///
/// [`SpkiVerifier::with_x509`] states how a verifier reads the chains. A
/// verifier that gets a dict with only these chains under the key gives the
/// same result as with `dict`.
pub fn x509_chains_in(dict: &Value) -> Vec<Vec<&[u8]>> {
    let Some((ty, value)) = dict.dict_get(X509_CHAINS_KEY).and_then(Value::as_variant) else {
        return Vec::new();
    };
    if ty.signature() != CHAINS_SIGNATURE {
        return Vec::new();
    }
    let Some(chains) = value.as_array() else {
        return Vec::new();
    };
    if chains.len() > MAX_X509_CHAINS {
        return Vec::new();
    }
    chains
        .iter()
        .filter_map(|chain| {
            let certificates = chain.as_array()?;
            if certificates.is_empty() || certificates.len() > MAX_X509_CHAIN_CERTIFICATES {
                return None;
            }
            certificates
                .iter()
                .map(|c| c.as_bytes().filter(|c| c.len() <= MAX_X509_CERTIFICATE))
                .collect()
        })
        .collect()
}

/// Returns the detail of a chain whose leaf `subject` has no path.
fn no_path(subject: &str, error: &webpki::Error) -> String {
    format!("certificate \"{subject}\" has no valid path to a trusted anchor: {error}")
}

/// Returns `true` if `error` is a time error of webpki: a certificate that is
/// expired or not valid yet at the check time.
fn time_error(error: &webpki::Error) -> bool {
    matches!(
        error,
        webpki::Error::CertExpired { .. } | webpki::Error::CertNotValidYet { .. }
    )
}

/// Returns `true` if `error` is a limit of webpki on the work of one path
/// build.
fn limit_error(error: &webpki::Error) -> bool {
    matches!(
        error,
        webpki::Error::MaximumSignatureChecksExceeded
            | webpki::Error::MaximumPathBuildCallsExceeded
            | webpki::Error::MaximumNameConstraintComparisonsExceeded
    )
}

/// Returns `seconds` since the Unix epoch as a webpki time.
fn unix_time(seconds: u64) -> UnixTime {
    UnixTime::since_unix_epoch(Duration::from_secs(seconds))
}

/// Returns the system time in seconds since the Unix epoch. A time before
/// the epoch gives 0.
pub(super) fn system_now() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Returns `seconds` since the Unix epoch in the form
/// `YYYY-MM-DDTHH:MM:SSZ`.
fn time_text(seconds: u64) -> String {
    der::DateTime::from_unix_duration(Duration::from_secs(seconds)).map_or_else(
        |_| format!("{seconds} seconds after the Unix epoch"),
        |t| t.to_string(),
    )
}

/// The EKU validator of the path build: a certificate with an
/// `extKeyUsage` extension holds the OID, whose content bytes this holds. A
/// certificate with no such extension passes.
struct Eku<'a> {
    /// The content bytes of the OID.
    oid: &'a [u8],
}

impl ExtendedKeyUsageValidator for &Eku<'_> {
    fn validate(&self, iter: KeyPurposeIdIter<'_, '_>) -> std::result::Result<(), webpki::Error> {
        let wanted = KeyPurposeId::new(self.oid);
        let mut empty = true;
        for id in iter {
            if id? == wanted {
                return Ok(());
            }
            empty = false;
        }
        if empty {
            Ok(())
        } else {
            #[allow(deprecated)]
            Err(webpki::Error::RequiredEkuNotFound)
        }
    }
}

/// A certificate signature algorithm of the path check.
#[derive(Debug)]
struct Algorithm {
    /// The `AlgorithmIdentifier` of the key.
    public_key: AlgorithmIdentifier,
    /// The `AlgorithmIdentifier` of the signature.
    signature: AlgorithmIdentifier,
    /// Returns `true` if the `subjectPublicKey` verifies the signature of the
    /// message.
    verify: fn(&[u8], &[u8], &[u8]) -> bool,
}

impl SignatureVerificationAlgorithm for Algorithm {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        if (self.verify)(public_key, message, signature) {
            Ok(())
        } else {
            Err(InvalidSignature)
        }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.public_key
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.signature
    }
}

/// The certificate signature algorithms of the path check.
static ALGORITHMS: &[&dyn SignatureVerificationAlgorithm] = &[
    &Algorithm {
        public_key: alg_id::ECDSA_P256,
        signature: alg_id::ECDSA_SHA256,
        verify: p256_with::<Sha256>,
    },
    &Algorithm {
        public_key: alg_id::ECDSA_P256,
        signature: alg_id::ECDSA_SHA384,
        verify: p256_with::<Sha384>,
    },
    &Algorithm {
        public_key: alg_id::ECDSA_P384,
        signature: alg_id::ECDSA_SHA256,
        verify: p384_with::<Sha256>,
    },
    &Algorithm {
        public_key: alg_id::ECDSA_P384,
        signature: alg_id::ECDSA_SHA384,
        verify: p384_with::<Sha384>,
    },
    &Algorithm {
        public_key: alg_id::RSA_ENCRYPTION,
        signature: alg_id::RSA_PKCS1_SHA256,
        verify: rsa_with::<Sha256>,
    },
    &Algorithm {
        public_key: alg_id::RSA_ENCRYPTION,
        signature: alg_id::RSA_PKCS1_SHA384,
        verify: rsa_with::<Sha384>,
    },
    &Algorithm {
        public_key: alg_id::RSA_ENCRYPTION,
        signature: alg_id::RSA_PKCS1_SHA512,
        verify: rsa_with::<Sha512>,
    },
    &Algorithm {
        public_key: alg_id::ED25519,
        signature: alg_id::ED25519,
        verify: ed25519_verify,
    },
];

/// Returns `true` if `point` is a compressed or an uncompressed EC point, the
/// forms that the engine takes.
fn ec_point_form(point: &[u8]) -> bool {
    matches!(point.first(), Some(0x02..=0x04))
}

/// Verifies a DER ECDSA P-256 signature of the digest `D` of `message`.
fn p256_with<D: Digest>(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    ec_point_form(key)
        && p256::ecdsa::VerifyingKey::from_sec1_bytes(key).is_ok_and(|key| {
            p256::ecdsa::Signature::from_der(signature)
                .is_ok_and(|s| key.verify_prehash(&D::digest(message), &s).is_ok())
        })
}

/// Verifies a DER ECDSA P-384 signature of the digest `D` of `message`.
fn p384_with<D: Digest>(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    ec_point_form(key)
        && ::p384::ecdsa::VerifyingKey::from_sec1_bytes(key).is_ok_and(|key| {
            ::p384::ecdsa::Signature::from_der(signature)
                .is_ok_and(|s| key.verify_prehash(&D::digest(message), &s).is_ok())
        })
}

/// Verifies an RSA PKCS#1 v1.5 signature with the digest `D` of `message`.
/// The modulus has the range of the engine.
fn rsa_with<D>(key: &[u8], message: &[u8], signature: &[u8]) -> bool
where
    D: Digest + der::oid::AssociatedOid,
{
    use ::rsa::signature::Verifier as _;
    let Ok(key) = super::rsa::rsa_public_key(key) else {
        return false;
    };
    let key = ::rsa::pkcs1v15::VerifyingKey::<D>::new(key);
    ::rsa::pkcs1v15::Signature::try_from(signature).is_ok_and(|s| key.verify(message, &s).is_ok())
}

/// Verifies a pure Ed25519 signature of `message`.
fn ed25519_verify(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ed25519_dalek::Verifier as _;
    let Ok(key) = <[u8; 32]>::try_from(key) else {
        return false;
    };
    ed25519_dalek::VerifyingKey::from_bytes(&key).is_ok_and(|key| {
        ed25519_dalek::Signature::from_slice(signature)
            .is_ok_and(|s| key.verify(message, &s).is_ok())
    })
}

#[cfg(test)]
mod tests {
    use der::Encode;
    use der::asn1::{Any, BitString, GeneralizedTime, Ia5String, OctetString, UtcTime};
    use futures_lite::future::block_on;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsages};
    use x509_cert::ext::{Extension, Extensions};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::{Time, Validity};
    use x509_cert::{TbsCertificate, Version};

    use super::*;
    use crate::spki::Secret;
    use crate::{
        Ed25519Verifier, Signer, SpkiSigner, Verifier, X509Attachments, append_signature,
        append_x509,
    };

    /// 2000-01-01T00:00:00Z.
    const Y2000: u64 = 946_684_800;
    /// 2001-01-01T00:00:00Z.
    const Y2001: u64 = 978_307_200;
    /// 2099-01-01T00:00:00Z.
    const Y2099: u64 = 4_070_908_800;
    /// 2100-01-01T00:00:00Z.
    const Y2100: u64 = 4_102_444_800;

    /// The OID of anyExtendedKeyUsage.
    const ANY_EKU: &str = "2.5.29.37.0";
    /// The OID of serverAuth.
    const SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";

    /// The signature algorithms that a test certificate takes.
    #[derive(Clone, Copy, Debug)]
    enum Alg {
        EcdsaSha256,
        EcdsaSha384,
        RsaSha256,
        RsaSha384,
        RsaSha512,
        Ed25519,
    }

    impl Alg {
        /// Returns the `AlgorithmIdentifier` of the signature.
        fn identifier(self) -> AlgorithmIdentifierOwned {
            let (oid, null) = match self {
                Alg::EcdsaSha256 => ("1.2.840.10045.4.3.2", false),
                Alg::EcdsaSha384 => ("1.2.840.10045.4.3.3", false),
                Alg::RsaSha256 => ("1.2.840.113549.1.1.11", true),
                Alg::RsaSha384 => ("1.2.840.113549.1.1.12", true),
                Alg::RsaSha512 => ("1.2.840.113549.1.1.13", true),
                Alg::Ed25519 => ("1.3.101.112", false),
            };
            AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap(oid),
                parameters: null.then(Any::null),
            }
        }

        /// Signs `tbs` with `key` in this algorithm.
        fn sign(self, key: &SpkiSigner, tbs: &[u8]) -> Vec<u8> {
            use ::rsa::signature::{SignatureEncoding as _, Signer as _};
            use p256::ecdsa::signature::hazmat::PrehashSigner as _;
            let digest = |sha384: bool| -> Vec<u8> {
                if sha384 {
                    Sha384::digest(tbs).to_vec()
                } else {
                    Sha256::digest(tbs).to_vec()
                }
            };
            match (&key.key, self) {
                (Secret::P256(key), Alg::EcdsaSha256 | Alg::EcdsaSha384) => {
                    let s: p256::ecdsa::Signature = key
                        .sign_prehash(&digest(matches!(self, Alg::EcdsaSha384)))
                        .unwrap();
                    s.to_der().to_bytes().into_vec()
                }
                (Secret::P384(key), Alg::EcdsaSha256 | Alg::EcdsaSha384) => {
                    let s: ::p384::ecdsa::Signature = key
                        .sign_prehash(&digest(matches!(self, Alg::EcdsaSha384)))
                        .unwrap();
                    s.to_der().to_bytes().into_vec()
                }
                (Secret::Rsa(key), _) => {
                    let private: &::rsa::RsaPrivateKey = (**key).as_ref();
                    let private = private.clone();
                    match self {
                        Alg::RsaSha256 => ::rsa::pkcs1v15::SigningKey::<Sha256>::new(private)
                            .sign(tbs)
                            .to_vec(),
                        Alg::RsaSha384 => ::rsa::pkcs1v15::SigningKey::<Sha384>::new(private)
                            .sign(tbs)
                            .to_vec(),
                        Alg::RsaSha512 => ::rsa::pkcs1v15::SigningKey::<Sha512>::new(private)
                            .sign(tbs)
                            .to_vec(),
                        _ => panic!("an RSA key signs with an RSA algorithm"),
                    }
                }
                (Secret::Ed25519(_), Alg::Ed25519) => block_on(key.sign(tbs)).unwrap(),
                _ => panic!("the key does not sign with {self:?}"),
            }
        }
    }

    /// Returns the P-256 key of the seed byte `byte`.
    fn p256_key(byte: u8) -> SpkiSigner {
        SpkiSigner {
            key: Secret::P256(p256::ecdsa::SigningKey::from_slice(&[byte; 32]).unwrap()),
        }
    }

    /// Returns the P-384 key of the seed byte `byte`.
    fn p384_key(byte: u8) -> SpkiSigner {
        SpkiSigner {
            key: Secret::P384(::p384::ecdsa::SigningKey::from_slice(&[byte; 48]).unwrap()),
        }
    }

    /// Returns the Ed25519 key of the seed byte `byte`.
    fn ed25519_key(byte: u8) -> SpkiSigner {
        SpkiSigner {
            key: Secret::Ed25519(Box::new(ed25519_dalek::SigningKey::from_bytes(&[byte; 32]))),
        }
    }

    /// Returns the RSA key of the fixture `rsa-2048.pem`.
    fn rsa_key() -> SpkiSigner {
        let pem = include_str!("../../../../tests/fixtures/spki/keys/rsa-2048.pem");
        crate::spki_secret_keys(pem.as_bytes().to_vec(), "k")
            .unwrap()
            .remove(0)
    }

    /// Returns the X.509 time of `seconds`.
    fn time(seconds: u64) -> Time {
        let duration = Duration::from_secs(seconds);
        if seconds < 2_524_608_000 {
            Time::UtcTime(UtcTime::from_unix_duration(duration).unwrap())
        } else {
            Time::GeneralTime(GeneralizedTime::from_unix_duration(duration).unwrap())
        }
    }

    /// A test certificate.
    struct Cert<'a> {
        subject: &'a str,
        key: &'a SpkiSigner,
        issuer: &'a str,
        signer: &'a SpkiSigner,
        alg: Alg,
        valid: (u64, u64),
        ca: bool,
        eku: Option<Vec<&'a str>>,
        key_usage: Option<KeyUsages>,
        names: Vec<GeneralName>,
        serial: u8,
    }

    impl<'a> Cert<'a> {
        /// A CA certificate of `subject` and `key`, valid from 2000 to 2100,
        /// that `issuer` signs with `signer`.
        fn ca(
            subject: &'a str,
            key: &'a SpkiSigner,
            issuer: &'a str,
            signer: &'a SpkiSigner,
        ) -> Self {
            Cert {
                subject,
                key,
                issuer,
                signer,
                alg: Alg::EcdsaSha256,
                valid: (Y2000, Y2100),
                ca: true,
                eku: None,
                key_usage: None,
                names: Vec::new(),
                serial: 1,
            }
        }

        /// A leaf certificate with the EKU codeSigning, the `keyUsage`
        /// digitalSignature, and the URI `https://example.org/leaf`.
        fn leaf(
            subject: &'a str,
            key: &'a SpkiSigner,
            issuer: &'a str,
            signer: &'a SpkiSigner,
        ) -> Self {
            Cert {
                ca: false,
                eku: Some(vec!["1.3.6.1.5.5.7.3.3"]),
                key_usage: Some(KeyUsages::DigitalSignature),
                names: vec![uri("https://example.org/leaf")],
                serial: 2,
                ..Cert::ca(subject, key, issuer, signer)
            }
        }

        fn der(&self) -> Vec<u8> {
            let extension = |oid: ObjectIdentifier, value: Vec<u8>| Extension {
                extn_id: oid,
                critical: false,
                extn_value: OctetString::new(value).unwrap(),
            };
            let mut extensions: Extensions = Vec::new();
            if self.ca {
                let bc = BasicConstraints {
                    ca: true,
                    path_len_constraint: None,
                };
                extensions.push(extension(BasicConstraints::OID, bc.to_der().unwrap()));
            }
            if let Some(ekus) = &self.eku {
                let eku = ExtendedKeyUsage(
                    ekus.iter()
                        .map(|o| ObjectIdentifier::new_unwrap(o))
                        .collect(),
                );
                extensions.push(extension(ExtendedKeyUsage::OID, eku.to_der().unwrap()));
            }
            if let Some(usage) = self.key_usage {
                let ku = KeyUsage(usage.into());
                extensions.push(extension(KeyUsage::OID, ku.to_der().unwrap()));
            }
            if !self.names.is_empty() {
                let san = SubjectAltName(self.names.clone());
                extensions.push(extension(SubjectAltName::OID, san.to_der().unwrap()));
            }
            let algorithm = self.alg.identifier();
            let tbs = TbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[self.serial]).unwrap(),
                signature: algorithm.clone(),
                issuer: self.issuer.parse::<Name>().unwrap(),
                validity: Validity {
                    not_before: time(self.valid.0),
                    not_after: time(self.valid.1),
                },
                subject: self.subject.parse::<Name>().unwrap(),
                subject_public_key_info: SubjectPublicKeyInfoOwned::from_der(
                    &self.key.public_key_der(),
                )
                .unwrap(),
                issuer_unique_id: None,
                subject_unique_id: None,
                extensions: (!extensions.is_empty()).then_some(extensions),
            };
            let signature = self.alg.sign(self.signer, &tbs.to_der().unwrap());
            Certificate {
                tbs_certificate: tbs,
                signature_algorithm: algorithm,
                signature: BitString::from_bytes(&signature).unwrap(),
            }
            .to_der()
            .unwrap()
        }
    }

    /// Returns the URI name `value`.
    fn uri(value: &str) -> GeneralName {
        GeneralName::UniformResourceIdentifier(Ia5String::new(value).unwrap())
    }

    /// A test authority: a root, an intermediate, and a leaf, each P-256.
    struct Pki {
        root_key: SpkiSigner,
        int_key: SpkiSigner,
        leaf_key: SpkiSigner,
    }

    const ROOT: &str = "CN=test root";
    const INT: &str = "CN=test intermediate";
    const LEAF: &str = "CN=test leaf";

    impl Pki {
        fn new() -> Pki {
            Pki {
                root_key: p256_key(1),
                int_key: p256_key(2),
                leaf_key: p256_key(3),
            }
        }

        fn root(&self) -> Cert<'_> {
            Cert::ca(ROOT, &self.root_key, ROOT, &self.root_key)
        }

        fn int(&self) -> Cert<'_> {
            Cert::ca(INT, &self.int_key, ROOT, &self.root_key)
        }

        fn leaf(&self) -> Cert<'_> {
            Cert::leaf(LEAF, &self.leaf_key, INT, &self.int_key)
        }
    }

    /// Returns a dict with the signature of `key` over `DATA`, and the chains
    /// `chains`.
    fn signed(key: &SpkiSigner, chains: Vec<Vec<Vec<u8>>>) -> Value {
        let mut dict = Value::Array(Vec::new());
        append_signature(
            &mut dict,
            SPKI_METADATA_KEY,
            block_on(key.sign(DATA)).unwrap(),
        )
        .unwrap();
        append_x509(
            &mut dict,
            &X509Attachments::new(chains, Vec::new()).unwrap(),
        )
        .unwrap();
        dict
    }

    const DATA: &[u8] = b"commit bytes";

    /// Returns a verifier with no raw key that trusts the anchors `anchors`
    /// with the identity `*`.
    fn verifier(anchors: &[Vec<u8>], check: X509Check) -> SpkiVerifier {
        let trust = X509Trust::new(anchors, ["*"]).unwrap();
        SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, check)
    }

    /// The system time of the checks of a test: 2026-01-01T00:00:00Z.
    const NOW: u64 = 1_767_225_600;

    /// Returns the one signature result of `verifier` over `dict`, at the
    /// system time [`NOW`].
    fn info(verifier: &SpkiVerifier, dict: &Value) -> SignatureInfo {
        let check = verifier.x509.as_ref().expect("the verifier has a trust");
        let outcome = check.verify(verifier, DATA, Some(dict), NOW).unwrap();
        assert_eq!(outcome.signatures.len(), 1);
        assert_eq!(outcome.valid, outcome.signatures[0].valid);
        outcome.signatures.into_iter().next().unwrap()
    }

    /// Returns the results of the two checks of `chain` signed by `key`
    /// under the anchors `anchors`: admission, then existing.
    fn both(anchors: &[Vec<u8>], key: &SpkiSigner, chain: Vec<Vec<u8>>) -> [SignatureInfo; 2] {
        let dict = signed(key, vec![chain]);
        [X509Check::Admission, X509Check::Existing]
            .map(|check| info(&verifier(anchors, check), &dict))
    }

    /// The system time [`NOW`] in the form of a detail.
    fn now_text() -> String {
        time_text(NOW)
    }

    #[test]
    fn a_valid_chain_passes_both_checks() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        for info in both(&[pki.root().der()], &pki.leaf_key, chain) {
            assert!(info.valid, "{info:?}");
            assert!(!info.key_missing && !info.expired && info.warnings.is_empty());
            assert_eq!(info.pubkey_algorithm.as_deref(), Some("p256"));
            assert_eq!(
                info.fingerprint,
                Some(Checksum::sha256(&pki.leaf_key.public_key_der()).to_hex())
            );
            assert_eq!(info.key_expires, Some(Y2100));
            assert_eq!(info.detail, None);
        }
    }

    #[test]
    fn admission_refuses_an_expired_leaf_and_existing_warns() {
        let pki = Pki::new();
        let leaf = Cert {
            valid: (Y2000, Y2001),
            ..pki.leaf()
        };
        let [admission, existing] = both(
            &[pki.root().der()],
            &pki.leaf_key,
            vec![leaf.der(), pki.int().der()],
        );
        assert!(!admission.valid && admission.key_missing);
        let expired = format!(
            "certificate \"CN=test leaf\" expired at 2001-01-01T00:00:00Z; system time {}",
            now_text()
        );
        assert_eq!(admission.detail.as_deref(), Some(expired.as_str()));
        assert!(existing.valid && existing.expired && !existing.key_missing);
        assert_eq!(existing.warnings, [expired]);
        assert_eq!(existing.key_expires, Some(Y2001));
    }

    #[test]
    fn admission_refuses_an_expired_intermediate_and_existing_warns() {
        let pki = Pki::new();
        let int = Cert {
            valid: (Y2000, Y2001),
            ..pki.int()
        };
        let [admission, existing] = both(
            &[pki.root().der()],
            &pki.leaf_key,
            vec![pki.leaf().der(), int.der()],
        );
        let expired = format!(
            "certificate \"CN=test intermediate\" expired at 2001-01-01T00:00:00Z; system time {}",
            now_text()
        );
        assert!(!admission.valid);
        assert_eq!(admission.detail.as_deref(), Some(expired.as_str()));
        assert!(existing.valid && existing.expired);
        assert_eq!(existing.warnings, [expired]);
    }

    #[test]
    fn admission_refuses_an_expired_root_and_existing_warns() {
        let pki = Pki::new();
        let root = Cert {
            valid: (Y2000, Y2001),
            ..pki.root()
        };
        let [admission, existing] = both(
            &[root.der()],
            &pki.leaf_key,
            vec![pki.leaf().der(), pki.int().der()],
        );
        let expired = format!(
            "certificate \"CN=test root\" expired at 2001-01-01T00:00:00Z; system time {}",
            now_text()
        );
        assert!(!admission.valid);
        assert_eq!(admission.detail.as_deref(), Some(expired.as_str()));
        assert!(existing.valid && existing.expired);
        assert_eq!(existing.warnings, [expired]);
    }

    #[test]
    fn a_leaf_that_is_not_valid_yet_fails_admission_and_warns_in_existing() {
        let pki = Pki::new();
        let leaf = Cert {
            valid: (Y2099, Y2100),
            ..pki.leaf()
        };
        let [admission, existing] = both(
            &[pki.root().der()],
            &pki.leaf_key,
            vec![leaf.der(), pki.int().der()],
        );
        let early = format!(
            "certificate \"CN=test leaf\" is not valid before 2099-01-01T00:00:00Z; system time {}",
            now_text()
        );
        assert!(!admission.valid);
        assert_eq!(admission.detail.as_deref(), Some(early.as_str()));
        assert!(existing.valid && !existing.expired);
        assert_eq!(existing.warnings, [early]);
    }

    #[test]
    fn admission_takes_the_path_through_the_valid_root() {
        let pki = Pki::new();
        let old_key = p256_key(9);
        let old_root = Cert {
            valid: (Y2000, Y2001),
            ..Cert::ca("CN=old root", &old_key, "CN=old root", &old_key)
        };
        // The intermediate key under the old root.
        let cross = Cert::ca(INT, &pki.int_key, "CN=old root", &old_key);
        let anchors = [old_root.der(), pki.root().der()];
        let chain = vec![pki.leaf().der(), cross.der(), pki.int().der()];
        for info in both(&anchors, &pki.leaf_key, chain) {
            assert!(
                info.valid && !info.expired && info.warnings.is_empty(),
                "{info:?}"
            );
        }
        // With the old root alone, admission fails and existing warns.
        let [admission, existing] = both(
            &[old_root.der()],
            &pki.leaf_key,
            vec![pki.leaf().der(), cross.der()],
        );
        assert!(!admission.valid);
        assert!(
            admission
                .detail
                .unwrap()
                .starts_with("certificate \"CN=old root\" expired")
        );
        assert!(existing.valid && existing.expired);
    }

    #[test]
    fn a_chain_with_no_path_gives_key_missing() {
        let pki = Pki::new();
        let other = p256_key(8);
        let stranger = Cert::ca("CN=stranger", &other, "CN=stranger", &other);
        for info in both(
            &[stranger.der()],
            &pki.leaf_key,
            vec![pki.leaf().der(), pki.int().der()],
        ) {
            assert!(!info.valid && info.key_missing && !info.revoked);
            assert!(info.detail.unwrap().starts_with(
                "certificate \"CN=test leaf\" has no valid path to a trusted anchor: "
            ));
        }
    }

    #[test]
    fn a_leaf_with_no_eku_or_another_eku_fails_both_checks() {
        let pki = Pki::new();
        let anchors = [pki.root().der()];
        for (leaf, detail) in [
            (
                Cert {
                    eku: None,
                    ..pki.leaf()
                },
                "certificate \"CN=test leaf\" has no extKeyUsage 1.3.6.1.5.5.7.3.3",
            ),
            // webpki also finds no path for this leaf: the detail names the
            // leaf check.
            (
                Cert {
                    eku: Some(vec![SERVER_AUTH]),
                    ..pki.leaf()
                },
                "certificate \"CN=test leaf\" has no extKeyUsage 1.3.6.1.5.5.7.3.3",
            ),
            (
                Cert {
                    key_usage: Some(KeyUsages::KeyEncipherment),
                    ..pki.leaf()
                },
                "certificate \"CN=test leaf\" has a keyUsage without digitalSignature",
            ),
        ] {
            for info in both(&anchors, &pki.leaf_key, vec![leaf.der(), pki.int().der()]) {
                assert!(!info.valid && info.key_missing, "{info:?}");
                assert!(
                    info.detail.as_deref().unwrap().starts_with(detail),
                    "{info:?}"
                );
            }
        }
        // A leaf with no keyUsage extension passes.
        let leaf = Cert {
            key_usage: None,
            ..pki.leaf()
        };
        for info in both(&anchors, &pki.leaf_key, vec![leaf.der(), pki.int().der()]) {
            assert!(info.valid);
        }
    }

    #[test]
    fn an_intermediate_with_an_eku_holds_the_oid() {
        let pki = Pki::new();
        let anchors = [pki.root().der()];
        for (ekus, passes) in [
            (None, true),
            (Some(vec!["1.3.6.1.5.5.7.3.3", SERVER_AUTH]), true),
            (Some(vec![SERVER_AUTH]), false),
            (Some(vec![ANY_EKU]), false),
        ] {
            let int = Cert {
                eku: ekus.clone(),
                ..pki.int()
            };
            for info in both(&anchors, &pki.leaf_key, vec![pki.leaf().der(), int.der()]) {
                assert_eq!(info.valid, passes, "{ekus:?}: {info:?}");
            }
        }
    }

    #[test]
    fn another_eku_of_the_trust_changes_the_leaf_rule() {
        let pki = Pki::new();
        let leaf = Cert {
            eku: Some(vec![SERVER_AUTH]),
            ..pki.leaf()
        };
        let dict = signed(&pki.leaf_key, vec![vec![leaf.der(), pki.int().der()]]);
        let trust = X509Trust::new([pki.root().der()], ["*"])
            .unwrap()
            .with_eku(SERVER_AUTH)
            .unwrap();
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Admission);
        assert!(info(&verifier, &dict).valid);
        assert_eq!(
            message(
                X509Trust::new([pki.root().der()], ["*"])
                    .unwrap()
                    .with_eku("x.y")
            ),
            "x509 EKU 'x.y' is not a dotted OID"
        );
    }

    #[test]
    fn the_identity_matches_a_name_of_the_leaf_byte_for_byte() {
        let pki = Pki::new();
        let leaf = Cert {
            names: vec![
                uri("https://example.org/leaf"),
                GeneralName::Rfc822Name(Ia5String::new("ci@example.org").unwrap()),
                GeneralName::DnsName(Ia5String::new("build.example.org").unwrap()),
            ],
            ..pki.leaf()
        };
        let dict = signed(&pki.leaf_key, vec![vec![leaf.der(), pki.int().der()]]);
        for (identities, passes) in [
            (vec!["uri:https://example.org/leaf"], true),
            (vec!["email:ci@example.org"], true),
            (vec!["dns:build.example.org"], true),
            (vec!["dns:other.example.org", "email:ci@example.org"], true),
            (vec!["dns:BUILD.example.org"], false),
            (vec!["uri:https://example.org/leaf/"], false),
            (vec!["dns:ci@example.org"], false),
            (vec!["*"], true),
        ] {
            let trust = X509Trust::new([pki.root().der()], &identities).unwrap();
            for check in [X509Check::Admission, X509Check::Existing] {
                let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                    .unwrap()
                    .with_x509(trust.clone(), check);
                let info = info(&verifier, &dict);
                assert_eq!(info.valid, passes, "{identities:?}");
                if !passes {
                    assert_eq!(
                        info.detail.as_deref(),
                        Some("certificate \"CN=test leaf\" matches no identity of the verifier")
                    );
                }
            }
        }
    }

    #[test]
    fn identities_of_another_form_are_refused() {
        let pki = Pki::new();
        let anchors = [pki.root().der()];
        assert_eq!(
            message(X509Trust::new(&anchors, Vec::<&str>::new())),
            "x509 identity: the list is empty"
        );
        assert_eq!(
            message(X509Trust::new(&anchors, ["*", "dns:a"])),
            "x509 identity: * is valid as the only identity"
        );
        for item in ["dns:", "host", "ip:10.0.0.1", "URI:x"] {
            assert_eq!(
                message(X509Trust::new(&anchors, [item])),
                format!("x509 identity '{item}': expected uri:VALUE, email:VALUE, dns:VALUE, or *")
            );
        }
        assert_eq!(
            message(X509Trust::new([vec![0x30, 0x00]], ["*"])),
            "x509 anchor 1: expected X.509 certificate DER"
        );
    }

    #[test]
    fn a_revoked_leaf_key_gives_key_missing_and_names_the_certificate() {
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        for check in [X509Check::Admission, X509Check::Existing] {
            // The revoked set of the verifier.
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), [pki.leaf_key.public_key_der()])
                .unwrap()
                .with_x509(X509Trust::new([pki.root().der()], ["*"]).unwrap(), check);
            let result = info(&verifier, &dict);
            assert!(!result.valid && result.key_missing && !result.revoked);
            assert_eq!(
                result.detail.as_deref(),
                Some("certificate \"CN=test leaf\" holds a revoked key")
            );
            // The revoked set of the trust.
            let trust = X509Trust::new([pki.root().der()], ["*"])
                .unwrap()
                .with_revoked([pki.leaf_key.public_key_der()])
                .unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, check);
            assert!(!info(&verifier, &dict).valid);
        }
    }

    #[test]
    fn a_revoked_anchor_or_trust_intermediate_ends_the_path() {
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let alone = signed(&pki.leaf_key, vec![vec![pki.leaf().der()]]);
        for check in [X509Check::Admission, X509Check::Existing] {
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), [pki.root_key.public_key_der()])
                .unwrap()
                .with_x509(X509Trust::new([pki.root().der()], ["*"]).unwrap(), check);
            let info = info(&verifier, &dict);
            assert!(!info.valid && info.key_missing && !info.revoked, "{info:?}");
            // An intermediate of the trust that holds a revoked key is
            // removed, so the chain has no path.
            let trust = X509Trust::new([pki.root().der()], ["*"])
                .unwrap()
                .with_intermediates([pki.int().der()])
                .unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), [pki.int_key.public_key_der()])
                .unwrap()
                .with_x509(trust, check);
            let info = super::tests::info(&verifier, &alone);
            assert!(!info.valid && info.key_missing && !info.revoked, "{info:?}");
            assert!(info.detail.unwrap().starts_with(
                "certificate \"CN=test leaf\" has no valid path to a trusted anchor: "
            ));
        }
        // A revoked anchor removes the anchor: the verifier trusts no key.
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), [pki.root_key.public_key_der()])
            .unwrap()
            .with_x509(
                X509Trust::new([pki.root().der()], ["*"]).unwrap(),
                X509Check::Admission,
            );
        assert!(verifier.is_empty());
    }

    #[test]
    fn an_intermediate_of_the_trust_completes_the_path() {
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der()]]);
        let alone = verifier(&[pki.root().der()], X509Check::Admission);
        assert!(!info(&alone, &dict).valid);
        let trust = X509Trust::new([pki.root().der()], ["*"])
            .unwrap()
            .with_intermediates([pki.int().der()])
            .unwrap();
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Admission);
        assert!(info(&verifier, &dict).valid);
    }

    #[test]
    fn a_raw_key_verifies_first_and_plain_verify_reads_no_chain() {
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let verifier = SpkiVerifier::new([pki.leaf_key.public_key_der()], Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(
                X509Trust::new([p256_root(7)], ["*"]).unwrap(),
                X509Check::Admission,
            );
        let info = info(&verifier, &dict);
        assert!(info.valid && info.key_expires.is_none());
        // `verify` with no dict trusts the raw keys alone.
        let chain_only = verifier_of_root(&pki);
        let blob = block_on(pki.leaf_key.sign(DATA)).unwrap();
        assert!(!chain_only.verify(DATA, &[blob]).unwrap().valid);
        assert!(!chain_only.is_empty());
    }

    /// Returns the self-signed P-256 root of the seed `byte`.
    fn p256_root(byte: u8) -> Vec<u8> {
        let key = p256_key(byte);
        Cert::ca("CN=other root", &key, "CN=other root", &key).der()
    }

    /// Returns an admission verifier with no raw key over the root of `pki`.
    fn verifier_of_root(pki: &Pki) -> SpkiVerifier {
        verifier(&[pki.root().der()], X509Check::Admission)
    }

    #[test]
    fn the_limits_of_the_chains_ignore_a_chain_or_each_chain() {
        let pki = Pki::new();
        let good = vec![pki.leaf().der(), pki.int().der()];
        let verifier = verifier_of_root(&pki);
        // 17 chains: each chain is ignored.
        let mut many: Vec<Vec<Vec<u8>>> = (0..16)
            .map(|n| vec![pki.leaf().der(), vec![0x30, 0x03, 0x02, 0x01, n]])
            .collect();
        many.push(good.clone());
        let mut dict = signed(&pki.leaf_key, vec![good.clone()]);
        replace_chains(&mut dict, &many);
        assert!(!info(&verifier, &dict).valid);
        // A chain of 9 certificates is ignored, and the other chain counts.
        let mut nine = good.clone();
        nine.extend(std::iter::repeat_n(pki.int().der(), 7));
        let mut dict = signed(&pki.leaf_key, vec![]);
        replace_chains(&mut dict, &[nine.clone()]);
        assert!(!info(&verifier, &dict).valid);
        replace_chains(&mut dict, &[nine, good.clone()]);
        assert!(info(&verifier, &dict).valid);
        // A certificate above 16 KiB ignores its chain. The large
        // intermediate completes the path, so the chain passes with no limit.
        let big = Cert {
            names: vec![uri(&"x".repeat(MAX_X509_CERTIFICATE))],
            ..pki.int()
        }
        .der();
        assert!(big.len() > MAX_X509_CERTIFICATE);
        replace_chains(&mut dict, &[vec![pki.leaf().der(), big]]);
        let result = info(&verifier, &dict);
        assert!(!result.valid && result.detail.is_none(), "{result:?}");
        // A value of another type ignores each chain.
        let mut dict = signed(&pki.leaf_key, vec![]);
        let Value::Array(entries) = &mut dict else {
            panic!()
        };
        entries.push(Value::Tuple(vec![
            Value::Str(X509_CHAINS_KEY.into()),
            Value::variant(
                ostrya_core::Type::parse("aay").unwrap(),
                Value::Array(good.iter().cloned().map(Value::Bytes).collect()),
            ),
        ]));
        assert!(!info(&verifier, &dict).valid);
    }

    /// Replaces the chains of `dict` with `chains`, with no limit check.
    fn replace_chains(dict: &mut Value, chains: &[Vec<Vec<u8>>]) {
        let Value::Array(entries) = dict else {
            panic!()
        };
        entries.retain(|e| e.as_tuple().and_then(|t| t[0].as_str()) != Some(X509_CHAINS_KEY));
        let value = Value::Array(
            chains
                .iter()
                .map(|c| Value::Array(c.iter().cloned().map(Value::Bytes).collect()))
                .collect(),
        );
        entries.push(Value::Tuple(vec![
            Value::Str(X509_CHAINS_KEY.into()),
            Value::variant(ostrya_core::Type::parse("aaay").unwrap(), value),
        ]));
    }

    #[test]
    fn each_certificate_signature_algorithm_verifies() {
        let rsa = rsa_key();
        let cases: Vec<(SpkiSigner, Alg)> = vec![
            (p256_key(4), Alg::EcdsaSha256),
            (p256_key(4), Alg::EcdsaSha384),
            (p384_key(4), Alg::EcdsaSha256),
            (p384_key(4), Alg::EcdsaSha384),
            (rsa.clone(), Alg::RsaSha256),
            (rsa.clone(), Alg::RsaSha384),
            (rsa, Alg::RsaSha512),
            (ed25519_key(4), Alg::Ed25519),
        ];
        let leaf_key = p256_key(3);
        for (ca_key, alg) in cases {
            let root = Cert {
                alg,
                ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
            };
            let leaf = Cert {
                alg,
                ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
            };
            for info in both(&[root.der()], &leaf_key, vec![leaf.der()]) {
                assert!(info.valid, "{alg:?}: {info:?}");
            }
        }
    }

    #[test]
    fn an_rsa_pss_certificate_ends_its_path() {
        let ca_key = rsa_key();
        let leaf_key = p256_key(3);
        let root = Cert {
            alg: Alg::RsaSha256,
            ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
        };
        let mut leaf = Certificate::from_der(
            &Cert {
                alg: Alg::RsaSha256,
                ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
            }
            .der(),
        )
        .unwrap();
        // id-RSASSA-PSS with no parameters.
        let pss = AlgorithmIdentifierOwned {
            oid: ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.10"),
            parameters: None,
        };
        leaf.signature_algorithm = pss.clone();
        leaf.tbs_certificate.signature = pss;
        for info in both(&[root.der()], &leaf_key, vec![leaf.to_der().unwrap()]) {
            assert!(!info.valid && info.key_missing);
        }
    }

    #[test]
    fn the_verify_runs_with_no_async_runtime() {
        // A plain test thread: no executor runs the call.
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let outcome = verifier_of_root(&pki)
            .verify_metadata(DATA, Some(&dict), &[])
            .unwrap();
        assert!(outcome.valid);
    }

    #[test]
    fn a_blob_with_no_chain_has_no_detail() {
        let pki = Pki::new();
        let other = p256_key(6);
        let dict = signed(&other, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let info = info(&verifier_of_root(&pki), &dict);
        assert!(!info.valid && info.key_missing && info.detail.is_none());
    }

    #[test]
    fn the_default_method_gives_the_result_of_verify_and_ignores_the_context() {
        // The dummy verifier keeps the default method.
        let verifier = crate::DummyVerifier::new([b"key".to_vec()]);
        let blobs = [b"key".to_vec(), b"other".to_vec()];
        let mut dict = Value::Array(Vec::new());
        for blob in &blobs {
            append_signature(&mut dict, "ostree.sign.dummy", blob.clone()).unwrap();
        }
        let context = signed(&p256_key(1), vec![]);
        let with_dict = verifier
            .verify_metadata(DATA, Some(&dict), &[&context])
            .unwrap();
        let direct = verifier.verify(DATA, &blobs).unwrap();
        assert!(with_dict.valid && direct.valid);
        let valid = |o: &VerifyOutcome| o.signatures.iter().map(|i| i.valid).collect::<Vec<_>>();
        assert_eq!(valid(&with_dict), [true, false]);
        assert_eq!(valid(&with_dict), valid(&direct));
        assert!(
            verifier
                .verify_metadata(DATA, None, &[])
                .unwrap()
                .signatures
                .is_empty()
        );
        // The cap of 64 blobs applies before a blob verifies.
        for _ in 0..63 {
            append_signature(&mut dict, "ostree.sign.dummy", b"x".to_vec()).unwrap();
        }
        assert_eq!(
            message(verifier.verify_metadata(DATA, Some(&dict), &[])),
            "the signature dict holds more than 64 signatures under 'ostree.sign.dummy'"
        );
    }

    #[test]
    fn the_verifiers_of_the_crate_give_the_result_of_verify_for_a_dict() {
        let secret = [7; 32];
        let signer = crate::Ed25519Signer::from_secret_key(
            &[
                secret.as_slice(),
                ed25519_dalek::SigningKey::from_bytes(&secret)
                    .verifying_key()
                    .as_bytes(),
            ]
            .concat(),
        )
        .unwrap();
        let public = ed25519_dalek::SigningKey::from_bytes(&secret).verifying_key();
        let ed25519 = Ed25519Verifier::new([public.as_bytes()], Vec::<&[u8]>::new()).unwrap();
        let key = p256_key(3);
        let spki = SpkiVerifier::new([key.public_key_der()], Vec::<&[u8]>::new()).unwrap();
        let pki = Pki::new();
        let spki_x509 = SpkiVerifier::new([key.public_key_der()], Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(
                X509Trust::new([pki.root().der()], ["*"]).unwrap(),
                X509Check::Admission,
            );
        let cases: [(&dyn Verifier, Vec<u8>); 3] = [
            (&ed25519, block_on(signer.sign(DATA)).unwrap()),
            (&spki, block_on(key.sign(DATA)).unwrap()),
            (&spki_x509, block_on(key.sign(DATA)).unwrap()),
        ];
        for (verifier, good) in cases {
            let name = verifier.metadata_key();
            let blobs = [good, vec![9; 64]];
            let mut dict = Value::Array(Vec::new());
            for blob in &blobs {
                append_signature(&mut dict, name, blob.clone()).unwrap();
            }
            let context = signed(&p256_key(1), vec![]);
            let with_dict = verifier
                .verify_metadata(DATA, Some(&dict), &[&context])
                .unwrap();
            let direct = verifier.verify(DATA, &blobs).unwrap();
            assert!(with_dict.valid && direct.valid, "{name}");
            assert_eq!(with_dict.signatures.len(), 2, "{name}");
            for (a, b) in with_dict.signatures.iter().zip(&direct.signatures) {
                assert_eq!(
                    (a.valid, a.key_missing, &a.fingerprint, &a.pubkey_algorithm),
                    (b.valid, b.key_missing, &b.fingerprint, &b.pubkey_algorithm),
                    "{name}"
                );
            }
            assert!(
                verifier
                    .verify_metadata(DATA, None, &[])
                    .unwrap()
                    .signatures
                    .is_empty()
            );
            for _ in 0..63 {
                append_signature(&mut dict, name, b"x".to_vec()).unwrap();
            }
            assert_eq!(
                message(verifier.verify_metadata(DATA, Some(&dict), &[])),
                format!("the signature dict holds more than 64 signatures under '{name}'")
            );
        }
    }

    #[test]
    fn a_certificate_file_gives_its_certificates_and_refuses_other_keys() {
        let pki = Pki::new();
        let (root, int) = (pki.root().der(), pki.int().der());
        let pem = |label: &str, ders: &[&[u8]]| -> String {
            ders.iter()
                .map(|d| pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, d).unwrap())
                .collect()
        };
        let text = pem("CERTIFICATE", &[&root, &int]);
        assert_eq!(
            crate::x509_certificates(text.as_bytes(), "ca").unwrap(),
            [root.clone(), int]
        );
        assert_eq!(
            message(crate::x509_certificates(b"", "ca")),
            "ca holds no PEM CERTIFICATE block"
        );
        assert_eq!(
            message(crate::x509_certificates(
                pem("X509 CRL", &[&root]).as_bytes(),
                "ca"
            )),
            "ca, line 1: unexpected label \"X509 CRL\""
        );
        let mut ed448 = Certificate::from_der(&root).unwrap();
        ed448.tbs_certificate.subject_public_key_info = SubjectPublicKeyInfoOwned {
            algorithm: AlgorithmIdentifierOwned {
                oid: ObjectIdentifier::new_unwrap("1.3.101.113"),
                parameters: None,
            },
            subject_public_key: BitString::from_bytes(&[7; 57]).unwrap(),
        };
        let ed448 = ed448.to_der().unwrap();
        assert_eq!(
            message(crate::x509_certificates(
                pem("CERTIFICATE", &[&root, &ed448]).as_bytes(),
                "ca"
            )),
            format!(
                "ca, line {}: the key type Ed448 is not supported",
                pem("CERTIFICATE", &[&root]).lines().count() + 1
            )
        );
        assert_eq!(
            message(X509Trust::new([ed448], ["*"])),
            "x509 anchor 1: the key type Ed448 is not supported"
        );
    }

    #[test]
    fn the_trust_names_its_anchors_by_subject() {
        let pki = Pki::new();
        let trust = X509Trust::new([pki.root().der(), p256_root(5)], ["*"]).unwrap();
        assert_eq!(
            trust.anchor_subjects().collect::<Vec<_>>(),
            ["CN=test root", "CN=other root"]
        );
        assert!(!trust.is_empty());
        assert!(
            X509Trust::new(Vec::<Vec<u8>>::new(), ["*"])
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn the_verifier_names_the_anchors_that_its_revoked_keys_keep() {
        let pki = Pki::new();
        let trust = X509Trust::new([pki.root().der(), p256_root(5)], ["*"]).unwrap();
        let subjects = |revoked: Vec<Vec<u8>>| {
            SpkiVerifier::new(Vec::<&[u8]>::new(), revoked)
                .unwrap()
                .with_x509(trust.clone(), X509Check::Existing)
                .anchor_subjects()
                .map(str::to_owned)
                .collect::<Vec<_>>()
        };
        assert_eq!(subjects(Vec::new()), ["CN=test root", "CN=other root"]);
        assert_eq!(
            subjects(vec![pki.root_key.public_key_der()]),
            ["CN=other root"]
        );
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new()).unwrap();
        assert_eq!(verifier.anchor_subjects().count(), 0);
    }

    #[test]
    fn an_eku_that_the_oid_type_cannot_hold_exactly_is_refused() {
        let pki = Pki::new();
        let trust = || X509Trust::new([pki.root().der()], ["*"]).unwrap();
        let long = |arcs: usize| format!("1.2{}", ".1".repeat(arcs));
        for oid in [
            "1.3.6.1.4.1.4294967296",
            "1.3.6.1.4.1.99999999999999999999999",
            "1.3.6.1.4.1.4294967295",
            "1.3.6.1.4.1.268435456",
            "1.3.6.1.4.1.128",
            "1.3.6.1.4.1.16384",
            "1.3.6.1.4.1.16511",
            "1.3.6.1.4.1.2097152",
            "2.999.1.1",
            "2.40.1.1",
            "1.40.1.1",
            "0.40.1.1",
            "3.1.1.1",
            "1.2",
            "1.2.3",
            "1.3.06.1",
            "1.3.+6.1",
            "1..3.6",
            ".1.3.6",
            "1.3.6.",
            "",
            &long(38),
        ] {
            assert_eq!(
                message(trust().with_eku(oid)),
                format!("x509 EKU '{oid}' is not a dotted OID")
            );
        }
        for oid in [
            "1.3.6.1.5.5.7.3.3",
            "1.3.6.1.4.1.0",
            "1.3.6.1.4.1.127",
            "1.3.6.1.4.1.129",
            "1.3.6.1.4.1.16383",
            "1.3.6.1.4.1.16512",
            "1.3.6.1.4.1.2097151",
            "1.3.6.1.4.1.2113536",
            "1.3.6.1.4.1.268435455",
            "2.39.1.1",
            "0.0.0.0",
            &long(37),
        ] {
            let eku = trust().with_eku(oid).unwrap().inner.eku;
            assert_eq!(eku.to_string(), oid);
            assert_eq!(ObjectIdentifier::from_bytes(eku.as_bytes()).unwrap(), eku);
        }
        // Each arc that the rules take, the OID type holds exactly.
        for shift in [0, 7, 14, 21] {
            for base in [1u32, 127, 128, 129] {
                let low = base << shift;
                for arc in [
                    low.saturating_sub(1),
                    low,
                    low + 1,
                    (low + (1 << shift)).saturating_sub(1),
                ] {
                    let oid = format!("1.3.6.1.4.1.{arc}");
                    if let Ok(parsed) = parse_oid(&oid) {
                        assert_eq!(parsed.to_string(), oid);
                    }
                }
            }
        }
    }

    #[test]
    fn a_reissued_root_after_its_expired_copy_gives_no_warning() {
        let pki = Pki::new();
        let expired = Cert {
            valid: (Y2000, Y2001),
            serial: 5,
            ..pki.root()
        };
        let anchors = [expired.der(), pki.root().der()];
        let chain = vec![pki.leaf().der(), pki.int().der()];
        for info in both(&anchors, &pki.leaf_key, chain) {
            assert!(
                info.valid && !info.expired && info.warnings.is_empty(),
                "{info:?}"
            );
        }
    }

    #[test]
    fn a_chain_certificate_that_does_not_decode_fails_the_chain() {
        let pki = Pki::new();
        let chain = vec![
            pki.leaf().der(),
            pki.int().der(),
            vec![0x30, 0x03, 0x02, 0x01, 0x05],
        ];
        for info in both(&[pki.root().der()], &pki.leaf_key, chain) {
            assert!(!info.valid && info.key_missing && !info.revoked, "{info:?}");
            assert_eq!(
                info.detail.as_deref(),
                Some("certificate 3 of the chain of \"CN=test leaf\" does not decode")
            );
        }
    }

    #[test]
    fn a_revoked_intermediate_of_the_chain_fails_it_and_sets_revoked() {
        let pki = Pki::new();
        let dict = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let trust = || X509Trust::new([pki.root().der()], ["*"]).unwrap();
        let none = Vec::<&[u8]>::new;
        for check in [X509Check::Admission, X509Check::Existing] {
            // The revoked set of the verifier, and the revoked set of the
            // trust.
            let verifiers = [
                SpkiVerifier::new(none(), [pki.int_key.public_key_der()])
                    .unwrap()
                    .with_x509(trust(), check),
                SpkiVerifier::new(none(), none()).unwrap().with_x509(
                    trust()
                        .with_revoked([pki.int_key.public_key_der()])
                        .unwrap(),
                    check,
                ),
            ];
            for verifier in &verifiers {
                let result = info(verifier, &dict);
                assert!(
                    !result.valid && result.revoked && !result.key_missing,
                    "{result:?}"
                );
                assert_eq!(
                    result.detail.as_deref(),
                    Some(
                        "certificate \"CN=test intermediate\" of the chain of \
                         \"CN=test leaf\" holds a revoked key"
                    )
                );
            }
            // A revoked leaf key names the leaf certificate first.
            let verifier = SpkiVerifier::new(
                none(),
                [pki.leaf_key.public_key_der(), pki.int_key.public_key_der()],
            )
            .unwrap()
            .with_x509(trust(), check);
            let result = info(&verifier, &dict);
            assert!(!result.valid && !result.revoked && result.key_missing);
            assert_eq!(
                result.detail.as_deref(),
                Some("certificate \"CN=test leaf\" holds a revoked key")
            );
        }
    }

    #[test]
    fn a_byte_equal_anchor_is_held_once() {
        let pki = Pki::new();
        let trust =
            X509Trust::new([pki.root().der(), p256_root(5), pki.root().der()], ["*"]).unwrap();
        assert_eq!(
            trust.anchor_subjects().collect::<Vec<_>>(),
            ["CN=test root", "CN=other root"]
        );
        assert_eq!(trust.inner.anchors.len(), 2);
    }

    /// Returns the message of a signature error.
    fn message<T>(result: Result<T>) -> String {
        match result {
            Err(Error::Signature(m)) => m,
            Err(other) => panic!("not a signature error: {other}"),
            Ok(_) => panic!("the call has to fail"),
        }
    }
}
