//! The path check of the X.509 certificate chains that an spki signature
//! carries.
//!
//! The module reads the leaf certificate of a chain with `x509-cert` for the
//! EKU, the `keyUsage`, and the identity. Then `rustls-webpki` builds the
//! certification path from the leaf certificate to a trust anchor. The
//! module gives it the certificate signature algorithms of the key types of
//! the engine, over the crates that the engine uses.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use der::Decode;
use der::asn1::ObjectIdentifier;
use der::oid::AssociatedOid;
use der::referenced::OwnedToRef;
use ml_dsa::{EncodedVerifyingKey, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, VerifyingKey};
use ostrya_core::{Checksum, Value};
use p256::ecdsa::signature::hazmat::PrehashVerifier as _;
use rustls_pki_types::{
    AlgorithmIdentifier, CertificateDer, Der, InvalidSignature, SignatureVerificationAlgorithm,
    TrustAnchor, UnixTime, alg_id,
};
use sha2::{Digest, Sha256, Sha384, Sha512};
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s,
};
use webpki::{
    CertRevocationList, EndEntityCert, ExpirationPolicy, ExtendedKeyUsageValidator, KeyPurposeId,
    KeyPurposeIdIter, RevocationCheckDepth, RevocationOptions, RevocationOptionsBuilder,
    UnknownStatusPolicy, VerifiedPath,
};
use x509_cert::Certificate;
use x509_cert::ext::pkix::name::GeneralName;
use x509_cert::ext::pkix::{ExtendedKeyUsage, KeyUsage, SubjectAltName};

use super::crl::{Crl, Kept, Known, Memo, Signer, cache_dir, lock, select, sequence};
use super::{
    Prehash, Public, SPKI_METADATA_KEY, SignatureForms, SpkiVerifier, canonical_info_der,
    canonical_key_der, decode_public_key_info,
};
use crate::{
    Error, MAX_X509_CERTIFICATE, MAX_X509_CHAIN_CERTIFICATES, MAX_X509_CHAINS, Result,
    SignatureInfo, VerifyOutcome, X509_CHAINS_KEY, X509Check, X509Revocation, signatures_in,
};

/// The default EKU of a leaf certificate: codeSigning, 1.3.6.1.5.5.7.3.3.
const CODE_SIGNING: ObjectIdentifier = ObjectIdentifier::new_unwrap("1.3.6.1.5.5.7.3.3");

/// The GVariant type of the chains in the detached-metadata dict.
const CHAINS_SIGNATURE: &str = "aaay";

/// The number of results of certificate and CRL signature checks that the
/// memo of one verifier holds at most.
///
/// A result takes a key of 32 bytes and one byte, so a full memo takes about
/// 270 KiB with the table. A payload holds at most 128 certificates and 16
/// CRLs, so the memo holds the results of many verifies.
const MAX_SIGNATURE_RESULTS: usize = 4096;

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
/// SHA-512, Ed25519, pure ML-DSA-44, ML-DSA-65, and ML-DSA-87, and pure
/// SLH-DSA of the 12 parameter sets of FIPS 205. ML-DSA and SLH-DSA sign with
/// an empty context. An RSA key has a modulus of 2048 to 16384 bits, and its
/// `AlgorithmIdentifier` has `NULL` parameters. An ML-DSA or SLH-DSA
/// `AlgorithmIdentifier` has no parameters. A certificate with another
/// signature algorithm, RSA-PSS too, ends its path. The verifier keeps the
/// result of each signature check, as [`SpkiVerifier::with_x509`] states.
///
/// A key in the revoked set of the trust, or in the revoked set of the
/// verifier, removes each anchor and each intermediate certificate of the
/// trust that holds it. A leaf certificate that holds such a key fails the
/// check. A certificate of the chain below the leaf certificate that holds
/// such a key also fails the check, and sets the `revoked` flag of the
/// result.
///
/// # CRLs
///
/// A certificate whose serial is on a CRL that the check selects fails the
/// check, whatever the revocation date and the reason code of the entry. The
/// check knows the CRLs of these sources, in this order:
///
/// 1. the CRLs of [`with_crls`](Self::with_crls), in the order of the calls:
///    the CRL file of the config, then the CRL files of the system store;
/// 2. the CRLs of each context dict, in the order of the dicts: the CRL
///    cache of a repository first, then for example the `summary.sig` of a
///    pull;
/// 3. the CRLs of the payload.
///
/// The check selects the CRLs of each chain in three steps:
///
/// 1. webpki builds the paths of the chain with no CRL. The anchors of the
///    build and the intermediate certificates of each path that reaches an
///    anchor are the trusted CRL signers. The anchors and the time of the
///    build come from the [`X509Check`] of the verifier.
/// 2. For each issuer that is the subject of a trusted signer, the check
///    keeps one CRL: the CRL with the highest `cRLNumber` whose signature
///    verifies with the key of a trusted signer with that subject. For one
///    number, the CRL of the first source wins. If two CRLs of one issuer
///    have the same number and different bytes, and each verifies, the
///    outcome has a warning. If no known CRL has an issuer that is the
///    subject of an anchor or of an intermediate certificate, the check
///    keeps no CRL and skips the first two steps.
/// 3. webpki builds the paths again with the kept CRLs. A certificate of the
///    path below the anchor whose issuer has a kept CRL is checked against
///    it. An intermediate certificate with a `keyUsage` extension that does
///    not hold `cRLSign` fails each path that uses a CRL of its key.
///
/// The check does not use a CRL larger than
/// [`MAX_X509_CRL`](crate::MAX_X509_CRL) bytes, with no `cRLNumber`, with a
/// `cRLNumber` longer than 20 octets, with an issuing distribution point
/// extension, or that webpki does not parse: a delta CRL, a CRL with no
/// `nextUpdate`, a CRL with an unknown critical extension, or a CRL with an
/// entry of an unknown reason code. [`with_crls`](Self::with_crls) refuses
/// such a CRL. A verifier ignores such a CRL of the payload or of a context
/// dict, and gives a warning in [`VerifyOutcome::warnings`] that names the
/// CRL by its position in the array of its dict. A CRL of the payload or of a
/// context dict whose bytes are equal to the bytes of a CRL that comes before
/// it is skipped.
///
/// [`with_revocation`](Self::with_revocation) selects the use of a CRL whose
/// `nextUpdate` has passed, and of a certificate with no CRL.
///
/// A clone shares the anchors, the intermediate certificates, and the
/// CRLs.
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
    /// The CRLs of [`X509Trust::with_crls`], in the order of the calls.
    crls: Vec<Arc<Crl>>,
    /// The use of the CRLs.
    revocation: X509Revocation,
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
        let validity = &certificate.tbs_certificate().validity();
        About {
            subject: certificate.tbs_certificate().subject().to_string(),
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
        .tbs_certificate()
        .validity()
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
        let mut seen: HashSet<&[u8]> = HashSet::with_capacity(anchors.len());
        let mut read = Vec::new();
        let mut anchor_data = Vec::new();
        for (index, der) in anchors.iter().enumerate() {
            let what = format!("x509 anchor {}", index + 1);
            let der = der.as_ref();
            if !seen.insert(der) {
                continue;
            }
            let (certificate, key) = certificate_and_key_der(der, &what)?;
            let anchor = webpki::anchor_from_trusted_cert(&CertificateDer::from(der))
                .map_err(|e| Error::Signature(format!("{what}: webpki refuses the anchor: {e}")))?
                .to_owned();
            read.push(anchor);
            anchor_data.push(Anchor {
                about: About::of(&certificate),
                key,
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
                crls: Vec::new(),
                revocation: X509Revocation::BestEffort,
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
            let (certificate, key) = certificate_and_key_der(der, &what)?;
            inner.intermediates.push(Intermediate {
                der: CertificateDer::from(der.to_vec()),
                about: About::of(&certificate),
                key,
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
            inner.revoked.push(canonical_key_der(key.as_ref())?);
        }
        Ok(X509Trust {
            inner: Arc::new(inner),
        })
    }

    /// Adds the X.509 CRLs `crls` to the trust.
    ///
    /// Each item is the DER of one CRL, for example from
    /// [`x509_crls`](crate::x509_crls). The CRLs come after the CRLs of each
    /// earlier call. The [CRLs](Self#crls) part states how the check uses
    /// them.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] with the message `x509 CRL <n>: <reason>` if the
    /// check does not use a CRL, where `<n>` counts the items of this call
    /// from 1. The call then adds no CRL. The reasons are:
    ///
    /// - `it is larger than 1048576 bytes`;
    /// - `it does not parse: <reason>`, for a CRL that is not an X.509 CRL
    ///   DER or that webpki does not parse;
    /// - `it has no cRLNumber`;
    /// - `its cRLNumber is longer than 20 octets`;
    /// - `it has an issuing distribution point`.
    pub fn with_crls<I>(self, crls: I) -> Result<X509Trust>
    where
        I: IntoIterator,
        I::Item: AsRef<[u8]>,
    {
        let mut read = Vec::new();
        for (index, der) in crls.into_iter().enumerate() {
            let crl = Crl::read(der.as_ref().to_vec())
                .map_err(|reason| Error::Signature(format!("x509 CRL {}: {reason}", index + 1)))?;
            read.push(Arc::new(crl));
        }
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.crls.extend(read);
        Ok(X509Trust {
            inner: Arc::new(inner),
        })
    }

    /// Sets the use of the CRLs. The default is
    /// [`X509Revocation::BestEffort`].
    ///
    /// [`X509Revocation::Required`] applies to the [`X509Check::Admission`]
    /// check alone: there, each certificate of the path below the anchor has
    /// a kept CRL whose `nextUpdate` is after the system time. A chain that
    /// has no kept CRL fails with the detail `certificate "<subject>" has no
    /// valid path to a trusted anchor: UnknownRevocationStatus`.
    pub fn with_revocation(self, revocation: X509Revocation) -> X509Trust {
        let mut inner = Arc::unwrap_or_clone(self.inner);
        inner.revocation = revocation;
        X509Trust {
            inner: Arc::new(inner),
        }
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
            .field("crls", &self.inner.crls.len())
            .field("revocation", &self.inner.revocation)
            .finish()
    }
}

/// Decodes the certificate `der` of an anchor or an intermediate
/// certificate, and returns it with the canonical SubjectPublicKeyInfo DER of
/// its key. Refuses the certificate as `what`.
fn certificate_and_key_der(der: &[u8], what: &str) -> Result<(Certificate, Vec<u8>)> {
    let certificate = Certificate::from_der(der)
        .map_err(|_| Error::Signature(format!("{what}: expected X.509 certificate DER")))?;
    let info = certificate
        .tbs_certificate()
        .subject_public_key_info()
        .owned_to_ref();
    let key = canonical_info_der(info)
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
/// The rules apply before the call to `const-oid`. `const-oid` 0.10.3 takes
/// each OID that the rules accept, and also some OIDs that the rules refuse.
/// The rules are the rules of the key `verification-spki-eku` of the config,
/// so the config and the path check accept the same OIDs.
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
    /// - A serial on a CRL that the check selects fails the chain, with the
    ///   detail `certificate "<certificate>" is revoked by the CRL of
    ///   "<issuer>"`. If this chain gives the detail of the blob, the blob
    ///   has `revoked` set and not `key_missing`.
    ///
    /// # CRLs
    ///
    /// The verifier reads the CRLs of the trust, of each context dict of
    /// [`Verifier::verify_metadata`](crate::Verifier::verify_metadata), and
    /// of the dict of the payload, under `ostrya.x509.crls`, as
    /// [`x509_crls_in`](crate::x509_crls_in) gives them. The
    /// [CRLs](X509Trust#crls) part of [`X509Trust`] states the selection.
    /// The verifier reads the CRLs only for a chain check: a blob that a raw
    /// key verifies reads no CRL. The outcome holds the CRLs that the
    /// selection kept in [`VerifyOutcome::crls`], each with the key of the
    /// signer that verifies it, and the warnings of the CRLs in
    /// [`VerifyOutcome::warnings`].
    ///
    /// The verifier keeps the CRLs of the payloads and of the context dicts
    /// that it parsed, by the SHA-256 of their DER, with the reason of each
    /// CRL that it does not use, up to 32 MiB of DER, and the result of each
    /// signature check of a CRL with a signer key. A later verify with the
    /// same CRLs, for example each commit check of one pull, parses no CRL
    /// again. A clone of the verifier shares these CRLs, and the verifier
    /// stays `Send` and `Sync`.
    ///
    /// The verifier also keeps the result of each signature check of a
    /// certificate and of a CRL, for a signature that verifies and for a
    /// signature that does not, by the SHA-256 of the algorithm, the key, the
    /// signed data, and the signature. A later check of the same signature,
    /// in another path build, another chain, or a later verify, does not
    /// verify it again. The verifier keeps at most 4096 results, and a new
    /// result clears a full memo. A clone of the verifier shares the results.
    ///
    /// [`Verifier::x509_crl_cache_dirs`](crate::Verifier::x509_crl_cache_dirs)
    /// of the verifier gives the CRL cache directory of each anchor and each
    /// intermediate certificate of the trust, and of each certificate below
    /// the leaf certificate of each chain of the dict.
    pub fn with_x509(self, trust: X509Trust, check: X509Check) -> SpkiVerifier {
        let trust = trust.applied(&self.revoked);
        SpkiVerifier {
            x509: Some(Arc::new(PathCheck {
                trust,
                check,
                memo: Mutex::default(),
                signatures: Mutex::default(),
            })),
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

/// The X.509 trust of a verifier, its check, and the memos of its checks:
/// the CRLs and the signature results.
pub(super) struct PathCheck {
    /// The trust, with no anchor and no intermediate certificate of a key
    /// that the verifier revokes.
    trust: X509Trust,
    /// The check.
    check: X509Check,
    /// The CRLs that the checks of the verifier read from the payloads and
    /// the context dicts. A clone of the verifier shares it.
    memo: Mutex<Memo>,
    /// The result of each certificate and CRL signature check of the checks
    /// of the verifier. A clone of the verifier shares it.
    signatures: Mutex<Signatures>,
}

impl PathCheck {
    /// Returns `true` if the trust holds no anchor.
    pub(super) fn is_empty(&self) -> bool {
        self.trust.is_empty()
    }

    /// Returns the certificate signature algorithms of the path check, each
    /// with the memo of the signature results of the verifier.
    fn algorithms(&self) -> Vec<Remembered<'_>> {
        ALGORITHMS
            .iter()
            .map(|&algorithm| Remembered {
                algorithm,
                memo: &self.signatures,
            })
            .collect()
    }

    /// Returns the name of the issuer directory in a CRL cache of each
    /// candidate CRL signer of a verify of `metadata`, each one time: each
    /// anchor and each intermediate certificate of the trust, and each
    /// certificate below the leaf certificate of each chain of `metadata`.
    pub(super) fn crl_cache_dirs(&self, metadata: Option<&Value>) -> Vec<String> {
        let trust = &self.trust.inner;
        let mut dirs: Vec<String> = Vec::new();
        let mut add = |dir: Option<String>| {
            if let Some(dir) = dir
                && !dirs.contains(&dir)
            {
                dirs.push(dir);
            }
        };
        for anchor in &trust.anchors {
            add(sequence(anchor.subject_public_key_info.as_ref())
                .and_then(|spki| cache_dir(anchor.subject.as_ref(), &spki)));
        }
        let chains = metadata.map(x509_chains_in).unwrap_or_default();
        let certificates = trust.intermediates.iter().map(|i| i.der.as_ref()).chain(
            chains
                .iter()
                .flat_map(|chain| chain.iter().skip(1).copied()),
        );
        for der in certificates {
            let der = CertificateDer::from(der);
            if let Ok(certificate) = EndEntityCert::try_from(&der) {
                add(cache_dir(
                    certificate.subject(),
                    certificate.subject_public_key_info().as_ref(),
                ));
            }
        }
        dirs
    }

    /// Verifies the blobs of `metadata` against `data` with the raw keys of
    /// `verifier` and the chains of `metadata`, at the system time `now` in
    /// seconds since the Unix epoch. The CRLs come from the trust, from the
    /// context dicts `context`, and from `metadata`.
    pub(super) fn verify(
        &self,
        verifier: &SpkiVerifier,
        data: &[u8],
        metadata: Option<&Value>,
        context: &[&Value],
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
        // The mu of each ML-DSA key: of each raw key, and of each leaf key at
        // the index of the first chain with that key.
        let trusted_mus: Vec<super::ml_dsa::Mu> = verifier
            .trusted
            .iter()
            .map(|_| super::ml_dsa::Mu::default())
            .collect();
        let leaf_mus: Vec<super::ml_dsa::Mu> = chains
            .iter()
            .map(|_| super::ml_dsa::Mu::default())
            .collect();
        let mut outcome = VerifyOutcome::default();
        // The CRLs of the sources, read when a chain check first needs them.
        let mut known: Option<Known> = None;
        let mut kept: Vec<Kept> = Vec::new();
        for blob in blobs {
            let forms = SignatureForms::parse(blob);
            let info = if let Some((trusted, _)) = verifier
                .trusted
                .iter()
                .zip(&trusted_mus)
                .find(|(t, mu)| t.key.verifies(&prehash, &forms, mu))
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
                    if !*verifies[read.first].get_or_insert_with(|| {
                        leaf.key.verifies(&prehash, &forms, &leaf_mus[read.first])
                    }) {
                        continue;
                    }
                    if verdicts[index].is_none() {
                        let known = known.get_or_insert_with(|| {
                            let read =
                                Known::read(&self.trust.inner.crls, context, metadata, &self.memo);
                            outcome.warnings.extend(read.warnings.iter().cloned());
                            read
                        });
                        let mut selected = Vec::new();
                        let verdict = self.check_chain(
                            chain,
                            leaf,
                            &verifier.revoked,
                            now,
                            known,
                            &mut selected,
                            &mut outcome.warnings,
                        );
                        for crl in selected {
                            if !kept
                                .iter()
                                .any(|k| Arc::ptr_eq(&k.crl, &crl.crl) && k.signer == crl.signer)
                            {
                                kept.push(crl);
                            }
                        }
                        verdicts[index] = Some(verdict);
                    }
                    let verdict = verdicts[index].as_ref().expect("the verdict is set");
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
        outcome.crls = kept.iter().map(Kept::outcome).collect();
        Ok(outcome)
    }

    /// Checks the chain `chain`, whose leaf certificate is `leaf`, at the
    /// system time `now`. `revoked` holds the revoked keys of the verifier,
    /// and `known` the CRLs of the verification. The call adds the CRLs that
    /// it selects to `selected`, and the warnings of the selection to
    /// `warnings`.
    #[allow(clippy::too_many_arguments)]
    fn check_chain(
        &self,
        chain: &[&[u8]],
        leaf: &Leaf,
        revoked: &[Vec<u8>],
        now: u64,
        known: &Known,
        selected: &mut Vec<Kept>,
        warnings: &mut Vec<String>,
    ) -> std::result::Result<Pass, Failure> {
        let trust = &self.trust.inner;
        let subject = &leaf.about.subject;
        let remembered = self.algorithms();
        let algorithms: Vec<&dyn SignatureVerificationAlgorithm> = remembered
            .iter()
            .map(|a| a as &dyn SignatureVerificationAlgorithm)
            .collect();
        let is_revoked = |key: &[u8]| trust.revoked.iter().chain(revoked).any(|r| r == key);
        if is_revoked(&leaf.key_der) {
            return Err(format!("certificate \"{subject}\" holds a revoked key").into());
        }
        self.leaf_checks(leaf)?;
        let leaf_der = CertificateDer::from(chain[0]);
        let end_entity = EndEntityCert::try_from(&leaf_der)
            .map_err(|e| format!("certificate \"{subject}\" does not parse: {e}"))?;
        // The certificates of the chain below the leaf. A certificate of a
        // revoked key fails the chain. With no revoked key, the key of a
        // certificate is not decoded.
        let any_revoked = !trust.revoked.is_empty() || !revoked.is_empty();
        let mut below = Vec::with_capacity(chain.len() - 1);
        for (index, der) in chain.iter().enumerate().skip(1) {
            let certificate = Certificate::from_der(der).map_err(|_| {
                format!(
                    "certificate {} of the chain of \"{subject}\" does not decode",
                    index + 1
                )
            })?;
            let key = any_revoked
                .then(|| {
                    canonical_info_der(
                        certificate
                            .tbs_certificate()
                            .subject_public_key_info()
                            .owned_to_ref(),
                    )
                    .ok()
                })
                .flatten();
            if key.is_some_and(|key| is_revoked(&key)) {
                return Err(Failure {
                    detail: format!(
                        "certificate \"{}\" of the chain of \"{subject}\" holds a revoked key",
                        certificate.tbs_certificate().subject()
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
        // The anchors and the time of the check kind.
        let (anchors, at) = match self.check {
            X509Check::Admission => (valid.as_slice(), unix_time(now)),
            X509Check::Existing => (trust.anchors.as_slice(), unix_time(leaf.about.not_before)),
        };
        // A CRL signer is an anchor or an intermediate certificate, so the
        // signer search runs only if the subject of one of them is the issuer
        // of a known CRL.
        let subjects: Vec<EndEntityCert<'_>> = intermediates
            .iter()
            .filter_map(|der| EndEntityCert::try_from(der).ok())
            .collect();
        let issued = |issuer: &[u8]| {
            anchors.iter().any(|a| a.subject.as_ref() == issuer)
                || subjects.iter().any(|c| c.subject() == issuer)
        };
        let (kept, on_paths) = if known.crls.iter().any(|(crl, _)| issued(crl.list.issuer())) {
            let (signers, on_paths) =
                crl_signers(&end_entity, &algorithms, anchors, &intermediates, at, &eku);
            (select(known, &signers, &algorithms, warnings), on_paths)
        } else {
            (Vec::new(), Vec::new())
        };
        selected.extend(kept.iter().cloned());
        let lists: Vec<&CertRevocationList<'_>> = kept.iter().map(|k| &k.crl.list).collect();
        let required =
            self.check == X509Check::Admission && trust.revocation == X509Revocation::Required;
        let revocation = revocation_options(&lists, required);
        let failure = |error: &webpki::Error| -> Failure {
            if matches!(error, webpki::Error::CertRevoked) {
                revoked_failure(chain[0], &on_paths, &kept).unwrap_or_else(|| Failure {
                    detail: no_path(subject, error),
                    revoked: true,
                })
            } else {
                no_path(subject, error).into()
            }
        };
        match self.check {
            X509Check::Admission => {
                let error = match end_entity.verify_for_usage(
                    &algorithms,
                    &valid,
                    &intermediates,
                    at,
                    &eku,
                    revocation,
                    None,
                ) {
                    // With no kept CRL, webpki takes no revocation option, so
                    // a required revocation status is unknown.
                    Ok(_) if required && lists.is_empty() => {
                        return Err(
                            no_path(subject, &webpki::Error::UnknownRevocationStatus).into()
                        );
                    }
                    Ok(_) => return Ok(Pass::default()),
                    Err(error) => error,
                };
                if matches!(error, webpki::Error::CertRevoked) {
                    return Err(failure(&error));
                }
                // webpki does not name the certificate of a time error. A
                // path at the notBefore of the leaf, with each anchor, names
                // it. Only a time error and an anchor that is not valid now
                // have such a certificate.
                if (time_error(&error) || valid.len() < trust.anchors.len())
                    && let Ok(path) = end_entity.verify_for_usage(
                        &algorithms,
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
                Err(failure(&error))
            }
            X509Check::Existing => {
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
                    &algorithms,
                    &trust.anchors,
                    &intermediates,
                    at,
                    &eku,
                    revocation,
                    Some(&unexpired),
                ) {
                    Ok(path) => path,
                    // The callback refuses a path with a time error. A
                    // refusal also makes webpki search on, so the search can
                    // end at a limit of webpki. A path with an expired
                    // certificate then counts.
                    Err(error) if time_error(&error) || limit_error(&error) => end_entity
                        .verify_for_usage(
                            &algorithms,
                            &trust.anchors,
                            &intermediates,
                            at,
                            &eku,
                            revocation,
                            None,
                        )
                        .map_err(|error| failure(&error))?,
                    Err(error) => return Err(failure(&error)),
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
                .tbs_certificate()
                .subject_public_key_info()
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
        for extension in certificate
            .tbs_certificate()
            .extensions()
            .into_iter()
            .flatten()
        {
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

/// Returns the trusted CRL signers of the path build of `end_entity` with
/// the certificate signature algorithms `algorithms`, the anchors `anchors`,
/// the intermediate certificates `intermediates`, the time `at`, and the EKU
/// validator `eku`: each anchor, and each
/// intermediate certificate of each path that reaches an anchor. Also
/// returns the DER of each such intermediate certificate, each one time, in
/// the order of the paths.
///
/// The `verify_path` callback records the intermediate certificates of each
/// path and refuses the path, so webpki tries each path within its limits.
/// A limit of webpki ends the search, and the signers of the paths before it
/// count.
fn crl_signers(
    end_entity: &EndEntityCert<'_>,
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    anchors: &[TrustAnchor<'_>],
    intermediates: &[CertificateDer<'_>],
    at: UnixTime,
    eku: &Eku<'_>,
) -> (Vec<Signer>, Vec<Vec<u8>>) {
    let mut signers: Vec<Signer> = anchors
        .iter()
        .map(|anchor| Signer {
            subject: anchor.subject.as_ref().to_vec(),
            spki: anchor.subject_public_key_info.as_ref().to_vec(),
        })
        .collect();
    let found: RefCell<Vec<Signer>> = RefCell::new(Vec::new());
    let on_paths: RefCell<Vec<Vec<u8>>> = RefCell::new(Vec::new());
    let record = |path: &VerifiedPath<'_>| {
        let mut found = found.borrow_mut();
        let mut on_paths = on_paths.borrow_mut();
        for cert in path.intermediate_certificates() {
            let der = cert.der();
            if !on_paths.iter().any(|d| d.as_slice() == der.as_ref()) {
                on_paths.push(der.to_vec());
            }
            let spki = cert.subject_public_key_info();
            let Some(spki) = der::asn1::AnyRef::from_der(spki.as_ref())
                .ok()
                .map(|any| any.value().to_vec())
            else {
                continue;
            };
            let signer = Signer {
                subject: cert.subject().to_vec(),
                spki,
            };
            if !found.contains(&signer) {
                found.push(signer);
            }
        }
        Err(webpki::Error::UnknownIssuer)
    };
    let _ = end_entity.verify_for_usage(
        algorithms,
        anchors,
        intermediates,
        at,
        eku,
        None,
        Some(&record),
    );
    for signer in found.into_inner() {
        if !signers.contains(&signer) {
            signers.push(signer);
        }
    }
    (signers, on_paths.into_inner())
}

/// Returns the revocation options of the path build with the CRLs `lists`,
/// or `None` if `lists` is empty.
///
/// With `required`, a certificate with no CRL and a CRL whose `nextUpdate`
/// has passed fail the path. Otherwise the build passes a certificate with
/// no CRL and ignores the `nextUpdate`.
fn revocation_options<'a>(
    lists: &'a [&'a CertRevocationList<'a>],
    required: bool,
) -> Option<RevocationOptions<'a>> {
    let (status, expiration) = if required {
        (UnknownStatusPolicy::Deny, ExpirationPolicy::Enforce)
    } else {
        (UnknownStatusPolicy::Allow, ExpirationPolicy::Ignore)
    };
    Some(
        RevocationOptionsBuilder::new(lists)
            .ok()?
            .with_depth(RevocationCheckDepth::Chain)
            .with_status_policy(status)
            .with_expiration_policy(expiration)
            .build(),
    )
}

/// Returns the failure of a chain that webpki refuses for a revoked serial:
/// the first certificate whose serial a kept CRL of its issuer holds. The
/// order is the leaf certificate `leaf`, then the intermediate certificates
/// `on_paths` of the paths that reach an anchor, so a certificate of the
/// payload on no such path is never named.
fn revoked_failure(leaf: &[u8], on_paths: &[Vec<u8>], kept: &[Kept]) -> Option<Failure> {
    let ders = std::iter::once(leaf).chain(on_paths.iter().map(Vec::as_slice));
    for der in ders {
        let certificate = CertificateDer::from(der);
        let Ok(parsed) = EndEntityCert::try_from(&certificate) else {
            continue;
        };
        let Some(crl) = kept.iter().map(|k| &k.crl).find(|crl| {
            crl.list.issuer() == parsed.issuer()
                && matches!(crl.list.find_serial(parsed.serial()), Ok(Some(_)))
        }) else {
            continue;
        };
        let subject = Certificate::from_der(der)
            .map(|c| c.tbs_certificate().subject().to_string())
            .ok()?;
        return Some(Failure {
            detail: format!(
                "certificate \"{subject}\" is revoked by the CRL of \"{}\"",
                crl.issuer
            ),
            revoked: true,
        });
    }
    None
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
    &Algorithm {
        public_key: alg_id::ML_DSA_44,
        signature: alg_id::ML_DSA_44,
        verify: ml_dsa_with::<MlDsa44>,
    },
    &Algorithm {
        public_key: alg_id::ML_DSA_65,
        signature: alg_id::ML_DSA_65,
        verify: ml_dsa_with::<MlDsa65>,
    },
    &Algorithm {
        public_key: alg_id::ML_DSA_87,
        signature: alg_id::ML_DSA_87,
        verify: ml_dsa_with::<MlDsa87>,
    },
    &slh_dsa_entry::<Sha2_128s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 20]),
    &slh_dsa_entry::<Sha2_128f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 21]),
    &slh_dsa_entry::<Sha2_192s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 22]),
    &slh_dsa_entry::<Sha2_192f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 23]),
    &slh_dsa_entry::<Sha2_256s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 24]),
    &slh_dsa_entry::<Sha2_256f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 25]),
    &slh_dsa_entry::<Shake128s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 26]),
    &slh_dsa_entry::<Shake128f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 27]),
    &slh_dsa_entry::<Shake192s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 28]),
    &slh_dsa_entry::<Shake192f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 29]),
    &slh_dsa_entry::<Shake256s>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 30]),
    &slh_dsa_entry::<Shake256f>(&[6, 9, 96, 134, 72, 1, 101, 3, 4, 3, 31]),
];

/// Returns the entry of the SLH-DSA set `P`. `identifier` is the content of
/// its `AlgorithmIdentifier`: the OID of RFC 9909 with no parameters. The key
/// and the signature have one identifier.
const fn slh_dsa_entry<P: ParameterSet>(identifier: &'static [u8]) -> Algorithm {
    Algorithm {
        public_key: AlgorithmIdentifier::from_slice(identifier),
        signature: AlgorithmIdentifier::from_slice(identifier),
        verify: super::slh_dsa::verify::<P>,
    }
}

/// A certificate signature algorithm of the path check that keeps the result
/// of each check in the memo of a verifier.
///
/// A signature check is a function of the algorithm, the key, the message,
/// and the signature alone, so a result of the memo is the result of the
/// check. webpki counts each check against its limit of signature checks,
/// also a check that the memo answers.
struct Remembered<'a> {
    /// The algorithm.
    algorithm: &'static dyn SignatureVerificationAlgorithm,
    /// The memo of the verifier.
    memo: &'a Mutex<Signatures>,
}

impl std::fmt::Debug for Remembered<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.algorithm, f)
    }
}

impl SignatureVerificationAlgorithm for Remembered<'_> {
    fn verify_signature(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> std::result::Result<(), InvalidSignature> {
        let key = signature_key(self.algorithm, public_key, message, signature);
        let held = lock(self.memo).get(&key);
        let valid = match held {
            Some(valid) => valid,
            None => {
                // The check runs with no lock on the memo.
                let valid = self
                    .algorithm
                    .verify_signature(public_key, message, signature)
                    .is_ok();
                lock(self.memo).insert(key, valid);
                valid
            }
        };
        if valid { Ok(()) } else { Err(InvalidSignature) }
    }

    fn public_key_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.public_key_alg_id()
    }

    fn signature_alg_id(&self) -> AlgorithmIdentifier {
        self.algorithm.signature_alg_id()
    }
}

/// Returns the key of a signature check in the memo: the SHA-256 of the
/// `AlgorithmIdentifier` of the signature and of the key of `algorithm`,
/// the key `public_key`, the message `message`, and the signature
/// `signature`, in this order. The length of each field comes before it, as
/// 8 bytes little-endian, so the bytes of one field cannot move into another
/// field.
fn signature_key(
    algorithm: &dyn SignatureVerificationAlgorithm,
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> [u8; 32] {
    let (signature_id, key_id) = (algorithm.signature_alg_id(), algorithm.public_key_alg_id());
    let mut hasher = Sha256::new();
    for field in [
        signature_id.as_ref(),
        key_id.as_ref(),
        public_key,
        message,
        signature,
    ] {
        hasher.update((field.len() as u64).to_le_bytes());
        hasher.update(field);
    }
    hasher.finalize().into()
}

/// The result of each certificate and CRL signature check of the path
/// checks of one verifier, `true` for a signature that verifies, by the key
/// that [`signature_key`] gives.
///
/// The memo holds at most [`MAX_SIGNATURE_RESULTS`] results. A new result
/// clears a full memo first.
#[derive(Default)]
pub(super) struct Signatures {
    /// Each result by its key.
    results: HashMap<[u8; 32], bool>,
    /// The number of lookups of a key.
    #[cfg(test)]
    lookups: usize,
    /// The number of results that a signature check gave: each check that
    /// the memo did not answer.
    #[cfg(test)]
    checks: usize,
}

impl Signatures {
    /// Returns the result of the key `key`.
    fn get(&mut self, key: &[u8; 32]) -> Option<bool> {
        #[cfg(test)]
        {
            self.lookups += 1;
        }
        self.results.get(key).copied()
    }

    /// Adds the result `valid` of the key `key`. A full memo is cleared
    /// first.
    fn insert(&mut self, key: [u8; 32], valid: bool) {
        #[cfg(test)]
        {
            self.checks += 1;
        }
        if self.results.len() >= MAX_SIGNATURE_RESULTS && !self.results.contains_key(&key) {
            self.results.clear();
        }
        self.results.insert(key, valid);
    }
}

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
    ::rsa::pkcs1v15::Signature::from_bytes_with_max_len(signature, super::rsa::MAX_SIGNATURE_LEN)
        .is_ok_and(|s| key.verify(message, &s).is_ok())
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

/// Verifies a pure ML-DSA signature of `message` with an empty context, with
/// the raw public key `key` of the set `P`.
fn ml_dsa_with<P: MlDsaParams>(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        EncodedVerifyingKey::<P>::try_from(key),
        ml_dsa::Signature::<P>::try_from(signature),
    ) else {
        return false;
    };
    VerifyingKey::<P>::decode(&key).verify_with_context(message, &[], &signature)
}

#[cfg(test)]
mod tests {
    use der::Encode;
    use der::asn1::{Any, BitString, GeneralizedTime, Ia5String, OctetString, Uint, UtcTime};
    use futures_lite::future::block_on;
    use x509_cert::Version;
    use x509_cert::crl::{CertificateList, RevokedCert, TbsCertList};
    use x509_cert::ext::pkix::crl::CrlNumber;
    use x509_cert::ext::pkix::{BasicConstraints, KeyUsages};
    use x509_cert::ext::{Extension, Extensions};
    use x509_cert::name::Name;
    use x509_cert::serial_number::SerialNumber;
    use x509_cert::spki::{AlgorithmIdentifierOwned, SubjectPublicKeyInfoOwned};
    use x509_cert::time::Time;

    use super::*;
    use crate::spki::Secret;
    use crate::spki::test_x509::{TestCertificate, TestTbsCertificate, TestValidity};
    use crate::{
        Ed25519Verifier, Signer, SpkiSigner, Verifier, X509Attachments, X509KeptCrl,
        append_signature, append_x509,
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
        MlDsa44,
        MlDsa65,
        MlDsa87,
        /// The SLH-DSA set whose OID ends in the arc, 20 to 31.
        SlhDsa(u8),
    }

    impl Alg {
        /// Returns the `AlgorithmIdentifier` of the signature.
        fn identifier(self) -> AlgorithmIdentifierOwned {
            if let Alg::SlhDsa(arc) = self {
                return AlgorithmIdentifierOwned {
                    oid: ObjectIdentifier::new_unwrap(&format!("2.16.840.1.101.3.4.3.{arc}")),
                    parameters: None,
                };
            }
            let (oid, null) = match self {
                Alg::EcdsaSha256 => ("1.2.840.10045.4.3.2", false),
                Alg::EcdsaSha384 => ("1.2.840.10045.4.3.3", false),
                Alg::RsaSha256 => ("1.2.840.113549.1.1.11", true),
                Alg::RsaSha384 => ("1.2.840.113549.1.1.12", true),
                Alg::RsaSha512 => ("1.2.840.113549.1.1.13", true),
                Alg::Ed25519 => ("1.3.101.112", false),
                Alg::MlDsa44 => ("2.16.840.1.101.3.4.3.17", false),
                Alg::MlDsa65 => ("2.16.840.1.101.3.4.3.18", false),
                Alg::MlDsa87 => ("2.16.840.1.101.3.4.3.19", false),
                Alg::SlhDsa(_) => unreachable!(),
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
                    let private: &::rsa::PrivateKey = (**key).as_ref();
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
                (Secret::MlDsa(_), Alg::MlDsa44 | Alg::MlDsa65 | Alg::MlDsa87) => {
                    block_on(key.sign(tbs)).unwrap()
                }
                (Secret::SlhDsa(_), Alg::SlhDsa(_)) => block_on(key.sign(tbs)).unwrap(),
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

    /// Returns the ML-DSA key of the set of `alg` and the seed byte `byte`.
    fn ml_dsa_key(alg: Alg, byte: u8) -> SpkiSigner {
        use super::super::ml_dsa::Secret as MlDsaSecret;
        let seed = ml_dsa::Seed::from([byte; 32]);
        let key = match alg {
            Alg::MlDsa44 => MlDsaSecret::MlDsa44(ml_dsa::SigningKey::from_seed(&seed)),
            Alg::MlDsa65 => MlDsaSecret::MlDsa65(ml_dsa::SigningKey::from_seed(&seed)),
            Alg::MlDsa87 => MlDsaSecret::MlDsa87(ml_dsa::SigningKey::from_seed(&seed)),
            _ => panic!("{alg:?} is not an ML-DSA set"),
        };
        SpkiSigner {
            key: Secret::MlDsa(key),
        }
    }

    /// Returns the SLH-DSA key of the set of `alg` whose seeds are bytes of
    /// `byte`.
    fn slh_dsa_key(alg: Alg, byte: u8) -> SpkiSigner {
        let Alg::SlhDsa(_) = alg else {
            panic!("{alg:?} is not an SLH-DSA set");
        };
        SpkiSigner {
            key: Secret::SlhDsa(super::super::slh_dsa::test_secret(
                alg.identifier().oid,
                byte,
            )),
        }
    }

    /// The SLH-DSA sets of the tests, by the last arc of the OID.
    const SLH_DSA_SHA2_128S: Alg = Alg::SlhDsa(20);
    const SLH_DSA_SHA2_128F: Alg = Alg::SlhDsa(21);
    const SLH_DSA_SHAKE_256F: Alg = Alg::SlhDsa(31);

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
            let tbs = TestTbsCertificate {
                version: Version::V3,
                serial_number: SerialNumber::new(&[self.serial]).unwrap(),
                signature: algorithm.clone(),
                issuer: self.issuer.parse::<Name>().unwrap(),
                validity: TestValidity {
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
            TestCertificate {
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
    /// The subject of a second intermediate under the root of [`Pki`].
    const INT2: &str = "CN=second intermediate";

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
        let outcome = check.verify(verifier, DATA, Some(dict), &[], NOW).unwrap();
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

    /// One key signs, and the dict holds one chain to each of two roots. A
    /// verifier with either root passes the blob. After the old root
    /// expires, admission takes the chain to the new root, and a verifier
    /// with the old root alone passes the existing check with a warning. A
    /// revoked new root removes its path alone.
    #[test]
    fn a_signature_with_a_chain_to_each_root_passes_with_either_root() {
        let pki = Pki::new();
        let new_root_key = p256_key(10);
        let new_int_key = p256_key(11);
        let new_root = Cert::ca("CN=new root", &new_root_key, "CN=new root", &new_root_key);
        let new_int = Cert::ca(
            "CN=new intermediate",
            &new_int_key,
            "CN=new root",
            &new_root_key,
        );
        // The leaf certificate under the new root holds the same key.
        let new_leaf = Cert::leaf(LEAF, &pki.leaf_key, "CN=new intermediate", &new_int_key);
        let old_chain = vec![pki.leaf().der(), pki.int().der()];
        let new_chain = vec![new_leaf.der(), new_int.der()];
        let dict = signed(&pki.leaf_key, vec![old_chain, new_chain]);
        let pass = |anchors: &[Vec<u8>]| {
            for check in [X509Check::Admission, X509Check::Existing] {
                let info = info(&verifier(anchors, check), &dict);
                assert!(
                    info.valid && !info.expired && info.warnings.is_empty(),
                    "{check:?}: {info:?}"
                );
            }
        };
        pass(&[pki.root().der()]);
        pass(&[new_root.der()]);
        pass(&[pki.root().der(), new_root.der()]);

        // The old root expires.
        let old_root = Cert {
            valid: (Y2000, Y2001),
            ..pki.root()
        };
        let both_roots = [old_root.der(), new_root.der()];
        let admission = info(&verifier(&both_roots, X509Check::Admission), &dict);
        assert!(
            admission.valid && !admission.expired && admission.warnings.is_empty(),
            "{admission:?}"
        );
        let admission = info(&verifier(&[old_root.der()], X509Check::Admission), &dict);
        let expired = format!(
            "certificate \"CN=test root\" expired at 2001-01-01T00:00:00Z; system time {}",
            now_text()
        );
        assert!(!admission.valid && admission.key_missing);
        assert_eq!(admission.detail.as_deref(), Some(expired.as_str()));
        let existing = info(&verifier(&[old_root.der()], X509Check::Existing), &dict);
        assert!(existing.valid && existing.expired, "{existing:?}");
        assert_eq!(existing.warnings, [expired]);

        // A revoked new root ends its own path, and the path through the old
        // root stays.
        let revoked = |anchors: &[Vec<u8>]| {
            SpkiVerifier::new(Vec::<&[u8]>::new(), [new_root_key.public_key_der()])
                .unwrap()
                .with_x509(
                    X509Trust::new(anchors, ["*"]).unwrap(),
                    X509Check::Admission,
                )
        };
        let only_new = revoked(&[new_root.der()]);
        assert!(only_new.is_empty());
        assert!(!info(&only_new, &dict).valid);
        assert!(info(&revoked(&[pki.root().der(), new_root.der()]), &dict).valid);
    }

    /// One key signs, and the dict holds one chain: the leaf, then the
    /// certificate that each of two roots issued for one intermediate key, in
    /// either order. Admission with the new root alone passes. After the old
    /// root expires, the existing check with the old root alone passes with a
    /// warning, and the existing check with both roots passes with no warning.
    #[test]
    fn a_chain_with_a_cross_signed_intermediate_passes_with_either_root() {
        let pki = Pki::new();
        let new_root_key = p256_key(10);
        let new_root = Cert::ca("CN=new root", &new_root_key, "CN=new root", &new_root_key);
        let int_by_new = Cert::ca(INT, &pki.int_key, "CN=new root", &new_root_key);
        let old_root = Cert {
            valid: (Y2000, Y2001),
            ..pki.root()
        };
        let expired = format!(
            "certificate \"CN=test root\" expired at 2001-01-01T00:00:00Z; system time {}",
            now_text()
        );
        for intermediates in [
            [pki.int().der(), int_by_new.der()],
            [int_by_new.der(), pki.int().der()],
        ] {
            let mut chain = vec![pki.leaf().der()];
            chain.extend(intermediates);
            let dict = signed(&pki.leaf_key, vec![chain]);
            let clean = |info: SignatureInfo| {
                assert!(
                    info.valid && !info.expired && info.warnings.is_empty(),
                    "{info:?}"
                );
            };
            clean(info(
                &verifier(&[new_root.der()], X509Check::Admission),
                &dict,
            ));

            // The old root expires.
            let existing = info(&verifier(&[old_root.der()], X509Check::Existing), &dict);
            assert!(existing.valid && existing.expired, "{existing:?}");
            assert_eq!(existing.warnings, std::slice::from_ref(&expired));
            let both_roots = [old_root.der(), new_root.der()];
            clean(info(&verifier(&both_roots, X509Check::Existing), &dict));
            clean(info(&verifier(&both_roots, X509Check::Admission), &dict));
        }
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
        // A certificate of the cap passes. A certificate above the cap
        // ignores its chain.
        // The DER of an intermediate of `len` bytes: the URI of its name
        // grows until the DER has that length.
        let sized = |len: usize| {
            let mut uri_len = len - pki.int().der().len();
            loop {
                let cert = Cert {
                    names: vec![uri(&"x".repeat(uri_len))],
                    ..pki.int()
                }
                .der();
                if cert.len() >= len {
                    return cert;
                }
                uri_len += len - cert.len();
            }
        };
        let near = sized(MAX_X509_CERTIFICATE - 100);
        assert!(near.len() > MAX_X509_CERTIFICATE - 100 && near.len() <= MAX_X509_CERTIFICATE);
        replace_chains(&mut dict, &[vec![pki.leaf().der(), near]]);
        let result = info(&verifier, &dict);
        assert!(result.valid, "{result:?}");
        let big = sized(MAX_X509_CERTIFICATE + 1);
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
            (ml_dsa_key(Alg::MlDsa44, 4), Alg::MlDsa44),
            (ml_dsa_key(Alg::MlDsa65, 4), Alg::MlDsa65),
            (ml_dsa_key(Alg::MlDsa87, 4), Alg::MlDsa87),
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
    fn a_certificate_signature_of_a_16384_bit_rsa_key_verifies() {
        // The signature has 2048 bytes.
        let pem = include_str!("../../../../tests/fixtures/spki/keys/rsa-16384.pem");
        let ca_key = crate::spki_secret_keys(pem.as_bytes().to_vec(), "k")
            .unwrap()
            .remove(0);
        let leaf_key = p256_key(3);
        let root = Cert {
            alg: Alg::RsaSha256,
            ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
        };
        let leaf = Cert {
            alg: Alg::RsaSha256,
            ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
        };
        for info in both(&[root.der()], &leaf_key, vec![leaf.der()]) {
            assert!(info.valid, "{info:?}");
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
        let mut leaf = TestCertificate::from_der(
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
        // The key of the issuer signs the changed TBS, so the identifier
        // alone ends the path.
        leaf.signature = BitString::from_bytes(
            &Alg::RsaSha256.sign(&ca_key, &leaf.tbs_certificate.to_der().unwrap()),
        )
        .unwrap();
        for info in both(&[root.der()], &leaf_key, vec![leaf.to_der().unwrap()]) {
            assert!(!info.valid && info.key_missing);
        }
    }

    #[test]
    fn an_ml_dsa_certificate_of_another_set_or_with_parameters_ends_its_path() {
        let ca_key = ml_dsa_key(Alg::MlDsa65, 4);
        let leaf_key = p256_key(3);
        let root = Cert {
            alg: Alg::MlDsa65,
            ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
        };
        let leaf = TestCertificate::from_der(
            &Cert {
                alg: Alg::MlDsa65,
                ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
            }
            .der(),
        )
        .unwrap();
        // The signature algorithm of another set: the key of the issuer is
        // not of that set.
        let mut other = leaf.clone();
        other.signature_algorithm = Alg::MlDsa87.identifier();
        other.tbs_certificate.signature = Alg::MlDsa87.identifier();
        // NULL parameters, which RFC 9881 does not allow.
        let mut null = leaf.clone();
        let with_null = AlgorithmIdentifierOwned {
            parameters: Some(Any::null()),
            ..Alg::MlDsa65.identifier()
        };
        null.signature_algorithm = with_null.clone();
        null.tbs_certificate.signature = with_null;
        // The key of the issuer signs each changed TBS, so the identifier
        // alone ends the path.
        for bad in [&mut other, &mut null] {
            bad.signature = BitString::from_bytes(
                &Alg::MlDsa65.sign(&ca_key, &bad.tbs_certificate.to_der().unwrap()),
            )
            .unwrap();
        }
        for bad in [other, null] {
            for info in both(&[root.der()], &leaf_key, vec![bad.to_der().unwrap()]) {
                assert!(!info.valid && info.key_missing, "{info:?}");
            }
        }
    }

    #[test]
    fn the_verify_runs_with_no_async_runtime() {
        // A plain test thread: no executor runs the call.
        let pki = Pki::new();
        let crl = TestCrl::new(INT, &pki.int_key).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![crl.clone()],
        );
        let outcome = verifier_of_root(&pki)
            .verify_metadata(DATA, Some(&dict), &[])
            .unwrap();
        assert!(outcome.valid);
        assert_eq!(ders(&outcome), [crl]);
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
        let mut ed448 = TestCertificate::from_der(&root).unwrap();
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
    fn the_signature_memo_gives_the_result_of_the_check() {
        use ed25519_dalek::Signer as _;
        let key = ed25519_dalek::SigningKey::from_bytes(&[4; 32]);
        let public = key.verifying_key().to_bytes();
        let good = key.sign(DATA).to_bytes();
        let mut bad = good;
        bad[0] ^= 1;
        let find = |id: AlgorithmIdentifier| {
            *ALGORITHMS
                .iter()
                .find(|a| a.signature_alg_id() == id)
                .unwrap()
        };
        let algorithm = find(alg_id::ED25519);
        assert!(algorithm.verify_signature(&public, DATA, &good).is_ok());
        assert!(algorithm.verify_signature(&public, DATA, &bad).is_err());
        let memo = Mutex::default();
        let remembered = Remembered {
            algorithm,
            memo: &memo,
        };
        for _ in 0..3 {
            for signature in [good, bad] {
                assert_eq!(
                    remembered
                        .verify_signature(&public, DATA, &signature)
                        .is_ok(),
                    algorithm
                        .verify_signature(&public, DATA, &signature)
                        .is_ok()
                );
            }
        }
        // The memo answers each check after the first of each signature.
        let held = lock(&memo);
        assert_eq!((held.lookups, held.checks), (6, 2));
        assert_eq!(held.results.len(), 2);
        drop(held);
        // The length of each field separates the fields.
        assert_ne!(
            signature_key(algorithm, b"ab", b"c", b""),
            signature_key(algorithm, b"a", b"bc", b"")
        );
        // The identifiers of the algorithm are part of the key.
        assert_ne!(
            signature_key(algorithm, &public, DATA, &good),
            signature_key(find(alg_id::ECDSA_SHA256), &public, DATA, &good)
        );
    }

    #[test]
    fn a_chain_with_many_paths_to_a_bad_signature_checks_it_one_time() {
        const ISSUER: &str = "CN=many paths";
        let pki = Pki::new();
        // The top certificate names the root as its issuer, and another key
        // signs it, so the key of the root does not verify it.
        let other = p256_key(7);
        let top = Cert::ca(ISSUER, &other, ROOT, &other).der();
        // Six certificates whose subject and issuer are the issuer of the
        // leaf, each of another key, give webpki more paths to the top
        // certificate than its limit of signature checks.
        let keys: Vec<SpkiSigner> = (10..16).map(p256_key).collect();
        let middle: Vec<Vec<u8>> = keys
            .iter()
            .map(|key| Cert::ca(ISSUER, key, ISSUER, key).der())
            .collect();
        // 16 chains, which differ in the serial of the leaf.
        let chains: Vec<Vec<Vec<u8>>> = (0..16)
            .map(|serial| {
                let leaf = Cert {
                    serial: 100 + serial,
                    ..Cert::leaf(LEAF, &pki.leaf_key, ISSUER, &keys[0])
                };
                let mut chain = vec![leaf.der()];
                chain.extend(middle.iter().cloned());
                chain.push(top.clone());
                chain
            })
            .collect();
        let dict = signed(&pki.leaf_key, chains);
        for check in CHECKS {
            let verifier = verifier(&[pki.root().der()], check);
            for _ in 0..2 {
                let result = info(&verifier, &dict);
                assert!(!result.valid && result.key_missing, "{result:?}");
            }
            // Each path build of each chain of each verify checks the top
            // certificate, and the key of the root verifies its signature
            // one time.
            let path_check = verifier.x509.as_ref().unwrap();
            let held = lock(&path_check.signatures);
            assert!(held.lookups > 16 * 100, "{check:?}: {}", held.lookups);
            assert_eq!(held.checks, 1, "{check:?}");
        }
    }

    #[test]
    fn the_signature_memo_holds_at_most_its_cap() {
        let key = |n: usize| {
            let mut key = [0; 32];
            key[..8].copy_from_slice(&(n as u64).to_le_bytes());
            key
        };
        let mut memo = Signatures::default();
        for n in 0..MAX_SIGNATURE_RESULTS {
            memo.insert(key(n), n % 2 == 0);
        }
        assert_eq!(memo.results.len(), MAX_SIGNATURE_RESULTS);
        assert_eq!(memo.get(&key(1)), Some(false));
        // A key that the memo holds keeps the other results.
        memo.insert(key(1), false);
        assert_eq!(memo.results.len(), MAX_SIGNATURE_RESULTS);
        // A new key clears a full memo.
        memo.insert(key(MAX_SIGNATURE_RESULTS), true);
        assert_eq!(memo.results.len(), 1);
        assert_eq!(memo.get(&key(MAX_SIGNATURE_RESULTS)), Some(true));
        assert_eq!(memo.get(&key(0)), None);
    }

    #[test]
    fn the_slh_dsa_entries_name_the_oids_of_rfc_9909() {
        let mut found = 0;
        for algorithm in ALGORITHMS {
            let id = algorithm.signature_alg_id();
            let Ok(oid) = ObjectIdentifier::from_der(id.as_ref()) else {
                continue;
            };
            if super::super::slh_dsa::set_of(oid).is_some() {
                assert_eq!(algorithm.public_key_alg_id(), id, "{oid}");
                found += 1;
            }
        }
        assert_eq!(found, 12);
    }

    #[test]
    fn each_slh_dsa_set_verifies_a_certificate_signature() {
        let leaf_key = p256_key(3);
        let other_root = p256_key(5);
        for arc in 20..=31 {
            let alg = Alg::SlhDsa(arc);
            let ca_key = slh_dsa_key(alg, 4);
            // webpki does not check the signature of an anchor, so a P-256
            // key signs the root.
            let root = Cert::ca(ROOT, &ca_key, ROOT, &other_root);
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
    fn an_slh_dsa_chain_with_a_certificate_above_16_kib_passes_and_its_crl_revokes_its_leaf() {
        let root_key = slh_dsa_key(SLH_DSA_SHAKE_256F, 1);
        let int_key = slh_dsa_key(SLH_DSA_SHA2_128S, 2);
        let leaf_key = slh_dsa_key(SLH_DSA_SHA2_128F, 3);
        let root = Cert {
            alg: SLH_DSA_SHAKE_256F,
            ..Cert::ca(ROOT, &root_key, ROOT, &root_key)
        };
        let int = Cert {
            alg: SLH_DSA_SHAKE_256F,
            ..Cert::ca(INT, &int_key, ROOT, &root_key)
        };
        let leaf = Cert {
            alg: SLH_DSA_SHA2_128S,
            ..Cert::leaf(LEAF, &leaf_key, INT, &int_key)
        };
        let int_der = int.der();
        assert!(int_der.len() > 49856 && int_der.len() <= MAX_X509_CERTIFICATE);
        let chain = vec![leaf.der(), int_der];
        let crl = TestCrl {
            alg: SLH_DSA_SHA2_128S,
            ..TestCrl::new(INT, &int_key).revoking(2)
        }
        .der();
        let verifier = |check| {
            let trust = X509Trust::new([root.der()], ["*"]).unwrap();
            SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, check)
        };
        let plain = signed(&leaf_key, vec![chain]);
        let mut dict = plain.clone();
        append_x509(
            &mut dict,
            &X509Attachments::new(Vec::new(), vec![crl.clone()]).unwrap(),
        )
        .unwrap();
        for check in CHECKS {
            let passed = outcome(&verifier(check), &plain, &[]);
            assert!(passed.valid, "{passed:?}");
            let revoked = outcome(&verifier(check), &dict, &[]);
            assert_revoked(&revoked.signatures[0], LEAF_REVOKED);
            assert_eq!(ders(&revoked), std::slice::from_ref(&crl));
        }
        // The intermediate certificate as an intermediate of the trust.
        let trust = X509Trust::new([root.der()], ["*"])
            .unwrap()
            .with_intermediates([int.der()])
            .unwrap();
        assert_eq!(trust.anchor_subjects().count(), 1);
    }

    #[test]
    fn an_slh_dsa_certificate_with_parameters_or_of_another_key_ends_its_path() {
        let ca_key = slh_dsa_key(SLH_DSA_SHA2_128F, 4);
        let other = slh_dsa_key(SLH_DSA_SHA2_128F, 5);
        let leaf_key = p256_key(3);
        let root = Cert {
            alg: SLH_DSA_SHA2_128F,
            ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
        };
        let forged = Cert {
            alg: SLH_DSA_SHA2_128F,
            ..Cert::leaf(LEAF, &leaf_key, ROOT, &other)
        };
        let mut null = TestCertificate::from_der(
            &Cert {
                alg: SLH_DSA_SHA2_128F,
                ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
            }
            .der(),
        )
        .unwrap();
        let with_null = AlgorithmIdentifierOwned {
            parameters: Some(Any::null()),
            ..SLH_DSA_SHA2_128F.identifier()
        };
        null.signature_algorithm = with_null.clone();
        null.tbs_certificate.signature = with_null;
        null.signature = BitString::from_bytes(
            &SLH_DSA_SHA2_128F.sign(&ca_key, &null.tbs_certificate.to_der().unwrap()),
        )
        .unwrap();
        for bad in [forged.der(), null.to_der().unwrap()] {
            for info in both(&[root.der()], &leaf_key, vec![bad.clone()]) {
                assert!(!info.valid && info.key_missing, "{info:?}");
            }
        }
        // A CRL of the root that another key signs takes no part.
        let leaf = Cert {
            alg: SLH_DSA_SHA2_128F,
            ..Cert::leaf(LEAF, &leaf_key, ROOT, &ca_key)
        };
        let crl = TestCrl {
            alg: SLH_DSA_SHA2_128F,
            ..TestCrl::new(ROOT, &other).revoking(2)
        }
        .der();
        let dict = signed_with(&leaf_key, vec![vec![leaf.der()]], vec![crl]);
        for check in CHECKS {
            let verifier = verifier(&[root.der()], check);
            let outcome = outcome(&verifier, &dict, &[]);
            assert!(outcome.valid, "{outcome:?}");
            assert!(ders(&outcome).is_empty(), "{outcome:?}");
        }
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

    /// The OID of the `reasonCode` entry extension.
    const REASON_CODE: &str = "2.5.29.21";

    /// A revoked entry of a test CRL.
    #[derive(Clone)]
    struct Entry {
        serial: u8,
        date: u64,
        reason: Option<u8>,
    }

    /// A test CRL, signed with ECDSA P-256 and SHA-256, issued in 2000.
    #[derive(Clone)]
    struct TestCrl<'a> {
        issuer: &'a str,
        signer: &'a SpkiSigner,
        alg: Alg,
        /// The `cRLNumber`, or `None` for no extension.
        number: Option<Vec<u8>>,
        next_update: Option<u64>,
        entries: Vec<Entry>,
        /// More CRL extensions: `(OID, critical, value)`.
        extensions: Vec<(&'a str, bool, Vec<u8>)>,
    }

    impl<'a> TestCrl<'a> {
        /// A CRL of `issuer` that `signer` signs, with the `cRLNumber` 1, the
        /// `nextUpdate` 2100, and no entry.
        fn new(issuer: &'a str, signer: &'a SpkiSigner) -> Self {
            TestCrl {
                issuer,
                signer,
                alg: Alg::EcdsaSha256,
                number: Some(vec![1]),
                next_update: Some(Y2100),
                entries: Vec::new(),
                extensions: Vec::new(),
            }
        }

        /// This CRL with the `cRLNumber` `number`.
        fn number(self, number: u8) -> Self {
            TestCrl {
                number: Some(vec![number]),
                ..self
            }
        }

        /// This CRL with an entry for `serial`, revoked in 2001 with no
        /// reason code.
        fn revoking(mut self, serial: u8) -> Self {
            self.entries.push(Entry {
                serial,
                date: Y2001,
                reason: None,
            });
            self
        }

        fn der(&self) -> Vec<u8> {
            let extension = |oid: &str, critical: bool, value: Vec<u8>| Extension {
                extn_id: ObjectIdentifier::new_unwrap(oid),
                critical,
                extn_value: OctetString::new(value).unwrap(),
            };
            let mut extensions: Extensions = Vec::new();
            if let Some(number) = &self.number {
                let value = CrlNumber(Uint::new(number).unwrap()).to_der().unwrap();
                extensions.push(extension("2.5.29.20", false, value));
            }
            for (oid, critical, value) in &self.extensions {
                extensions.push(extension(oid, *critical, value.clone()));
            }
            let entries: Vec<RevokedCert> = self
                .entries
                .iter()
                .map(|e| RevokedCert {
                    serial_number: SerialNumber::new(&[e.serial]).unwrap(),
                    revocation_date: time(e.date),
                    crl_entry_extensions: e
                        .reason
                        .map(|code| vec![extension(REASON_CODE, false, vec![0x0a, 0x01, code])]),
                })
                .collect();
            let algorithm = self.alg.identifier();
            let tbs: TbsCertList = TbsCertList {
                version: Version::V2,
                signature: algorithm.clone(),
                issuer: self.issuer.parse::<Name>().unwrap(),
                this_update: time(Y2000),
                next_update: self.next_update.map(time),
                revoked_certificates: (!entries.is_empty()).then_some(entries),
                crl_extensions: (!extensions.is_empty()).then_some(extensions),
            };
            let signature = self.alg.sign(self.signer, &tbs.to_der().unwrap());
            CertificateList {
                tbs_cert_list: tbs,
                signature_algorithm: algorithm,
                signature: BitString::from_bytes(&signature).unwrap(),
            }
            .to_der()
            .unwrap()
        }
    }

    /// Returns a dict with the signature of `key` over `DATA`, the chains
    /// `chains`, and the CRLs `crls`.
    fn signed_with(key: &SpkiSigner, chains: Vec<Vec<Vec<u8>>>, crls: Vec<Vec<u8>>) -> Value {
        let mut dict = signed(key, chains);
        append_x509(&mut dict, &X509Attachments::new(Vec::new(), crls).unwrap()).unwrap();
        dict
    }

    /// Returns a context dict with the CRLs `crls` alone.
    fn crl_dict(crls: Vec<Vec<u8>>) -> Value {
        let mut dict = Value::Array(Vec::new());
        append_x509(&mut dict, &X509Attachments::new(Vec::new(), crls).unwrap()).unwrap();
        dict
    }

    /// Returns the DER of each CRL of [`VerifyOutcome::crls`] of `outcome`.
    fn ders(outcome: &VerifyOutcome) -> Vec<Vec<u8>> {
        outcome.crls.iter().map(|crl| crl.der.clone()).collect()
    }

    /// Returns the outcome of `verifier` over `dict` with the context dicts
    /// `context`, at the system time [`NOW`].
    fn outcome(verifier: &SpkiVerifier, dict: &Value, context: &[&Value]) -> VerifyOutcome {
        let check = verifier.x509.as_ref().expect("the verifier has a trust");
        check
            .verify(verifier, DATA, Some(dict), context, NOW)
            .unwrap()
    }

    /// Returns a verifier with no raw key that trusts the root of `pki`, with
    /// the CRLs `crls` and the use `revocation`.
    fn crl_verifier(
        pki: &Pki,
        check: X509Check,
        crls: &[Vec<u8>],
        revocation: X509Revocation,
    ) -> SpkiVerifier {
        let trust = X509Trust::new([pki.root().der()], ["*"])
            .unwrap()
            .with_crls(crls)
            .unwrap()
            .with_revocation(revocation);
        SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, check)
    }

    /// The two checks.
    const CHECKS: [X509Check; 2] = [X509Check::Admission, X509Check::Existing];

    /// The detail of the revoked leaf of [`Pki`].
    const LEAF_REVOKED: &str =
        "certificate \"CN=test leaf\" is revoked by the CRL of \"CN=test intermediate\"";

    /// Asserts that `info` is a chain that fails for a revoked serial, with
    /// the detail `detail`.
    fn assert_revoked(info: &SignatureInfo, detail: &str) {
        assert!(!info.valid && info.revoked && !info.key_missing, "{info:?}");
        assert_eq!(info.detail.as_deref(), Some(detail));
    }

    #[test]
    fn a_revoked_leaf_fails_both_checks() {
        let pki = Pki::new();
        let crl = TestCrl::new(INT, &pki.int_key).revoking(2).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![crl.clone()],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            let outcome = outcome(&verifier, &dict, &[]);
            assert!(!outcome.valid);
            assert_revoked(&outcome.signatures[0], LEAF_REVOKED);
            // The CRL of a failed check is in the outcome.
            assert_eq!(ders(&outcome), std::slice::from_ref(&crl));
            assert!(outcome.warnings.is_empty());
        }
    }

    #[test]
    fn an_ml_dsa_chain_passes_and_an_ml_dsa_crl_revokes_its_leaf() {
        let root_key = ml_dsa_key(Alg::MlDsa87, 1);
        let int_key = ml_dsa_key(Alg::MlDsa65, 2);
        let leaf_key = ml_dsa_key(Alg::MlDsa44, 3);
        let root = Cert {
            alg: Alg::MlDsa87,
            ..Cert::ca(ROOT, &root_key, ROOT, &root_key)
        };
        let int = Cert {
            alg: Alg::MlDsa87,
            ..Cert::ca(INT, &int_key, ROOT, &root_key)
        };
        let leaf = Cert {
            alg: Alg::MlDsa65,
            ..Cert::leaf(LEAF, &leaf_key, INT, &int_key)
        };
        let chain = vec![leaf.der(), int.der()];
        let crl = TestCrl {
            alg: Alg::MlDsa65,
            ..TestCrl::new(INT, &int_key).revoking(2)
        }
        .der();
        let verifier = |check| {
            let trust = X509Trust::new([root.der()], ["*"]).unwrap();
            SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, check)
        };
        let plain = signed(&leaf_key, vec![chain]);
        let mut dict = plain.clone();
        append_x509(
            &mut dict,
            &X509Attachments::new(Vec::new(), vec![crl.clone()]).unwrap(),
        )
        .unwrap();
        for check in CHECKS {
            let passed = outcome(&verifier(check), &plain, &[]);
            assert!(passed.valid, "{passed:?}");
            let revoked = outcome(&verifier(check), &dict, &[]);
            assert_revoked(&revoked.signatures[0], LEAF_REVOKED);
            assert_eq!(ders(&revoked), std::slice::from_ref(&crl));
        }
    }

    #[test]
    fn an_ml_dsa_signature_of_another_key_ends_its_path_and_its_crl_takes_no_part() {
        for alg in [Alg::MlDsa44, Alg::MlDsa65, Alg::MlDsa87] {
            let ca_key = ml_dsa_key(alg, 4);
            let other = ml_dsa_key(alg, 5);
            let leaf_key = p256_key(3);
            let root = Cert {
                alg,
                ..Cert::ca(ROOT, &ca_key, ROOT, &ca_key)
            };
            let forged = Cert {
                alg,
                ..Cert::leaf(LEAF, &leaf_key, ROOT, &other)
            };
            for info in both(&[root.der()], &leaf_key, vec![forged.der()]) {
                assert!(!info.valid, "{alg:?}: {info:?}");
            }
        }
        let root_key = ml_dsa_key(Alg::MlDsa87, 1);
        let int_key = ml_dsa_key(Alg::MlDsa65, 2);
        let other = ml_dsa_key(Alg::MlDsa65, 9);
        let leaf_key = ml_dsa_key(Alg::MlDsa44, 3);
        let root = Cert {
            alg: Alg::MlDsa87,
            ..Cert::ca(ROOT, &root_key, ROOT, &root_key)
        };
        let int = Cert {
            alg: Alg::MlDsa87,
            ..Cert::ca(INT, &int_key, ROOT, &root_key)
        };
        let leaf = Cert {
            alg: Alg::MlDsa65,
            ..Cert::leaf(LEAF, &leaf_key, INT, &int_key)
        };
        let forged = TestCrl {
            alg: Alg::MlDsa65,
            ..TestCrl::new(INT, &other).revoking(2)
        }
        .der();
        let dict = signed_with(&leaf_key, vec![vec![leaf.der(), int.der()]], vec![forged]);
        for check in CHECKS {
            let trust = X509Trust::new([root.der()], ["*"]).unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, check);
            let outcome = outcome(&verifier, &dict, &[]);
            assert!(outcome.valid, "{outcome:?}");
            assert!(ders(&outcome).is_empty(), "{outcome:?}");
        }
    }

    #[test]
    fn a_revoked_intermediate_fails_both_checks() {
        let pki = Pki::new();
        let crl = TestCrl::new(ROOT, &pki.root_key).revoking(1).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![crl],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            assert_revoked(
                &outcome(&verifier, &dict, &[]).signatures[0],
                "certificate \"CN=test intermediate\" is revoked by the CRL of \"CN=test root\"",
            );
        }
    }

    #[test]
    fn a_revocation_date_after_the_signature_still_revokes() {
        let pki = Pki::new();
        let mut crl = TestCrl::new(INT, &pki.int_key);
        crl.entries.push(Entry {
            serial: 2,
            date: Y2099,
            reason: None,
        });
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![crl.der()],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            assert_revoked(&outcome(&verifier, &dict, &[]).signatures[0], LEAF_REVOKED);
        }
    }

    #[test]
    fn each_reason_code_revokes() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        for reason in [0, 1, 2, 3, 4, 5, 6, 8, 9, 10]
            .map(Some)
            .into_iter()
            .chain([None])
        {
            let mut crl = TestCrl::new(INT, &pki.int_key);
            crl.entries.push(Entry {
                serial: 2,
                date: Y2001,
                reason,
            });
            let dict = signed_with(&pki.leaf_key, vec![chain.clone()], vec![crl.der()]);
            for check in CHECKS {
                let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
                let outcome = outcome(&verifier, &dict, &[]);
                assert!(outcome.warnings.is_empty(), "{reason:?}: {outcome:?}");
                assert_revoked(&outcome.signatures[0], LEAF_REVOKED);
            }
        }
    }

    #[test]
    fn the_highest_number_wins_in_each_source_order() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        let older = TestCrl::new(INT, &pki.int_key).der();
        let newer = TestCrl::new(INT, &pki.int_key).number(2).revoking(2).der();
        #[derive(Clone, Copy, Debug, PartialEq)]
        enum Place {
            Trust,
            Context,
            Payload,
        }
        let places = [Place::Trust, Place::Context, Place::Payload];
        for newer_at in places {
            for older_at in places {
                // Both CRLs in one source, in each order, or in two sources.
                let orders: &[[&Vec<u8>; 2]] = if newer_at == older_at {
                    &[[&older, &newer], [&newer, &older]]
                } else {
                    &[[&older, &newer]]
                };
                for order in orders {
                    let at = |place: Place| -> Vec<Vec<u8>> {
                        order
                            .iter()
                            .filter(|crl| {
                                (**crl == &newer && newer_at == place)
                                    || (**crl == &older && older_at == place)
                            })
                            .map(|crl| (*crl).clone())
                            .collect()
                    };
                    let dict = signed_with(&pki.leaf_key, vec![chain.clone()], at(Place::Payload));
                    let context = crl_dict(at(Place::Context));
                    for check in CHECKS {
                        let verifier = crl_verifier(
                            &pki,
                            check,
                            &at(Place::Trust),
                            X509Revocation::BestEffort,
                        );
                        let outcome = outcome(&verifier, &dict, &[&context]);
                        assert_revoked(&outcome.signatures[0], LEAF_REVOKED);
                        assert_eq!(
                            ders(&outcome),
                            std::slice::from_ref(&newer),
                            "{newer_at:?} {older_at:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_crl_with_a_bad_signature_takes_no_part() {
        let pki = Pki::new();
        let other = p256_key(7);
        let forged = TestCrl::new(INT, &other).number(5).revoking(2).der();
        let real = TestCrl::new(INT, &pki.int_key).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![forged, real.clone()],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            let outcome = outcome(&verifier, &dict, &[]);
            assert!(outcome.valid, "{outcome:?}");
            assert_eq!(ders(&outcome), std::slice::from_ref(&real));
        }
    }

    #[test]
    fn a_crl_of_an_intermediate_without_crl_sign_fails_the_chain() {
        let pki = Pki::new();
        let int = Cert {
            key_usage: Some(KeyUsages::KeyCertSign),
            ..pki.int()
        };
        let crl = TestCrl::new(INT, &pki.int_key).der();
        let chain = vec![pki.leaf().der(), int.der()];
        // With no CRL, the intermediate passes.
        let plain = signed(&pki.leaf_key, vec![chain.clone()]);
        let dict = signed_with(&pki.leaf_key, vec![chain], vec![crl]);
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            assert!(outcome(&verifier, &plain, &[]).valid);
            let info = &outcome(&verifier, &dict, &[]).signatures[0];
            assert!(!info.valid && info.key_missing && !info.revoked, "{info:?}");
            assert_eq!(
                info.detail.as_deref(),
                Some(
                    "certificate \"CN=test leaf\" has no valid path to a trusted anchor: \
                     IssuerNotCrlSigner"
                )
            );
        }
    }

    #[test]
    fn a_crl_of_a_forged_intermediate_takes_no_part() {
        let pki = Pki::new();
        let forged_key = p256_key(8);
        // The forged intermediate has the name of the real one, and no path
        // to the anchor.
        let forged = Cert::ca(INT, &forged_key, ROOT, &forged_key);
        let high = TestCrl::new(INT, &forged_key).number(9).der();
        let real = TestCrl::new(INT, &pki.int_key).revoking(2).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der(), forged.der()]],
            vec![high, real.clone()],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            let outcome = outcome(&verifier, &dict, &[]);
            assert_revoked(&outcome.signatures[0], LEAF_REVOKED);
            assert_eq!(ders(&outcome), std::slice::from_ref(&real));
        }
    }

    #[test]
    fn a_crl_of_an_intermediate_on_a_second_path_takes_part() {
        let pki = Pki::new();
        let (root_two_key, middle_key) = (p256_key(10), p256_key(11));
        let root_two = Cert::ca("CN=root two", &root_two_key, "CN=root two", &root_two_key);
        let middle = Cert::ca("CN=middle", &middle_key, "CN=root two", &root_two_key);
        // The intermediate key, certified by the root and by the middle CA.
        let cross = Cert::ca(INT, &pki.int_key, "CN=middle", &middle_key);
        let crl = TestCrl::new("CN=middle", &middle_key).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![
                pki.leaf().der(),
                pki.int().der(),
                cross.der(),
                middle.der(),
            ]],
            vec![crl.clone()],
        );
        for check in CHECKS {
            let trust = X509Trust::new([pki.root().der(), root_two.der()], ["*"]).unwrap();
            let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
                .unwrap()
                .with_x509(trust, check);
            let outcome = outcome(&verifier, &dict, &[]);
            assert!(outcome.valid, "{outcome:?}");
            assert_eq!(ders(&outcome), std::slice::from_ref(&crl));
        }
    }

    /// The CRLs of the "not used" list, each with the reason of the refusal,
    /// or a prefix of it.
    fn unused_crls(pki: &Pki) -> Vec<(Vec<u8>, &'static str)> {
        let crl = || TestCrl::new(INT, &pki.int_key);
        let with = |oid: &'static str, critical: bool, value: Vec<u8>| {
            let mut crl = crl();
            crl.extensions.push((oid, critical, value));
            crl.der()
        };
        let mut unknown_reason = crl();
        unknown_reason.entries.push(Entry {
            serial: 0x7f,
            date: Y2001,
            reason: Some(7),
        });
        vec![
            (
                TestCrl {
                    number: None,
                    ..crl()
                }
                .der(),
                "it has no cRLNumber",
            ),
            (
                TestCrl {
                    number: Some(vec![1; 21]),
                    ..crl()
                }
                .der(),
                "its cRLNumber is longer than 20 octets",
            ),
            // onlyContainsUserCerts, indirectCRL, and onlySomeReasons.
            (
                with("2.5.29.28", true, vec![0x30, 0x03, 0x81, 0x01, 0xff]),
                "it has an issuing distribution point",
            ),
            (
                with("2.5.29.28", true, vec![0x30, 0x03, 0x84, 0x01, 0xff]),
                "it has an issuing distribution point",
            ),
            (
                with("2.5.29.28", true, vec![0x30, 0x04, 0x83, 0x02, 0x07, 0x80]),
                "it has an issuing distribution point",
            ),
            (
                with("2.5.29.27", true, vec![0x02, 0x01, 0x01]),
                "it does not parse: UnsupportedDeltaCrl",
            ),
            (
                with("1.2.3.4", true, vec![0x05, 0x00]),
                "it does not parse: UnsupportedCriticalExtension",
            ),
            (
                TestCrl {
                    next_update: None,
                    ..crl()
                }
                .der(),
                "it does not parse: ",
            ),
            (
                unknown_reason.der(),
                "it does not parse: UnsupportedRevocationReason",
            ),
        ]
    }

    #[test]
    fn a_crl_of_the_not_used_list_warns_when_carried_and_refuses_a_file() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        for (crl, reason) in unused_crls(&pki) {
            let verifier =
                crl_verifier(&pki, X509Check::Admission, &[], X509Revocation::BestEffort);
            let payload = signed_with(&pki.leaf_key, vec![chain.clone()], vec![crl.clone()]);
            let outcome = super::tests::outcome(&verifier, &payload, &[]);
            assert!(outcome.valid && outcome.crls.is_empty(), "{reason}");
            assert_eq!(outcome.warnings.len(), 1, "{reason}");
            let prefix = format!("x509 CRL 1 of the payload is not used: {reason}");
            assert!(outcome.warnings[0].starts_with(&prefix), "{outcome:?}");

            let plain = signed(&pki.leaf_key, vec![chain.clone()]);
            let context = crl_dict(vec![crl.clone()]);
            let outcome = super::tests::outcome(&verifier, &plain, &[&context]);
            let prefix = format!("x509 CRL 1 of context dict 1 is not used: {reason}");
            assert!(outcome.valid, "{reason}");
            assert!(outcome.warnings[0].starts_with(&prefix), "{outcome:?}");

            let refused = message(
                X509Trust::new([pki.root().der()], ["*"])
                    .unwrap()
                    .with_crls([crl]),
            );
            assert!(
                refused.starts_with(&format!("x509 CRL 1: {reason}")),
                "{refused}"
            );
        }
    }

    #[test]
    fn the_outcome_of_good_revoked_untrusted_and_idle_chains_keeps_its_order() {
        let pki = Pki::new();
        let good_key = p256_key(6);
        let lone_key = p256_key(7);
        let made_key = p256_key(9);
        let made_ca_key = p256_key(10);
        let idle_key = p256_key(11);
        let int2_key = p256_key(12);
        let made = Cert::leaf("CN=made leaf", &made_key, "CN=made ca", &made_ca_key);
        let idle = Cert {
            serial: 6,
            ..Cert::leaf("CN=idle leaf", &idle_key, INT, &pki.int_key)
        };
        let int2 = Cert::ca(INT2, &int2_key, ROOT, &pki.root_key);
        let good = Cert {
            serial: 5,
            ..Cert::leaf("CN=good leaf", &good_key, INT2, &int2_key)
        };
        // The chains in order: untrusted, idle (its key signs no blob),
        // revoked, and good.
        let chains = vec![
            vec![made.der()],
            vec![idle.der(), pki.int().der()],
            vec![pki.leaf().der(), pki.int().der()],
            vec![good.der(), int2.der()],
        ];
        // For each intermediate, the context dict and the payload hold two
        // CRLs with the cRLNumber 1, and the CRL of the context is used.
        let revoking = TestCrl::new(INT, &pki.int_key).revoking(2).der();
        let clean = TestCrl::new(INT, &pki.int_key).der();
        let int2_context = TestCrl::new(INT2, &int2_key).revoking(0x7e).der();
        let int2_payload = TestCrl::new(INT2, &int2_key).der();
        let (unused, reason) = unused_crls(&pki).remove(0);
        let mut dict = Value::Array(Vec::new());
        // The blobs in order: a key with no chain, the good leaf, the
        // untrusted leaf, and the revoked leaf.
        for key in [&lone_key, &good_key, &made_key, &pki.leaf_key] {
            let signature = block_on(key.sign(DATA)).unwrap();
            append_signature(&mut dict, SPKI_METADATA_KEY, signature).unwrap();
        }
        append_x509(
            &mut dict,
            &X509Attachments::new(chains, vec![clean, unused, int2_payload]).unwrap(),
        )
        .unwrap();
        let context = crl_dict(vec![revoking.clone(), int2_context.clone()]);
        let differ = |issuer: &str| {
            format!(
                "x509 CRLs of \"{issuer}\" with cRLNumber 1 differ; the CRL of context dict \
                 1 is used"
            )
        };
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            let outcome = outcome(&verifier, &dict, &[&context]);
            assert!(outcome.valid);
            let [lone, good, made, revoked] = &outcome.signatures[..] else {
                panic!("{outcome:?}");
            };
            assert!(!lone.valid && lone.key_missing && !lone.revoked, "{lone:?}");
            assert_eq!(lone.detail, None);
            assert!(good.valid && good.detail.is_none(), "{good:?}");
            assert_eq!(
                good.fingerprint,
                Some(Checksum::sha256(&good_key.public_key_der()).to_hex())
            );
            assert!(!made.valid && made.key_missing && !made.revoked, "{made:?}");
            assert_eq!(
                made.detail.as_deref(),
                Some(
                    "certificate \"CN=made leaf\" has no valid path to a trusted anchor: \
                     UnknownIssuer"
                ),
            );
            assert_revoked(revoked, LEAF_REVOKED);
            // The good chain is checked first, for the second blob, and the
            // revoked chain for the fourth blob.
            assert_eq!(ders(&outcome), [int2_context.clone(), revoking.clone()]);
            assert_eq!(outcome.warnings.len(), 3, "{:?}", outcome.warnings);
            let unused = format!("x509 CRL 2 of the payload is not used: {reason}");
            assert!(outcome.warnings[0].starts_with(&unused), "{outcome:?}");
            assert_eq!(outcome.warnings[1..], [differ(INT2), differ(INT)]);
        }
    }

    #[test]
    fn a_crl_is_read_only_for_a_chain_check() {
        let pki = Pki::new();
        let (crl, _) = unused_crls(&pki).remove(0);
        // A raw key verifies the blob: no chain check, no CRL, no warning.
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), pki.int().der()]],
            vec![crl, TestCrl::new(INT, &pki.int_key).der()],
        );
        let verifier = SpkiVerifier::new([pki.leaf_key.public_key_der()], Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(
                X509Trust::new([pki.root().der()], ["*"]).unwrap(),
                X509Check::Admission,
            );
        let outcome = outcome(&verifier, &dict, &[]);
        assert!(outcome.valid && outcome.crls.is_empty() && outcome.warnings.is_empty());
    }

    #[test]
    fn a_duplicate_number_keeps_the_first_source_and_warns() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        let revoking = TestCrl::new(INT, &pki.int_key).number(3).revoking(2).der();
        let clean = TestCrl::new(INT, &pki.int_key).number(3).der();
        let warning = |source: &str| {
            format!(
                "x509 CRLs of \"CN=test intermediate\" with cRLNumber 3 differ; the CRL of \
                 {source} is used"
            )
        };
        for check in CHECKS {
            // The trust comes before the payload.
            let verifier = crl_verifier(
                &pki,
                check,
                std::slice::from_ref(&revoking),
                X509Revocation::BestEffort,
            );
            let dict = signed_with(&pki.leaf_key, vec![chain.clone()], vec![clean.clone()]);
            let outcome = outcome(&verifier, &dict, &[]);
            assert_revoked(&outcome.signatures[0], LEAF_REVOKED);
            assert_eq!(outcome.warnings, [warning("the verifier")]);
            // A context dict comes before the payload.
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            let dict = signed_with(&pki.leaf_key, vec![chain.clone()], vec![revoking.clone()]);
            let context = crl_dict(vec![clean.clone()]);
            let outcome = super::tests::outcome(&verifier, &dict, &[&context]);
            assert!(outcome.valid, "{outcome:?}");
            assert_eq!(ders(&outcome), std::slice::from_ref(&clean));
            assert_eq!(outcome.warnings, [warning("context dict 1")]);
        }
    }

    #[test]
    fn required_refuses_no_crl_and_a_stale_crl_at_admission_alone() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        let root_crl = TestCrl::new(ROOT, &pki.root_key).der();
        let fresh = TestCrl::new(INT, &pki.int_key).der();
        let stale = TestCrl {
            next_update: Some(Y2001),
            ..TestCrl::new(INT, &pki.int_key)
        }
        .der();
        let no_path = |error: &str| {
            format!("certificate \"CN=test leaf\" has no valid path to a trusted anchor: {error}")
        };
        let cases: [(Vec<Vec<u8>>, Option<String>); 4] = [
            (Vec::new(), Some(no_path("UnknownRevocationStatus"))),
            // The intermediate has no CRL of the root.
            (
                vec![fresh.clone()],
                Some(no_path("UnknownRevocationStatus")),
            ),
            (vec![root_crl.clone(), stale], Some(no_path("CrlExpired"))),
            (vec![root_crl, fresh], None),
        ];
        for (crls, refusal) in cases {
            let dict = signed_with(&pki.leaf_key, vec![chain.clone()], crls);
            for (check, revocation) in [
                (X509Check::Admission, X509Revocation::Required),
                (X509Check::Admission, X509Revocation::BestEffort),
                (X509Check::Existing, X509Revocation::Required),
            ] {
                let verifier = crl_verifier(&pki, check, &[], revocation);
                let info = &outcome(&verifier, &dict, &[]).signatures[0];
                let refused = (revocation == X509Revocation::Required
                    && check == X509Check::Admission)
                    .then_some(refusal.as_ref())
                    .flatten();
                match refused {
                    Some(detail) => {
                        assert!(!info.valid && info.key_missing, "{info:?}");
                        assert!(
                            info.detail.as_deref().unwrap().starts_with(detail.as_str()),
                            "{info:?}"
                        );
                    }
                    None => assert!(info.valid, "{check:?} {revocation:?}: {info:?}"),
                }
            }
        }
    }

    #[test]
    fn the_cache_name_is_the_issuer_and_signer_hash_and_the_padded_number() {
        let pki = Pki::new();
        let crl = TestCrl {
            number: Some(vec![0x01, 0x02]),
            ..TestCrl::new(INT, &pki.int_key)
        }
        .der();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        let dict = signed_with(&pki.leaf_key, vec![chain], vec![crl.clone()]);
        let verifier = crl_verifier(&pki, X509Check::Admission, &[], X509Revocation::BestEffort);
        let outcome = outcome(&verifier, &dict, &[]);
        let kept = X509KeptCrl {
            der: crl,
            signer: pki.int_key.public_key_der(),
        };
        assert_eq!(outcome.crls, std::slice::from_ref(&kept));
        let mut named = INT.parse::<Name>().unwrap().to_der().unwrap();
        named.extend_from_slice(&pki.int_key.public_key_der());
        let dir = Checksum::sha256(&named).to_hex();
        assert_eq!(
            crate::x509_crl_cache_name(&kept),
            Some((dir.clone(), format!("{:0>40}", "0102")))
        );
        // The verifier names the directory of the intermediate of the chain
        // as a candidate, beside the directory of the anchor.
        let mut root = ROOT.parse::<Name>().unwrap().to_der().unwrap();
        root.extend_from_slice(&pki.root_key.public_key_der());
        assert_eq!(
            verifier.x509_crl_cache_dirs(Some(&dict)),
            [Checksum::sha256(&root).to_hex(), dir]
        );
        let (unused, _) = unused_crls(&pki).remove(0);
        let unused = X509KeptCrl {
            der: unused,
            signer: kept.signer,
        };
        assert_eq!(crate::x509_crl_cache_name(&unused), None);
        assert!(!crate::x509_crl_usable(&unused.der));
        assert!(crate::x509_crl_usable(&kept.der));
    }

    #[test]
    fn two_ca_keys_with_one_name_keep_their_crls_apart() {
        let pki = Pki::new();
        let (other_root_key, other_int_key) = (p256_key(20), p256_key(21));
        let other_root = Cert::ca(
            "CN=other root",
            &other_root_key,
            "CN=other root",
            &other_root_key,
        );
        // Another CA with an intermediate of the same name and another key.
        let other_int = Cert::ca(INT, &other_int_key, "CN=other root", &other_root_key);
        let other_leaf = Cert::leaf(LEAF, &pki.leaf_key, INT, &other_int_key);
        let own = TestCrl::new(INT, &pki.int_key).revoking(2).der();
        let foreign = TestCrl::new(INT, &other_int_key).number(0xff).der();
        let trust = X509Trust::new([pki.root().der(), other_root.der()], ["*"]).unwrap();
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Existing);
        let context = crl_dict(vec![own.clone(), foreign.clone()]);
        let mine = signed(&pki.leaf_key, vec![vec![pki.leaf().der(), pki.int().der()]]);
        let theirs = signed(&pki.leaf_key, vec![vec![other_leaf.der(), other_int.der()]]);
        let kept_mine = outcome(&verifier, &mine, &[&context]);
        assert_revoked(&kept_mine.signatures[0], LEAF_REVOKED);
        let kept_theirs = outcome(&verifier, &theirs, &[&context]);
        assert!(kept_theirs.valid, "{kept_theirs:?}");
        assert_eq!(ders(&kept_mine), [own]);
        assert_eq!(ders(&kept_theirs), [foreign]);
        let name = |o: &VerifyOutcome| crate::x509_crl_cache_name(&o.crls[0]).unwrap();
        assert_ne!(name(&kept_mine).0, name(&kept_theirs).0);
    }

    #[test]
    fn a_crl_is_named_by_its_index_in_the_dict() {
        let pki = Pki::new();
        let chain = vec![pki.leaf().der(), pki.int().der()];
        let (no_number, reason) = unused_crls(&pki).remove(0);
        let mut payload = signed(&pki.leaf_key, vec![chain]);
        let Value::Array(entries) = &mut payload else {
            panic!()
        };
        entries.push(Value::Tuple(vec![
            Value::Str(crate::X509_CRLS_KEY.into()),
            Value::variant(
                ostrya_core::Type::parse("aay").unwrap(),
                Value::Array(vec![
                    Value::Bytes(vec![0x30; crate::MAX_X509_CRL + 1]),
                    Value::Bytes(no_number),
                ]),
            ),
        ]));
        let verifier = crl_verifier(&pki, X509Check::Admission, &[], X509Revocation::BestEffort);
        let outcome = outcome(&verifier, &payload, &[]);
        assert!(outcome.valid, "{outcome:?}");
        assert_eq!(
            outcome.warnings,
            [
                "x509 CRL 1 of the payload is not used: it is larger than 1048576 bytes".to_owned(),
                format!("x509 CRL 2 of the payload is not used: {reason}"),
            ]
        );
    }

    #[test]
    fn a_revoked_certificate_off_the_paths_is_not_named() {
        let pki = Pki::new();
        let decoy_key = p256_key(30);
        // A certificate of the payload with the issuer and the serial of the
        // intermediate, on no path to the anchor.
        let decoy = Cert::ca("CN=decoy", &decoy_key, ROOT, &decoy_key);
        let crl = TestCrl::new(ROOT, &pki.root_key).revoking(1).der();
        let dict = signed_with(
            &pki.leaf_key,
            vec![vec![pki.leaf().der(), decoy.der(), pki.int().der()]],
            vec![crl],
        );
        for check in CHECKS {
            let verifier = crl_verifier(&pki, check, &[], X509Revocation::BestEffort);
            assert_revoked(
                &outcome(&verifier, &dict, &[]).signatures[0],
                "certificate \"CN=test intermediate\" is revoked by the CRL of \"CN=test root\"",
            );
        }
    }

    #[test]
    fn the_crls_of_a_dict_follow_the_limits() {
        let pki = Pki::new();
        let crl = TestCrl::new(INT, &pki.int_key).der();
        let second = TestCrl::new(INT, &pki.int_key).number(2).der();
        let dict = crl_dict(vec![crl.clone(), second.clone()]);
        assert_eq!(crate::x509_crls_in(&dict), [&crl[..], &second[..]]);
        // More than 16 CRLs, or a value of another type, gives no CRL.
        let mut many = Value::Array(Vec::new());
        let Value::Array(entries) = &mut many else {
            panic!()
        };
        entries.push(Value::Tuple(vec![
            Value::Str(crate::X509_CRLS_KEY.into()),
            Value::variant(
                ostrya_core::Type::parse("aay").unwrap(),
                Value::Array(vec![Value::Bytes(crl.clone()); 17]),
            ),
        ]));
        assert!(crate::x509_crls_in(&many).is_empty());
        let mut other = Value::Array(Vec::new());
        let Value::Array(entries) = &mut other else {
            panic!()
        };
        entries.push(Value::Tuple(vec![
            Value::Str(crate::X509_CRLS_KEY.into()),
            Value::variant(ostrya_core::Type::parse("ay").unwrap(), Value::Bytes(crl)),
        ]));
        assert!(crate::x509_crls_in(&other).is_empty());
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
