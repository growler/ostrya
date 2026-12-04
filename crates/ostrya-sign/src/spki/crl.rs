//! The X.509 CRLs of the path check: the read of a CRL, the rules of the
//! CRLs that the check uses, the signature check of a CRL, and the memo of
//! the CRLs that the checks of one verifier read.
//!
//! A walk of the DER reads the issuer and the extensions of a CRL, and does
//! not decode its entries. `x509-cert` decodes the issuer name and the
//! extensions. `rustls-webpki` parses the CRL for the revocation check of the
//! path build, and checks each of its entries. The module verifies the
//! signature of a CRL with the certificate signature algorithms of the path
//! check, as webpki verifies the signature of a certificate.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use der::asn1::{AnyRef, BitStringRef};
use der::oid::AssociatedOid;
use der::{Decode, Encode, Header, Length, Reader, SliceReader, Tag, TagNumber};
use ostrya_core::{Checksum, Value};
use rustls_pki_types::SignatureVerificationAlgorithm;
use webpki::{CertRevocationList, OwnedCertRevocationList};
use x509_cert::ext::Extensions;
use x509_cert::ext::pkix::crl::CrlNumber;
use x509_cert::name::Name;

use crate::{MAX_X509_CRL, MAX_X509_CRLS, X509_CRLS_KEY, X509KeptCrl};

/// The GVariant type of the CRLs in the detached-metadata dict.
const CRLS_SIGNATURE: &str = "aay";

/// The OID of the issuing distribution point extension, 2.5.29.28.
const ISSUING_DISTRIBUTION_POINT: der::asn1::ObjectIdentifier =
    der::asn1::ObjectIdentifier::new_unwrap("2.5.29.28");

/// The tag of the `crlExtensions` field of a `TBSCertList`: `[0]`, explicit.
const EXTENSIONS_TAG: Tag = Tag::ContextSpecific {
    constructed: true,
    number: TagNumber(0),
};

/// The number of octets that a `cRLNumber` holds at most.
const MAX_CRL_NUMBER: usize = 20;

/// The total DER bytes of the CRLs that the memo of one verifier holds at
/// most: two dicts of the largest CRLs.
const MAX_MEMO_BYTES: usize = 2 * MAX_X509_CRLS * MAX_X509_CRL;

/// The number of signer keys for which a CRL keeps the result of its
/// signature check at most.
const MAX_SIGNER_RESULTS: usize = 16;

/// A CRL that the path check can use.
pub(super) struct Crl {
    /// The DER of the CRL.
    pub(super) der: Vec<u8>,
    /// The SHA-256 of `der`.
    digest: [u8; 32],
    /// The CRL, as webpki parses it.
    pub(super) list: CertRevocationList<'static>,
    /// The `cRLNumber`, big-endian, with no leading zero octet.
    number: Vec<u8>,
    /// The issuer in the string form of RFC 4514.
    pub(super) issuer: String,
    /// The result of the signature check with the key of each signer, by the
    /// SubjectPublicKeyInfo of the key without its outer `SEQUENCE` header.
    signed: Mutex<Vec<(Vec<u8>, bool)>>,
}

impl Crl {
    /// Reads the CRL `der`, or gives the reason that the check does not use
    /// it.
    ///
    /// The check uses a CRL whose issuer name and extensions decode, that has
    /// a `cRLNumber` of at most 20 octets, that has no issuing distribution
    /// point extension, and that webpki parses with each of its entries.
    pub(super) fn read(der: Vec<u8>) -> Result<Crl, String> {
        if der.len() > MAX_X509_CRL {
            return Err(too_large());
        }
        let digest = digest(&der);
        Crl::parse(der, digest)
    }

    /// Reads the CRL `der`, whose SHA-256 is `digest`, as
    /// [`read`](Self::read) does, with no size check.
    fn parse(der: Vec<u8>, digest: [u8; 32]) -> Result<Crl, String> {
        let not_der = || "it does not parse: expected X.509 CRL DER".to_owned();
        let parts = TbsParts::read(&der).ok_or_else(not_der)?;
        let issuer = Name::from_der(parts.issuer).map_err(|_| not_der())?;
        let extensions = parts.extensions().ok_or_else(not_der)?;
        let Some(number) = extensions.iter().find(|e| e.extn_id == CrlNumber::OID) else {
            return Err("it has no cRLNumber".into());
        };
        // A number that does not decode fails the parse of webpki below.
        let number = CrlNumber::from_der(number.extn_value.as_bytes())
            .ok()
            .map(|n| n.0.as_bytes().to_vec());
        if number
            .as_ref()
            .is_some_and(|n| significant(n).len() > MAX_CRL_NUMBER)
        {
            return Err(format!(
                "its cRLNumber is longer than {MAX_CRL_NUMBER} octets"
            ));
        }
        if extensions
            .iter()
            .any(|e| e.extn_id == ISSUING_DISTRIBUTION_POINT)
        {
            return Err("it has an issuing distribution point".into());
        }
        let list = OwnedCertRevocationList::from_der(&der)
            .map_err(|e| format!("it does not parse: {e}"))?;
        let Some(number) = number else {
            return Err("it does not parse: the cRLNumber does not decode".into());
        };
        Ok(Crl {
            number: significant(&number).to_vec(),
            issuer: issuer.to_string(),
            list: CertRevocationList::Owned(list),
            digest,
            der,
            signed: Mutex::new(Vec::new()),
        })
    }

    /// Returns the `cRLNumber` in lowercase hex, with no leading zero.
    pub(super) fn number_text(&self) -> String {
        let text = hex(&self.number);
        match text.trim_start_matches('0') {
            "" => "0".into(),
            rest => rest.to_owned(),
        }
    }

    /// Returns `true` if the `cRLNumber` of this CRL is above that of
    /// `other`.
    pub(super) fn above(&self, other: &Crl) -> bool {
        (self.number.len(), &self.number) > (other.number.len(), &other.number)
    }

    /// Returns `true` if this CRL and `other` have the same `cRLNumber`.
    pub(super) fn same_number(&self, other: &Crl) -> bool {
        self.number == other.number
    }

    /// Returns `true` if the key of the SubjectPublicKeyInfo `spki`, without
    /// its outer `SEQUENCE` header, verifies the signature of this CRL with a
    /// certificate signature algorithm of `algorithms`.
    ///
    /// The CRL keeps the result for at most [`MAX_SIGNER_RESULTS`] keys, so
    /// a later check with the same key does not verify the signature again.
    pub(super) fn signed_by(
        &self,
        spki: &[u8],
        algorithms: &[&dyn SignatureVerificationAlgorithm],
    ) -> bool {
        if let Some((_, verified)) = lock(&self.signed).iter().find(|(key, _)| key == spki) {
            return *verified;
        }
        let verified = self.verify_signature(spki, algorithms);
        let mut signed = lock(&self.signed);
        if signed.len() < MAX_SIGNER_RESULTS && !signed.iter().any(|(key, _)| key == spki) {
            signed.push((spki.to_vec(), verified));
        }
        verified
    }

    /// Verifies the signature of this CRL with the key of the
    /// SubjectPublicKeyInfo `spki`, given without its outer `SEQUENCE`
    /// header, and the certificate signature algorithms `algorithms`.
    fn verify_signature(
        &self,
        spki: &[u8],
        algorithms: &[&dyn SignatureVerificationAlgorithm],
    ) -> bool {
        let Some((tbs, algorithm, signature)) = signed_parts(&self.der) else {
            return false;
        };
        let Some((key_algorithm, key)) = key_parts(spki) else {
            return false;
        };
        algorithms.iter().any(|alg| {
            alg.signature_alg_id().as_ref() == algorithm
                && alg.public_key_alg_id().as_ref() == key_algorithm
                && alg.verify_signature(key, tbs, signature).is_ok()
        })
    }
}

/// Returns the reason of a CRL that is larger than [`MAX_X509_CRL`] bytes.
fn too_large() -> String {
    format!("it is larger than {MAX_X509_CRL} bytes")
}

/// Returns the SHA-256 of `der`.
fn digest(der: &[u8]) -> [u8; 32] {
    *Checksum::sha256(der).as_bytes()
}

/// Locks `mutex`. A lock that a panic poisoned still holds valid data: each
/// guarded value is complete after each change.
pub(super) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Returns `bytes` in lowercase hex.
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Returns `number` with no leading zero octet.
fn significant(number: &[u8]) -> &[u8] {
    let start = number.iter().position(|&b| b != 0).unwrap_or(number.len());
    &number[start..]
}

/// Returns `content` with a `SEQUENCE` header.
pub(super) fn sequence(content: &[u8]) -> Option<Vec<u8>> {
    let mut der = Header::new(Tag::Sequence, Length::try_from(content.len()).ok()?)
        .to_der()
        .ok()?;
    der.extend_from_slice(content);
    Some(der)
}

/// Returns the name of the issuer directory in a CRL cache of the CRLs of a
/// signer: the lowercase hex SHA-256 of the DER of the subject `subject`,
/// given without its outer `SEQUENCE` header, followed by the
/// SubjectPublicKeyInfo DER `spki`, given with its header.
pub(super) fn cache_dir(subject: &[u8], spki: &[u8]) -> Option<String> {
    let mut data = sequence(subject)?;
    data.extend_from_slice(spki);
    Some(Checksum::sha256(&data).to_hex())
}

/// Returns the DER of the `TBSCertList`, the content of the signature
/// `AlgorithmIdentifier`, and the signature of the CRL `der`.
fn signed_parts(der: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let mut reader = SliceReader::new(der).ok()?;
    let (tbs, algorithm, signature) = reader
        .sequence(|r| -> der::Result<_> {
            let tbs = r.tlv_bytes()?;
            let algorithm = AnyRef::from_der(r.tlv_bytes()?)?;
            let signature = BitStringRef::decode(r)?;
            Ok((tbs, algorithm, signature))
        })
        .ok()?;
    reader.finish().ok()?;
    Some((tbs, algorithm.value(), signature.as_bytes()?))
}

/// The parts of a CRL that a walk of its `TBSCertList` reads, with no decode
/// of its entries.
struct TbsParts<'a> {
    /// The DER of the issuer name, with its `SEQUENCE` header.
    issuer: &'a [u8],
    /// The DER of the `[0]` field that holds the CRL extensions, if the CRL
    /// has one.
    extensions: Option<&'a [u8]>,
}

impl<'a> TbsParts<'a> {
    /// Walks the `TBSCertList` of the CRL `der`: the optional version, the
    /// signature algorithm, the issuer, and `thisUpdate`, then each optional
    /// field. The walk skips `nextUpdate` and `revokedCertificates`, and
    /// keeps the `[0]` field of the extensions.
    fn read(der: &'a [u8]) -> Option<TbsParts<'a>> {
        let (tbs, _, _) = signed_parts(der)?;
        let mut reader = SliceReader::new(tbs).ok()?;
        let parts = reader
            .sequence(|r| -> der::Result<_> {
                if Tag::peek(r)? == Tag::Integer {
                    r.tlv_bytes()?;
                }
                r.tlv_bytes()?;
                let issuer = r.tlv_bytes()?;
                r.tlv_bytes()?;
                let mut extensions = None;
                while !r.is_finished() {
                    let tag = Tag::peek(r)?;
                    let field = r.tlv_bytes()?;
                    if tag == EXTENSIONS_TAG {
                        extensions = Some(field);
                    }
                }
                Ok(TbsParts { issuer, extensions })
            })
            .ok()?;
        reader.finish().ok()?;
        Some(parts)
    }

    /// Decodes the CRL extensions. A CRL with no `[0]` field has none.
    /// Returns `None` if the field does not decode.
    fn extensions(&self) -> Option<Extensions> {
        let Some(field) = self.extensions else {
            return Some(Vec::new());
        };
        Extensions::from_der(AnyRef::from_der(field).ok()?.value()).ok()
    }
}

/// Returns the content of the `AlgorithmIdentifier` and the key of the
/// SubjectPublicKeyInfo `spki`, given without its outer `SEQUENCE` header.
fn key_parts(spki: &[u8]) -> Option<(&[u8], &[u8])> {
    let mut reader = SliceReader::new(spki).ok()?;
    let algorithm = AnyRef::from_der(reader.tlv_bytes().ok()?).ok()?;
    let key = BitStringRef::decode(&mut reader).ok()?;
    reader.finish().ok()?;
    Some((algorithm.value(), key.as_bytes()?))
}

/// Returns the CRLs of the dict `dict` under [`X509_CRLS_KEY`], each with
/// its index in the array of the dict, also a CRL larger than
/// [`MAX_X509_CRL`] bytes. The rules of [`x509_crls_in`] apply otherwise.
fn crl_items(dict: &Value) -> Vec<(usize, &[u8])> {
    let Some((ty, value)) = dict.dict_get(X509_CRLS_KEY).and_then(Value::as_variant) else {
        return Vec::new();
    };
    if ty.signature() != CRLS_SIGNATURE {
        return Vec::new();
    }
    let Some(crls) = value.as_array() else {
        return Vec::new();
    };
    if crls.len() > MAX_X509_CRLS {
        return Vec::new();
    }
    crls.iter()
        .enumerate()
        .filter_map(|(index, crl)| Some((index, crl.as_bytes()?)))
        .collect()
}

/// Returns the X.509 CRLs of the detached-metadata dict `dict` that an spki
/// verifier reads.
///
/// The function reads the value of the key
/// [`X509_CRLS_KEY`](crate::X509_CRLS_KEY). The result is empty if the key is
/// absent, if its value is not a variant of type `aay`, or if the value holds
/// more than [`MAX_X509_CRLS`](crate::MAX_X509_CRLS) CRLs. The result does
/// not hold a CRL larger than [`MAX_X509_CRL`](crate::MAX_X509_CRL) bytes. It
/// holds the DER of each other CRL in the order of the dict, as slices of
/// `dict`. The call copies no CRL, and checks no CRL.
///
/// `SpkiVerifier::with_x509` states how a verifier uses the CRLs.
pub fn x509_crls_in(dict: &Value) -> Vec<&[u8]> {
    crl_items(dict)
        .into_iter()
        .map(|(_, crl)| crl)
        .filter(|crl| crl.len() <= MAX_X509_CRL)
        .collect()
}

/// Returns the names of the X.509 CRL `crl` in a CRL cache, or `None` if the
/// issuer or the `cRLNumber` of the CRL does not read.
///
/// The first name is the SHA-256 of the DER of the issuer name of the CRL,
/// with its `SEQUENCE` header, followed by the DER of the SubjectPublicKeyInfo
/// of [`signer`](X509KeptCrl::signer), in 64 lowercase hex digits. So the
/// CRLs of two CA keys with one name go to two directories. The second name
/// is the `cRLNumber` of the CRL in lowercase hex, padded with zeros to 40
/// digits, so the order of the names is the order of the numbers.
///
/// The call reads the issuer and the extensions of the CRL alone. It gives
/// `None` for a CRL with no `cRLNumber` or with a `cRLNumber` longer than 20
/// octets, and checks no other part of the CRL and no signature.
/// [`x509_crl_usable`] checks the other rules of the path check.
pub fn x509_crl_cache_name(crl: &X509KeptCrl) -> Option<(String, String)> {
    let parts = TbsParts::read(&crl.der)?;
    let number = parts
        .extensions()?
        .into_iter()
        .find(|e| e.extn_id == CrlNumber::OID)
        .and_then(|e| CrlNumber::from_der(e.extn_value.as_bytes()).ok())?;
    let number = significant(number.0.as_bytes());
    if number.len() > MAX_CRL_NUMBER {
        return None;
    }
    let issuer = AnyRef::from_der(parts.issuer).ok()?;
    Some((
        cache_dir(issuer.value(), &crl.signer)?,
        format!("{:0>width$}", hex(number), width = 2 * MAX_CRL_NUMBER),
    ))
}

/// Returns `true` if the path check uses the X.509 CRL `der`.
///
/// The path check uses a CRL of at most
/// [`MAX_X509_CRL`](crate::MAX_X509_CRL) bytes whose issuer name and
/// extensions decode, that has a `cRLNumber` of at most 20 octets, that has
/// no issuing distribution point extension, and that webpki parses with each
/// of its entries. webpki does not parse a delta CRL, a CRL with no
/// `nextUpdate`, or a CRL with an unknown critical extension. The call checks
/// no signature.
pub fn x509_crl_usable(der: &[u8]) -> bool {
    der.len() <= MAX_X509_CRL && Crl::read(der.to_vec()).is_ok()
}

/// The source of a CRL of one verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Source {
    /// A CRL of the trust: a file of the config, of the system store, or of
    /// a caller.
    Trust,
    /// A CRL of the context dict of this index, from 1.
    Context(usize),
    /// A CRL of the payload.
    Payload,
}

impl std::fmt::Display for Source {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Source::Trust => f.write_str("the verifier"),
            Source::Context(index) => write!(f, "context dict {index}"),
            Source::Payload => f.write_str("the payload"),
        }
    }
}

/// The CRLs that the checks of one verifier read from the payloads and the
/// context dicts, by the SHA-256 of their DER: each CRL that the check uses,
/// and the reason of each other CRL.
///
/// The memo holds at most [`MAX_MEMO_BYTES`] bytes of DER. A new item
/// removes the items that the checks used least recently.
#[derive(Default)]
pub(super) struct Memo {
    /// Each item by the SHA-256 of its DER.
    items: HashMap<[u8; 32], Memoized>,
    /// The SHA-256 of each item by the tick of its last use, the oldest
    /// first.
    order: BTreeMap<u64, [u8; 32]>,
    /// The tick of the last use.
    tick: u64,
    /// The total DER bytes of the items.
    bytes: usize,
}

/// One item of a [`Memo`].
struct Memoized {
    /// The CRL, or the reason that the check does not use it.
    read: Result<Arc<Crl>, String>,
    /// The length of the DER.
    len: usize,
    /// The tick of the last use.
    tick: u64,
}

impl Memo {
    /// Returns the item of the SHA-256 `digest`, and marks it as used.
    fn get(&mut self, digest: &[u8; 32]) -> Option<Result<Arc<Crl>, String>> {
        let item = self.items.get_mut(digest)?;
        self.order.remove(&item.tick);
        self.tick += 1;
        item.tick = self.tick;
        self.order.insert(self.tick, *digest);
        Some(item.read.clone())
    }

    /// Adds the item `read` of the SHA-256 `digest` and the DER length `len`.
    /// The call first removes the least recently used items until the new
    /// item fits.
    fn insert(&mut self, digest: [u8; 32], len: usize, read: Result<Arc<Crl>, String>) {
        if len > MAX_MEMO_BYTES || self.items.contains_key(&digest) {
            return;
        }
        while self.bytes + len > MAX_MEMO_BYTES {
            let Some((_, oldest)) = self.order.pop_first() else {
                break;
            };
            if let Some(gone) = self.items.remove(&oldest) {
                self.bytes -= gone.len;
            }
        }
        self.tick += 1;
        self.order.insert(self.tick, digest);
        self.items.insert(
            digest,
            Memoized {
                read,
                len,
                tick: self.tick,
            },
        );
        self.bytes += len;
    }
}

/// The CRLs that one verification knows, in the order of their sources.
pub(super) struct Known {
    /// Each CRL with its source.
    pub(super) crls: Vec<(Arc<Crl>, Source)>,
    /// The warning of each CRL of the payload or of a context dict that the
    /// check does not use.
    pub(super) warnings: Vec<String>,
}

impl Known {
    /// Reads the CRLs of the trust `trust`, then of each context dict of
    /// `context`, then of the payload dict `payload`.
    ///
    /// A CRL whose DER is equal to the DER of a CRL that comes before it is
    /// skipped: the first source keeps it. `memo` gives each CRL that the
    /// checks of the verifier read before, and gets each other CRL. The
    /// index of a CRL in a warning counts the CRLs of its dict from 1.
    pub(super) fn read(
        trust: &[Arc<Crl>],
        context: &[&Value],
        payload: Option<&Value>,
        memo: &Mutex<Memo>,
    ) -> Known {
        let mut known = Known {
            crls: trust
                .iter()
                .map(|c| (Arc::clone(c), Source::Trust))
                .collect(),
            warnings: Vec::new(),
        };
        let carried = context
            .iter()
            .enumerate()
            .map(|(index, dict)| (*dict, Source::Context(index + 1)))
            .chain(payload.map(|dict| (dict, Source::Payload)));
        for (dict, source) in carried {
            for (index, der) in crl_items(dict) {
                let not_used = |reason: &str| {
                    format!("x509 CRL {} of {source} is not used: {reason}", index + 1)
                };
                if der.len() > MAX_X509_CRL {
                    known.warnings.push(not_used(&too_large()));
                    continue;
                }
                let digest = digest(der);
                if known.crls.iter().any(|(crl, _)| crl.digest == digest) {
                    continue;
                }
                let held = lock(memo).get(&digest);
                let read = match held {
                    Some(read) => read,
                    None => {
                        // The parse runs with no lock on the memo.
                        let read = Crl::parse(der.to_vec(), digest).map(Arc::new);
                        lock(memo).insert(digest, der.len(), read.clone());
                        read
                    }
                };
                match read {
                    Ok(crl) => known.crls.push((crl, source)),
                    Err(reason) => known.warnings.push(not_used(&reason)),
                }
            }
        }
        known
    }
}

/// A trusted CRL signer: an anchor of the path build, or an intermediate
/// certificate of a path that reaches an anchor.
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Signer {
    /// The DER of the subject, without its outer `SEQUENCE` header.
    pub(super) subject: Vec<u8>,
    /// The DER of the SubjectPublicKeyInfo, without its outer `SEQUENCE`
    /// header.
    pub(super) spki: Vec<u8>,
}

/// A CRL that the selection keeps, with the signer whose key verifies it.
#[derive(Clone)]
pub(super) struct Kept {
    /// The CRL.
    pub(super) crl: Arc<Crl>,
    /// The DER of the SubjectPublicKeyInfo of the signer, with its outer
    /// `SEQUENCE` header.
    pub(super) signer: Vec<u8>,
}

impl Kept {
    /// Returns this CRL as an item of [`VerifyOutcome::crls`](crate::VerifyOutcome::crls).
    pub(super) fn outcome(&self) -> X509KeptCrl {
        X509KeptCrl {
            der: self.crl.der.clone(),
            signer: self.signer.clone(),
        }
    }
}

/// Returns the CRL of each issuer that `known` holds and that `signers`
/// trusts, with the key that verifies it, and adds the warning of each two
/// different CRLs of one issuer with the same `cRLNumber` to `warnings`.
///
/// For each issuer, the CRLs are tried in order: the highest `cRLNumber`
/// first, then the order of the sources. The first CRL whose signature
/// verifies with the key of a signer with the subject of the issuer is kept,
/// with the key of the first such signer. The signature checks use the
/// certificate signature algorithms `algorithms`.
pub(super) fn select(
    known: &Known,
    signers: &[Signer],
    algorithms: &[&dyn SignatureVerificationAlgorithm],
    warnings: &mut Vec<String>,
) -> Vec<Kept> {
    let mut kept = Vec::new();
    let mut issuers: Vec<&[u8]> = Vec::new();
    for (crl, _) in &known.crls {
        let issuer = crl.list.issuer();
        if !issuers.contains(&issuer) && signers.iter().any(|s| s.subject == issuer) {
            issuers.push(issuer);
        }
    }
    for issuer in issuers {
        let mut candidates: Vec<&(Arc<Crl>, Source)> = known
            .crls
            .iter()
            .filter(|(crl, _)| crl.list.issuer() == issuer)
            .collect();
        // A stable sort keeps the order of the sources for one number.
        candidates.sort_by(|(a, _), (b, _)| {
            if a.above(b) {
                std::cmp::Ordering::Less
            } else if b.above(a) {
                std::cmp::Ordering::Greater
            } else {
                std::cmp::Ordering::Equal
            }
        });
        let signer_of = |crl: &Crl| {
            signers
                .iter()
                .find(|s| s.subject == issuer && crl.signed_by(&s.spki, algorithms))
        };
        let Some((position, signer)) = candidates
            .iter()
            .enumerate()
            .find_map(|(position, (crl, _))| Some((position, signer_of(crl)?)))
        else {
            continue;
        };
        let (chosen, source) = candidates[position];
        if candidates[position + 1..]
            .iter()
            .take_while(|(crl, _)| crl.same_number(chosen))
            .any(|(crl, _)| crl.der != chosen.der && signer_of(crl).is_some())
        {
            let warning = format!(
                "x509 CRLs of \"{}\" with cRLNumber {} differ; the CRL of {source} is used",
                chosen.issuer,
                chosen.number_text()
            );
            if !warnings.contains(&warning) {
                warnings.push(warning);
            }
        }
        let Some(signer) = sequence(&signer.spki) else {
            continue;
        };
        kept.push(Kept {
            crl: Arc::clone(chosen),
            signer,
        });
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the item of the reason `reason`.
    fn item(reason: &str) -> Result<Arc<Crl>, String> {
        Err(reason.to_owned())
    }

    /// Returns the reason of the item of `digest` in `memo`, if it holds one.
    fn reason(memo: &mut Memo, digest: u8) -> Option<String> {
        memo.get(&[digest; 32]).map(|read| read.err().unwrap())
    }

    #[test]
    fn the_memo_removes_the_least_recently_used_items_first() {
        let mut memo = Memo::default();
        let half = MAX_MEMO_BYTES / 2;
        memo.insert([1; 32], half, item("one"));
        memo.insert([2; 32], half, item("two"));
        // A use of the first item makes the second the oldest.
        assert_eq!(reason(&mut memo, 1).as_deref(), Some("one"));
        memo.insert([3; 32], half, item("three"));
        assert_eq!(reason(&mut memo, 2), None);
        assert_eq!(reason(&mut memo, 1).as_deref(), Some("one"));
        assert_eq!(reason(&mut memo, 3).as_deref(), Some("three"));
        assert_eq!(memo.bytes, MAX_MEMO_BYTES);
        // An item above the cap is not kept, and removes nothing.
        memo.insert([4; 32], MAX_MEMO_BYTES + 1, item("four"));
        assert_eq!(reason(&mut memo, 4), None);
        assert_eq!(memo.items.len(), 2);
    }
}
