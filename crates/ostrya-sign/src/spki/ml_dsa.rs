//! The ML-DSA key types of the spki engine: ML-DSA-44, ML-DSA-65, and
//! ML-DSA-87 of FIPS 204.
//!
//! The signer signs pure ML-DSA over the data itself, with an empty context
//! and no prehash, and the verifier verifies the data itself. The signer
//! hedges each signature with 32 random bytes from the operating system, so
//! two signatures of one key and one data differ.
//!
//! A secret key is a PKCS#8 key in the form `seed` or `both` of RFC 9881.
//! The module reads the `privateKey` field itself, and not with the PKCS#8
//! decoder of `ml-dsa`, which keeps a copy of the seed that it does not
//! wipe. The module makes the `SigningKey` of the seed one time, when it
//! reads the key. This key holds the seed, the expanded key, and the public
//! key, and `ml-dsa` wipes the seed and the expanded key when it drops.

use std::cell::OnceCell;

use der::asn1::{AnyRef, OctetStringRef};
use der::zeroize::Zeroizing;
use der::{Decode, Encode, Reader, SliceReader};
use ml_dsa::common::array::Array;
use ml_dsa::common::getrandom::SysRng;
use ml_dsa::common::typenum::U64;
use ml_dsa::pkcs8::EncodePublicKey;
use ml_dsa::{
    ExpandedSigningKey, ExpandedSigningKeyBytes, MlDsa44, MlDsa65, MlDsa87, MlDsaParams, Seed,
    Signature, SigningKey, VerifyingKey,
};
use pkcs8::PrivateKeyInfoRef;
use sha2::digest::Update as _;
use spki::SubjectPublicKeyInfoRef;

use super::{Prehash, Refusal};
use crate::{Error, Result};

/// The reason of a refusal of a PKCS#8 key that holds the expanded key and
/// no seed.
const NO_SEED: &str = "the ML-DSA private key holds no seed";
/// The reason of a refusal of a PKCS#8 key in a form that RFC 9881 does not
/// define.
const NOT_RFC_9881: &str = "the ML-DSA private key is not in a form of RFC 9881";
/// The reason of a refusal of a PKCS#8 key in the form `both` whose expanded
/// key is not the expanded key of its seed.
const OTHER_EXPANDED_KEY: &str =
    "the expanded key of the ML-DSA private key is not the key of its seed";
/// The reason of a refusal of a PKCS#8 key whose public key is not the key of
/// its seed.
const OTHER_PUBLIC_KEY: &str = "the public key of the PKCS#8 key is not the key of its secret key";

/// The parameter set of an ML-DSA key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Set {
    /// ML-DSA-44, key type `id-ml-dsa-44`.
    MlDsa44,
    /// ML-DSA-65, key type `id-ml-dsa-65`.
    MlDsa65,
    /// ML-DSA-87, key type `id-ml-dsa-87`.
    MlDsa87,
}

impl Set {
    /// Returns the name of the set, the value of
    /// [`SignatureInfo::pubkey_algorithm`](crate::SignatureInfo::pubkey_algorithm).
    fn name(self) -> &'static str {
        match self {
            Set::MlDsa44 => "ml-dsa-44",
            Set::MlDsa65 => "ml-dsa-65",
            Set::MlDsa87 => "ml-dsa-87",
        }
    }

    /// Returns the name of the set in a refusal message.
    pub(super) fn label(self) -> &'static str {
        match self {
            Set::MlDsa44 => "ML-DSA-44",
            Set::MlDsa65 => "ML-DSA-65",
            Set::MlDsa87 => "ML-DSA-87",
        }
    }

    /// Returns the length in bytes of the expanded key of the set.
    fn expanded_len(self) -> usize {
        match self {
            Set::MlDsa44 => 2560,
            Set::MlDsa65 => 4032,
            Set::MlDsa87 => 4896,
        }
    }

    /// Returns the length in bytes of the public key of the set.
    fn public_len(self) -> usize {
        match self {
            Set::MlDsa44 => 1312,
            Set::MlDsa65 => 1952,
            Set::MlDsa87 => 2592,
        }
    }

    /// Returns the length in bytes of a signature of the set.
    fn signature_len(self) -> usize {
        match self {
            Set::MlDsa44 => 2420,
            Set::MlDsa65 => 3309,
            Set::MlDsa87 => 4627,
        }
    }
}

/// An ML-DSA secret key: the `SigningKey` of its seed, which holds the seed,
/// the expanded key, and the public key.
///
/// `ml-dsa` keeps the seed, the expanded key, and the matrices of the public
/// key on the heap, so a value of this type is small.
#[derive(Clone)]
pub(super) enum Secret {
    /// An ML-DSA-44 key.
    MlDsa44(SigningKey<MlDsa44>),
    /// An ML-DSA-65 key.
    MlDsa65(SigningKey<MlDsa65>),
    /// An ML-DSA-87 key.
    MlDsa87(SigningKey<MlDsa87>),
}

/// An ML-DSA public key.
#[derive(Clone)]
pub(super) enum Public {
    /// An ML-DSA-44 key.
    MlDsa44(VerifyingKey<MlDsa44>),
    /// An ML-DSA-65 key.
    MlDsa65(VerifyingKey<MlDsa65>),
    /// An ML-DSA-87 key.
    MlDsa87(VerifyingKey<MlDsa87>),
}

/// Decodes the public key of an ML-DSA SubjectPublicKeyInfo of the set
/// `set`. The caller checks the algorithm and the parameters.
///
/// The `subjectPublicKey` field holds the raw public key, with no unused
/// bits: 1312 bytes for ML-DSA-44, 1952 bytes for ML-DSA-65, and 2592 bytes
/// for ML-DSA-87.
pub(super) fn public_key(
    info: SubjectPublicKeyInfoRef<'_>,
    set: Set,
) -> std::result::Result<Public, Refusal> {
    let key = match set {
        Set::MlDsa44 => VerifyingKey::try_from(info).map(Public::MlDsa44),
        Set::MlDsa65 => VerifyingKey::try_from(info).map(Public::MlDsa65),
        Set::MlDsa87 => VerifyingKey::try_from(info).map(Public::MlDsa87),
    };
    key.map_err(|_| Refusal::Form)
}

/// Returns the canonical SubjectPublicKeyInfo DER of an ML-DSA
/// SubjectPublicKeyInfo of the set `set`, with the refusals of
/// [`public_key`]. The caller checks the algorithm and the parameters.
///
/// The function checks that the `subjectPublicKey` field has no unused bits
/// and holds a raw public key of the length of the set, and encodes `info`
/// again. It does not decode the key. Each byte string of this length is
/// the encoding of one public key, and this key encodes to the same bytes.
/// So the DER is the DER that [`Public::canonical_der`] gives for the key
/// that [`public_key`] decodes.
pub(super) fn canonical_der(
    info: SubjectPublicKeyInfoRef<'_>,
    set: Set,
) -> std::result::Result<Vec<u8>, Refusal> {
    match info.subject_public_key.as_bytes() {
        Some(key) if key.len() == set.public_len() => info.to_der().map_err(|_| Refusal::Form),
        _ => Err(Refusal::Form),
    }
}

/// Decodes the secret key of an ML-DSA PKCS#8 key of the set `set`. The
/// caller checks the algorithm and the parameters, and that a `publicKey`
/// field has no unused bits.
///
/// The `privateKey` field holds one of the two forms of RFC 9881 that hold
/// the seed:
///
/// - `seed`: the 32-byte seed with the tag `[0]`.
/// - `both`: a `SEQUENCE` of the 32-byte seed and the expanded key, each in
///   an `OCTET STRING`. The function compares the expanded key with the
///   expanded key of the seed.
///
/// The function refuses the form `expandedKey` of RFC 9881, an `OCTET STRING`
/// of the expanded key alone, because the key has no seed. It refuses the
/// forms that RFC 9881 does not define, as [`private_key_form`] states. If
/// the key has a `publicKey` field, the field holds the public key of the
/// seed. The function refuses a public key of another length before it
/// makes the key of the seed.
pub(super) fn pkcs8_secret_key(
    info: PrivateKeyInfoRef<'_>,
    set: Set,
) -> std::result::Result<Secret, Refusal> {
    let (seed, expanded) = private_key_form(info.private_key.as_bytes(), set)?;
    let seed = Zeroizing::new(Seed::try_from(seed).map_err(|_| Refusal::Form)?);
    let public = info.public_key.and_then(|key| key.as_bytes());
    if public.is_some_and(|public| public.len() != set.public_len()) {
        return Err(Refusal::Key(OTHER_PUBLIC_KEY.into()));
    }
    let secret = match set {
        Set::MlDsa44 => expand(&seed, expanded).map(Secret::MlDsa44),
        Set::MlDsa65 => expand(&seed, expanded).map(Secret::MlDsa65),
        Set::MlDsa87 => expand(&seed, expanded).map(Secret::MlDsa87),
    }?;
    if public.is_some_and(|public| !secret.has_public_key(public)) {
        return Err(Refusal::Key(OTHER_PUBLIC_KEY.into()));
    }
    Ok(secret)
}

/// Returns the seed and the expanded key, if the form holds one, of the
/// content `content` of the `privateKey` field of a key of the set `set`.
///
/// The forms differ in their lengths, so at most one form reads the content.
/// The function refuses these forms that RFC 9881 does not define:
///
/// - an `OCTET STRING` of the expanded key and the public key;
/// - content that is not one DER TLV and has the length of the seed, 32
///   bytes, or of the expanded key of the set: the raw seed or the raw
///   expanded key with no tag.
///
/// Content of one of these lengths that is one DER TLV, for example the tag
/// `[0]` with a seed of 30 bytes, is in no accepted form.
fn private_key_form(
    content: &[u8],
    set: Set,
) -> std::result::Result<(&[u8], Option<&[u8]>), Refusal> {
    if let [0x80, 0x20, seed @ ..] = content
        && seed.len() == 32
    {
        return Ok((seed, None));
    }
    if let Ok((seed, expanded)) = both(content)
        && seed.len() == 32
        && expanded.len() == set.expanded_len()
    {
        return Ok((seed, Some(expanded)));
    }
    if let Ok(inner) = <&OctetStringRef>::from_der(content) {
        let len = inner.as_bytes().len();
        if len == set.expanded_len() {
            return Err(Refusal::Key(NO_SEED.into()));
        }
        if len == set.expanded_len() + set.public_len() {
            return Err(Refusal::Key(NOT_RFC_9881.into()));
        }
    }
    if (content.len() == 32 || content.len() == set.expanded_len()) && !is_one_tlv(content) {
        return Err(Refusal::Key(NOT_RFC_9881.into()));
    }
    Err(Refusal::Form)
}

/// Returns `true` if `content` is one DER TLV: a tag and a length whose
/// value ends at the last byte of `content`.
fn is_one_tlv(content: &[u8]) -> bool {
    AnyRef::from_der(content).is_ok()
}

/// Reads the form `both`: a `SEQUENCE` of two `OCTET STRING`s, and no byte
/// after it.
fn both(content: &[u8]) -> der::Result<(&[u8], &[u8])> {
    let mut reader = SliceReader::new(content)?;
    let pair = reader.sequence(|seq| -> der::Result<_> {
        let seed = <&OctetStringRef>::decode(seq)?;
        let expanded = <&OctetStringRef>::decode(seq)?;
        Ok((seed.as_bytes(), expanded.as_bytes()))
    })?;
    reader.finish()?;
    Ok(pair)
}

/// Returns the key of `seed`. If `stored` holds the expanded key of the form
/// `both`, the function refuses a key whose `stored` is not the expanded key
/// of `seed`.
///
/// One key generation gives the seed, the expanded key, and the public key.
/// `ml-dsa` keeps each of them on the heap.
fn expand<P: MlDsaParams>(
    seed: &Seed,
    stored: Option<&[u8]>,
) -> std::result::Result<SigningKey<P>, Refusal> {
    let key = SigningKey::<P>::from_seed(seed);
    if stored.is_some_and(|stored| expanded_bytes(&key).as_slice() != stored) {
        return Err(Refusal::Key(OTHER_EXPANDED_KEY.into()));
    }
    Ok(key)
}

/// Returns the expanded key that `key` holds.
fn expanded_key<P: MlDsaParams>(key: &SigningKey<P>) -> &ExpandedSigningKey<P> {
    // `ml-dsa` hides `SigningKey::expanded_key` from its docs. The module
    // calls it at this site alone. One key generation gives the seed, the
    // expanded key, and the public key, and `SigningKey` has no randomized
    // signer, so the module signs with the expanded key of the `SigningKey`.
    // A release of `ml-dsa` can change or remove the item. The lock file
    // pins `ml-dsa` 0.1.2.
    key.expanded_key()
}

/// Returns the encoding of the expanded key of `key`, which the caller
/// compares with the stored expanded key of the form `both`. The encoding is
/// wiped when it drops.
fn expanded_bytes<P: MlDsaParams>(key: &SigningKey<P>) -> Zeroizing<ExpandedSigningKeyBytes<P>> {
    // `ml-dsa` marks the encode of an expanded key as deprecated, because the
    // seed is the form of a key to keep. The module keeps the seed form, and
    // encodes the expanded key only for this compare.
    #[allow(deprecated)]
    Zeroizing::new(expanded_key(key).to_expanded())
}

/// Returns the public key that `key` holds.
fn public<P: MlDsaParams>(key: &SigningKey<P>) -> &VerifyingKey<P> {
    AsRef::<VerifyingKey<P>>::as_ref(key)
}

/// Returns the SubjectPublicKeyInfo DER of `key`: the algorithm OID of the
/// set with no parameters, and the raw public key.
fn spki_der<P: MlDsaParams>(key: &VerifyingKey<P>) -> Vec<u8>
where
    VerifyingKey<P>: EncodePublicKey,
{
    key.to_public_key_der()
        .expect("ML-DSA public key always encodes to SPKI DER")
        .into_vec()
}

impl Secret {
    /// Returns a copy of the public key of this secret key.
    pub(super) fn public_key(&self) -> Public {
        match self {
            Secret::MlDsa44(key) => Public::MlDsa44(public(key).clone()),
            Secret::MlDsa65(key) => Public::MlDsa65(public(key).clone()),
            Secret::MlDsa87(key) => Public::MlDsa87(public(key).clone()),
        }
    }

    /// Returns the SubjectPublicKeyInfo DER of the public key of this secret
    /// key, as [`Public::canonical_der`] gives it. The function borrows the
    /// public key, and does not copy it.
    pub(super) fn public_key_der(&self) -> Vec<u8> {
        match self {
            Secret::MlDsa44(key) => spki_der(public(key)),
            Secret::MlDsa65(key) => spki_der(public(key)),
            Secret::MlDsa87(key) => spki_der(public(key)),
        }
    }

    /// Returns `true` if `bytes` are the raw public key of this secret key.
    fn has_public_key(&self, bytes: &[u8]) -> bool {
        match self {
            Secret::MlDsa44(key) => public(key).encode().as_slice() == bytes,
            Secret::MlDsa65(key) => public(key).encode().as_slice() == bytes,
            Secret::MlDsa87(key) => public(key).encode().as_slice() == bytes,
        }
    }

    /// Signs `data` with an empty context, hedged with random bytes from the
    /// operating system, and returns the signature: 2420 bytes for
    /// ML-DSA-44, 3309 bytes for ML-DSA-65, and 4627 bytes for ML-DSA-87.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if the random source of the operating system
    /// fails.
    pub(super) fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        let signature = match self {
            Secret::MlDsa44(key) => sign(key, data),
            Secret::MlDsa65(key) => sign(key, data),
            Secret::MlDsa87(key) => sign(key, data),
        };
        signature.map_err(|e| {
            Error::Signature(format!(
                "spki: the ML-DSA signature failed: {}",
                crate::ed25519::signature_error_text(&e)
            ))
        })
    }
}

/// Signs `data` with the expanded key of `key`, an empty context, and random
/// bytes from the operating system.
fn sign<P: MlDsaParams>(
    key: &SigningKey<P>,
    data: &[u8],
) -> std::result::Result<Vec<u8>, ml_dsa::Error> {
    expanded_key(key)
        .sign_randomized(data, &[], &mut SysRng)
        .map(|signature| signature.encode().to_vec())
}

impl Public {
    /// Returns the set of the key.
    fn set(&self) -> Set {
        match self {
            Public::MlDsa44(_) => Set::MlDsa44,
            Public::MlDsa65(_) => Set::MlDsa65,
            Public::MlDsa87(_) => Set::MlDsa87,
        }
    }

    /// Returns the name of the set of the key, the value of
    /// [`SignatureInfo::pubkey_algorithm`](crate::SignatureInfo::pubkey_algorithm).
    pub(super) fn algorithm(&self) -> &'static str {
        self.set().name()
    }

    /// Returns the SubjectPublicKeyInfo DER of the key: the algorithm OID of
    /// the set with no parameters, and the raw public key.
    pub(super) fn canonical_der(&self) -> Vec<u8> {
        match self {
            Public::MlDsa44(key) => spki_der(key),
            Public::MlDsa65(key) => spki_der(key),
            Public::MlDsa87(key) => spki_der(key),
        }
    }

    /// Returns `true` if the key verifies the blob `blob` over the data of
    /// `prehash`, with an empty context. A blob whose length is not the
    /// signature length of the set is not tried. The key verifies the data,
    /// so it does not compute the hash of `prehash`. `mu` holds the mu of
    /// this key over the data of `prehash`.
    pub(super) fn verifies(&self, prehash: &Prehash<'_>, blob: &Blob<'_>, mu: &Mu) -> bool {
        if blob.bytes.len() != self.set().signature_len() {
            return false;
        }
        let data = prehash.data;
        match (self, blob.signature()) {
            (Public::MlDsa44(key), Some(Decoded::MlDsa44(signature))) => {
                key.verify_mu(mu.get(key, data), signature)
            }
            (Public::MlDsa65(key), Some(Decoded::MlDsa65(signature))) => {
                key.verify_mu(mu.get(key, data), signature)
            }
            (Public::MlDsa87(key), Some(Decoded::MlDsa87(signature))) => {
                key.verify_mu(mu.get(key, data), signature)
            }
            _ => false,
        }
    }
}

/// The mu of FIPS 204 of one ML-DSA key over the data of one verify call.
///
/// Mu is a hash of the public key, the empty context, and the data, so it is
/// the same for each blob that the key verifies in the call. The first blob
/// of the key that decodes computes mu over the data, and the key verifies
/// each blob with this value. So a verify call reads the data one time for
/// each ML-DSA key, and not one time for each blob. The caller keeps one
/// `Mu` for each key of a call.
#[derive(Default)]
pub(super) struct Mu {
    /// The mu of the key, after the first call to [`Mu::get`].
    value: OnceCell<Array<u8, U64>>,
}

impl Mu {
    /// Returns the mu of `key` over `data`, with an empty context. The first
    /// call computes it.
    fn get<P: MlDsaParams>(&self, key: &VerifyingKey<P>, data: &[u8]) -> &Array<u8, U64> {
        self.value.get_or_init(|| {
            key.compute_mu(
                |shake| {
                    shake.update(data);
                    Ok(())
                },
                &[],
            )
            .expect("an empty context has at most 255 bytes")
        })
    }
}

/// A signature blob in the ML-DSA signature form.
///
/// The length of a blob selects the one set whose signature length it is.
/// The first key of that set that tries the blob decodes it, and the other
/// keys of the set verify with this decoded signature. A key of another set
/// does not try the blob, so a blob is decoded at most one time.
pub(super) struct Blob<'a> {
    /// The bytes of the blob.
    bytes: &'a [u8],
    /// The decoded signature, after the first call to [`Blob::signature`].
    /// `None` if the blob does not decode.
    signature: OnceCell<Option<Decoded>>,
}

/// A decoded ML-DSA signature, for each set.
enum Decoded {
    /// A signature of ML-DSA-44.
    MlDsa44(Signature<MlDsa44>),
    /// A signature of ML-DSA-65.
    MlDsa65(Signature<MlDsa65>),
    /// A signature of ML-DSA-87.
    MlDsa87(Signature<MlDsa87>),
}

impl<'a> Blob<'a> {
    /// Returns the blob of `bytes`. The blob is not decoded yet.
    pub(super) fn new(bytes: &'a [u8]) -> Blob<'a> {
        Blob {
            bytes,
            signature: OnceCell::new(),
        }
    }

    /// Returns the signature of the set that the length of the blob
    /// selects, or `None` if the blob does not decode in the form of that
    /// set. The first call decodes the blob. `Signature::try_from` of
    /// `ml-dsa` checks the length, the hint, and the norm of `z`.
    fn signature(&self) -> Option<&Decoded> {
        self.signature
            .get_or_init(|| {
                let bytes = self.bytes;
                match bytes.len() {
                    len if len == Set::MlDsa44.signature_len() => {
                        Signature::try_from(bytes).ok().map(Decoded::MlDsa44)
                    }
                    len if len == Set::MlDsa65.signature_len() => {
                        Signature::try_from(bytes).ok().map(Decoded::MlDsa65)
                    }
                    len if len == Set::MlDsa87.signature_len() => {
                        Signature::try_from(bytes).ok().map(Decoded::MlDsa87)
                    }
                    _ => None,
                }
            })
            .as_ref()
    }
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use futures_lite::future::block_on;
    use ostrya_core::{Checksum, base64};

    use super::*;
    use crate::{
        Signer, SpkiSigner, SpkiVerifier, Verifier, VerifyOutcome, spki_public_keys,
        spki_secret_key_lines, spki_secret_keys,
    };

    /// The subject of the key file readers in the tests.
    const SUBJECT: &str = "the key file 'k'";

    /// The three sets.
    const SETS: [Set; 3] = [Set::MlDsa44, Set::MlDsa65, Set::MlDsa87];

    /// The SHA-256 of the SubjectPublicKeyInfo DER that OpenSSL 3.6.5 writes
    /// for the seed `00 01 .. 1f` of each set, in the order of [`SETS`].
    const OPENSSL_PUBLIC_SHA256: [&str; 3] = [
        "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be",
        "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
        "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
    ];

    /// The SHA-256 of the PKCS#8 DER in the form `both` that OpenSSL 3.6.5
    /// writes for the seed `00 01 .. 1f` of each set, in the order of
    /// [`SETS`].
    const OPENSSL_BOTH_SHA256: [&str; 3] = [
        "e355e29f28e537fcf3aff28354016415146d7f801a57136c241bb6e9addfaa30",
        "5259463f8ec68e21b8c179a7e49dba184fd24280080bd5bb78af94d7a2a0ac81",
        "c71913419ea426e99da06330e3b06b2ab47448f1aff520479358e3cb71f5c1d6",
    ];

    /// Returns the seed `00 01 .. 1f`.
    fn seed() -> Vec<u8> {
        (0..32).collect()
    }

    /// Returns the DER of a TLV with the tag `tag` and the content `content`.
    fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match content.len() {
            len @ 0..=0x7f => out.push(len as u8),
            len @ 0x80..=0xff => out.extend([0x81, len as u8]),
            len => out.extend([0x82, (len >> 8) as u8, len as u8]),
        }
        out.extend_from_slice(content);
        out
    }

    /// Returns the OID DER of the set `set`.
    fn oid(set: Set) -> Vec<u8> {
        let last = match set {
            Set::MlDsa44 => 0x11,
            Set::MlDsa65 => 0x12,
            Set::MlDsa87 => 0x13,
        };
        tlv(
            0x06,
            &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, last],
        )
    }

    /// Returns the `AlgorithmIdentifier` DER of the set `set`, with no
    /// parameters.
    fn algorithm(set: Set) -> Vec<u8> {
        tlv(0x30, &oid(set))
    }

    /// Returns the SubjectPublicKeyInfo DER of the `AlgorithmIdentifier` DER
    /// `algorithm` and the key bytes `key`.
    fn spki_of(algorithm: &[u8], key: &[u8]) -> Vec<u8> {
        let bits = tlv(0x03, &[&[0u8][..], key].concat());
        tlv(0x30, &[algorithm, &bits].concat())
    }

    /// Returns the PKCS#8 DER of the version `version`, the
    /// `AlgorithmIdentifier` DER `algorithm`, the `privateKey` content
    /// `private`, and the `publicKey` bytes `public` if they are given.
    fn pkcs8_of(version: u8, algorithm: &[u8], private: &[u8], public: Option<&[u8]>) -> Vec<u8> {
        let mut fields = [
            tlv(0x02, &[version]),
            algorithm.to_vec(),
            tlv(0x04, private),
        ]
        .concat();
        if let Some(public) = public {
            fields.extend(tlv(0x81, &[&[0u8][..], public].concat()));
        }
        tlv(0x30, &fields)
    }

    /// Returns the `privateKey` content of the form `seed` of `seed`.
    fn seed_form(seed: &[u8]) -> Vec<u8> {
        tlv(0x80, seed)
    }

    /// Returns the `privateKey` content of the form `both` of `seed` and the
    /// expanded key `expanded`.
    fn both_form(seed: &[u8], expanded: &[u8]) -> Vec<u8> {
        tlv(0x30, &[tlv(0x04, seed), tlv(0x04, expanded)].concat())
    }

    /// Returns the expanded key of `seed` in the set `set`.
    fn expanded(set: Set, seed: &[u8]) -> Vec<u8> {
        let seed = Seed::try_from(seed).unwrap();
        match set {
            Set::MlDsa44 => expanded_bytes(&SigningKey::<MlDsa44>::from_seed(&seed)).to_vec(),
            Set::MlDsa65 => expanded_bytes(&SigningKey::<MlDsa65>::from_seed(&seed)).to_vec(),
            Set::MlDsa87 => expanded_bytes(&SigningKey::<MlDsa87>::from_seed(&seed)).to_vec(),
        }
    }

    /// Returns the raw public key of `seed` in the set `set`.
    fn public(set: Set, seed: &[u8]) -> Vec<u8> {
        let der = SpkiSigner::from_secret_key(&seed_der(set, seed))
            .unwrap()
            .public_key_der();
        SubjectPublicKeyInfoRef::from_der(&der)
            .unwrap()
            .subject_public_key
            .as_bytes()
            .unwrap()
            .to_vec()
    }

    /// Returns the PKCS#8 DER of the form `seed` of `seed` in the set `set`.
    fn seed_der(set: Set, seed: &[u8]) -> Vec<u8> {
        pkcs8_of(0, &algorithm(set), &seed_form(seed), None)
    }

    /// Returns the PKCS#8 DER of the form `both` of `seed` in the set `set`.
    fn both_der(set: Set, seed: &[u8]) -> Vec<u8> {
        pkcs8_of(
            0,
            &algorithm(set),
            &both_form(seed, &expanded(set, seed)),
            None,
        )
    }

    /// Returns a PEM block of `label` around `der`, with 64-column lines.
    fn pem_block(label: &str, der: &[u8]) -> String {
        pem_rfc7468::encode_string(label, pem_rfc7468::LineEnding::LF, der).unwrap()
    }

    /// Returns the message of a signature error.
    fn message<T>(result: Result<T>) -> String {
        match result {
            Err(Error::Signature(m)) => m,
            Err(other) => panic!("not a signature error: {other}"),
            Ok(_) => panic!("the call has to fail"),
        }
    }

    /// Returns the signer of the seed `00 01 .. 1f` in the set `set`.
    fn signer(set: Set) -> SpkiSigner {
        SpkiSigner::from_secret_key(&seed_der(set, &seed())).unwrap()
    }

    /// Returns the verifier that trusts the key of `signer`.
    fn verifier(signer: &SpkiSigner) -> SpkiVerifier {
        SpkiVerifier::new([signer.public_key_der()], Vec::<&[u8]>::new()).unwrap()
    }

    /// Returns the outcome of `verifier` for the one blob `blob` over `data`.
    fn outcome(verifier: &SpkiVerifier, data: &[u8], blob: &[u8]) -> VerifyOutcome {
        verifier.verify(data, &[blob.to_vec()]).unwrap()
    }

    /// Returns the length of a signature of the set `set`.
    fn signature_len(set: Set) -> usize {
        match set {
            Set::MlDsa44 => 2420,
            Set::MlDsa65 => 3309,
            Set::MlDsa87 => 4627,
        }
    }

    #[test]
    fn each_set_signs_and_verifies() {
        for (set, fingerprint) in SETS.into_iter().zip(OPENSSL_PUBLIC_SHA256) {
            let signer = signer(set);
            let der = signer.public_key_der();
            assert_eq!(Checksum::sha256(&der).to_hex(), fingerprint, "{set:?}");
            assert_eq!(der, spki_of(&algorithm(set), &public(set, &seed())));
            let signature = block_on(signer.sign(b"data")).unwrap();
            assert_eq!(signature.len(), signature_len(set), "{set:?}");
            for verifier in [
                verifier(&signer),
                SpkiVerifier::from_pem(pem_block("PUBLIC KEY", &der)).unwrap(),
            ] {
                let valid = outcome(&verifier, b"data", &signature);
                assert!(valid.valid, "{set:?}");
                let info = &valid.signatures[0];
                assert_eq!(info.pubkey_algorithm.as_deref(), Some(set.name()));
                assert_eq!(info.fingerprint.as_deref(), Some(fingerprint));
                assert!(!outcome(&verifier, b"other data", &signature).valid);
            }
        }
    }

    #[test]
    fn two_signatures_of_one_key_and_one_data_differ() {
        for set in SETS {
            let signer = signer(set);
            let verifier = verifier(&signer);
            let first = block_on(signer.sign(b"data")).unwrap();
            let second = block_on(signer.sign(b"data")).unwrap();
            assert_ne!(first, second, "{set:?}");
            assert!(outcome(&verifier, b"data", &first).valid);
            assert!(outcome(&verifier, b"data", &second).valid);
        }
    }

    #[test]
    fn the_both_form_is_the_form_of_openssl() {
        for (set, want) in SETS.into_iter().zip(OPENSSL_BOTH_SHA256) {
            assert_eq!(
                Checksum::sha256(&both_der(set, &seed())).to_hex(),
                want,
                "{set:?}"
            );
        }
    }

    #[test]
    fn each_secret_key_form_gives_one_public_key() {
        for set in SETS {
            let want = signer(set).public_key_der();
            let seed = seed();
            let forms = [
                seed_der(set, &seed),
                both_der(set, &seed),
                pkcs8_of(
                    1,
                    &algorithm(set),
                    &seed_form(&seed),
                    Some(&public(set, &seed)),
                ),
            ];
            let verifier = SpkiVerifier::new([&want], Vec::<&[u8]>::new()).unwrap();
            let mut signers = Vec::new();
            let mut pems = String::new();
            let mut lines = String::new();
            for der in &forms {
                // One signature for each form: each signer below has the
                // public key of this signer.
                let signer = SpkiSigner::from_secret_key(der).unwrap();
                let signature = block_on(signer.sign(b"data")).unwrap();
                assert!(outcome(&verifier, b"data", &signature).valid, "{set:?}");
                signers.push(signer);
                signers.push(SpkiSigner::from_base64(&base64::encode(der)).unwrap());
                let pem = pem_block("PRIVATE KEY", der);
                signers.push(SpkiSigner::from_pkcs8_pem(&pem).unwrap());
                pems.push_str(&pem);
                lines.push_str(&base64::encode(der));
                lines.push_str("\r\n");
            }
            signers.extend(spki_secret_keys(pems.into_bytes(), SUBJECT).unwrap());
            signers.extend(spki_secret_key_lines(lines.into_bytes(), SUBJECT).unwrap());
            assert_eq!(signers.len(), 15);
            for signer in signers {
                assert_eq!(signer.public_key_der(), want, "{set:?}");
            }
        }
    }

    /// Asserts that each secret-key reader refuses the PKCS#8 DER `der` with
    /// the reason `reason`.
    fn assert_refused(der: &[u8], reason: &str) {
        assert_eq!(
            message(SpkiSigner::from_secret_key(der)),
            format!("spki secret key: {reason}")
        );
        let pem = pem_block("PRIVATE KEY", der);
        assert_eq!(
            message(SpkiSigner::from_pkcs8_pem(&pem)),
            format!("spki secret key: {reason}")
        );
        assert_eq!(
            message(spki_secret_keys(pem.into_bytes(), SUBJECT)),
            format!("{SUBJECT}, line 1: {reason}")
        );
        assert_eq!(
            message(spki_secret_key_lines(
                base64::encode(der).into_bytes(),
                SUBJECT
            )),
            format!("{SUBJECT}, line 1: spki secret key: {reason}")
        );
    }

    #[test]
    fn a_both_key_whose_expanded_key_is_another_key_is_refused() {
        for set in SETS {
            let seed = seed();
            let mut expanded = expanded(set, &seed);
            let last = expanded.len() - 1;
            expanded[last] ^= 1;
            let der = pkcs8_of(0, &algorithm(set), &both_form(&seed, &expanded), None);
            assert_refused(&der, OTHER_EXPANDED_KEY);
            // The expanded key of another seed.
            let der = pkcs8_of(
                0,
                &algorithm(set),
                &both_form(&seed, &self::expanded(set, &[7; 32])),
                None,
            );
            assert_refused(&der, OTHER_EXPANDED_KEY);
        }
    }

    #[test]
    fn a_key_with_no_seed_is_refused() {
        for set in SETS {
            let expanded = expanded(set, &seed());
            let der = pkcs8_of(0, &algorithm(set), &tlv(0x04, &expanded), None);
            assert_refused(&der, NO_SEED);
        }
    }

    #[test]
    fn a_key_in_a_form_that_rfc_9881_does_not_define_is_refused() {
        for set in SETS {
            let seed = seed();
            let expanded = expanded(set, &seed);
            let keypair = [&expanded[..], &public(set, &seed)].concat();
            for private in [tlv(0x04, &keypair), seed.clone(), expanded.clone()] {
                let der = pkcs8_of(0, &algorithm(set), &private, None);
                assert_refused(&der, NOT_RFC_9881);
            }
        }
    }

    #[test]
    fn a_pkcs8_key_whose_public_key_is_another_key_is_refused() {
        for set in SETS {
            let seed = seed();
            let other = public(set, &[7; 32]);
            let own = public(set, &seed);
            let long = [&own[..], &[0]].concat();
            for private in [seed_form(&seed), both_form(&seed, &expanded(set, &seed))] {
                for public in [&other[..], &own[1..], &long] {
                    let der = pkcs8_of(1, &algorithm(set), &private, Some(public));
                    assert_refused(&der, OTHER_PUBLIC_KEY);
                }
            }
        }
    }

    #[test]
    fn other_secret_key_forms_are_refused() {
        let form = "spki secret key: expected PKCS#8 DER, SEC1 DER, or PKCS#1 DER";
        let set = Set::MlDsa44;
        let seed = seed();
        let expanded = expanded(set, &seed);
        let public = public(set, &seed);
        assert_eq!(seed_form(&seed[..30]).len(), 32);
        assert_eq!(
            both_form(&seed, &expanded[..2518]).len(),
            set.expanded_len()
        );
        for private in [
            // A seed of 31 bytes and of 33 bytes.
            seed_form(&seed[..31]),
            seed_form(&[&seed[..], &[0]].concat()),
            // The seed in an OCTET STRING.
            tlv(0x04, &seed),
            // A short expanded key, a short seed, and a byte after the
            // SEQUENCE of the form `both`.
            both_form(&seed, &expanded[1..]),
            both_form(&seed[1..], &expanded),
            [both_form(&seed, &expanded), vec![0]].concat(),
            // The expanded key of another set.
            both_form(&seed, &self::expanded(Set::MlDsa65, &seed)),
            // One DER TLV of 32 bytes: the tag `[0]` and a seed of 30 bytes.
            seed_form(&seed[..30]),
            // One DER TLV of the length of the expanded key: a `both` form
            // with a short expanded key.
            both_form(&seed, &expanded[..2518]),
        ] {
            let der = pkcs8_of(0, &algorithm(set), &private, None);
            assert_eq!(
                message(SpkiSigner::from_secret_key(&der)),
                form,
                "{:02x?}",
                &private[..8]
            );
            if private.len() == 32 || private.len() == set.expanded_len() {
                assert!(is_one_tlv(&private), "{:02x?}", &private[..8]);
            }
            assert_eq!(
                message(spki_secret_keys(
                    pem_block("PRIVATE KEY", &der).into_bytes(),
                    SUBJECT
                )),
                format!("{SUBJECT}, line 1: the PRIVATE KEY block holds no valid PKCS#8 key")
            );
        }
        // The `version` 1 (version 2) with no public key, and the `version` 0
        // (version 1) with a public key.
        for der in [
            pkcs8_of(1, &algorithm(set), &seed_form(&seed), None),
            pkcs8_of(0, &algorithm(set), &seed_form(&seed), Some(&public)),
        ] {
            assert_eq!(message(SpkiSigner::from_secret_key(&der)), form);
        }
    }

    #[test]
    fn parameters_of_an_ml_dsa_key_are_refused() {
        for set in SETS {
            let reason = format!("the {} parameters are not absent", set.label());
            let seed = seed();
            let public = public(set, &seed);
            let oid = oid(set);
            for parameters in [&[0x05, 0x00][..], &oid] {
                let algorithm = tlv(0x30, &[&oid[..], parameters].concat());
                let der = spki_of(&algorithm, &public);
                assert_eq!(
                    message(SpkiVerifier::new([&der], Vec::<&[u8]>::new())),
                    format!("spki public key: {reason}")
                );
                assert_eq!(
                    message(spki_public_keys(
                        pem_block("PUBLIC KEY", &der).as_bytes(),
                        SUBJECT
                    )),
                    format!("{SUBJECT}, line 1: {reason}")
                );
                let secret = pkcs8_of(0, &algorithm, &seed_form(&seed), None);
                assert_refused(&secret, &reason);
            }
        }
    }

    #[test]
    fn a_public_key_of_another_length_or_with_unused_bits_is_refused() {
        let form = "spki public key: expected SubjectPublicKeyInfo DER";
        for set in SETS {
            let public = public(set, &seed());
            let mut unused_bits = spki_of(&algorithm(set), &public);
            // The first content byte of the BIT STRING: the tag, three length
            // bytes, and the `AlgorithmIdentifier` before it.
            let at = 4 + algorithm(set).len() + 4;
            assert_eq!(unused_bits[at], 0);
            unused_bits[at] = 1;
            for der in [
                spki_of(&algorithm(set), &public[1..]),
                spki_of(&algorithm(set), &[&public[..], &[0]].concat()),
                unused_bits,
            ] {
                assert_eq!(
                    message(SpkiVerifier::new([&der], Vec::<&[u8]>::new())),
                    form,
                    "{set:?}"
                );
            }
        }
    }

    #[test]
    fn the_canonical_der_without_a_decode_agrees_with_the_decode() {
        for set in SETS {
            let public = public(set, &seed());
            let oid = oid(set);
            let mut unused_bits = spki_of(&algorithm(set), &public);
            let at = 4 + algorithm(set).len() + 4;
            unused_bits[at] = 1;
            let other_set = match set {
                Set::MlDsa44 => Set::MlDsa65,
                Set::MlDsa65 | Set::MlDsa87 => Set::MlDsa44,
            };
            let inputs = [
                spki_of(&algorithm(set), &public),
                spki_of(&algorithm(other_set), &public),
                spki_of(&algorithm(set), &public[1..]),
                spki_of(&algorithm(set), &[&public[..], &[0]].concat()),
                unused_bits,
                spki_of(&tlv(0x30, &[&oid[..], &[0x05, 0x00]].concat()), &public),
                spki_of(&tlv(0x30, &[&oid[..], &oid[..]].concat()), &public),
                [spki_of(&algorithm(set), &public), vec![0]].concat(),
            ];
            for (index, der) in inputs.iter().enumerate() {
                let decoded = super::super::public_key(der).map(|key| key.canonical_der());
                let checked = super::super::canonical_key_der(der);
                match (decoded, checked) {
                    (Ok(decoded), Ok(checked)) => {
                        assert_eq!(decoded, checked, "{set:?}, input {index}");
                        assert_eq!(&checked, der, "{set:?}, input {index}");
                    }
                    (Err(decoded), Err(checked)) => {
                        assert_eq!(
                            decoded.to_string(),
                            checked.to_string(),
                            "{set:?}, input {index}"
                        );
                    }
                    (decoded, checked) => panic!(
                        "{set:?}, input {index}: decode {:?}, check {:?}",
                        decoded.is_ok(),
                        checked.is_ok()
                    ),
                }
            }
        }
    }

    #[test]
    fn a_blob_is_decoded_for_the_set_of_its_length_alone() {
        for set in SETS {
            let signature = block_on(signer(set).sign(b"data")).unwrap();
            let blob = Blob::new(&signature);
            let decoded = blob.signature().map(|signature| match signature {
                Decoded::MlDsa44(_) => Set::MlDsa44,
                Decoded::MlDsa65(_) => Set::MlDsa65,
                Decoded::MlDsa87(_) => Set::MlDsa87,
            });
            assert_eq!(decoded, Some(set));
            // A key of another set does not decode the blob.
            let blob = Blob::new(&signature);
            for other in SETS.into_iter().filter(|other| *other != set) {
                let key = signer(other).key.public_key();
                let super::super::Public::MlDsa(key) = key else {
                    panic!("not an ML-DSA key");
                };
                assert!(!key.verifies(&Prehash::new(b"data"), &blob, &Mu::default()));
            }
            assert!(blob.signature.get().is_none());
        }
    }

    #[test]
    fn a_blob_that_no_trusted_key_verifies_is_not_valid() {
        for set in SETS {
            let signer = signer(set);
            let verifier = verifier(&signer);
            let signature = block_on(signer.sign(b"data")).unwrap();
            let mut longer = signature.clone();
            longer.push(0);
            let shorter = signature[..signature.len() - 1].to_vec();
            // A signature of the same data by another key of the same set.
            let other = SpkiSigner::from_secret_key(&seed_der(set, &[7; 32])).unwrap();
            let other = block_on(other.sign(b"data")).unwrap();
            for blob in [longer, shorter, Vec::new(), vec![0; 64], other] {
                let outcome = outcome(&verifier, b"data", &blob);
                assert!(!outcome.valid, "{set:?}, {} bytes", blob.len());
                let info = &outcome.signatures[0];
                assert!(!info.valid && info.key_missing);
                assert_eq!(info.fingerprint, None);
                assert_eq!(info.pubkey_algorithm, None);
            }
        }
    }

    #[test]
    fn a_key_does_not_verify_a_signature_of_another_set() {
        let signature = block_on(signer(Set::MlDsa44).sign(b"data")).unwrap();
        for set in [Set::MlDsa65, Set::MlDsa87] {
            assert!(!outcome(&verifier(&signer(set)), b"data", &signature).valid);
        }
    }

    #[test]
    fn one_key_verifies_the_blobs_of_a_call_as_the_verify_of_the_crate() {
        let data = b"data";
        for set in SETS {
            let signer = signer(set);
            let other = SpkiSigner::from_secret_key(&seed_der(set, &[7; 32])).unwrap();
            let first = block_on(signer.sign(data)).unwrap();
            let mut changed = first.clone();
            changed[0] ^= 1;
            let blobs = [
                block_on(other.sign(data)).unwrap(),
                first,
                changed,
                block_on(signer.sign(b"other data")).unwrap(),
                block_on(signer.sign(data)).unwrap(),
            ];
            let expected = [false, true, false, false, true];
            let super::super::Public::MlDsa(public) = signer.key.public_key() else {
                panic!("not an ML-DSA key");
            };
            // The verify of `ml-dsa` over the data, with an empty context.
            let oracle = |blob: &[u8]| match &public {
                Public::MlDsa44(key) => Signature::try_from(blob)
                    .is_ok_and(|signature| key.verify_with_context(data, &[], &signature)),
                Public::MlDsa65(key) => Signature::try_from(blob)
                    .is_ok_and(|signature| key.verify_with_context(data, &[], &signature)),
                Public::MlDsa87(key) => Signature::try_from(blob)
                    .is_ok_and(|signature| key.verify_with_context(data, &[], &signature)),
            };
            for (blob, expected) in blobs.iter().zip(expected) {
                assert_eq!(oracle(blob), expected, "{set:?}");
            }
            let all = verifier(&signer).verify(data, &blobs).unwrap();
            let valid: Vec<bool> = all.signatures.iter().map(|info| info.valid).collect();
            assert_eq!(valid, expected, "{set:?}");
            // One mu serves each blob of the key.
            let key = signer.key.public_key();
            let prehash = Prehash::new(data);
            let mu = Mu::default();
            let parse = super::super::SignatureForms::parse;
            for (blob, expected) in blobs.iter().zip(expected) {
                assert_eq!(key.verifies(&prehash, &parse(blob), &mu), expected);
            }
            assert!(mu.value.get().is_some());
        }
    }

    #[test]
    fn a_key_does_not_compute_the_prehash() {
        for set in SETS {
            let signer = signer(set);
            let key = signer.key.public_key();
            let prehash = Prehash::new(b"data");
            let signature = block_on(signer.sign(b"data")).unwrap();
            let parse = super::super::SignatureForms::parse;
            let mu = Mu::default();
            assert!(key.verifies(&prehash, &parse(&signature), &mu));
            assert!(!key.verifies(&prehash, &parse(&[0x5a]), &mu));
            assert!(prehash.digest.get().is_none());
        }
    }

    #[test]
    fn revocation_matches_the_key_bytes() {
        for set in SETS {
            let der = signer(set).public_key_der();
            assert!(SpkiVerifier::new([&der], [&der]).unwrap().is_empty());
            let other = SpkiSigner::from_secret_key(&seed_der(set, &[7; 32]))
                .unwrap()
                .public_key_der();
            assert!(!SpkiVerifier::new([&der], [&other]).unwrap().is_empty());
        }
    }

    #[test]
    fn the_sign_future_is_ready_at_once() {
        let signer = signer(Set::MlDsa44);
        let verifier = verifier(&signer);
        let mut context = Context::from_waker(Waker::noop());
        let signature = match signer.sign(b"data").as_mut().poll(&mut context) {
            Poll::Ready(signature) => signature.unwrap(),
            Poll::Pending => panic!("the sign future is pending"),
        };
        assert!(verifier.verify(b"data", &[signature]).unwrap().valid);
    }
}
