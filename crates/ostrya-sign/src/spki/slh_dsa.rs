//! The SLH-DSA key types of the spki engine: the 12 parameter sets of
//! FIPS 205.
//!
//! The signer signs pure SLH-DSA over the data itself, with an empty context
//! and no prehash, and the verifier verifies the data itself. The signer
//! hedges each signature with `n` random bytes from the operating system, so
//! two signatures of one key and one data differ.
//!
//! A secret key is a PKCS#8 key whose `privateKey` field holds the raw key of
//! RFC 9909: `SK.seed || SK.prf || PK.seed || PK.root`, `4n` bytes. The
//! module computes `PK.root` from the three seeds when it reads the key, and
//! refuses a key whose stored root differs. A public key is
//! `PK.seed || PK.root`, `2n` bytes.
//!
//! The module keeps the raw bytes of a key, and makes the key value of
//! `slh-dsa` for each signature and each verify. These values hold no
//! computed part, because `PK.root` is stored, so to make one is to copy the
//! bytes.

use der::Encode;
use der::asn1::BitStringRef;
use der::zeroize::Zeroizing;
use ml_dsa::common::getrandom::SysRng;
use pkcs8::PrivateKeyInfoRef;
use slh_dsa::signature::{RandomizedSigner as _, Verifier as _};
use slh_dsa::{
    ParameterSet, Sha2_128f, Sha2_128s, Sha2_192f, Sha2_192s, Sha2_256f, Sha2_256s, Shake128f,
    Shake128s, Shake192f, Shake192s, Shake256f, Shake256s, Signature, SigningKey, VerifyingKey,
};
use spki::{AlgorithmIdentifierRef, ObjectIdentifier, SubjectPublicKeyInfoRef};

use super::{Prehash, Refusal};
use crate::{Error, Result};

/// The reason of a refusal of a PKCS#8 key whose stored `PK.root` is not
/// the root of its seeds.
const OTHER_ROOT: &str = "the PK.root of the SLH-DSA private key is not the root of its seeds";
/// The reason of a refusal of a PKCS#8 key whose public key is not the key of
/// its secret key.
const OTHER_PUBLIC_KEY: &str = "the public key of the PKCS#8 key is not the key of its secret key";

/// The function that returns the public key of the three seeds.
type PublicOfSeedsFn = fn(&[u8], &[u8], &[u8]) -> Vec<u8>;
/// The function that signs data with a raw secret key, hedged.
type SignFn = fn(&[u8], &[u8]) -> std::result::Result<Vec<u8>, slh_dsa::signature::Error>;
/// The function that verifies a blob over data with a raw public key.
type VerifyFn = fn(&[u8], &[u8], &[u8]) -> bool;

/// A parameter set of SLH-DSA.
pub(super) struct Set {
    /// The algorithm OID, `id-slh-dsa-<hash>-<level><s|f>`.
    oid: ObjectIdentifier,
    /// The name of the set, the value of
    /// [`SignatureInfo::pubkey_algorithm`](crate::SignatureInfo::pubkey_algorithm).
    name: &'static str,
    /// The name of the set in FIPS 205, for a refusal message.
    label: &'static str,
    /// The length `n` in bytes of each of the four parts of a key.
    n: usize,
    /// The length in bytes of a signature.
    signature_len: usize,
    /// Returns the public key of the three seeds.
    public_of_seeds: PublicOfSeedsFn,
    /// Signs data with the raw secret key, hedged.
    sign: SignFn,
    /// Returns `true` if the raw public key verifies the blob over the data.
    verify: VerifyFn,
}

/// Returns the set of the parameters `P`, with the name `name`, the length
/// `n`, and the signature length `signature_len`.
const fn set<P: ParameterSet>(name: &'static str, n: usize, signature_len: usize) -> Set {
    Set {
        oid: P::ALGORITHM_OID,
        name,
        label: P::NAME,
        n,
        signature_len,
        public_of_seeds: public_of_seeds::<P>,
        sign: sign::<P>,
        verify: verify::<P>,
    }
}

/// The 12 sets, in the order of their OIDs.
static SETS: [Set; 12] = [
    set::<Sha2_128s>("slh-dsa-sha2-128s", 16, 7856),
    set::<Sha2_128f>("slh-dsa-sha2-128f", 16, 17088),
    set::<Sha2_192s>("slh-dsa-sha2-192s", 24, 16224),
    set::<Sha2_192f>("slh-dsa-sha2-192f", 24, 35664),
    set::<Sha2_256s>("slh-dsa-sha2-256s", 32, 29792),
    set::<Sha2_256f>("slh-dsa-sha2-256f", 32, 49856),
    set::<Shake128s>("slh-dsa-shake-128s", 16, 7856),
    set::<Shake128f>("slh-dsa-shake-128f", 16, 17088),
    set::<Shake192s>("slh-dsa-shake-192s", 24, 16224),
    set::<Shake192f>("slh-dsa-shake-192f", 24, 35664),
    set::<Shake256s>("slh-dsa-shake-256s", 32, 29792),
    set::<Shake256f>("slh-dsa-shake-256f", 32, 49856),
];

/// Returns the set of the algorithm OID `oid`, or `None` if `oid` names no
/// SLH-DSA set.
pub(super) fn set_of(oid: ObjectIdentifier) -> Option<&'static Set> {
    SETS.iter().find(|set| set.oid == oid)
}

/// Checks that the `AlgorithmIdentifier` of an SLH-DSA key of the set `set`
/// has no `parameters` field.
pub(super) fn parameters(
    algorithm: &AlgorithmIdentifierRef<'_>,
    set: &Set,
) -> std::result::Result<(), Refusal> {
    match algorithm.parameters {
        None => Ok(()),
        Some(_) => Err(Refusal::Key(format!(
            "the {} parameters are not absent",
            set.label
        ))),
    }
}

/// Returns the raw public key, `PK.seed || PK.root`, of `sk_seed`, `sk_prf`,
/// and `pk_seed`. Each slice has the length `n` of the set.
fn public_of_seeds<P: ParameterSet>(sk_seed: &[u8], sk_prf: &[u8], pk_seed: &[u8]) -> Vec<u8> {
    // `slh-dsa` hides `SigningKey::slh_keygen_internal` from its docs. The
    // module calls it at this site alone. It is the one item of the crate
    // that makes a key from its seeds and computes `PK.root`: the decoders of
    // the crate take the stored root as it is. A release of `slh-dsa` can
    // change or remove the item. The lock file pins `slh-dsa` 0.2.0. The key
    // wipes its secret seeds when it drops.
    let key = SigningKey::<P>::slh_keygen_internal(sk_seed, sk_prf, pk_seed);
    AsRef::<VerifyingKey<P>>::as_ref(&key).to_bytes().to_vec()
}

/// Signs `data` with the raw secret key `secret`, an empty context, and `n`
/// random bytes from the operating system.
fn sign<P: ParameterSet>(
    secret: &[u8],
    data: &[u8],
) -> std::result::Result<Vec<u8>, slh_dsa::signature::Error> {
    let key = SigningKey::<P>::try_from(secret)?;
    let signature: Signature<P> = key.try_sign_with_rng(&mut SysRng, data)?;
    Ok(signature.to_bytes().to_vec())
}

/// Returns `true` if the raw public key `public` verifies `blob` over `data`
/// with an empty context.
pub(super) fn verify<P: ParameterSet>(public: &[u8], data: &[u8], blob: &[u8]) -> bool {
    let (Ok(key), Ok(signature)) = (
        VerifyingKey::<P>::try_from(public),
        Signature::<P>::try_from(blob),
    ) else {
        return false;
    };
    key.verify(data, &signature).is_ok()
}

/// Returns the secret key of the set of the OID `oid` whose three seeds are
/// each `n` bytes of `byte`, with the `PK.root` of the seeds.
#[cfg(all(test, feature = "x509"))]
pub(super) fn test_secret(oid: ObjectIdentifier, byte: u8) -> Secret {
    let set = set_of(oid).expect("an SLH-DSA OID");
    let n = set.n;
    let seeds = vec![byte; 3 * n];
    let public = (set.public_of_seeds)(&seeds[..n], &seeds[n..2 * n], &seeds[2 * n..]);
    Secret {
        set,
        bytes: Zeroizing::new([&seeds[..2 * n], &public[..]].concat()),
    }
}

/// An SLH-DSA secret key: the raw key of RFC 9909, which is wiped when it
/// drops.
#[derive(Clone)]
pub(super) struct Secret {
    /// The set of the key.
    set: &'static Set,
    /// The raw key, `SK.seed || SK.prf || PK.seed || PK.root`.
    bytes: Zeroizing<Vec<u8>>,
}

/// An SLH-DSA public key.
#[derive(Clone)]
pub(super) struct Public {
    /// The set of the key.
    set: &'static Set,
    /// The raw key, `PK.seed || PK.root`.
    bytes: Vec<u8>,
}

/// Decodes the public key of an SLH-DSA SubjectPublicKeyInfo of the set
/// `set`. The caller checks the algorithm and the parameters.
///
/// The `subjectPublicKey` field holds the raw public key, `2n` bytes, with no
/// unused bits.
pub(super) fn public_key(
    info: SubjectPublicKeyInfoRef<'_>,
    set: &'static Set,
) -> std::result::Result<Public, Refusal> {
    match info.subject_public_key.as_bytes() {
        Some(key) if key.len() == 2 * set.n => Ok(Public {
            set,
            bytes: key.to_vec(),
        }),
        _ => Err(Refusal::Form),
    }
}

/// Decodes the secret key of an SLH-DSA PKCS#8 key of the set `set`. The
/// caller checks the algorithm and the parameters, and that a `publicKey`
/// field has no unused bits.
///
/// The `privateKey` field holds the raw key of RFC 9909, `4n` bytes with no
/// tag. The function refuses each other content as a form that it does not
/// read. If the key has a `publicKey` field, the field holds the stored
/// `PK.seed || PK.root`. The function compares these bytes before it
/// computes `PK.root` from the seeds, and refuses a key whose stored root is
/// not the computed root.
pub(super) fn pkcs8_secret_key(
    info: PrivateKeyInfoRef<'_>,
    set: &'static Set,
) -> std::result::Result<Secret, Refusal> {
    let content = info.private_key.as_bytes();
    let n = set.n;
    if content.len() != 4 * n {
        return Err(Refusal::Form);
    }
    let stored = &content[2 * n..];
    let public = info.public_key.and_then(|key| key.as_bytes());
    if public.is_some_and(|public| public != stored) {
        return Err(Refusal::Key(OTHER_PUBLIC_KEY.into()));
    }
    let computed = (set.public_of_seeds)(&content[..n], &content[n..2 * n], &content[2 * n..3 * n]);
    if computed != stored {
        return Err(Refusal::Key(OTHER_ROOT.into()));
    }
    Ok(Secret {
        set,
        bytes: Zeroizing::new(content.to_vec()),
    })
}

/// Returns the SubjectPublicKeyInfo DER of the raw public key `key` of the
/// set `set`: the algorithm OID of the set with no parameters, and the key.
fn spki_der(set: &Set, key: &[u8]) -> Vec<u8> {
    SubjectPublicKeyInfoRef {
        algorithm: AlgorithmIdentifierRef {
            oid: set.oid,
            parameters: None,
        },
        subject_public_key: BitStringRef::new(0, key).expect("a byte string is a BIT STRING"),
    }
    .to_der()
    .expect("SLH-DSA public key always encodes to SPKI DER")
}

impl Secret {
    /// Returns the raw public key of this secret key.
    fn public_bytes(&self) -> &[u8] {
        &self.bytes[2 * self.set.n..]
    }

    /// Returns a copy of the public key of this secret key.
    pub(super) fn public_key(&self) -> Public {
        Public {
            set: self.set,
            bytes: self.public_bytes().to_vec(),
        }
    }

    /// Returns the SubjectPublicKeyInfo DER of the public key of this secret
    /// key, as [`Public::canonical_der`] gives it.
    pub(super) fn public_key_der(&self) -> Vec<u8> {
        spki_der(self.set, self.public_bytes())
    }

    /// Signs `data` with an empty context, hedged with random bytes from the
    /// operating system, and returns the signature: 7856 to 49856 bytes, by
    /// the set.
    ///
    /// # Errors
    ///
    /// [`Error::Signature`] if the random source of the operating system
    /// fails.
    pub(super) fn sign(&self, data: &[u8]) -> Result<Vec<u8>> {
        (self.set.sign)(&self.bytes, data).map_err(|e| {
            Error::Signature(format!(
                "spki: the SLH-DSA signature failed: {}",
                crate::ed25519::signature_error_text(&e)
            ))
        })
    }
}

impl Public {
    /// Returns the name of the set of the key, the value of
    /// [`SignatureInfo::pubkey_algorithm`](crate::SignatureInfo::pubkey_algorithm).
    pub(super) fn algorithm(&self) -> &'static str {
        self.set.name
    }

    /// Returns the SubjectPublicKeyInfo DER of the key: the algorithm OID of
    /// the set with no parameters, and the raw public key.
    pub(super) fn canonical_der(&self) -> Vec<u8> {
        spki_der(self.set, &self.bytes)
    }

    /// Returns `true` if the key verifies the blob `blob` over the data of
    /// `prehash`, with an empty context. A blob whose length is not the
    /// signature length of the set is not tried. The key verifies the data,
    /// so it does not compute the hash of `prehash`.
    ///
    /// The SHA2 set and the SHAKE set of one security level and one kind
    /// have the same signature length, so a key also tries a blob of the
    /// other set of its length. This verify fails.
    pub(super) fn verifies(&self, prehash: &Prehash<'_>, blob: &[u8]) -> bool {
        blob.len() == self.set.signature_len && (self.set.verify)(&self.bytes, prehash.data, blob)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::OnceLock;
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

    /// The SHA-256 of the SubjectPublicKeyInfo DER that OpenSSL 3.6.5 writes
    /// for the seeds `00 01 .. (3n - 1)` of each set, in the order of
    /// [`SETS`].
    const OPENSSL_PUBLIC_SHA256: [&str; 12] = [
        "7eac0cee35f18bdf393c07aaad3fe91024d72cfa77c3c20f3838847a9e2aff5b",
        "137c57cadd50e09267705d5ff95abfb54c5cb51384132d633ca4aa16c1976eeb",
        "bd67f0daed5fd98a0e1a5f1c2894a63c913543e0ff2735639a89c818076bf811",
        "f0254874346dc8b673901eb10e02efb206d1218e1c7e4c0a5bc2a203dd1b7d9e",
        "753b6ac6a0899910d668a9e8a22ecc8ea452a5ab7704e1c89ff1ad502e9ebfad",
        "b80474dc189cb42d9ccde5b87238d8097690432c7ffc7deedd276be92bd5c384",
        "3c73429f1efd3930710a53f7e9a89cef8882acd37c1dea86d817394cedfe753d",
        "084a56d59ac05e3ff0f7e7bbadc05f5334595cd5dbd477e2c925d78a67b81110",
        "2d021824315dc45c492bc0e2033995fd19e0c95259330cf96d8eebef4fb3d1c1",
        "0de046d962755604cc5b4df77d25beb7619ce7a8c8902dbe06573d4ff70f6bcc",
        "e0c334235c5d000b2b5cf0c1478e9841877689035e332bdcbf50f5741cbea418",
        "342f0d368b1f25e03c03848442941e8f87b788f2d2a613ea85e6439022fdf54f",
    ];

    /// The SHA-256 of the PKCS#8 DER that OpenSSL 3.6.5 writes for the seeds
    /// `00 01 .. (3n - 1)` of each set, in the order of [`SETS`].
    const OPENSSL_PKCS8_SHA256: [&str; 12] = [
        "81b81cea28097d2df11990c8c818f184124cf0b220e8460bad11a376338b7d73",
        "9dae8a3e12aa745cc8e831e3e8d2131a2e3efe17ca55d5452685b95b28e47782",
        "f439e29e59764763af6bc574c487b9d6b4724fb28cf5bcb8808f3e6b86b5c949",
        "1df643e2611e2a44cbb98f123d59373642d5aa63eb720997c4c6ff0152b733a0",
        "0e7b594814487bef0f376c6aae3ebe6ebcc81f452e95558cbc44887c47b37eff",
        "457029aefa5290acd894fdfc9e679fb4eceb016222ee802f6fc77183724ff19c",
        "742028e76c86ed7628785262457f73b93a24c13a063ad44b1be358bcae72449e",
        "c800b89da3a2157ecc4ac2b1c7835aae1184a2ad95046725d028dbe0831912b9",
        "e519a51f57930b79727d196e8cb680216ac8b33f07d7ed94524102fcb69d594e",
        "62b0cb78c92ca8c861e5ee8d12bb0eff507d8d53099d88e09187b86f019bd304",
        "c2a7869d2b48e4f52bcf4deffff42b14b24646db573bee6833d568e5306cb3c8",
        "9f831af711603a67a362a966b0bead06515e1972a41649cb9cc4035fc817f5d2",
    ];

    /// Returns the set of the name `name`.
    fn named(name: &str) -> &'static Set {
        SETS.iter().find(|set| set.name == name).unwrap()
    }

    /// Returns the index of `set` in [`SETS`].
    fn index(set: &Set) -> usize {
        SETS.iter().position(|s| std::ptr::eq(s, set)).unwrap()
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
    fn oid(set: &Set) -> Vec<u8> {
        set.oid.to_der().unwrap()
    }

    /// Returns the `AlgorithmIdentifier` DER of the set `set`, with no
    /// parameters.
    fn algorithm(set: &Set) -> Vec<u8> {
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

    /// The `PK.root` of the key that OpenSSL 3.6.5 makes from the seeds
    /// `00 01 .. (3n - 1)` of each set, in the order of [`SETS`].
    const OPENSSL_ROOT: [&str; 12] = [
        "990ce6298792b128846a8e4a3a68954c",
        "3b56e816847f000386aeec2e2bb9e1b5",
        "b6f282ce116ff59bce2d9fc4a67c6031dabdce326c34f541",
        "9236ccebbb3a90ac2452dd89de49dab1340ec02419a2870e",
        "da7163e601352515bc0f06f9f4f44be71a5a65ee9dca5575cf4a7b6d4a87d6e2",
        "42cffe64ddbd6731063752684df77c8b58c225dc6b491208916b654ea1393176",
        "89fd81fdbb5b94129b14761bdc6bf682",
        "a90e4715b9a925c332801767fd786371",
        "eb247f955d8eca24a5860536c56b2c4d1e8d8e835eb27d2d",
        "3f01b06bebed020a459696868d115fe8507ded8dc08e825d",
        "27ea444dbc8ca9c169fd484b9e977eb77a4f233550757e025cf180ede7e8839f",
        "818d7e76beef979b5bbf9161fdefa21bd0fe0bfe19157a5711a8de8a8f6878e6",
    ];

    /// The `PK.root` of the SLH-DSA-SHA2-128f key that OpenSSL 3.6.5 makes
    /// from the seeds `07 07 .. 07`.
    const OPENSSL_OTHER_ROOT: &str = "cb8d915c35898259bbd5a9861a943d3a";

    /// Returns the bytes of the hex text `text`.
    fn hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&text[at..at + 2], 16).unwrap())
            .collect()
    }

    /// Returns the raw secret key of the seeds `00 01 .. (3n - 1)` in the set
    /// `set`, with the `PK.root` that OpenSSL computes.
    fn raw(set: &Set) -> &'static [u8] {
        static RAW: [OnceLock<Vec<u8>>; 12] = [const { OnceLock::new() }; 12];
        RAW[index(set)].get_or_init(|| {
            let seeds: Vec<u8> = (0..(3 * set.n) as u8).collect();
            [seeds, hex(OPENSSL_ROOT[index(set)])].concat()
        })
    }

    /// Returns the raw secret key of the seeds `07 07 .. 07` in
    /// SLH-DSA-SHA2-128f, with the `PK.root` that OpenSSL computes.
    fn other_raw() -> Vec<u8> {
        [vec![7; 48], hex(OPENSSL_OTHER_ROOT)].concat()
    }

    /// Returns the raw public key of the seeds `00 01 .. (3n - 1)` in the set
    /// `set`.
    fn public(set: &Set) -> &'static [u8] {
        &raw(set)[2 * set.n..]
    }

    /// Returns the PKCS#8 DER of the raw key of the seeds `00 01 ..` of
    /// `set`, in the form that OpenSSL writes.
    fn pkcs8(set: &Set) -> Vec<u8> {
        pkcs8_of(0, &algorithm(set), raw(set), None)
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

    /// Returns the signer of the seeds `00 01 .. (3n - 1)` in the set `set`.
    /// Each signer is read one time in the tests.
    fn signer(set: &Set) -> &'static SpkiSigner {
        static SIGNERS: [OnceLock<SpkiSigner>; 12] = [const { OnceLock::new() }; 12];
        SIGNERS[index(set)].get_or_init(|| SpkiSigner::from_secret_key(&pkcs8(set)).unwrap())
    }

    /// Returns the verifier that trusts the key of `signer`.
    fn verifier(signer: &SpkiSigner) -> SpkiVerifier {
        SpkiVerifier::new([signer.public_key_der()], Vec::<&[u8]>::new()).unwrap()
    }

    /// Returns the outcome of `verifier` for the one blob `blob` over `data`.
    fn outcome(verifier: &SpkiVerifier, data: &[u8], blob: &[u8]) -> VerifyOutcome {
        verifier.verify(data, &[blob.to_vec()]).unwrap()
    }

    #[test]
    fn each_set_signs_and_verifies() {
        for (set, (fingerprint, secret)) in SETS
            .iter()
            .zip(OPENSSL_PUBLIC_SHA256.into_iter().zip(OPENSSL_PKCS8_SHA256))
        {
            assert_eq!(
                Checksum::sha256(&pkcs8(set)).to_hex(),
                secret,
                "{}",
                set.label
            );
            let signer = signer(set);
            let der = signer.public_key_der();
            assert_eq!(
                Checksum::sha256(&der).to_hex(),
                fingerprint,
                "{}",
                set.label
            );
            assert_eq!(der, spki_of(&algorithm(set), public(set)));
            let signature = block_on(signer.sign(b"data")).unwrap();
            assert_eq!(signature.len(), set.signature_len, "{}", set.label);
            for verifier in [
                verifier(signer),
                SpkiVerifier::from_pem(pem_block("PUBLIC KEY", &der)).unwrap(),
            ] {
                let valid = outcome(&verifier, b"data", &signature);
                assert!(valid.valid, "{}", set.label);
                let info = &valid.signatures[0];
                assert_eq!(info.pubkey_algorithm.as_deref(), Some(set.name));
                assert_eq!(info.fingerprint.as_deref(), Some(fingerprint));
                assert!(!outcome(&verifier, b"other data", &signature).valid);
            }
        }
    }

    #[test]
    fn the_table_names_the_oids_of_rfc_9909() {
        for (arc, set) in (20..).zip(&SETS) {
            assert_eq!(
                set.oid,
                ObjectIdentifier::new(&format!("2.16.840.1.101.3.4.3.{arc}")).unwrap(),
                "{}",
                set.label
            );
            assert_eq!(set.name, set.label.to_ascii_lowercase());
            assert_eq!(set_of(set.oid).map(|found| found.name), Some(set.name));
        }
        assert!(set_of(ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.19")).is_none());
        assert!(set_of(ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.3.32")).is_none());
    }

    #[test]
    fn two_signatures_of_one_key_and_one_data_differ() {
        for set in [named("slh-dsa-sha2-128f"), named("slh-dsa-shake-128f")] {
            let signer = signer(set);
            let verifier = verifier(signer);
            let first = block_on(signer.sign(b"data")).unwrap();
            let second = block_on(signer.sign(b"data")).unwrap();
            assert_ne!(first, second, "{}", set.label);
            assert!(outcome(&verifier, b"data", &first).valid);
            assert!(outcome(&verifier, b"data", &second).valid);
        }
    }

    #[test]
    fn each_secret_key_form_gives_one_public_key() {
        let set = named("slh-dsa-sha2-128f");
        let want = signer(set).public_key_der();
        let forms = [
            pkcs8(set),
            pkcs8_of(1, &algorithm(set), raw(set), Some(public(set))),
        ];
        let verifier = SpkiVerifier::new([&want], Vec::<&[u8]>::new()).unwrap();
        let mut signers = Vec::new();
        let mut pems = String::new();
        let mut lines = String::new();
        for der in &forms {
            let signer = SpkiSigner::from_secret_key(der).unwrap();
            let signature = block_on(signer.sign(b"data")).unwrap();
            assert!(outcome(&verifier, b"data", &signature).valid);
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
        assert_eq!(signers.len(), 10);
        for signer in signers {
            assert_eq!(signer.public_key_der(), want);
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
    fn a_key_whose_root_is_another_root_is_refused() {
        for set in &SETS {
            let mut raw = raw(set).to_vec();
            let last = raw.len() - 1;
            raw[last] ^= 1;
            let der = pkcs8_of(0, &algorithm(set), &raw, None);
            assert_eq!(
                message(SpkiSigner::from_secret_key(&der)),
                format!("spki secret key: {OTHER_ROOT}"),
                "{}",
                set.label
            );
        }
        // The stored public key of another key of the set, also in the
        // `publicKey` field.
        let set = named("slh-dsa-sha2-128f");
        let other = other_raw();
        let raw = [&raw(set)[..32], &other[32..]].concat();
        assert_refused(&pkcs8_of(0, &algorithm(set), &raw, None), OTHER_ROOT);
        assert_refused(
            &pkcs8_of(1, &algorithm(set), &raw, Some(&other[32..])),
            OTHER_ROOT,
        );
    }

    #[test]
    fn a_pkcs8_key_whose_public_key_is_another_key_is_refused() {
        for set in &SETS {
            // The raw key needs no valid root: the compare of the public key
            // comes first.
            let raw: Vec<u8> = (0..(4 * set.n) as u8).collect();
            let own = &raw[2 * set.n..];
            let mut other = own.to_vec();
            other[0] ^= 1;
            let long = [own, &[0]].concat();
            for public in [&other[..], &own[1..], &long] {
                let der = pkcs8_of(1, &algorithm(set), &raw, Some(public));
                assert_refused(&der, OTHER_PUBLIC_KEY);
            }
        }
    }

    #[test]
    fn other_secret_key_forms_are_refused() {
        let form = "spki secret key: expected PKCS#8 DER, SEC1 DER, or PKCS#1 DER";
        let set = named("slh-dsa-sha2-128f");
        let raw = raw(set);
        let seeds = &raw[..48];
        for private in [
            // The three seeds alone.
            seeds.to_vec(),
            // A raw key one byte short and one byte long.
            raw[..63].to_vec(),
            [raw, &[0]].concat(),
            // The raw key in an OCTET STRING and with the tag `[0]`.
            tlv(0x04, raw),
            tlv(0x80, raw),
            // The three seeds with the tag `[0]`.
            tlv(0x80, seeds),
        ] {
            let der = pkcs8_of(0, &algorithm(set), &private, None);
            assert_eq!(message(SpkiSigner::from_secret_key(&der)), form);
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
            pkcs8_of(1, &algorithm(set), raw, None),
            pkcs8_of(0, &algorithm(set), raw, Some(public(set))),
        ] {
            assert_eq!(message(SpkiSigner::from_secret_key(&der)), form);
        }
    }

    #[test]
    fn parameters_of_an_slh_dsa_key_are_refused() {
        for set in &SETS {
            let reason = format!("the {} parameters are not absent", set.label);
            // The key bytes need no valid key: the parameters are checked
            // first.
            let raw: Vec<u8> = (0..(4 * set.n) as u8).collect();
            let oid = oid(set);
            for parameters in [&[0x05, 0x00][..], &oid] {
                let algorithm = tlv(0x30, &[&oid[..], parameters].concat());
                let der = spki_of(&algorithm, &raw[2 * set.n..]);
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
                assert_refused(&pkcs8_of(0, &algorithm, &raw, None), &reason);
            }
        }
    }

    #[test]
    fn a_public_key_of_another_length_or_with_unused_bits_is_refused() {
        let form = "spki public key: expected SubjectPublicKeyInfo DER";
        for set in &SETS {
            let public = vec![7; 2 * set.n];
            let mut unused_bits = spki_of(&algorithm(set), &public);
            // The first content byte of the BIT STRING: the tag and the length
            // of the SEQUENCE, the `AlgorithmIdentifier`, and the tag and the
            // length of the BIT STRING before it.
            let at = 2 + algorithm(set).len() + 2;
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
                    "{}",
                    set.label
                );
            }
        }
    }

    #[test]
    fn the_canonical_der_without_a_decode_agrees_with_the_decode() {
        for set in &SETS {
            let public = vec![7; 2 * set.n];
            let oid = oid(set);
            let mut unused_bits = spki_of(&algorithm(set), &public);
            let at = 2 + algorithm(set).len() + 2;
            unused_bits[at] = 1;
            // The set of the other hash, with the same key length, and a set
            // of another key length.
            let other_hash = &SETS[(index(set) + 6) % 12];
            let other_length = &SETS[(index(set) + 2) % 12];
            let inputs = [
                spki_of(&algorithm(set), &public),
                spki_of(&algorithm(other_hash), &public),
                spki_of(&algorithm(other_length), &public),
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
                        assert_eq!(decoded, checked, "{}, input {index}", set.label);
                        assert_eq!(&checked, der, "{}, input {index}", set.label);
                    }
                    (Err(decoded), Err(checked)) => {
                        assert_eq!(
                            decoded.to_string(),
                            checked.to_string(),
                            "{}, input {index}",
                            set.label
                        );
                    }
                    (decoded, checked) => panic!(
                        "{}, input {index}: decode {:?}, check {:?}",
                        set.label,
                        decoded.is_ok(),
                        checked.is_ok()
                    ),
                }
            }
        }
    }

    #[test]
    fn a_blob_that_no_trusted_key_verifies_is_not_valid() {
        let set = named("slh-dsa-sha2-128f");
        let signer = signer(set);
        let verifier = verifier(signer);
        let signature = block_on(signer.sign(b"data")).unwrap();
        let mut longer = signature.clone();
        longer.push(0);
        let shorter = signature[..signature.len() - 1].to_vec();
        // A signature of the same data by another key of the same set.
        let other = pkcs8_of(0, &algorithm(set), &other_raw(), None);
        let other = block_on(SpkiSigner::from_secret_key(&other).unwrap().sign(b"data")).unwrap();
        for blob in [longer, shorter, Vec::new(), vec![0; 64], other] {
            let outcome = outcome(&verifier, b"data", &blob);
            assert!(!outcome.valid, "{} bytes", blob.len());
            let info = &outcome.signatures[0];
            assert!(!info.valid && info.key_missing);
            assert_eq!(info.fingerprint, None);
            assert_eq!(info.pubkey_algorithm, None);
        }
    }

    #[test]
    fn a_key_does_not_verify_a_signature_of_the_other_hash_of_the_same_length() {
        let sha2 = signer(named("slh-dsa-sha2-128f"));
        let shake = signer(named("slh-dsa-shake-128f"));
        for (from, to) in [(sha2, shake), (shake, sha2)] {
            let signature = block_on(from.sign(b"data")).unwrap();
            assert!(outcome(&verifier(from), b"data", &signature).valid);
            assert!(!outcome(&verifier(to), b"data", &signature).valid);
        }
    }

    /// The signatures that OpenSSL 3.6.5 makes with `openssl pkeyutl -sign
    /// -rawin` over `vector.data`, with the keys of the seeds `00 01 .. 2f`.
    /// `tests/fixtures/spki/keys/generate.sh` wrote them.
    #[test]
    fn openssl_signatures_verify_and_a_signature_with_a_context_does_not() {
        let data = include_bytes!("../../../../tests/fixtures/spki/keys/vector.data");
        let sha2 =
            include_bytes!("../../../../tests/fixtures/spki/keys/slh-dsa-sha2-128s.vector.sig");
        let shake =
            include_bytes!("../../../../tests/fixtures/spki/keys/slh-dsa-shake-128s.vector.sig");
        let context =
            include_bytes!("../../../../tests/fixtures/spki/keys/slh-dsa-sha2-128s.context.sig");
        let verifier = |name| {
            let set = named(name);
            SpkiVerifier::new([spki_of(&algorithm(set), public(set))], Vec::<&[u8]>::new()).unwrap()
        };
        for (name, blob) in [
            ("slh-dsa-sha2-128s", &sha2[..]),
            ("slh-dsa-shake-128s", &shake[..]),
        ] {
            let outcome = outcome(&verifier(name), data, blob);
            assert!(outcome.valid, "{name}");
            assert_eq!(
                outcome.signatures[0].pubkey_algorithm.as_deref(),
                Some(name)
            );
        }
        // The signature with the context "x".
        assert!(!outcome(&verifier("slh-dsa-sha2-128s"), data, context).valid);
    }

    #[test]
    fn a_key_does_not_compute_the_prehash() {
        let signer = signer(named("slh-dsa-sha2-128f"));
        let key = signer.key.public_key();
        let prehash = Prehash::new(b"data");
        let signature = block_on(signer.sign(b"data")).unwrap();
        let parse = super::super::SignatureForms::parse;
        let mu = super::super::ml_dsa::Mu::default();
        assert!(key.verifies(&prehash, &parse(&signature), &mu));
        assert!(!key.verifies(&prehash, &parse(&[0x5a]), &mu));
        assert!(prehash.digest.get().is_none());
    }

    #[test]
    fn revocation_matches_the_key_bytes() {
        let set = named("slh-dsa-sha2-128f");
        let der = signer(set).public_key_der();
        assert!(SpkiVerifier::new([&der], [&der]).unwrap().is_empty());
        let mut other = public(set).to_vec();
        other[0] ^= 1;
        let other = spki_of(&algorithm(set), &other);
        assert!(!SpkiVerifier::new([&der], [&other]).unwrap().is_empty());
        // The same key bytes under the OID of the other hash.
        let other = spki_of(&algorithm(named("slh-dsa-shake-128f")), public(set));
        assert!(!SpkiVerifier::new([&der], [&other]).unwrap().is_empty());
    }

    #[test]
    fn the_sign_future_is_ready_at_once() {
        let signer = signer(named("slh-dsa-sha2-128f"));
        let verifier = verifier(signer);
        let mut context = Context::from_waker(Waker::noop());
        let signature = match signer.sign(b"data").as_mut().poll(&mut context) {
            Poll::Ready(signature) => signature.unwrap(),
            Poll::Pending => panic!("the sign future is pending"),
        };
        assert!(verifier.verify(b"data", &[signature]).unwrap().valid);
    }
}
