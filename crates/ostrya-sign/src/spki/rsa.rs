//! The RSA key type of the spki engine: PKCS#1 v1.5 signatures with SHA-256.
//!
//! The module reads the `RSAPublicKey` and `RSAPrivateKey` structures with
//! the `pkcs1` crate that `rsa` exports, and does not use the key decoders of
//! `rsa`. The public-key decoders of `rsa` cap the modulus at 8192 bits
//! (`PublicKey::MAX_SIZE`). The private-key decoders of `rsa` call
//! `PrivateKey::from_components`, which refuses a two-prime key when a prime
//! does not fit in half the bits of the modulus, rounded up. The decoders
//! give general errors, such as `KeyMalformed`, that do not state the
//! reason. `PrivateKey` takes more than two primes. So the module checks the
//! size of the modulus and the number of primes itself, before it computes
//! with the key, and gives a message for each refusal.
//!
//! The module makes a public key with `PublicKey::new_with_size_limits` and
//! the range of 2048 to 16384 bits. It makes a secret key with
//! `PrivateKey::from_components_with_wide_primes`, which keeps each prime at
//! the width of the modulus, so it also takes a key that `from_components`
//! refuses. A signature of a 16384-bit key has 2048 bytes, and
//! `Signature::try_from` takes 1024 bytes at most, so the module decodes a
//! signature with `Signature::from_bytes_with_max_len`.

use ::rsa::pkcs1::{self, Version};
use ::rsa::pkcs1v15::{Signature, SigningKey, VerifyingKey};
use ::rsa::sha2::Sha256;
use ::rsa::signature::Signer as _;
use ::rsa::signature::hazmat::PrehashVerifier as _;
use ::rsa::traits::PublicKeyParts as _;
use ::rsa::{BoxedUint, PrivateKey, PublicKey};
use der::Decode;
use der::asn1::UintRef;
use der::zeroize::Zeroizing;
use spki::SubjectPublicKeyInfoRef;

use super::{Prehash, Refusal};
use crate::{Error, Result};

/// The smallest modulus, in bits, that the engine takes.
const MIN_BITS: usize = 2048;
/// The largest modulus, in bits, that the engine takes.
const MAX_BITS: usize = 16384;
/// The length, in bytes, of a signature of a key of [`MAX_BITS`] bits.
pub(super) const MAX_SIGNATURE_LEN: usize = MAX_BITS / 8;

/// Returns the number of bits of the unsigned big-endian integer `be`.
fn bits(be: &[u8]) -> usize {
    match be.iter().position(|&byte| byte != 0) {
        Some(first) => (be.len() - first) * 8 - be[first].leading_zeros() as usize,
        None => 0,
    }
}

/// Refuses a modulus outside the range of the engine.
fn check_size(modulus: &[u8]) -> std::result::Result<(), Refusal> {
    let bits = bits(modulus);
    if (MIN_BITS..=MAX_BITS).contains(&bits) {
        return Ok(());
    }
    Err(Refusal::Key(format!(
        "the RSA modulus has {bits} bits; the engine takes {MIN_BITS} to {MAX_BITS} bits"
    )))
}

/// Returns the refusal of a key that `rsa` refuses for the reason `error`.
fn not_valid(error: ::rsa::Error) -> Refusal {
    Refusal::Key(format!("the RSA key is not valid: {error}"))
}

/// Returns the refusal of a secret key of more than two primes.
fn multi_prime() -> Refusal {
    Refusal::Key("the RSA key has more than two primes".into())
}

/// Checks the public exponent `e` and the modulus `n` of a key, with the
/// messages of `rsa`. The caller checks the size of the modulus first, so
/// an exponent of at most 64 bits is below the modulus.
///
/// The checks are in a fixed order, and a key with more than one fault gets
/// the message of the first check that fails: an exponent of more than 64
/// bits, an even modulus, an even exponent, and an exponent outside the
/// range of `rsa`.
fn check_public(n: &[u8], e: &[u8]) -> std::result::Result<(), Refusal> {
    let error = if bits(e) > 64 {
        ::rsa::Error::PublicExponentTooLarge
    } else if n.last().is_none_or(|byte| byte & 1 == 0) {
        ::rsa::Error::InvalidModulus
    } else {
        let e = e.iter().fold(0u64, |e, &byte| e << 8 | u64::from(byte));
        if e & 1 == 0 {
            ::rsa::Error::InvalidExponent
        } else if e < PublicKey::MIN_PUB_EXPONENT {
            ::rsa::Error::PublicExponentTooSmall
        } else if e > PublicKey::MAX_PUB_EXPONENT {
            ::rsa::Error::PublicExponentTooLarge
        } else {
            return Ok(());
        }
    };
    Err(not_valid(error))
}

/// Returns the integer of the DER `INTEGER` `value`, a public value.
fn uint(value: UintRef<'_>) -> BoxedUint {
    BoxedUint::from_be_slice_vartime(value.as_bytes())
}

/// Returns the integer of the DER `INTEGER` `value` of a secret key, with
/// the precision of `bits` bits. The value has at most `bits` bits.
///
/// The function reads the bytes into the integer with no other copy, and
/// the caller keeps the integer in storage that it wipes. With the
/// precision of the modulus, `PrivateKey` keeps the storage of the integer,
/// and it wipes the integer when it drops. `rsa` also makes copies of the
/// primes that it does not wipe, and the engine cannot prevent them:
/// `PrivateKey::precompute` copies the primes into temporary values, and
/// each signature copies the parameters of the primes.
fn secret_uint(value: UintRef<'_>, bits: usize) -> Zeroizing<BoxedUint> {
    Zeroizing::new(
        BoxedUint::from_be_slice(value.as_bytes(), bits as u32)
            .expect("the precision holds the value"),
    )
}

/// Decodes the public key of an `rsaEncryption` SubjectPublicKeyInfo. The
/// caller checks the algorithm and its parameters.
pub(super) fn public_key(
    info: &SubjectPublicKeyInfoRef<'_>,
) -> std::result::Result<VerifyingKey<Sha256>, Refusal> {
    let der = info.subject_public_key.as_bytes().ok_or(Refusal::Form)?;
    Ok(VerifyingKey::new(rsa_public_key(der)?))
}

/// Decodes the `RSAPublicKey` DER `der`, the `subjectPublicKey` of an
/// `rsaEncryption` SubjectPublicKeyInfo, with the modulus range of the
/// engine.
pub(super) fn rsa_public_key(der: &[u8]) -> std::result::Result<PublicKey, Refusal> {
    let key = pkcs1::RsaPublicKeyRef::from_der(der).map_err(|_| Refusal::Form)?;
    check_size(key.modulus.as_bytes())?;
    check_public(key.modulus.as_bytes(), key.public_exponent.as_bytes())?;
    PublicKey::new_with_size_limits(
        uint(key.modulus),
        uint(key.public_exponent),
        MIN_BITS..=MAX_BITS,
    )
    .map_err(not_valid)
}

/// Decodes a PKCS#1 `RSAPrivateKey` DER. The key has two primes.
pub(super) fn secret_key(der: &[u8]) -> std::result::Result<SigningKey<Sha256>, Refusal> {
    let key = match pkcs1::RsaPrivateKeyRef::from_der(der) {
        Ok(key) => key,
        // `pkcs1` refuses a key of the version 1 whose `otherPrimeInfos`
        // field is empty. This key is the one key in the PKCS#1 form that
        // `pkcs1` refuses, and it is a multi-prime key.
        Err(_) if super::is_pkcs1_private_key(der) => return Err(multi_prime()),
        Err(_) => return Err(Refusal::Form),
    };
    if key.version() != Version::TwoPrime {
        return Err(multi_prime());
    }
    let modulus = key.modulus.as_bytes();
    check_size(modulus)?;
    check_public(modulus, key.public_exponent.as_bytes())?;
    let bits = bits(modulus);
    // `PrivateKey::from_components_with_wide_primes` checks the modulus, the
    // primes, and the private exponent before it makes the key, and when one
    // of these checks fails, it drops the secret integers and does not wipe
    // them. So the engine makes these checks first, and keeps the secret
    // integers in storage that it wipes. After the checks, a refusal of the
    // function comes from a key that it made, and the key wipes its integers
    // when it drops. The checks are in a fixed order, and a key with more
    // than one fault gets the message of the first check that fails.
    let (p, q) = (key.prime1.as_bytes(), key.prime2.as_bytes());
    if self::bits(p) <= 1 || self::bits(q) <= 1 {
        return Err(not_valid(::rsa::Error::InvalidPrime));
    }
    // A prime wider than the modulus makes a product above the modulus.
    if self::bits(p) > bits || self::bits(q) > bits {
        return Err(not_valid(::rsa::Error::InvalidModulus));
    }
    let mut p = secret_uint(key.prime1, bits);
    let mut q = secret_uint(key.prime2, bits);
    // The product has twice the precision of the modulus, so it does not
    // wrap. The modulus is odd, so two primes whose product is the modulus
    // are odd.
    let wide = secret_uint(key.prime1, 2 * bits);
    if *Zeroizing::new(wide.wrapping_mul(&*q)) != uint(key.modulus) {
        return Err(not_valid(::rsa::Error::InvalidModulus));
    }
    if self::bits(key.private_exponent.as_bytes()) > bits {
        return Err(not_valid(::rsa::Error::InvalidExponent));
    }
    let mut d = secret_uint(key.private_exponent, bits);
    // The function computes the CRT values from the primes, and does not read
    // them from the DER. The tool accepts a key with a prime that does not
    // fit in half the bits of the modulus, so the engine takes the
    // wide-prime form for each key.
    let key = PrivateKey::from_components_with_wide_primes(
        uint(key.modulus),
        uint(key.public_exponent),
        std::mem::take(&mut *d),
        vec![std::mem::take(&mut *p), std::mem::take(&mut *q)],
    )
    .map_err(not_valid)?;
    Ok(SigningKey::new(key))
}

/// Returns the public key of `key`.
pub(super) fn public_of(key: &SigningKey<Sha256>) -> VerifyingKey<Sha256> {
    VerifyingKey::new(key.as_ref().to_public_key())
}

/// Signs `data` with `key`. The signature has the length of the modulus.
///
/// The operation is blinded with a random value from the operating system.
/// The blinding does not change the signature, so the function gives the
/// same bytes for the same key and the same data.
pub(super) fn sign(key: &SigningKey<Sha256>, data: &[u8]) -> Result<Vec<u8>> {
    key.try_sign(data)
        .map(|signature| Box::<[u8]>::from(signature).into_vec())
        .map_err(|e| {
            Error::Signature(format!(
                "spki: the RSA signature failed: {}",
                crate::ed25519::signature_error_text(&e)
            ))
        })
}

/// Returns `true` if `key` verifies `blob` as the signature of the data of
/// `prehash`. The key tries a blob of the length of its modulus alone.
///
/// The key puts the `DigestInfo` prefix of SHA-256 before the hash, as a
/// verify of the data does.
pub(super) fn verifies(key: &VerifyingKey<Sha256>, prehash: &Prehash<'_>, blob: &[u8]) -> bool {
    blob.len() == key.as_ref().size()
        && Signature::from_bytes_with_max_len(blob, MAX_SIGNATURE_LEN)
            .is_ok_and(|signature| key.verify_prehash(prehash.get(), &signature).is_ok())
}

#[cfg(test)]
mod tests {
    use std::task::{Context, Poll, Waker};

    use futures_lite::future::block_on;
    use ostrya_core::{Checksum, base64};
    use pkcs8::PrivateKeyInfoRef;

    use super::*;
    use crate::{
        Signer, SpkiSigner, SpkiVerifier, Verifier, spki_public_keys, spki_secret_key_lines,
        spki_secret_keys,
    };

    /// Returns the text of the key fixture file `$name`.
    macro_rules! key {
        ($name:literal) => {
            include_str!(concat!("../../../../tests/fixtures/spki/keys/", $name))
        };
    }

    /// The subject of the key file readers in the tests.
    const SUBJECT: &str = "the key file 'k'";
    /// The lowercase hex SHA-256 of the SubjectPublicKeyInfo DER of
    /// `rsa-2048.pub.pem`.
    const FINGERPRINT_2048: &str =
        "e2d83e58fabfb0e5acba74cccf136b03d71794c9fd3921786461435680833875";

    /// A 2048-bit PKCS#8 RSA key whose primes have 1100 and 948 bits.
    const UNEQUAL_PRIMES: &str = concat!(
        "-----BEGIN PRIVATE KEY-----\n",
        "MIIExQIBADANBgkqhkiG9w0BAQEFAASCBK8wggSrAgEAAoIBAQCvyNoka+9ZC2g7\n",
        "Ucz9ObQxcAXnTSXu4QaA13y8ISiEUw9dTGRoCe5WP70aPS8aFE09Mn9DXZ8dniDG\n",
        "6Sv1OYBMlmghlWWa47ERP1e5U1ahldYuvC9g0McsQ3E6Wa7R52zmWC1gSLL97vmd\n",
        "6xQ48BIz47K09Wsf61HFLCTLz5vWUORGpxnuvJMTDKmibsFJVagheEYjAHoOd7kz\n",
        "G09UAKjbY4q64CNr6H055/oF0CUIo73hW5pTldImQENlQfwJZZASOiSqPfPHs8Lp\n",
        "/SQvDikFwbZw/Lg/h5kg8aT1X4YvL20aoMUmrTlsb7/kCdI254+bTKXmzs7vN0sb\n",
        "jVpw6FL5AgMBAAECggEBAJ+Ic6HWa1Su65vac2Xl9slfV5xCAgk4JETOTKAYn8Ln\n",
        "9uu/puhdCvcvxZmIqbTLdAX0TFeBIiUpG6oqeACIfQ4E+uBvy9S0jECQ8jZ5kgf4\n",
        "CnhDxePh1sEvPBWuyuApXkX3BMd7cybOubA+Zw39oyeAoPFmQiCb3YaSF/YXF5N7\n",
        "Rm3K86c6uG1gd6nnYMPc9eCgszifTYJ7pdERYXk/vKOc8TU/IM6u0e3QXBKz+Smh\n",
        "qcUbnTGau867ykA4EKzwEgmMBA5ScV84tjpqMd9B9uy8vIuuUdffwnHJg/vd+yym\n",
        "jRTaPZ7IxdARudGB1XeibXMsFZ3nOunZNlcQHN+VkPkCgYoNNZxe/7PXVO3C2Qdv\n",
        "xR+hNd9sAKVIhkYGbGlfgNAh9BdqKqQURwXXy2A8DT4JwDvXRXmeDm+tEFkLhZgQ\n",
        "FO5zZn3G1SCbIA2ljaPGCYaDRy2Vnkr/IKX2Xl4xFpbhysh0q80/vthsxqjePb8U\n",
        "OmYdH/sekQM5Cy6iZG/A/Q7+prJN6wDzqKgd1e8Cdw1OuZm3HFV+cesQqT8V+jIY\n",
        "PMelbubz8lkbxQh1N/7FQ1gUeJzaPqvL+HNNznVcozpgtGM5EC6rt9Hs10xCnWIz\n",
        "D3y93uP1r6Avlvli/h6enMrhGqAlHT5+Ug5BcYvVbsmLo353njdPNh/0gCy1pmlF\n",
        "PlpVrg2XAoGKAoRPeg5QbtvgvXpqn1I415eTLVnmJC5pUzn+zdKWVZHTkEf1oWNy\n",
        "6o32lRqU0njNLhQvuvzXLGtr+/UFZzMFx/kkR+k94DC4SO324XnZJlQ+jD5v3bKT\n",
        "zKBoZAQA1Z60mP5PCjFLvVYQwN+U8764zB3W1BkfOxQ1W321iVjuLXkHii8XrFVb\n",
        "SuwDAncGOQgFX2D6gZRXrYTXITnL7xWM7kk76lsrXBb464dxtWDWcUwtXMjtoQXf\n",
        "NUUUEGurwsjXlTmB+X6Nxcivun7KCsJ1PHxb8OldaKOanrXiL512KWk/9dsE/CD2\n",
        "1Zd5IicaTBf57Ymop3vR2Y2OWqskkuKjb2lipQKBigm6W58E+QWpTCYxC6zpFr1m\n",
        "C8CfQZBnhULGNIso1jpE0QuVYi8krl00qdn6IutFXtGavJG0dVJQfKi9Jn/3GdOj\n",
        "0uZxF0SVkz2QlC3z/aXNht+pqgjIOemtDcoYrBMMym2geYKJ+Aw/mz7R9J/mk30q\n",
        "jnICjPHxsKDGSdg9h15O4Uzw1AeblhNaJg==\n",
        "-----END PRIVATE KEY-----\n",
    );

    /// Returns the DER of the one PEM block of `pem`.
    fn der_of(pem: &str) -> Vec<u8> {
        pem_rfc7468::decode_vec(pem.as_bytes()).unwrap().1
    }

    /// Returns the PKCS#1 `RSAPrivateKey` DER in the PKCS#8 key of `pem`.
    fn pkcs1_of(pem: &str) -> Vec<u8> {
        let der = der_of(pem);
        PrivateKeyInfoRef::from_der(&der)
            .unwrap()
            .private_key
            .as_bytes()
            .to_vec()
    }

    /// Returns the message of a signature error.
    fn message<T>(result: Result<T>) -> String {
        match result {
            Err(Error::Signature(m)) => m,
            Err(other) => panic!("not a signature error: {other}"),
            Ok(_) => panic!("the call has to fail"),
        }
    }

    /// Returns the signer of the PEM `PRIVATE KEY` block `pem`.
    fn signer(pem: &str) -> SpkiSigner {
        let mut signers = spki_secret_keys(pem.as_bytes().to_vec(), SUBJECT).unwrap();
        assert_eq!(signers.len(), 1);
        signers.remove(0)
    }

    /// Returns the outcome of `verifier` for the one blob `blob` over `data`.
    fn outcome(verifier: &SpkiVerifier, data: &[u8], blob: &[u8]) -> crate::VerifyOutcome {
        verifier.verify(data, &[blob.to_vec()]).unwrap()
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

    /// Returns the DER `INTEGER` of the unsigned big-endian integer `be`.
    fn integer(be: &[u8]) -> Vec<u8> {
        if be[0] & 0x80 != 0 {
            return tlv(0x02, &[&[0u8][..], be].concat());
        }
        tlv(0x02, be)
    }

    /// The DER of the OID `rsaEncryption`.
    const RSA_OID: [u8; 11] = [
        0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
    ];

    /// Returns the DER of an `rsaEncryption` SubjectPublicKeyInfo of the
    /// `RSAPublicKey` DER `key`, with the DER `parameters` after the OID.
    fn rsa_spki(parameters: &[u8], key: &[u8]) -> Vec<u8> {
        let algorithm = tlv(0x30, &[&RSA_OID[..], parameters].concat());
        let bits = tlv(0x03, &[&[0u8][..], key].concat());
        tlv(0x30, &[algorithm, bits].concat())
    }

    /// Returns the `RSAPublicKey` DER of the SubjectPublicKeyInfo DER `spki`.
    fn rsa_public_key(spki: &[u8]) -> Vec<u8> {
        let info = SubjectPublicKeyInfoRef::from_der(spki).unwrap();
        info.subject_public_key.as_bytes().unwrap().to_vec()
    }

    /// Returns a 16385-bit modulus: 2^16384 + 1.
    fn modulus_16385() -> Vec<u8> {
        let mut n = vec![0u8; 2049];
        n[0] = 1;
        n[2048] = 1;
        n
    }

    #[test]
    fn keys_of_2048_8192_and_16384_bits_sign_and_verify() {
        for (secret, public, bits) in [
            (key!("rsa-2048.pem"), key!("rsa-2048.pub.pem"), 2048),
            (key!("rsa-8192.pem"), key!("rsa-8192.pub.pem"), 8192),
            (key!("rsa-16384.pem"), key!("rsa-16384.pub.pem"), 16384),
        ] {
            let signer = signer(secret);
            assert_eq!(signer.public_key_der(), der_of(public));
            let signature = block_on(signer.sign(b"data")).unwrap();
            assert_eq!(signature.len(), bits / 8);
            let verifier = SpkiVerifier::from_pem(public).unwrap();
            assert!(outcome(&verifier, b"data", &signature).valid, "{bits}");
            assert!(
                !outcome(&verifier, b"other data", &signature).valid,
                "{bits}"
            );
        }
    }

    #[test]
    fn each_secret_key_form_gives_one_public_key() {
        let want = der_of(key!("rsa-2048.pub.pem"));
        let pkcs8 = der_of(key!("rsa-2048.pem"));
        let pkcs1 = der_of(key!("rsa-2048.pkcs1.pem"));
        assert_eq!(pkcs1, pkcs1_of(key!("rsa-2048.pem")));
        let b64 = base64::encode(&pkcs1);
        let wrapped = |line_end: &str| {
            b64.as_bytes()
                .chunks(64)
                .map(|c| std::str::from_utf8(c).unwrap())
                .collect::<Vec<_>>()
                .join(line_end)
        };
        for signer in [
            SpkiSigner::from_secret_key(&pkcs8).unwrap(),
            SpkiSigner::from_secret_key(&pkcs1).unwrap(),
            SpkiSigner::from_base64(&b64).unwrap(),
            SpkiSigner::from_base64(&wrapped("\n")).unwrap(),
            SpkiSigner::from_base64(&wrapped("\r\n")).unwrap(),
            SpkiSigner::from_pkcs8_pem(key!("rsa-2048.pem")).unwrap(),
            signer(key!("rsa-2048.pem")),
        ] {
            assert_eq!(signer.public_key_der(), want);
        }
        let lines = format!("{}\n{b64}\r\n", base64::encode(&pkcs8));
        let signers = spki_secret_key_lines(lines.into_bytes(), SUBJECT).unwrap();
        assert_eq!(signers.len(), 2);
        for signer in signers {
            assert_eq!(signer.public_key_der(), want);
        }
    }

    #[test]
    fn signing_is_deterministic() {
        let pkcs8 = signer(key!("rsa-2048.pem"));
        let pkcs1 = SpkiSigner::from_secret_key(&der_of(key!("rsa-2048.pkcs1.pem"))).unwrap();
        let first = block_on(pkcs8.sign(b"commit bytes")).unwrap();
        assert_eq!(block_on(pkcs8.sign(b"commit bytes")).unwrap(), first);
        assert_eq!(block_on(pkcs1.sign(b"commit bytes")).unwrap(), first);
    }

    #[test]
    fn the_test_vector_of_openssl_signs_and_verifies() {
        let data = include_bytes!("../../../../tests/fixtures/spki/keys/vector.data");
        let vector = include_bytes!("../../../../tests/fixtures/spki/keys/rsa-2048.vector.sig");
        let signature = block_on(signer(key!("rsa-2048.pem")).sign(data)).unwrap();
        assert_eq!(signature, vector);
        let verifier = SpkiVerifier::from_pem(key!("rsa-2048.pub.pem")).unwrap();
        assert!(outcome(&verifier, data, vector).valid);
        let mut changed = data.to_vec();
        changed[0] ^= 1;
        assert!(!outcome(&verifier, &changed, vector).valid);
    }

    #[test]
    fn a_modulus_outside_2048_to_16384_bits_is_refused() {
        for (secret, public, bits) in [
            (key!("rsa-1024.pem"), key!("rsa-1024.pub.pem"), 1024),
            (key!("rsa-2047.pem"), key!("rsa-2047.pub.pem"), 2047),
            (key!("rsa-16386.pem"), key!("rsa-16386.pub.pem"), 16386),
        ] {
            let reason =
                format!("the RSA modulus has {bits} bits; the engine takes 2048 to 16384 bits");
            assert_eq!(
                message(SpkiVerifier::new([der_of(public)], Vec::<&[u8]>::new())),
                format!("spki public key: {reason}")
            );
            assert_eq!(
                message(SpkiSigner::from_secret_key(&der_of(secret))),
                format!("spki secret key: {reason}")
            );
            assert_eq!(
                message(SpkiSigner::from_secret_key(&pkcs1_of(secret))),
                format!("spki secret key: {reason}")
            );
            assert_eq!(
                message(spki_public_keys(public.as_bytes(), SUBJECT)),
                format!("{SUBJECT}, line 1: {reason}")
            );
            assert_eq!(
                message(spki_secret_keys(secret.as_bytes().to_vec(), SUBJECT)),
                format!("{SUBJECT}, line 1: {reason}")
            );
        }

        // A 16385-bit modulus, one bit above the range. The engine checks the
        // size before it computes with the key, so the other integers of the
        // secret key are not read.
        let reason = "the RSA modulus has 16385 bits; the engine takes 2048 to 16384 bits";
        let public = tlv(
            0x30,
            &[integer(&modulus_16385()), integer(&[1, 0, 1])].concat(),
        );
        assert_eq!(
            message(SpkiVerifier::new(
                [rsa_spki(&[0x05, 0x00], &public)],
                Vec::<&[u8]>::new()
            )),
            format!("spki public key: {reason}")
        );
        let mut fields = vec![integer(&[0]), integer(&modulus_16385())];
        fields.extend(std::iter::repeat_n(integer(&[1]), 7));
        let secret = tlv(0x30, &fields.concat());
        assert_eq!(
            message(SpkiSigner::from_secret_key(&secret)),
            format!("spki secret key: {reason}")
        );
    }

    #[test]
    fn a_multi_prime_secret_key_is_refused() {
        let reason = "the RSA key has more than two primes";
        for der in [
            der_of(key!("rsa-3prime.pem")),
            der_of(key!("rsa-3prime.pkcs1.pem")),
        ] {
            assert_eq!(
                message(SpkiSigner::from_secret_key(&der)),
                format!("spki secret key: {reason}")
            );
        }
        assert_eq!(
            message(spki_secret_keys(
                key!("rsa-3prime.pem").as_bytes().to_vec(),
                SUBJECT
            )),
            format!("{SUBJECT}, line 1: {reason}")
        );
        // The public key of a multi-prime key is a modulus and an exponent.
        assert!(
            !SpkiVerifier::from_pem(key!("rsa-3prime.pub.pem"))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_sequence_of_integers_that_is_no_rsa_key_is_in_no_form() {
        let form = "spki secret key: expected PKCS#8 DER, SEC1 DER, or PKCS#1 DER";
        let integers =
            |values: &[u8]| -> Vec<u8> { values.iter().flat_map(|&v| integer(&[v])).collect() };
        let two_prime = integers(&[0, 5, 5, 5, 5, 5, 5, 5, 5]);
        let multi_prime = integers(&[1, 5, 5, 5, 5, 5, 5, 5, 5]);
        // An `otherPrimeInfos` field of one `OtherPrimeInfo`.
        let other_primes = tlv(0x30, &tlv(0x30, &integers(&[5, 5, 5])));
        let null = [0x05, 0x00];
        for fields in [
            // A traditional DSA key: version 0, then p, q, g, y, and x.
            integers(&[0, 23, 11, 4, 9, 7]),
            // The version and one integer.
            integers(&[0, 5]),
            // One integer too many.
            integers(&[0, 5, 5, 5, 5, 5, 5, 5, 5, 5]),
            // A field after the integers of a two-prime key.
            [&two_prime[..], &null].concat(),
            [&two_prime[..], &other_primes].concat(),
            // Version 1 with no `otherPrimeInfos` field, or with a field that
            // is not one.
            multi_prime.clone(),
            [&multi_prime[..], &null].concat(),
            // A field after the `otherPrimeInfos` field.
            [&multi_prime[..], &other_primes, &null].concat(),
        ] {
            let der = tlv(0x30, &fields);
            assert!(!crate::spki::is_pkcs1_private_key(&der), "{der:02x?}");
            assert!(crate::spki::sec1_parameters(&der).is_err(), "{der:02x?}");
            assert_eq!(message(SpkiSigner::from_secret_key(&der)), form);
        }

        // The fields of an `RSAPrivateKey`, with integers that make no valid
        // key, are in the PKCS#1 form, and the RSA decoder refuses the key.
        for (fields, reason) in [
            (
                two_prime,
                "the RSA modulus has 3 bits; the engine takes 2048 to 16384 bits",
            ),
            (
                [&multi_prime[..], &other_primes].concat(),
                "the RSA key has more than two primes",
            ),
        ] {
            let der = tlv(0x30, &fields);
            assert!(crate::spki::is_pkcs1_private_key(&der), "{der:02x?}");
            assert!(crate::spki::sec1_parameters(&der).is_err(), "{der:02x?}");
            assert_eq!(
                message(SpkiSigner::from_secret_key(&der)),
                format!("spki secret key: {reason}")
            );
        }
    }

    /// Returns the PKCS#1 `RSAPrivateKey` DER of the version `version`, of
    /// the eight integers `integers`, and of the DER `tail` after them.
    fn rsa_private_key(version: u8, integers: &[&[u8]; 8], tail: &[u8]) -> Vec<u8> {
        let mut fields = integer(&[version]);
        for value in integers {
            fields.extend(integer(value));
        }
        fields.extend_from_slice(tail);
        tlv(0x30, &fields)
    }

    /// Returns the eight integers of the PKCS#1 key `rsa-2048.pkcs1.pem`.
    fn rsa_2048_integers() -> [Vec<u8>; 8] {
        let der = der_of(key!("rsa-2048.pkcs1.pem"));
        let key = pkcs1::RsaPrivateKeyRef::from_der(&der).unwrap();
        [
            key.modulus,
            key.public_exponent,
            key.private_exponent,
            key.prime1,
            key.prime2,
            key.exponent1,
            key.exponent2,
            key.coefficient,
        ]
        .map(|value| value.as_bytes().to_vec())
    }

    #[test]
    fn a_multi_prime_key_with_no_other_prime_is_refused_as_multi_prime() {
        let integers = rsa_2048_integers();
        let integers = integers.each_ref().map(Vec::as_slice);
        // An empty `otherPrimeInfos` field.
        let der = rsa_private_key(1, &integers, &tlv(0x30, &[]));
        assert_eq!(
            message(SpkiSigner::from_secret_key(&der)),
            "spki secret key: the RSA key has more than two primes"
        );
    }

    #[test]
    fn a_fault_of_the_integers_of_a_secret_key_gets_its_message() {
        let mut integers = rsa_2048_integers();
        let refusal = |integers: &[Vec<u8>; 8]| {
            let der = rsa_private_key(0, &integers.each_ref().map(Vec::as_slice), &[]);
            message(SpkiSigner::from_secret_key(&der))
        };
        for prime2 in [[1u8], [0]] {
            integers[4] = prime2.to_vec();
            assert_eq!(
                refusal(&integers),
                "spki secret key: the RSA key is not valid: invalid prime value"
            );
        }
        // An even exponent and a prime of 1. The exponent is checked first.
        integers[1] = vec![4];
        integers[4] = vec![1];
        assert_eq!(
            refusal(&integers),
            "spki secret key: the RSA key is not valid: invalid exponent"
        );
    }

    #[test]
    fn a_public_exponent_of_more_than_64_bits_is_too_large() {
        let key = rsa_2048_integers();
        let mut exponent = vec![1u8];
        exponent.extend([0; 8]);
        let public = tlv(0x30, &[integer(&key[0]), integer(&exponent)].concat());
        assert_eq!(
            message(SpkiVerifier::new(
                [rsa_spki(&[0x05, 0x00], &public)],
                Vec::<&[u8]>::new()
            )),
            "spki public key: the RSA key is not valid: public exponent too large"
        );
    }

    #[test]
    fn a_key_whose_primes_do_not_fit_in_half_the_modulus_signs_and_verifies() {
        let der = pkcs1_of(UNEQUAL_PRIMES);
        let key = pkcs1::RsaPrivateKeyRef::from_der(&der).unwrap();
        assert_eq!(bits(key.modulus.as_bytes()), 2048);
        assert_eq!(bits(key.prime1.as_bytes()), 1100);
        assert_eq!(bits(key.prime2.as_bytes()), 948);
        let signer = signer(UNEQUAL_PRIMES);
        let signature = block_on(signer.sign(b"data")).unwrap();
        assert_eq!(signature.len(), 256);
        let verifier = SpkiVerifier::new([signer.public_key_der()], Vec::<&[u8]>::new()).unwrap();
        assert!(outcome(&verifier, b"data", &signature).valid);
        assert!(!outcome(&verifier, b"other data", &signature).valid);
    }

    #[test]
    fn an_rsa_pss_key_is_refused() {
        let reason = "the key type RSASSA-PSS is not supported";
        assert_eq!(
            message(SpkiVerifier::from_pem(key!("rsa-pss.pub.pem"))),
            format!("the spki public key text, line 1: {reason}")
        );
        assert_eq!(
            message(SpkiSigner::from_secret_key(&der_of(key!("rsa-pss.pem")))),
            format!("spki secret key: {reason}")
        );
    }

    #[test]
    fn rsa_encryption_parameters_other_than_null_are_refused() {
        let reason = "spki public key: the rsaEncryption parameters are not NULL";
        let key = rsa_public_key(&der_of(key!("rsa-2048.pub.pem")));
        assert_eq!(
            rsa_spki(&[0x05, 0x00], &key),
            der_of(key!("rsa-2048.pub.pem"))
        );
        let oid = [0x06, 0x03, 0x2a, 0x03, 0x04];
        for parameters in [&[][..], &oid[..]] {
            let spki = rsa_spki(parameters, &key);
            assert_eq!(
                message(SpkiVerifier::new([spki], Vec::<&[u8]>::new())),
                reason
            );
        }

        // The same parameters in a PKCS#8 key.
        let pkcs1 = pkcs1_of(key!("rsa-2048.pem"));
        for parameters in [&[][..], &oid[..]] {
            let algorithm = tlv(0x30, &[&RSA_OID[..], parameters].concat());
            let pkcs8 = tlv(
                0x30,
                &[integer(&[0]), algorithm, tlv(0x04, &pkcs1)].concat(),
            );
            assert_eq!(
                message(SpkiSigner::from_secret_key(&pkcs8)),
                "spki secret key: the rsaEncryption parameters are not NULL"
            );
        }
    }

    /// Returns a 2048-bit signer of the three primes of `rsa-3prime.pem`. The
    /// engine refuses the key, so the test builds it with `rsa`.
    fn three_prime_signer() -> SigningKey<Sha256> {
        let der = der_of(key!("rsa-3prime.pkcs1.pem"));
        let key = pkcs1::RsaPrivateKeyRef::from_der(&der).unwrap();
        let mut primes = vec![uint(key.prime1), uint(key.prime2)];
        primes.extend(
            key.other_prime_infos
                .unwrap()
                .iter()
                .map(|info| uint(info.prime)),
        );
        let n = uint(key.modulus);
        let (e, d) = (uint(key.public_exponent), uint(key.private_exponent));
        SigningKey::new(PrivateKey::from_components(n, e, d, primes).unwrap())
    }

    #[test]
    fn a_blob_that_no_trusted_key_verifies_is_not_valid() {
        let verifier = SpkiVerifier::from_pem(key!("rsa-2048.pub.pem")).unwrap();
        let valid = block_on(signer(key!("rsa-2048.pem")).sign(b"data")).unwrap();
        assert!(outcome(&verifier, b"data", &valid).valid);
        let longer = [&valid[..], &[0]].concat();
        let shorter = valid[..valid.len() - 1].to_vec();
        let leading_zero = [&[0][..], &valid].concat();
        let fixed: Vec<u8> = (0..=255u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(11))
            .collect();
        let other_key = sign(&three_prime_signer(), b"data").unwrap();
        assert_eq!(other_key.len(), 256);
        let mut blobs = vec![longer, shorter, leading_zero, fixed, other_key];
        // A DER ECDSA signature over the same data.
        blobs.push(block_on(p256_signer().sign(b"data")).unwrap());
        for blob in blobs {
            let outcome = outcome(&verifier, b"data", &blob);
            assert!(!outcome.valid, "{blob:02x?}");
            let info = &outcome.signatures[0];
            assert!(!info.valid && info.key_missing, "{blob:02x?}");
            assert_eq!(info.fingerprint, None);
            assert_eq!(info.pubkey_algorithm, None);
        }
    }

    #[test]
    fn the_prehash_verify_agrees_with_the_verify_of_the_data() {
        use ::rsa::signature::Verifier as _;

        let info = der_of(key!("rsa-2048.pub.pem"));
        let Ok(key) = public_key(&SubjectPublicKeyInfoRef::from_der(&info).unwrap()) else {
            panic!("the fixture key decodes");
        };
        let valid = block_on(signer(key!("rsa-2048.pem")).sign(b"data")).unwrap();
        let other = sign(&three_prime_signer(), b"data").unwrap();
        let wrong_length = valid[1..].to_vec();
        for data in [&b"data"[..], b"other data", b""] {
            for blob in [&valid, &other, &wrong_length] {
                let prehash = Prehash::new(data);
                let want = blob.len() == key.as_ref().size()
                    && key
                        .verify(
                            data,
                            &Signature::from_bytes_with_max_len(blob, MAX_SIGNATURE_LEN).unwrap(),
                        )
                        .is_ok();
                assert_eq!(verifies(&key, &prehash, blob), want, "{data:?}");
                // A blob of another length leaves the hash not computed.
                assert_eq!(prehash.digest.get().is_some(), blob.len() == 256);
            }
        }
    }

    #[test]
    fn a_valid_signature_names_the_algorithm_and_the_fingerprint() {
        let public = der_of(key!("rsa-2048.pub.pem"));
        assert_eq!(Checksum::sha256(&public).to_hex(), FINGERPRINT_2048);
        let signature = block_on(signer(key!("rsa-2048.pem")).sign(b"data")).unwrap();
        for verifier in [
            SpkiVerifier::new([&public], Vec::<&[u8]>::new()).unwrap(),
            SpkiVerifier::from_pem(key!("rsa-2048.pub.pem")).unwrap(),
        ] {
            let outcome = outcome(&verifier, b"data", &signature);
            let info = &outcome.signatures[0];
            assert!(info.valid);
            assert_eq!(info.pubkey_algorithm.as_deref(), Some("rsa"));
            assert_eq!(info.fingerprint.as_deref(), Some(FINGERPRINT_2048));
        }
    }

    #[test]
    fn the_public_key_of_a_pkcs1_signer_revokes_the_key_of_the_file() {
        let pkcs1 = SpkiSigner::from_secret_key(&der_of(key!("rsa-2048.pkcs1.pem"))).unwrap();
        let trusted = der_of(key!("rsa-2048.pub.pem"));
        assert!(
            SpkiVerifier::new([&trusted], [pkcs1.public_key_der()])
                .unwrap()
                .is_empty()
        );
        let other = der_of(key!("rsa-8192.pub.pem"));
        assert!(!SpkiVerifier::new([&trusted], [&other]).unwrap().is_empty());
    }

    #[test]
    fn the_sign_future_is_ready_at_once() {
        let signer = signer(key!("rsa-2048.pem"));
        let verifier = SpkiVerifier::from_pem(key!("rsa-2048.pub.pem")).unwrap();
        let mut context = Context::from_waker(Waker::noop());
        let signature = match signer.sign(b"data").as_mut().poll(&mut context) {
            Poll::Ready(signature) => signature.unwrap(),
            Poll::Pending => panic!("the sign future is pending"),
        };
        assert!(verifier.verify(b"data", &[signature]).unwrap().valid);
    }

    /// Returns a signer of a P-256 key, from the base64 of its PKCS#8 DER.
    fn p256_signer() -> SpkiSigner {
        SpkiSigner::from_base64(concat!(
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2L708EsnnzHER0SYasMNIUcG",
            "v63QapC/3kVsoPerzKGhRANCAATxfzfHKUPeJtyLTGMUoxHhvBS1NT9guWhUQPGiZRLZIcB8Wc3",
            "csdVU1iOiTRmbZGKJTtekOdEAbVRrx5HxIpst",
        ))
        .unwrap()
    }

    #[test]
    fn a_store_of_a_p256_key_and_an_rsa_key_verifies_a_signature_of_each() {
        let p256 = p256_signer();
        let rsa = signer(key!("rsa-2048.pem"));
        let block = pem_rfc7468::encode_string(
            "PUBLIC KEY",
            pem_rfc7468::LineEnding::LF,
            &p256.public_key_der(),
        )
        .unwrap();
        let text = format!("{block}{}", key!("rsa-2048.pub.pem"));
        let verifier = SpkiVerifier::from_pem(&text).unwrap();
        for (signer, algorithm) in [(&p256, "p256"), (&rsa, "rsa")] {
            let signature = block_on(signer.sign(b"data")).unwrap();
            let outcome = outcome(&verifier, b"data", &signature);
            assert!(outcome.valid, "{algorithm}");
            assert_eq!(
                outcome.signatures[0].pubkey_algorithm.as_deref(),
                Some(algorithm)
            );
        }
    }
}
