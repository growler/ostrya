# ostrya-sign

Ostrya \[_n._ a botanical genus within the family Betulaceae, commonly
known as _ironwood tree_\] is a complete system for ostree repositories,
written in Rust: an async library, a command, an HTTP server, and a
mount daemon.

The engines that sign and verify ostree commits and summaries.

A caller signs a commit or a summary with a `Signer` and verifies it with
a `Verifier`. Each engine stores its signatures under its own key in the
detached metadata. The `ostrya` crate reads and writes this metadata, loads
the system key store, and reads the GPG keyrings of the ostree paths. The
crate compiles on Linux, macOS, and Windows.

A `Verifier` verifies in the call to `Verifier::verify`, so a program
with no async runtime can verify. A `Signer` returns a future.
`Verifier::verify_metadata` verifies against a whole detached-metadata
dict, so a verifier also reads the X.509 certificate chains of the dict.

API documentation: <https://docs.rs/ostrya-sign>

## Entry points

- `Signer` and `Verifier` are the traits of an engine.
- `Ed25519Signer` and `Ed25519Verifier` are the ed25519 engine.
- `DummySigner` and `DummyVerifier` are the dummy engine for tests.
- `append_signature` adds a signature to a detached-metadata dict.
- `append_x509` adds the X.509 certificate chains and the CRLs of an
  `X509Attachments` after a signature, under `X509_CHAINS_KEY` and
  `X509_CRLS_KEY`. `Signer::x509_attachments` gives the
  attachments of a signer.
- `signatures_in` reads the signature blobs of one engine from a
  detached-metadata dict, at most `MAX_SIGNATURES_PER_ENGINE`.
- `X509Check` selects the check of an X.509 certificate chain: the
  admission of an object into a repository, or the check of an object that
  is in a repository. `X509Revocation` selects the use of the CRLs at
  admission.
- `read_key_file` reads a key file, and `SignKeys` holds the keys.
- `X509Signer`, with the feature `x509`, is the trait of a signer
  with an X.509 certificate chain, for a CMS signature.
- `GpgVerifier`, with the feature `gpg`, is the GPG verifier.
  `gpg_keyring_keys` lists the keys of a keyring, and `gpg_offered_keys`
  and `gpg_merge_keyring` merge a keyring into another.

## Features

- `smol` (default): with `gpg-sign`, `GpgSigner` runs `gpg` on `smol`.
- `tokio`: with `gpg-sign`, `GpgSigner` runs `gpg` on `tokio`.
- `spki`: the spki engine with each of its key types: ECDSA P-256, ECDSA
  P-384 with SHA-256, pure Ed25519 of RFC 8032, RSA PKCS#1 v1.5 with
  SHA-256, ML-DSA-44, ML-DSA-65, and ML-DSA-87 of FIPS 204, and the 12
  parameter sets of SLH-DSA of FIPS 205. ML-DSA and SLH-DSA are hedged
  with random bytes of the operating system. The engine is `SpkiSigner`
  and `SpkiVerifier`, `spki_public_keys`, which reads the keys of a
  public key file, `spki_secret_keys`, which reads the signers of a PEM
  secret key file, and `spki_secret_key_lines`, which reads the signers
  of a file of base64 key lines. The ed25519 engine needs no feature.
- `gpg`: `GpgVerifier`, which verifies GPG signatures in the process
  with rPGP, and the keyring functions `gpg_keyring_keys`,
  `gpg_offered_keys`, and `gpg_merge_keyring`, with `GpgKey`,
  `GpgOfferedKeys`, and `MAX_KEYRING`. The feature holds no runtime.
- `gpg-sign`: `GpgSigner`, which signs with the `gpg` command. It does
  not turn on `gpg`. With `gpg`, `GpgSigner::export_public` gives the
  minimal public certificate of a signing key.
- `x509`: the trait `X509Signer`. With `spki`, also `X509SpkiSigner`, the
  spki signer with an X.509 certificate chain for a CMS signature, which
  `SpkiSigner::with_certificates` makes, `SpkiVerifier::from_certificates`,
  which trusts the keys of X.509 certificates, `X509Chain::from_pem` and
  `x509_crls`, which read a PEM file of a chain and of CRLs, and
  `X509ChainSigner`, the spki signer that carries chains and CRLs in the
  detached metadata, which `SpkiSigner::with_x509` makes. With `spki`, the
  feature also holds the path check: `X509Trust` holds the trust anchors and
  the policy of the chains, `x509_certificates` reads a PEM file of
  anchors or of intermediate certificates, and `SpkiVerifier::with_x509`
  gives the trust to a verifier, which then trusts the key of a chain that
  passes the check. `x509_chains_in` gives the chains of a dict that the
  verifier reads, and `x509_crls_in` its CRLs. `X509Trust::with_crls`
  adds the CRLs of a file, and the verifier also reads the CRLs of the
  context dicts of `Verifier::verify_metadata`. The verifier gives the
  CRLs that it selects in `VerifyOutcome::crls`, each an
  `X509KeptCrl` with the key of its signer. `x509_crl_cache_name` gives
  the names of such a CRL in a CRL cache, `x509_crl_usable` tells if the
  check uses a CRL, and `Verifier::x509_crl_cache_dirs` gives the cache
  directories that a verify can use.

## Examples

```rust
use futures_lite::future::block_on;
use ostrya_sign::{Ed25519Signer, Ed25519Verifier, Signer, Verifier};

// The key of test 1 in RFC 8032: the 32-byte seed, then the public key.
let secret = ostrya_core::base64::decode(concat!(
    "nWGxne/9WmC6hEr0kuwsxERJxWl7MmkZcDusAxyuf2DXWpgBgrEKt9VL/tPJZAc6",
    "DuFy89qmIyWvAhpo9wdRGg==",
))?;
let signer = Ed25519Signer::from_secret_key(&secret)?;
let signature = block_on(signer.sign(b"commit bytes"))?;
let verifier = Ed25519Verifier::new([&secret[32..]], Vec::<&[u8]>::new())?;
let outcome = verifier.verify(b"commit bytes", &[signature])?;
assert!(outcome.valid);
```
