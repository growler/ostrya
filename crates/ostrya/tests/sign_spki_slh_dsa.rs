//! Integration tests for commit signing with the SLH-DSA key types of the
//! spki engine.
//!
//! The keys are PKCS#8 keys with the raw key of RFC 9909, as OpenSSL 3
//! writes them, of the seeds `00 01 .. (3n - 1)`. No test makes a key.

#![cfg(feature = "sign-spki")]

mod common;

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use common::TmpDir;
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, MutableTree, Ref,
    Repo, RepoMode, SpkiSigner, SpkiVerifier, Value, base64, load_sign_keys_from, spki_secret_keys,
};
use ostrya_rt::block_on;

/// The SLH-DSA-SHA2-128f secret key in a PEM `PRIVATE KEY` block, as
/// OpenSSL 3 writes it.
const SHA2_128F_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MFICAQAwCwYJYIZIAWUDBAMVBEAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob\n\
HB0eHyAhIiMkJSYnKCkqKywtLi87VugWhH8AA4au7C4rueG1\n\
-----END PRIVATE KEY-----\n";
/// The SLH-DSA-SHA2-192f secret key in a PEM `PRIVATE KEY` block.
const SHA2_192F_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MHICAQAwCwYJYIZIAWUDBAMXBGAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob\n\
HB0eHyAhIiMkJSYnKCkqKywtLi8wMTIzNDU2Nzg5Ojs8PT4/QEFCQ0RFRkeSNszr\n\
uzqQrCRS3YneSdqxNA7AJBmihw4=\n\
-----END PRIVATE KEY-----\n";
/// The SLH-DSA-SHAKE-128f secret key in a PEM `PRIVATE KEY` block.
const SHAKE_128F_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MFICAQAwCwYJYIZIAWUDBAMbBEAAAQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRob\n\
HB0eHyAhIiMkJSYnKCkqKywtLi+pDkcVuaklwzKAF2f9eGNx\n\
-----END PRIVATE KEY-----\n";
/// The SLH-DSA-SHAKE-256f secret key in a PEM `PRIVATE KEY` block.
const SHAKE_256F_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MIGTAgEAMAsGCWCGSAFlAwQDHwSBgAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n\
GhscHR4fICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AQUJDREVGR0hJ\n\
SktMTU5PUFFSU1RVVldYWVpbXF1eX4GNfna+75ebW7+RYf3vohvQ/gv+GRV6VxGo\n\
3oqPaHjm\n\
-----END PRIVATE KEY-----\n";

/// The secret key, the `pubkey_algorithm` value, the signature length, and
/// the lowercase hex SHA-256 of the SubjectPublicKeyInfo DER of each key.
/// The SHA-256 values are the values of the DER that OpenSSL 3.6.5 writes
/// for these keys.
const KEYS: [(&str, &str, usize, &str); 4] = [
    (
        SHA2_128F_PEM,
        "slh-dsa-sha2-128f",
        17088,
        "137c57cadd50e09267705d5ff95abfb54c5cb51384132d633ca4aa16c1976eeb",
    ),
    (
        SHA2_192F_PEM,
        "slh-dsa-sha2-192f",
        35664,
        "f0254874346dc8b673901eb10e02efb206d1218e1c7e4c0a5bc2a203dd1b7d9e",
    ),
    (
        SHAKE_128F_PEM,
        "slh-dsa-shake-128f",
        17088,
        "084a56d59ac05e3ff0f7e7bbadc05f5334595cd5dbd477e2c925d78a67b81110",
    ),
    (
        SHAKE_256F_PEM,
        "slh-dsa-shake-256f",
        49856,
        "342f0d368b1f25e03c03848442941e8f87b788f2d2a613ea85e6439022fdf54f",
    ),
];

/// Returns the path of the spki fixture file `name`.
fn key_path(name: &str) -> PathBuf {
    common::fixture_root().join("../spki").join(name)
}

/// Returns the signer of the one `PRIVATE KEY` block of `pem`.
fn signer(pem: &str) -> SpkiSigner {
    let mut signers = spki_secret_keys(pem.as_bytes().to_vec(), "the key").unwrap();
    assert_eq!(signers.len(), 1);
    signers.remove(0)
}

/// Returns the signer of the one `PRIVATE KEY` block of the spki fixture
/// file `name`.
fn file_signer(name: &str) -> SpkiSigner {
    signer(&std::fs::read_to_string(key_path(name)).unwrap())
}

/// Returns the public key of `signer` in a PEM `PUBLIC KEY` block.
fn public_pem(signer: &SpkiSigner) -> String {
    let b64 = base64::encode(&signer.public_key_der());
    let mut text = "-----BEGIN PUBLIC KEY-----\n".to_owned();
    for chunk in b64.as_bytes().chunks(64) {
        text.push_str(std::str::from_utf8(chunk).unwrap());
        text.push('\n');
    }
    text.push_str("-----END PUBLIC KEY-----\n");
    text
}

/// Creates an archive repository and commits a small tree on `test/main`.
/// Returns the repository and the commit.
async fn build_committed_repo(base: &Path) -> (Repo, Checksum) {
    let src = base.join("src");
    std::fs::create_dir_all(&src).unwrap();
    std::fs::write(src.join("hello.txt"), b"hello ostrya\n").unwrap();
    let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Archive))
        .await
        .unwrap();
    let txn = repo.transaction().await.unwrap();
    let mut modifier = CommitModifier::new(
        CommitModifierFlags::CANONICAL_PERMISSIONS | CommitModifierFlags::SKIP_XATTRS,
    );
    let mut mtree = MutableTree::new();
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(
        dfd.as_fd(),
        Path::new("src"),
        &mut mtree,
        Some(&mut modifier),
    )
    .await
    .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let opts = CommitOptions {
        subject: Some("spki SLH-DSA sign fixture".to_owned()),
        timestamp: Some(1_700_000_000),
        ..CommitOptions::default()
    };
    let commit = txn.write_commit(opts, &root).await.unwrap();
    txn.set_ref(&Ref::local("test/main"), Some(&commit));
    txn.commit().await.unwrap();
    (repo, commit)
}

/// Returns a key store directory under `base` with the file `trusted.spki`
/// of the text `trusted`, and the file `revoked.spki` of the text `revoked`
/// if it is given.
fn store(base: &Path, name: &str, trusted: &str, revoked: Option<&str>) -> PathBuf {
    let dir = base.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("trusted.spki"), trusted).unwrap();
    if let Some(revoked) = revoked {
        std::fs::write(dir.join("revoked.spki"), revoked).unwrap();
    }
    dir
}

/// Returns the verifier of the key store at `dir`.
fn store_verifier(dir: &Path) -> SpkiVerifier {
    SpkiVerifier::from_sign_keys(load_sign_keys_from(&[dir], "spki").unwrap()).unwrap()
}

/// Returns the blobs under the key `key` of the detached-metadata dict `dict`.
fn blobs(dict: &Value, key: &str) -> Vec<Vec<u8>> {
    let value = dict.dict_get(key).expect("the dict holds the key");
    let array = value.as_variant().map_or(value, |(_, inner)| inner);
    array
        .as_array()
        .expect("the value is an array")
        .iter()
        .map(|blob| blob.as_bytes().expect("a blob is a byte string").to_vec())
        .collect()
}

#[test]
fn slh_dsa_keys_of_four_sets_sign_and_verify_a_commit() {
    let tmp = TmpDir::new("spki-slh-dsa-sign");
    block_on(async {
        let (repo, commit) = build_committed_repo(tmp.path()).await;
        for (secret, algorithm, length, fingerprint) in KEYS {
            repo.delete_signatures(&commit, "ostree.sign.spki", |_, _| true)
                .await
                .unwrap();
            let signer = signer(secret);
            // Two signatures of one key over one commit differ, and each of
            // them verifies.
            repo.sign_commit(&commit, &signer).await.unwrap();
            repo.sign_commit(&commit, &signer).await.unwrap();
            let dict = repo
                .read_commit_detached_metadata(&commit)
                .await
                .unwrap()
                .expect("the commit has detached metadata");
            let written = blobs(&dict, "ostree.sign.spki");
            assert_eq!(written.len(), 2, "{algorithm}");
            assert_eq!(written[0].len(), length, "{algorithm}");
            assert_eq!(written[1].len(), length, "{algorithm}");
            assert_ne!(written[0], written[1], "{algorithm}");
            let verifier = SpkiVerifier::from_pem(public_pem(&signer)).unwrap();
            let outcome = repo
                .verify_commit(&commit, &[Arc::new(verifier)])
                .await
                .unwrap();
            assert!(outcome.valid, "{algorithm}");
            assert_eq!(outcome.signatures.len(), 2);
            for info in &outcome.signatures {
                assert!(info.valid, "{algorithm}");
                assert_eq!(info.pubkey_algorithm.as_deref(), Some(algorithm));
                assert_eq!(info.fingerprint.as_deref(), Some(fingerprint));
            }
        }
    });
}

#[test]
fn a_key_store_with_an_slh_dsa_key_verifies_and_its_revocation_removes_the_key() {
    let tmp = TmpDir::new("spki-slh-dsa-store");
    let base = tmp.path();
    block_on(async {
        let (repo, commit) = build_committed_repo(base).await;
        let signer = signer(SHAKE_128F_PEM);
        repo.sign_commit(&commit, &signer).await.unwrap();
        let public = public_pem(&signer);

        let dir = store(base, "trusted", &public, None);
        let outcome = repo
            .verify_commit(&commit, &[Arc::new(store_verifier(&dir))])
            .await
            .unwrap();
        assert!(outcome.valid);
        let info = &outcome.signatures[0];
        assert_eq!(info.pubkey_algorithm.as_deref(), Some("slh-dsa-shake-128f"));
        assert_eq!(info.fingerprint.as_deref(), Some(KEYS[2].3));

        let dir = store(base, "revoked", &public, Some(&public));
        let verifier = store_verifier(&dir);
        assert!(verifier.is_empty());
        assert!(
            !repo
                .verify_commit(&commit, &[Arc::new(verifier)])
                .await
                .unwrap()
                .valid
        );
    });
}

#[test]
fn a_key_store_of_each_key_type_verifies_a_commit_of_each() {
    let tmp = TmpDir::new("spki-slh-dsa-mixed");
    let base = tmp.path();
    let mut signers = vec![
        (file_signer("p256/secret.pem"), "p256"),
        (file_signer("p384/secret.pem"), "p384"),
        (file_signer("ed25519/secret.pem"), "ed25519"),
        (file_signer("keys/rsa-2048.pem"), "rsa"),
        (file_signer("mldsa44/secret.pem"), "ml-dsa-44"),
    ];
    for (secret, algorithm, _, _) in KEYS {
        signers.push((signer(secret), algorithm));
    }
    let text: String = signers
        .iter()
        .map(|(signer, _)| public_pem(signer))
        .collect();
    let dir = store(base, "mixed", &text, None);
    block_on(async {
        let (repo, commit) = build_committed_repo(base).await;
        for (signer, algorithm) in &signers {
            repo.delete_signatures(&commit, "ostree.sign.spki", |_, _| true)
                .await
                .unwrap();
            repo.sign_commit(&commit, signer).await.unwrap();
            let outcome = repo
                .verify_commit(&commit, &[Arc::new(store_verifier(&dir))])
                .await
                .unwrap();
            assert!(outcome.valid, "{algorithm}");
            assert_eq!(
                outcome.signatures[0].pubkey_algorithm.as_deref(),
                Some(*algorithm)
            );
        }
    });
}
