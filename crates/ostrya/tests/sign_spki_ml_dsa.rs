//! Integration tests for commit signing with the ML-DSA key types of the spki
//! engine.
//!
//! The keys are PKCS#8 keys in the form `seed` of RFC 9881, with the seed
//! `00 01 .. 1f`. No test makes a key.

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

/// The ML-DSA-44 secret key in a PEM `PRIVATE KEY` block, as OpenSSL 3
/// writes it.
const ML_DSA_44_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MDQCAQAwCwYJYIZIAWUDBAMRBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n\
GhscHR4f\n\
-----END PRIVATE KEY-----\n";
/// The ML-DSA-65 secret key in a PEM `PRIVATE KEY` block.
const ML_DSA_65_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MDQCAQAwCwYJYIZIAWUDBAMSBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n\
GhscHR4f\n\
-----END PRIVATE KEY-----\n";
/// The ML-DSA-87 secret key in a PEM `PRIVATE KEY` block.
const ML_DSA_87_PEM: &str = "-----BEGIN PRIVATE KEY-----\n\
MDQCAQAwCwYJYIZIAWUDBAMTBCKAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZ\n\
GhscHR4f\n\
-----END PRIVATE KEY-----\n";

/// The secret key, the `pubkey_algorithm` value, the signature length, and
/// the lowercase hex SHA-256 of the SubjectPublicKeyInfo DER of each key.
/// The SHA-256 values are the values of the DER that OpenSSL 3.6.5 writes
/// for these keys.
const KEYS: [(&str, &str, usize, &str); 3] = [
    (
        ML_DSA_44_PEM,
        "ml-dsa-44",
        2420,
        "837832708c5236d951581f1fddf2b79991b3424a0486d16da1ddad0fd69701be",
    ),
    (
        ML_DSA_65_PEM,
        "ml-dsa-65",
        3309,
        "b8b62131bfbe84433efb2273d7f5b87f7a22854a2cfd366fc2aead86d837c52d",
    ),
    (
        ML_DSA_87_PEM,
        "ml-dsa-87",
        4627,
        "07e57c4f14dbad1267f621ec3777b4e2e6c4fbc4c22fbb87510ff8e0b3c6a642",
    ),
];

/// Returns the path of the key fixture file `name`.
fn key_path(name: &str) -> PathBuf {
    common::fixture_root().join("../spki/keys").join(name)
}

/// Returns the signer of the one `PRIVATE KEY` block of `pem`.
fn signer(pem: &str) -> SpkiSigner {
    let mut signers = spki_secret_keys(pem.as_bytes().to_vec(), "the key").unwrap();
    assert_eq!(signers.len(), 1);
    signers.remove(0)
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
        subject: Some("spki ML-DSA sign fixture".to_owned()),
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
fn ml_dsa_keys_of_each_set_sign_and_verify_a_commit() {
    let tmp = TmpDir::new("spki-ml-dsa-sign");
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
fn a_key_store_with_an_ml_dsa_key_verifies_and_its_revocation_removes_the_key() {
    let tmp = TmpDir::new("spki-ml-dsa-store");
    let base = tmp.path();
    block_on(async {
        let (repo, commit) = build_committed_repo(base).await;
        let signer = signer(ML_DSA_65_PEM);
        repo.sign_commit(&commit, &signer).await.unwrap();
        let public = public_pem(&signer);

        let dir = store(base, "trusted", &public, None);
        let outcome = repo
            .verify_commit(&commit, &[Arc::new(store_verifier(&dir))])
            .await
            .unwrap();
        assert!(outcome.valid);
        let info = &outcome.signatures[0];
        assert_eq!(info.pubkey_algorithm.as_deref(), Some("ml-dsa-65"));
        assert_eq!(info.fingerprint.as_deref(), Some(KEYS[1].3));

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
    let tmp = TmpDir::new("spki-ml-dsa-mixed");
    let base = tmp.path();
    // A P-256 key and an Ed25519 key, base64 of the PKCS#8 DER.
    let p256 = SpkiSigner::from_base64(concat!(
        "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg2L708EsnnzHER0SYasMNIUcG",
        "v63QapC/3kVsoPerzKGhRANCAATxfzfHKUPeJtyLTGMUoxHhvBS1NT9guWhUQPGiZRLZIcB8Wc3",
        "csdVU1iOiTRmbZGKJTtekOdEAbVRrx5HxIpst",
    ))
    .unwrap();
    let ed25519 =
        SpkiSigner::from_base64("MC4CAQAwBQYDK2VwBCIEIJ1hsZ3v/VpguoRK9JLsLMREScVpezJpGXA7rAMcrn9g")
            .unwrap();
    let rsa = spki_secret_keys(std::fs::read(key_path("rsa-2048.pem")).unwrap(), "rsa")
        .unwrap()
        .remove(0);
    let mut signers = vec![(p256, "p256"), (ed25519, "ed25519"), (rsa, "rsa")];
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
