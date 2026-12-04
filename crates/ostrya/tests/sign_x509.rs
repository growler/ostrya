//! The X.509 chains and CRLs that an spki signature carries in the detached
//! metadata: the writers of the port, the chain removal of
//! `Repo::delete_signatures`, the key groups, and the `ostree` tool.
//!
//! The fixtures are in `tests/fixtures/x509/`: a root, an intermediate, a
//! leaf of each key type of the spki engine, and two CRLs. The script
//! `tests/fixtures/x509/generate.sh` wrote them.
//!
//! The tests that run the `ostree` tool need a build of the tool with the
//! features `openssl` and `sign-spki` in `ostree --version`. Without such a
//! build they skip, and `OSTRYA_REQUIRE_OSTREE_SPKI` turns the skip into a
//! failure.

#![cfg(all(feature = "sign-spki", feature = "sign-x509"))]

mod common;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;

use common::{TmpDir, fixture_repo, fixture_root, ostree_supports_spki, tool_fsck};
use ostrya::sign::{SigningKey, X509_CHAINS_KEY, X509_CRLS_KEY};
use ostrya::{
    Checksum, DeltaOptions, DummySigner, Repo, Signer, SpkiSigner, SpkiVerifier, SummaryOptions,
    Type, Value, Verifier, X509Chain, X509ChainSigner, from_bytes, spki_secret_keys,
    static_delta_relative_dir, x509_crls,
};
use ostrya_rt::block_on;

/// The commit of the `archive` fixture.
const COMMIT: &str = "b3c8e8525e8a5c3409bf6e6db5f5d656da77ae76d08cbc4f8b75b71879757a89";

/// The key in the detached metadata that holds the spki signatures.
const SPKI_KEY: &str = "ostree.sign.spki";

/// Returns the commit of the `archive` fixture.
fn commit() -> Checksum {
    Checksum::from_hex(COMMIT).unwrap()
}

/// Returns the path of the X.509 fixture file `name`.
fn fixture(name: &str) -> PathBuf {
    fixture_root().join("../x509").join(name)
}

/// Returns the bytes of the X.509 fixture file `name`.
fn fixture_bytes(name: &str) -> Vec<u8> {
    std::fs::read(fixture(name)).unwrap()
}

/// Returns the signer of the leaf key of the key type `ty`.
fn leaf_signer(ty: &str) -> SpkiSigner {
    spki_secret_keys(fixture_bytes(&format!("leaf-{ty}.key.pem")), "leaf")
        .unwrap()
        .remove(0)
}

/// Returns the chain of the leaf of the key type `ty`.
fn chain(ty: &str) -> X509Chain {
    X509Chain::from_pem(&fixture_bytes(&format!("chain-{ty}.pem")), "chain").unwrap()
}

/// Returns the DER of each CRL of the fixture file `name`.
fn crls(name: &str) -> Vec<Vec<u8>> {
    x509_crls(&fixture_bytes(name), "crls").unwrap()
}

/// Returns the signer of the leaf of `ty` with its chain and the CRLs of
/// the fixture file `crl`.
fn chain_signer(ty: &str, crl: &str) -> X509ChainSigner {
    leaf_signer(ty)
        .with_x509(vec![chain(ty)], crls(crl))
        .unwrap()
}

/// Returns a verifier that trusts the leaf key of `ty` alone.
fn leaf_verifier(ty: &str) -> SpkiVerifier {
    SpkiVerifier::new([leaf_signer(ty).public_key_der()], Vec::<&[u8]>::new()).unwrap()
}

/// Copies the tree `from` to `to` with `cp -a`.
fn copy_tree(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .arg("-a")
        .arg(from)
        .arg(to)
        .status()
        .expect("run cp");
    assert!(status.success(), "cp -a {from:?} {to:?} failed");
}

/// Returns the dict of the signature file at `path`.
fn signature_file(path: &Path) -> Value {
    let ty = Type::parse("a{sv}").unwrap();
    from_bytes(&ty, &std::fs::read(path).unwrap()).unwrap()
}

/// Returns `dict` with the elements `extra` appended to the chains.
fn with_extra_chains(dict: Value, extra: Vec<Value>) -> Value {
    let Value::Array(entries) = dict else {
        panic!("not a dict");
    };
    let entries = entries
        .into_iter()
        .map(|entry| {
            let Value::Tuple(fields) = entry else {
                panic!("not an entry");
            };
            let [key, value] = <[Value; 2]>::try_from(fields).unwrap();
            if key.as_str() != Some(X509_CHAINS_KEY) {
                return Value::Tuple(vec![key, value]);
            }
            let Value::Variant(inner) = value else {
                panic!("not a variant");
            };
            let (ty, Value::Array(mut chains)) = *inner else {
                panic!("not an array");
            };
            chains.extend(extra.clone());
            Value::Tuple(vec![key, Value::variant(ty, Value::Array(chains))])
        })
        .collect();
    Value::Array(entries)
}

/// Copies the `archive` fixture to `dir/repo`, adds `config` to its
/// config, and returns the path of the copy.
fn archive_copy(dir: &Path, config: &str) -> PathBuf {
    let root = dir.join("repo");
    copy_tree(&fixture_repo("archive"), &root);
    common::add_empty_ref_dirs(&root);
    if !config.is_empty() {
        let mut text = std::fs::read_to_string(root.join("config")).unwrap();
        text.push('\n');
        text.push_str(config);
        std::fs::write(root.join("config"), text).unwrap();
    }
    root
}

/// Returns the path of the `.commitmeta` file of the fixture commit.
fn commitmeta(root: &Path) -> PathBuf {
    root.join(format!(
        "objects/{}/{}.commitmeta",
        &COMMIT[..2],
        &COMMIT[2..]
    ))
}

/// Returns the keys of the dict `dict`, in order.
fn keys(dict: &Value) -> Vec<String> {
    dict.as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_tuple().unwrap()[0].as_str().unwrap().to_owned())
        .collect()
}

/// Returns the chains under `ostrya.x509.chains` of `dict`, each as the DER of
/// its certificates. The value is a variant that holds an `aaay`.
fn chains_of(dict: &Value) -> Vec<Vec<Vec<u8>>> {
    let Some(value) = dict.dict_get(X509_CHAINS_KEY) else {
        return Vec::new();
    };
    let (ty, inner) = value.as_variant().unwrap();
    assert_eq!(ty.signature(), "aaay");
    inner
        .as_array()
        .unwrap()
        .iter()
        .map(|chain| {
            chain
                .as_array()
                .unwrap()
                .iter()
                .map(|c| c.as_bytes().unwrap().to_vec())
                .collect()
        })
        .collect()
}

/// Returns the CRLs under `ostrya.x509.crls` of `dict`. The value is a
/// variant that holds an `aay`.
fn crls_of(dict: &Value) -> Vec<Vec<u8>> {
    let Some(value) = dict.dict_get(X509_CRLS_KEY) else {
        return Vec::new();
    };
    let (ty, inner) = value.as_variant().unwrap();
    assert_eq!(ty.signature(), "aay");
    inner
        .as_array()
        .unwrap()
        .iter()
        .map(|crl| crl.as_bytes().unwrap().to_vec())
        .collect()
}

/// Returns the detached metadata of the fixture commit.
async fn detached(repo: &Repo) -> Value {
    repo.read_commit_detached_metadata(&commit())
        .await
        .unwrap()
        .unwrap()
}

/// Returns the detached metadata of the fixture commit of the repository at
/// `root`, from outside an async block.
fn detached_at(root: &Path) -> Value {
    block_on(async { detached(&Repo::open(root).await.unwrap()).await })
}

/// Returns the signature dict of the signed superblock at `path`.
fn superblock_signatures(path: &Path) -> Value {
    let bytes = std::fs::read(path).unwrap();
    let ty = Type::parse("(taya{sv})").unwrap();
    let value = from_bytes(&ty, &bytes).unwrap();
    value.as_tuple().unwrap()[2].clone()
}

/// `Repo::sign_commit` with a chain signer writes the signature, then the
/// chain and the CRLs. A second signature of the same key adds no chain and
/// no CRL. The signature of another key with another chain and another CRL
/// adds each in order.
#[test]
fn repo_sign_commit_appends_the_chain_and_the_crls() {
    let tmp = TmpDir::new("x509-repo-sign");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let p256 = chain_signer("p256", "intermediate.crl.pem");
        repo.sign_commit(&commit(), &p256).await.unwrap();
        let dict = detached(&repo).await;
        assert_eq!(keys(&dict), [SPKI_KEY, X509_CHAINS_KEY, X509_CRLS_KEY]);
        assert_eq!(chains_of(&dict), [chain("p256").certificates().to_vec()]);
        assert_eq!(crls_of(&dict), crls("intermediate.crl.pem"));

        repo.sign_commit(&commit(), &p256).await.unwrap();
        let dict = detached(&repo).await;
        assert_eq!(
            ostrya::sign::signatures_for(&dict, SPKI_KEY).unwrap().len(),
            2
        );
        assert_eq!(chains_of(&dict).len(), 1);
        assert_eq!(crls_of(&dict).len(), 1);

        let p384 = chain_signer("p384", "root.crl.pem");
        repo.sign_commit(&commit(), &p384).await.unwrap();
        let dict = detached(&repo).await;
        assert_eq!(
            chains_of(&dict),
            [
                chain("p256").certificates().to_vec(),
                chain("p384").certificates().to_vec()
            ]
        );
        assert_eq!(
            crls_of(&dict),
            [crls("intermediate.crl.pem"), crls("root.crl.pem")].concat()
        );
        assert_eq!(keys(&dict), [SPKI_KEY, X509_CHAINS_KEY, X509_CRLS_KEY]);
        // A signer with no attachments adds no key.
        repo.sign_commit(&commit(), &leaf_signer("ed25519"))
            .await
            .unwrap();
        assert_eq!(chains_of(&detached(&repo).await).len(), 2);
    });
}

/// `Transaction::sign_commit` with a chain signer writes the chain at the
/// commit of the transaction. A signature of another engine first puts the
/// new keys after its key.
#[test]
fn transaction_sign_commit_appends_the_chain() {
    let tmp = TmpDir::new("x509-txn-sign");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let txn = repo.transaction().await.unwrap();
        txn.sign_commit(&commit(), &DummySigner::new(b"k".to_vec()))
            .await
            .unwrap();
        let signer = chain_signer("ed25519", "root.crl.pem");
        txn.sign_commit(&commit(), &signer).await.unwrap();
        txn.sign_commit(&commit(), &signer).await.unwrap();
        txn.commit().await.unwrap();
        let dict = detached(&repo).await;
        assert_eq!(
            keys(&dict),
            [
                "ostree.sign.dummy",
                SPKI_KEY,
                X509_CHAINS_KEY,
                X509_CRLS_KEY
            ]
        );
        assert_eq!(chains_of(&dict), [chain("ed25519").certificates().to_vec()]);
        assert_eq!(crls_of(&dict), crls("root.crl.pem"));
        let outcome = repo
            .verify_commit(&commit(), &[Arc::new(leaf_verifier("ed25519"))])
            .await
            .unwrap();
        assert!(outcome.valid);
    });
}

/// The summaries carry the chain and the CRLs of their signer: the summary
/// at the root and the summary of an auth item, from
/// `regenerate_summaries` and from `sign_summary_all`.
#[test]
fn the_summaries_carry_the_chain_of_their_signer() {
    let tmp = TmpDir::new("x509-summary");
    let root = archive_copy(
        tmp.path(),
        "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n",
    );
    let item_sig = root.join(format!(
        "extensions/ostrya/summary/{}.sig",
        Checksum::sha256(b"anonymous")
    ));
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let p256 = chain_signer("p256", "intermediate.crl.pem");
        repo.regenerate_summaries(&SummaryOptions::default(), &[&p256])
            .await
            .unwrap();
        for file in [root.join("summary.sig"), item_sig.clone()] {
            let dict = signature_file(&file);
            assert_eq!(
                keys(&dict),
                [SPKI_KEY, X509_CHAINS_KEY, X509_CRLS_KEY],
                "{file:?}"
            );
            assert_eq!(chains_of(&dict), [chain("p256").certificates().to_vec()]);
        }
        let p384 = chain_signer("p384", "intermediate.crl.pem");
        repo.sign_summary_all(&[&p256, &p384]).await.unwrap();
        for file in [root.join("summary.sig"), item_sig.clone()] {
            let dict = signature_file(&file);
            assert_eq!(
                ostrya::sign::signatures_for(&dict, SPKI_KEY).unwrap().len(),
                3
            );
            assert_eq!(
                chains_of(&dict),
                [
                    chain("p256").certificates().to_vec(),
                    chain("p384").certificates().to_vec()
                ],
                "{file:?}"
            );
            assert_eq!(crls_of(&dict), crls("intermediate.crl.pem"));
        }
    });
}

/// The signed envelope of a static delta carries the chain and the CRLs of
/// its signer, after the signature.
#[test]
fn a_static_delta_carries_the_chain_of_its_signer() {
    let tmp = TmpDir::new("x509-delta");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let signer: Arc<dyn Signer> = Arc::new(chain_signer("rsa", "root.crl.pem"));
        let opts = DeltaOptions {
            signers: vec![signer],
            ..Default::default()
        };
        repo.generate_static_delta(None, &commit(), &opts)
            .await
            .unwrap();
        let dir = root.join(static_delta_relative_dir(None, &commit()));
        let dict = superblock_signatures(&dir.join("superblock"));
        assert_eq!(keys(&dict), [SPKI_KEY, X509_CHAINS_KEY, X509_CRLS_KEY]);
        assert_eq!(chains_of(&dict), [chain("rsa").certificates().to_vec()]);
        assert_eq!(crls_of(&dict), crls("root.crl.pem"));
        let verifier: Arc<dyn Verifier> = Arc::new(leaf_verifier("rsa"));
        let outcome = repo.verify_static_delta(&dir, &[verifier]).await.unwrap();
        assert!(outcome.valid);
    });
}

/// Returns a predicate for `delete_signatures` that selects each blob that
/// `verifier` verifies.
fn verified_by(verifier: SpkiVerifier) -> impl FnMut(&[u8], &[u8]) -> bool + Send + 'static {
    move |payload, blob| {
        verifier
            .verify(payload, &[blob.to_vec()])
            .is_ok_and(|outcome| outcome.valid)
    }
}

/// `delete_signatures` removes the chain of each removed signature, keeps the
/// chain of a leaf key that verifies a blob left, keeps each chain that does
/// not give a key, and keeps the CRLs. With the last chain gone, the key
/// goes.
#[test]
fn delete_signatures_removes_the_chain_of_a_removed_signature() {
    let tmp = TmpDir::new("x509-delete");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        repo.sign_commit(&commit(), &chain_signer("p256", "intermediate.crl.pem"))
            .await
            .unwrap();
        repo.sign_commit(&commit(), &chain_signer("p384", "root.crl.pem"))
            .await
            .unwrap();
        // A chain of another writer that gives no key: an empty chain, and a
        // chain whose first certificate is not DER.
        let dict = with_extra_chains(
            detached(&repo).await,
            vec![
                Value::Array(Vec::new()),
                Value::Array(vec![Value::Bytes(b"not DER".to_vec())]),
            ],
        );
        repo.write_commit_detached_metadata(&commit(), Some(&dict))
            .await
            .unwrap();

        let removed = repo
            .delete_signatures(&commit(), SPKI_KEY, verified_by(leaf_verifier("p256")))
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let dict = detached(&repo).await;
        assert_eq!(
            chains_of(&dict),
            [
                chain("p384").certificates().to_vec(),
                Vec::new(),
                vec![b"not DER".to_vec()]
            ]
        );
        let all_crls = [crls("intermediate.crl.pem"), crls("root.crl.pem")].concat();
        assert_eq!(crls_of(&dict), all_crls);

        // The two chains of another writer stay, so the key stays.
        let removed = repo
            .delete_signatures(&commit(), SPKI_KEY, verified_by(leaf_verifier("p384")))
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let dict = detached(&repo).await;
        assert_eq!(keys(&dict), [X509_CHAINS_KEY, X509_CRLS_KEY]);
        assert_eq!(chains_of(&dict).len(), 2);
        assert_eq!(crls_of(&dict), all_crls);
    });
}

/// With the last chain removed, the key of the chains goes and the CRLs
/// stay. A call that removes no blob writes nothing, also with an orphan
/// chain. A call of another engine removes no chain.
#[test]
fn delete_signatures_removes_the_emptied_key_and_writes_nothing_without_a_match() {
    let tmp = TmpDir::new("x509-delete-empty");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        repo.sign_commit(&commit(), &DummySigner::new(b"d".to_vec()))
            .await
            .unwrap();
        repo.sign_commit(&commit(), &chain_signer("p256", "root.crl.pem"))
            .await
            .unwrap();
        // The orphan chain of the p384 key, whose signature is not there.
        let mut dict = detached(&repo).await;
        ostrya::sign::append_x509(
            &mut dict,
            &ostrya::sign::X509Attachments::new(
                vec![chain("p384").certificates().to_vec()],
                Vec::new(),
            )
            .unwrap(),
        )
        .unwrap();
        repo.write_commit_detached_metadata(&commit(), Some(&dict))
            .await
            .unwrap();
        let before = std::fs::read(commitmeta(&root)).unwrap();

        let removed = repo
            .delete_signatures(&commit(), SPKI_KEY, |_, _| false)
            .await
            .unwrap();
        assert_eq!(removed, 0);
        assert_eq!(std::fs::read(commitmeta(&root)).unwrap(), before);

        let removed = repo
            .delete_signatures(&commit(), "ostree.sign.dummy", |_, _| true)
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let dict = detached(&repo).await;
        assert_eq!(keys(&dict), [SPKI_KEY, X509_CHAINS_KEY, X509_CRLS_KEY]);
        assert_eq!(chains_of(&dict).len(), 2);

        let removed = repo
            .delete_signatures(&commit(), SPKI_KEY, |_, _| true)
            .await
            .unwrap();
        assert_eq!(removed, 1);
        let dict = detached(&repo).await;
        assert_eq!(keys(&dict), [X509_CRLS_KEY]);
        assert_eq!(crls_of(&dict), crls("root.crl.pem"));
    });
}

/// Writes `text` to `root/name`.
fn write(root: &Path, name: &str, text: &[u8]) {
    std::fs::write(root.join(name), text).unwrap();
}

/// A key group of type `spki` with `certificate-chain-file` and `crl-file`
/// signs with its chain and its CRLs. A group with `crl-file` alone gives
/// each key the CRLs.
#[test]
fn a_key_group_signs_with_its_chain_and_its_crls() {
    let tmp = TmpDir::new("x509-key-group");
    let root = archive_copy(
        tmp.path(),
        "[ex-ostrya key \"k\"]\ntype=spki\nsecret-key-file=keys.pem\n\
         certificate-chain-file=chain.pem\ncrl-file=crl.pem\n\
         [ex-ostrya key \"c\"]\ntype=spki\nsecret-key-file=keys.pem\ncrl-file=crl.pem\n",
    );
    let keys_pem = [
        fixture_bytes("leaf-p384.key.pem"),
        fixture_bytes("leaf-p256.key.pem"),
    ]
    .concat();
    write(&root, "keys.pem", &keys_pem);
    write(&root, "chain.pem", &fixture_bytes("chain-p256.pem"));
    write(&root, "crl.pem", &fixture_bytes("intermediate.crl.pem"));
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let keys_of_group = SigningKey::from_key_group(&repo, "k").await.unwrap();
        assert_eq!(keys_of_group.len(), 2);
        let p384 = keys_of_group[0].signer().x509_attachments().unwrap();
        assert!(p384.chains().is_empty());
        assert_eq!(p384.crls(), crls("intermediate.crl.pem"));
        repo.sign_commit(&commit(), keys_of_group[1].signer())
            .await
            .unwrap();
        let dict = detached(&repo).await;
        assert_eq!(chains_of(&dict), [chain("p256").certificates().to_vec()]);
        assert_eq!(crls_of(&dict), crls("intermediate.crl.pem"));
        assert!(
            repo.has_signed_commit(&commit(), &keys_of_group[1])
                .await
                .unwrap()
        );

        let crl_only = SigningKey::from_key_group(&repo, "c").await.unwrap();
        for key in &crl_only {
            let attachments = key.signer().x509_attachments().unwrap();
            assert!(attachments.chains().is_empty());
            assert_eq!(attachments.crls(), crls("intermediate.crl.pem"));
        }
    });
}

/// Returns the refusal of the key group `k` of a copy of the `archive`
/// fixture with `group` in its config, `keys.pem` holding the p256 leaf key,
/// and `chain.pem` holding the chain of `chain_ty`.
fn key_group_refusal(group: &str, chain_ty: &str) -> String {
    let tmp = TmpDir::new("x509-key-group-refused");
    let root = archive_copy(tmp.path(), group);
    write(&root, "keys.pem", &fixture_bytes("leaf-p256.key.pem"));
    write(
        &root,
        "chain.pem",
        &fixture_bytes(&format!("chain-{chain_ty}.pem")),
    );
    write(&root, "crl.pem", &fixture_bytes("root.crl.pem"));
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        SigningKey::from_key_group(&repo, "k")
            .await
            .unwrap_err()
            .to_string()
    })
}

/// The reader of a key group refuses a chain of another key, an empty value,
/// a chain file of another form, and the two keys in a group of another
/// type.
#[test]
fn a_key_group_refuses_a_chain_of_another_key_and_a_foreign_key() {
    let spki = "[ex-ostrya key \"k\"]\ntype=spki\nsecret-key-file=keys.pem\n";
    assert_eq!(
        key_group_refusal(&format!("{spki}certificate-chain-file=chain.pem\n"), "p384"),
        "signature: [ex-ostrya key \"k\"]: the certificate chain file 'chain.pem': the key of \
         the first certificate is not the key of a PRIVATE KEY block of the group"
    );
    assert_eq!(
        key_group_refusal(&format!("{spki}certificate-chain-file=\n"), "p256"),
        "invalid format: [ex-ostrya key \"k\"] certificate-chain-file is empty"
    );
    assert_eq!(
        key_group_refusal(&format!("{spki}crl-file=\n"), "p256"),
        "invalid format: [ex-ostrya key \"k\"] crl-file is empty"
    );
    assert_eq!(
        key_group_refusal(&format!("{spki}certificate-chain-file=crl.pem\n"), "p256"),
        "signature: [ex-ostrya key \"k\"]: the certificate chain file 'crl.pem', line 1: \
         unexpected label \"X509 CRL\""
    );
    assert_eq!(
        key_group_refusal(&format!("{spki}crl-file=absent.pem\n"), "p256"),
        "signature: [ex-ostrya key \"k\"]: the CRL file 'absent.pem' does not exist"
    );
    assert_eq!(
        key_group_refusal(
            "[ex-ostrya key \"k\"]\ntype=ed25519\nsecret-key-file=keys.pem\n\
             crl-file=crl.pem\ncertificate-chain-file=chain.pem\n",
            "p256"
        ),
        "invalid format: [ex-ostrya key \"k\"] holds 'certificate-chain-file', which a key of \
         type ed25519 does not take"
    );
    assert_eq!(
        key_group_refusal(
            "[ex-ostrya key \"k\"]\ntype=gpg\ngpg-key=A\ncrl-file=crl.pem\n",
            "p256"
        ),
        "invalid format: [ex-ostrya key \"k\"] holds 'crl-file', which a key of type gpg does \
         not take"
    );
}

/// The X.509 files of the system key store follow the rules of the key
/// store. The readers take the roots in order. Under each root, they read
/// the file, then each regular file of the `.d` directory in name order.
/// They skip a symlink of the `.d` directory and an empty file. A missing
/// file or directory is not an error. A bad file of the second root refuses
/// the read, and the refusal names the file.
#[test]
fn x509_store_files_follow_the_key_store_rules() {
    use ostrya::sign::{X509Check, append_signature, append_x509};
    use ostrya::sign::{load_x509_anchors_from, load_x509_crls_from};
    use ostrya::spki::X509Trust;

    let tmp = TmpDir::new("x509-store");
    let etc = tmp.path().join("etc");
    let usr = tmp.path().join("usr");
    std::fs::create_dir_all(etc.join("trusted.x509.d")).unwrap();
    std::fs::create_dir_all(usr.join("trusted.x509.d")).unwrap();
    let roots = [etc.as_path(), usr.as_path()];
    let ders = |name: &str| ostrya::spki::x509_certificates(&fixture_bytes(name), "f").unwrap();

    // Missing files and directories add no anchor.
    assert!(load_x509_anchors_from(&roots).unwrap().is_empty());
    assert!(
        load_x509_anchors_from(&[tmp.path().join("absent").as_path()])
            .unwrap()
            .is_empty()
    );

    write(
        &usr,
        "trusted.x509.d/c.pem",
        &fixture_bytes("intermediate.pem"),
    );
    write(
        &etc,
        "trusted.x509.d/b.pem",
        &fixture_bytes("leaf-p384.pem"),
    );
    write(
        &etc,
        "trusted.x509.d/a.pem",
        &fixture_bytes("leaf-p256.pem"),
    );
    write(&etc, "trusted.x509.d/empty.pem", b"");
    write(&etc, "trusted.x509", &fixture_bytes("root.pem"));
    std::os::unix::fs::symlink(fixture("leaf-rsa.pem"), etc.join("trusted.x509.d/link.pem"))
        .unwrap();
    let expected = [
        ders("root.pem"),
        ders("leaf-p256.pem"),
        ders("leaf-p384.pem"),
        ders("intermediate.pem"),
    ]
    .concat();
    assert_eq!(load_x509_anchors_from(&roots).unwrap(), expected);

    // A bad file of the second root refuses the read and names the file.
    let bad = usr.join("trusted.x509.d/z.pem");
    std::fs::write(&bad, b"not a certificate\n").unwrap();
    let err = load_x509_anchors_from(&roots).unwrap_err();
    assert!(
        err.to_string()
            .contains(&format!("the anchor file '{}'", bad.display())),
        "{err}"
    );

    // The CRLs of the second root reach the trust: the CRL of the
    // intermediate revokes the leaf of `chain-revoked.pem`.
    let signer = leaf_signer("revoked")
        .with_x509(vec![chain("revoked")], Vec::new())
        .unwrap();
    let mut dict = Value::Array(Vec::new());
    append_signature(&mut dict, SPKI_KEY, block_on(signer.sign(b"data")).unwrap()).unwrap();
    append_x509(&mut dict, signer.x509_attachments().unwrap()).unwrap();
    let verify = |trust: X509Trust| {
        let verifier = SpkiVerifier::new(Vec::<&[u8]>::new(), Vec::<&[u8]>::new())
            .unwrap()
            .with_x509(trust, X509Check::Existing);
        verifier
            .verify_metadata(b"data", Some(&dict), &[])
            .unwrap()
            .signatures
            .remove(0)
    };
    let trust = || X509Trust::new(ders("root.pem"), ["*"]).unwrap();
    let plain = verify(load_x509_crls_from(trust(), &roots).unwrap());
    assert!(plain.valid && !plain.revoked, "{plain:?}");
    std::fs::create_dir_all(usr.join("crl.x509.d")).unwrap();
    write(
        &usr,
        "crl.x509.d/i.pem",
        &fixture_bytes("intermediate-2.crl.pem"),
    );
    let revoked = verify(load_x509_crls_from(trust(), &roots).unwrap());
    assert!(!revoked.valid && revoked.revoked, "{revoked:?}");

    // A bad CRL file of the second root refuses the read and names the file.
    let bad = usr.join("crl.x509.d/j.pem");
    std::fs::copy(fixture("crl-no-number.pem"), &bad).unwrap();
    let err = load_x509_crls_from(trust(), &roots).unwrap_err();
    assert_eq!(
        err.to_string(),
        format!(
            "signature: the CRL file '{}': x509 CRL 1: it has no cRLNumber",
            bad.display()
        )
    );
}

/// Runs the `ostree` command with `args`, and returns its output with no check
/// of the exit status.
fn tool(args: &[&str]) -> Output {
    Command::new("ostree")
        .args(args)
        .output()
        .expect("run ostree")
}

/// Returns the standard output and the standard error of `out`, for a
/// message.
fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

/// The tool verifies the signatures of the port that carry a chain, when it
/// trusts the leaf key: the commit, the static delta, and the summary. The
/// tool fsck passes. The tool signs the commit again and keeps the chains
/// and the CRLs. A pull of the tool copies the `.commitmeta` byte for byte
/// and verifies the spki signature.
#[test]
fn the_tool_verifies_a_signature_with_a_chain_by_its_leaf_key() {
    let tmp = TmpDir::new("x509-tool");
    let root = archive_copy(tmp.path(), "");
    block_on(async {
        let repo = Repo::open(&root).await.unwrap();
        let signer: Arc<dyn Signer> = Arc::new(chain_signer("p256", "intermediate.crl.pem"));
        repo.sign_commit(&commit(), &*signer).await.unwrap();
        let opts = DeltaOptions {
            signers: vec![signer.clone()],
            ..Default::default()
        };
        repo.generate_static_delta(None, &commit(), &opts)
            .await
            .unwrap();
        repo.regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        repo.sign_summary(&*signer).await.unwrap();
    });
    if !ostree_supports_spki() {
        eprintln!("skipping: the installed `ostree` carries no spki engine");
        return;
    }
    let repo_arg = format!("--repo={}", root.display());
    for (ty, trusted) in [("p256", true), ("p384", false)] {
        let keys_arg = format!(
            "--keys-file={}",
            fixture(&format!("leaf-{ty}.pub.pem")).display()
        );
        let want = Some(if trusted { 0 } else { 1 });
        let out = tool(&[
            &repo_arg, "sign", "--verify", "-s", "spki", &keys_arg, COMMIT,
        ]);
        assert_eq!(
            out.status.code(),
            want,
            "sign --verify {ty}: {}",
            text(&out)
        );
        let out = tool(&[
            &repo_arg,
            "static-delta",
            "verify",
            "--sign-type=spki",
            &keys_arg,
            COMMIT,
        ]);
        assert_eq!(
            out.status.code(),
            want,
            "static-delta verify {ty}: {}",
            text(&out)
        );
    }
    tool_fsck(&root);

    // The summary, through a remote of a client repository.
    let client = tmp.path().join("client");
    let client_arg = format!("--repo={}", client.display());
    let out = tool(&[&client_arg, "init", "--mode=archive"]);
    assert!(out.status.success(), "init: {}", text(&out));
    let url = format!("file://{}", root.display());
    let verification = format!(
        "--set=verification-spki-file={}",
        fixture("leaf-p256.pub.pem").display()
    );
    let out = tool(&[
        &client_arg,
        "remote",
        "add",
        "--set=gpg-verify=false",
        "--set=gpg-verify-summary=false",
        "--set=sign-verify-summary=true",
        "--set=sign-verify=spki",
        &verification,
        "origin",
        &url,
    ]);
    assert!(out.status.success(), "remote add: {}", text(&out));
    let out = tool(&[&client_arg, "remote", "summary", "origin"]);
    assert!(out.status.success(), "remote summary: {}", text(&out));

    // A pull copies the `.commitmeta` and verifies its spki signature.
    let out = tool(&[
        &client_arg,
        "pull",
        "--disable-static-deltas",
        "origin",
        "test/main",
    ]);
    assert!(out.status.success(), "pull: {}", text(&out));
    assert_eq!(
        std::fs::read(commitmeta(&client)).unwrap(),
        std::fs::read(commitmeta(&root)).unwrap()
    );

    // The tool appends its signature and keeps the two keys.
    let before = detached_at(&root);
    let keys_arg = format!("--keys-file={}", fixture("leaf-p384.key.pem").display());
    let out = tool(&[&repo_arg, "sign", "-s", "spki", &keys_arg, COMMIT]);
    assert!(out.status.success(), "sign: {}", text(&out));
    let after = detached_at(&root);
    assert_eq!(keys(&after), keys(&before));
    assert_eq!(chains_of(&after), chains_of(&before));
    assert_eq!(crls_of(&after), crls_of(&before));
    assert_eq!(
        ostrya::sign::signatures_for(&after, SPKI_KEY)
            .unwrap()
            .len(),
        2
    );
}
