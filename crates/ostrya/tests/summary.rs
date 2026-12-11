//! Tests of summary generation, signing, and verification.
//!
//! The tests compare the summary bytes with golden summaries that the
//! `ostree` command wrote for the same repositories. `generate.sh` writes the
//! fixtures `tests/fixtures/generated/summary` and `summary-collection`. The
//! `ostree` command writes a wall-clock `ostree.summary.last-modified`, and
//! `generate.sh` patches that value in each golden summary to a fixed epoch.
//! ostrya writes the same epoch, so the comparison is deterministic.
//!
//! The collection fixture holds the repository in its state before the first
//! summary, so ostrya generates the `ostree-metadata` anchor commit itself.
//! The test compares its checksum with the checksum that the `ostree` command
//! wrote.

mod common;

use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use common::modes::{ALL_MODES, build_tree, repo_of};
use common::{ThreadRecorder, TmpDir, anyone, fixture_root, read_access};
#[cfg(target_os = "linux")]
use common::{ostree_available, ostree_supports_ed25519};
use ostrya::base64;
use ostrya::{
    AdvertisedDelta, Checksum, DeltaOptions, Ed25519Signer, Ed25519Verifier, Ref, RefSelector,
    Repo, RepoMode, Summary, SummaryOptions, Value,
};
use ostrya_rt::block_on;

/// The fixed epoch in the `last-modified` value of both golden summaries.
///
/// `generate.sh` patches this epoch into the golden summaries. It is also the
/// timestamp of the collection anchor commit.
const FIXED_EPOCH: u64 = 1_700_000_000;
/// The collection id of the `summary-collection` fixture.
const COLLECTION_ID: &str = "org.ostrya.Test";
/// The `ostree-metadata` anchor commit of the collection fixture.
///
/// The `ostree` command wrote this commit in the first generation, with no
/// parent and with the timestamp `FIXED_EPOCH`.
const ANCHOR_COMMIT: &str = "04fd8792152380dd12ef240cda008ef098407791011c01b3dd4f75f9964d6068";

/// A fixed ed25519 keypair for sign and verify round trips.
///
/// The keypair comes from `sign_ed25519.rs`.
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";

/// Copies a directory tree with its attributes (`cp -a`).
fn copy_tree(from: &Path, to: &Path) {
    let status = Command::new("cp")
        .args(["-a"])
        .arg(from)
        .arg(to)
        .status()
        .expect("run cp");
    assert!(status.success(), "cp -a {from:?} {to:?} failed");
}

/// Copies the `repo/` of a fixture into a new writable temp directory.
///
/// Returns the temp directory and the path of the copy.
fn writable_fixture(fixture: &str, tag: &str) -> (TmpDir, std::path::PathBuf) {
    let tmp = TmpDir::new(tag);
    let repo = tmp.path().join("repo");
    copy_tree(&fixture_root().join(fixture).join("repo"), &repo);
    (tmp, repo)
}

#[test]
fn plain_summary_is_byte_identical_to_the_tool() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-plain");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();

        let got = repo.read_summary().await.unwrap().expect("summary written");
        let want = std::fs::read(fixture_root().join("summary").join("summary")).unwrap();
        assert_eq!(
            got, want,
            "the port's summary must be byte-identical to the tool's"
        );
    });
}

#[test]
fn regenerate_removes_a_stale_signature() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-stale-sig");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        repo.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        assert!(repo.read_summary_signature().await.unwrap().is_some());

        // A new summary makes the old signature invalid, so regeneration
        // removes it.
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        assert!(
            repo.read_summary_signature().await.unwrap().is_none(),
            "regeneration must drop a stale summary.sig"
        );
    });
}

#[test]
fn collection_summary_and_anchor_match_the_tool() {
    let (_tmp, repo_dir) = writable_fixture("summary-collection", "summary-collection");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        assert_eq!(repo.config().collection_id(), Some(COLLECTION_ID));

        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: Some(FIXED_EPOCH),
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();

        // ostrya generated the anchor commit. Its checksum matches the commit
        // that the `ostree` command wrote.
        let anchor = repo
            .resolve_rev("ostree-metadata", false)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            anchor.to_hex(),
            ANCHOR_COMMIT,
            "the ostree-metadata anchor commit must match the tool's"
        );

        let got = repo.read_summary().await.unwrap().expect("summary written");
        let want =
            std::fs::read(fixture_root().join("summary-collection").join("summary")).unwrap();
        assert_eq!(
            got, want,
            "the port's collection summary must be byte-identical to the tool's"
        );
    });
}

#[test]
fn sign_and_verify_round_trip() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-sign");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();

        repo.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();

        let public = base64::decode(PUBLIC_B64).unwrap();
        let trusted = Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap();
        let outcome = repo.verify_summary(&[Arc::new(trusted)]).await.unwrap();
        assert!(outcome.valid, "a signed summary must verify with the key");

        let wrong = Ed25519Verifier::new([vec![0u8; 32]], Vec::<Vec<u8>>::new()).unwrap();
        let outcome = repo.verify_summary(&[Arc::new(wrong)]).await.unwrap();
        assert!(!outcome.valid, "a foreign key must not verify the summary");
    });
}

/// The verification of the summary reads at most 64 signatures under the key
/// of one engine. A summary with 64 signatures of the trusted key verifies. A
/// 65th signature fails the verification.
#[test]
fn a_summary_with_more_than_64_signatures_of_one_engine_is_refused() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-sign-limit");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let public = base64::decode(PUBLIC_B64).unwrap();
        let trusted: Arc<dyn ostrya::Verifier> =
            Arc::new(Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap());
        repo.sign_summary_all(&[&signer as &dyn ostrya::Signer; 64])
            .await
            .unwrap();
        let outcome = repo
            .verify_summary(std::slice::from_ref(&trusted))
            .await
            .unwrap();
        assert!(outcome.valid);
        assert_eq!(outcome.signatures.len(), 64);

        repo.sign_summary(&signer).await.unwrap();
        let err = repo
            .verify_summary(std::slice::from_ref(&trusted))
            .await
            .unwrap_err();
        assert!(
            matches!(&err, ostrya::Error::Signature(m)
                if m == "the signature dict holds more than 64 signatures under \
                         'ostree.sign.ed25519'"),
            "{err}"
        );
    });
}

/// `Repo::verify_summary` runs the verifiers on the blocking pool, so a
/// verifier that works in the call does not hold the async executor.
#[test]
fn verify_summary_runs_the_verifiers_on_the_blocking_pool() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-pool");
    let recorder = ThreadRecorder::new("ostree.sign.ed25519");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        repo.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        let outcome = repo
            .verify_summary(&[Arc::new(recorder.clone())])
            .await
            .unwrap();
        assert!(outcome.valid);
    });
    recorder.assert_one_foreign_call();
}

/// The gate in the reverse direction: the `ostree` command verifies a summary
/// that ostrya generated and signed.
///
/// `sign_and_verify_round_trip` tests the refusal of a wrong key with the
/// `verify_summary` of ostrya. The `ostree` command keeps a summary cache. A
/// second verification under a different key in the same test is then not
/// reliable, so this test does not assert it.
#[cfg(target_os = "linux")]
#[test]
fn tool_verifies_a_port_signed_summary() {
    if !ostree_supports_ed25519() {
        eprintln!("skipping: ostree tool has no ed25519 engine");
        return;
    }
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-tool-verify");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        repo.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
    });

    let url = format!("file://{}", repo_dir.display());
    let add = |name: &str, key: &str| {
        let status = Command::new("ostree")
            .arg(format!("--repo={}", repo_dir.display()))
            .args(["remote", "add", name, &url, "--no-gpg-verify"])
            .arg(format!("--sign-verify=ed25519=inline:{key}"))
            .status()
            .expect("run ostree remote add");
        assert!(status.success(), "ostree remote add {name} failed");
    };
    let remote_summary = |name: &str| {
        Command::new("ostree")
            .arg(format!("--repo={}", repo_dir.display()))
            .args(["remote", "summary", name])
            .output()
            .expect("run ostree remote summary")
            .status
            .success()
    };

    add("good", PUBLIC_B64);
    assert!(
        remote_summary("good"),
        "the tool must verify a summary the port signed"
    );
}

/// A repository that holds static deltas advertises them in its summary.
///
/// `ostree.static-deltas` maps the name of each delta to the SHA-256 of its
/// superblock. The key is between `tombstone-commits` and `indexed-deltas`.
/// The `ostree` command was observed to write the key at this position.
#[test]
fn the_summary_advertises_the_deltas_the_repository_holds() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-deltas");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();

        // Without a delta the key is absent.
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        let bytes = repo.read_summary().await.unwrap().unwrap();
        let summary = Summary::parse(&bytes).unwrap();
        assert!(summary.metadata_value("ostree.static-deltas").is_none());
        assert_eq!(summary.static_deltas().unwrap(), []);

        // One delta of each shape: from scratch, and from a source commit.
        let refs = repo.list_refs(None).await.unwrap();
        let (_, to) = refs.first().expect("the fixture holds a ref");
        let (_, from) = refs.get(1).expect("the fixture holds a second ref");
        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        let scratch_dir = repo.generate_static_delta(None, to, &opts).await.unwrap();
        let from_to_dir = repo
            .generate_static_delta(Some(from), to, &opts)
            .await
            .unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();

        let bytes = repo.read_summary().await.unwrap().unwrap();
        let summary = Summary::parse(&bytes).unwrap();
        let map = summary
            .metadata_value("ostree.static-deltas")
            .expect("the summary advertises the deltas");
        // The map names each delta of the repository under the digest of its
        // own superblock.
        let advertised = |name: &str| {
            map.dict_get(name)
                .and_then(Value::as_variant)
                .and_then(|(_, value)| value.as_bytes())
                .unwrap_or_else(|| panic!("the map must name delta {name}"))
        };
        let digest_of = |dir: &Path| {
            let superblock = std::fs::read(repo_dir.join(dir).join("superblock")).unwrap();
            Checksum::sha256(&superblock)
        };
        assert_eq!(
            advertised(&to.to_hex()),
            digest_of(&scratch_dir).as_bytes(),
            "the map must carry the from-scratch delta's superblock digest"
        );
        assert_eq!(
            advertised(&format!("{}-{}", from.to_hex(), to.to_hex())),
            digest_of(&from_to_dir).as_bytes(),
            "the map must carry the from-to delta's superblock digest"
        );

        // The parsed map gives the same two deltas, in delta-name order.
        let mut expected = vec![
            AdvertisedDelta {
                from: None,
                to: *to,
                superblock: digest_of(&scratch_dir),
            },
            AdvertisedDelta {
                from: Some(*from),
                to: *to,
                superblock: digest_of(&from_to_dir),
            },
        ];
        expected.sort_by_key(|delta| match delta.from {
            Some(from) => format!("{}-{}", from.to_hex(), delta.to.to_hex()),
            None => delta.to.to_hex(),
        });
        assert_eq!(summary.static_deltas().unwrap(), expected);

        // The neighbors of the key: the entries appear in the order that byte
        // identity needs.
        let keys: Vec<String> = match &summary.metadata {
            Value::Array(entries) => entries
                .iter()
                .filter_map(|entry| match entry {
                    Value::Tuple(fields) => fields.first()?.as_str().map(str::to_owned),
                    _ => None,
                })
                .collect(),
            other => panic!("the summary metadata is not a dict: {other:?}"),
        };
        let position = |key: &str| keys.iter().position(|k| k == key).expect(key);
        assert!(
            position("ostree.summary.tombstone-commits") < position("ostree.static-deltas")
                && position("ostree.static-deltas") < position("ostree.summary.indexed-deltas"),
            "{keys:?}"
        );
    });
}

/// The `ostree` command reads the delta map that ostrya wrote.
///
/// This interoperability is the purpose of the advertisement: a fetcher finds
/// the deltas through the map.
#[cfg(target_os = "linux")]
#[test]
fn the_tool_reads_the_port_written_delta_map() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-deltas-tool");
    let to = block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = repo.list_refs(None).await.unwrap();
        let (_, to) = *refs.first().expect("the fixture holds a ref");
        repo.generate_static_delta(
            None,
            &to,
            &DeltaOptions {
                timestamp: Some(FIXED_EPOCH),
                ..DeltaOptions::default()
            },
        )
        .await
        .unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH),
            metadata_commit_timestamp: None,
            additional_metadata: Vec::new(),
            auth_items_only: false,
            root_summary_only: false,
        })
        .await
        .unwrap();
        to
    });

    let printed = Command::new("ostree")
        .arg(format!("--repo={}", repo_dir.display()))
        .args(["summary", "--print-metadata-key=ostree.static-deltas"])
        .output()
        .expect("run ostree summary");
    assert!(
        printed.status.success(),
        "the tool must read the port's summary: {}",
        String::from_utf8_lossy(&printed.stderr)
    );
    let text = String::from_utf8_lossy(&printed.stdout);
    assert!(
        text.contains(&to.to_hex()),
        "the tool must list the delta the port advertised: {text}"
    );
}

/// Returns a caller key paired with a string variant.
fn string_entry(key: &str, value: &str) -> (String, Value) {
    (
        key.to_owned(),
        Value::variant(ostrya::Type::Str, Value::Str(value.to_owned())),
    )
}

/// Returns the keys of the global metadata dict of a summary, in stored order.
fn metadata_keys(summary: &Summary) -> Vec<String> {
    summary
        .metadata
        .as_array()
        .expect("the summary metadata is a dict")
        .iter()
        .filter_map(|entry| entry.as_tuple()?.first()?.as_str().map(str::to_owned))
        .collect()
}

/// Regenerates the summary of `repo` at the fixed epoch and parses it.
///
/// `added` gives the caller keys.
async fn regenerate_with(repo: &Repo, added: Vec<(String, Value)>) -> Summary {
    repo.regenerate_summary(&SummaryOptions {
        last_modified: Some(FIXED_EPOCH),
        metadata_commit_timestamp: Some(FIXED_EPOCH),
        additional_metadata: added,
        auth_items_only: false,
        root_summary_only: false,
    })
    .await
    .unwrap();
    Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap()
}

/// The caller keys come after the standard entries, in first-occurrence order.
///
/// - A repeated key keeps its first position and its last value.
/// - The summary keeps the empty key.
/// - If the writer writes a key in the same run, the key keeps the value of
///   the writer.
#[test]
fn caller_metadata_follows_the_standard_entries() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-added");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let summary = regenerate_with(
            &repo,
            vec![
                string_entry("b", "first"),
                string_entry("ostree.summary.mode", "x"),
                string_entry("", "empty"),
                string_entry("a", "only"),
                string_entry("b", "last"),
                string_entry("ostree.summary.last-modified", "y"),
            ],
        )
        .await;
        assert_eq!(
            metadata_keys(&summary),
            [
                "ostree.summary.mode",
                "ostree.summary.last-modified",
                "ostree.summary.tombstone-commits",
                "ostree.summary.indexed-deltas",
                "b",
                "",
                "a",
            ]
        );
        let text = |key: &str| {
            summary
                .metadata_value(key)
                .and_then(Value::as_str)
                .map(str::to_owned)
        };
        assert_eq!(text("b").as_deref(), Some("last"));
        assert_eq!(text("").as_deref(), Some("empty"));
        assert_eq!(text("ostree.summary.mode").as_deref(), Some("archive-z2"));
        assert_eq!(
            summary
                .metadata_value("ostree.summary.last-modified")
                .and_then(Value::as_u64)
                .map(u64::swap_bytes),
            Some(FIXED_EPOCH)
        );
    });
}

/// The summary keeps a caller key that the writer does not write in this run.
///
/// This is true for each key name. The test uses `ostree.summary.expires`, and
/// `ostree.static-deltas` in a repository that holds no delta.
#[test]
fn caller_metadata_keeps_keys_the_writer_does_not_write() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-added-kept");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let expires = (
            "ostree.summary.expires".to_owned(),
            Value::variant(ostrya::Type::U64, Value::U64(9)),
        );
        let summary = regenerate_with(
            &repo,
            vec![expires, string_entry("ostree.static-deltas", "none")],
        )
        .await;
        assert_eq!(
            summary
                .metadata_value("ostree.summary.expires")
                .and_then(Value::as_u64),
            Some(9)
        );
        assert_eq!(
            summary
                .metadata_value("ostree.static-deltas")
                .and_then(Value::as_str),
            Some("none")
        );
    });
}

/// A regeneration refuses a caller value that is not a variant before it
/// writes.
///
/// The summary does not change, and the collection anchor commit does not
/// advance.
#[test]
fn caller_metadata_that_is_no_variant_is_refused_first() {
    let (_tmp, repo_dir) = writable_fixture("summary-collection", "summary-added-bad");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        regenerate_with(&repo, Vec::new()).await;
        let before = repo.read_summary().await.unwrap();
        let anchor = repo.resolve_rev("ostree-metadata", false).await.unwrap();

        let err = repo
            .regenerate_summary(&SummaryOptions {
                last_modified: Some(FIXED_EPOCH + 1),
                metadata_commit_timestamp: Some(FIXED_EPOCH + 1),
                additional_metadata: vec![("bare".to_owned(), Value::U32(1))],
                auth_items_only: false,
                root_summary_only: false,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ostrya::Error::InvalidFormat(_)), "{err}");
        assert!(err.to_string().contains("'bare'"), "{err}");
        assert_eq!(repo.read_summary().await.unwrap(), before);
        assert_eq!(
            repo.resolve_rev("ostree-metadata", false).await.unwrap(),
            anchor
        );
    });
}

/// With no caller keys, the summary is byte-identical to the golden summary.
///
/// This is true for the plain fixture and for the collection fixture. The
/// `ostree` command wrote both golden summaries.
#[test]
fn no_caller_metadata_keeps_the_golden_bytes() {
    for fixture in ["summary", "summary-collection"] {
        let (_tmp, repo_dir) = writable_fixture(fixture, "summary-added-none");
        block_on(async {
            let repo = Repo::open(&repo_dir).await.unwrap();
            regenerate_with(&repo, Vec::new()).await;
            let got = repo.read_summary().await.unwrap().unwrap();
            let want = std::fs::read(fixture_root().join(fixture).join("summary")).unwrap();
            assert_eq!(got, want, "{fixture}");
        });
    }
}

/// In a collection repository, a regeneration refuses a caller key before it
/// writes.
///
/// The `ostree` command copies the caller keys into the `ostree-metadata`
/// anchor commit. ostrya does not reproduce this copy, so it refuses the key
/// and writes no anchor that differs from the anchor of the `ostree` command.
/// The summary, its signature, and the anchor ref do not change.
#[test]
fn caller_metadata_in_a_collection_repository_is_refused() {
    let (_tmp, repo_dir) = writable_fixture("summary-collection", "summary-added-collection");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        regenerate_with(&repo, Vec::new()).await;
        repo.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        let summary = repo.read_summary().await.unwrap();
        let signature = std::fs::read(repo_dir.join("summary.sig")).unwrap();
        let anchor = repo.resolve_rev("ostree-metadata", false).await.unwrap();

        let err = repo
            .regenerate_summary(&SummaryOptions {
                last_modified: Some(FIXED_EPOCH + 1),
                metadata_commit_timestamp: Some(FIXED_EPOCH + 1),
                additional_metadata: vec![string_entry("k", "v")],
                auth_items_only: false,
                root_summary_only: false,
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ostrya::Error::Unsupported(_)), "{err}");
        assert_eq!(repo.read_summary().await.unwrap(), summary);
        assert_eq!(
            std::fs::read(repo_dir.join("summary.sig")).unwrap(),
            signature
        );
        assert_eq!(
            repo.resolve_rev("ostree-metadata", false).await.unwrap(),
            anchor
        );
    });
}

/// A signer that refuses to sign, for the test of a failed batch.
struct RefusingSigner;

impl ostrya::Signer for RefusingSigner {
    fn name(&self) -> &str {
        "ed25519"
    }

    fn metadata_key(&self) -> &str {
        "ostree.sign.ed25519"
    }

    fn sign<'a>(&'a self, _: &'a [u8]) -> ostrya::SignFuture<'a> {
        Box::pin(async { Err(ostrya::sign::Error::Signature("refused".into())) })
    }
}

/// One batch of signers writes the same `summary.sig` as one call for each
/// signer.
///
/// The batch signs in slice order. The entry of the dummy engine keeps the
/// position of its first signature.
#[test]
fn sign_summary_all_writes_what_one_call_per_signer_writes() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-sign-all");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        regenerate_with(&repo, Vec::new()).await;
        let ed25519 = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        let dummy = ostrya::DummySigner::new("dummy-key");
        let signers: [&dyn ostrya::Signer; 3] = [&dummy, &ed25519, &ed25519];
        for signer in signers {
            repo.sign_summary(signer).await.unwrap();
        }
        let one_by_one = std::fs::read(repo_dir.join("summary.sig")).unwrap();

        regenerate_with(&repo, Vec::new()).await;
        repo.sign_summary_all(&signers).await.unwrap();
        let batch = std::fs::read(repo_dir.join("summary.sig")).unwrap();
        assert_eq!(batch, one_by_one);

        // An empty batch writes nothing.
        repo.sign_summary_all(&[]).await.unwrap();
        assert_eq!(std::fs::read(repo_dir.join("summary.sig")).unwrap(), batch);
    });
}

/// If a signer fails in the middle of a batch, `summary.sig` does not change.
///
/// The batch writes the file one time, after it makes all signatures.
#[test]
fn sign_summary_all_writes_nothing_when_a_signer_fails() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-sign-all-fail");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        regenerate_with(&repo, Vec::new()).await;
        let ed25519 = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        repo.sign_summary(&ed25519).await.unwrap();
        let before = std::fs::read(repo_dir.join("summary.sig")).unwrap();

        let err = repo
            .sign_summary_all(&[&ed25519, &RefusingSigner, &ed25519])
            .await
            .unwrap_err();
        assert!(matches!(err, ostrya::Error::Signature(_)), "{err}");
        assert_eq!(std::fs::read(repo_dir.join("summary.sig")).unwrap(), before);
    });
}

/// Copies the collection fixture and sets `lock-timeout-secs=0` in its config.
fn collection_fixture_with_no_wait(tag: &str) -> (TmpDir, std::path::PathBuf) {
    let (tmp, repo_dir) = writable_fixture("summary-collection", tag);
    let config = repo_dir.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("lock-timeout-secs=0\n");
    std::fs::write(&config, text).unwrap();
    (tmp, repo_dir)
}

/// If no guard is held, a regeneration at `lock-timeout-secs=0` takes both
/// locks at the first attempt and refreshes the anchor.
#[test]
fn a_regeneration_with_no_guard_takes_its_locks_at_once() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("summary-no-wait");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        let anchor = repo
            .resolve_ref_tip(&Ref::local("ostree-metadata"))
            .await
            .unwrap();
        assert!(anchor.is_some(), "the anchor was written");
        assert!(repo_dir.join("summary").exists());
    });
}

/// A regeneration waits for a held `UpdateGuard`.
///
/// At `lock-timeout-secs=0`, it fails with `LockTimeout` and writes no
/// summary, no anchor, and no ref.
#[test]
fn a_regeneration_waits_for_a_held_guard() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("summary-guard");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = common::file_inventory(&repo_dir, "refs");
        let objects = common::file_inventory(&repo_dir, "objects");
        let guard = repo.begin_update().await.unwrap();

        let err = repo
            .regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap_err();
        assert!(
            matches!(err, ostrya::Error::LockTimeout { secs: 0 }),
            "{err}"
        );
        assert!(!repo_dir.join("summary").exists(), "no summary written");
        assert_eq!(common::file_inventory(&repo_dir, "refs"), refs);
        assert_eq!(common::file_inventory(&repo_dir, "objects"), objects);

        guard.finish().await.unwrap();
        repo.regenerate_summary(&SummaryOptions::default())
            .await
            .unwrap();
        assert!(repo_dir.join("summary").exists());
    });
}

/// A regeneration refuses a caller value that the dict cannot hold before it
/// takes a lock, so a held guard does not delay the refusal.
#[test]
fn a_refusal_comes_before_the_locks() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("summary-guard-refusal");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let guard = repo.begin_update().await.unwrap();
        let err = repo
            .regenerate_summary(&SummaryOptions {
                additional_metadata: vec![("bare".to_owned(), Value::U32(1))],
                ..SummaryOptions::default()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ostrya::Error::InvalidFormat(_)), "{err}");
        guard.finish().await.unwrap();
    });
}

/// Returns the names of the refs that a ref listing holds, in stored order.
fn listed_names(listing: &[u8]) -> Vec<String> {
    Summary::parse(listing)
        .unwrap()
        .refs
        .into_iter()
        .map(|entry| entry.name)
        .collect()
}

/// Asserts that `bytes` are in normal form, so two equal values in such
/// bytes have equal bytes.
fn assert_normal_form(bytes: &[u8]) {
    let ty = ostrya::Type::parse("(a(s(taya{sv}))a{sv})").unwrap();
    let value = ostrya::from_bytes(&ty, bytes).unwrap();
    assert_eq!(ostrya_core::to_bytes(&ty, &value).unwrap(), bytes);
}

/// Adds the refs `a/b`, `a/bc`, `a/c/d`, `ab`, `x/y`, and the alias `x/al` of
/// `a/b` to the `summary` fixture. Returns the commits of `main` and `other`.
async fn add_prefix_refs(repo: &Repo) -> (Checksum, Checksum) {
    let refs = repo.list_refs(None).await.unwrap();
    let (main, other) = (refs[0].1, refs[1].1);
    assert_eq!((refs[0].0.as_str(), refs[1].0.as_str()), ("main", "other"));
    for (name, commit) in [
        ("a/b", main),
        ("a/bc", main),
        ("a/c/d", other),
        ("ab", other),
        ("x/y", other),
    ] {
        repo.set_ref_immediate(&Ref::local(name), Some(&commit))
            .await
            .unwrap();
    }
    repo.set_ref_alias_immediate(&Ref::local("x/al"), &Ref::local("a/b"))
        .await
        .unwrap();
    (main, other)
}

/// Parses `entries` as a selector.
fn selector(entries: &[&str]) -> RefSelector {
    RefSelector::parse(entries.iter().copied()).unwrap()
}

/// Builds the ref listing of the selector that `entries` give, with the
/// rights of an anonymous client under the implicit group.
async fn list(repo: &Repo, entries: &[&str]) -> Result<Vec<u8>, ostrya::Error> {
    repo.build_ref_listing(&selector(entries), None, &anyone())
        .await
        .map(|listing| listing.bytes)
}

/// Returns the names of `list_refs(None)` that the selector of `entries`
/// selects, sorted. This is the oracle of a listing. It holds in a
/// repository where each ref reads.
async fn oracle(repo: &Repo, entries: &[&str]) -> Vec<String> {
    let selector = selector(entries);
    let refs = repo.list_refs(None).await.unwrap();
    refs.into_iter()
        .map(|(name, _)| name)
        .filter(|name| selector.matches(name))
        .collect()
}

/// Copies the ref file `from` to `to`, below `refs/heads`, so the new ref
/// names the same commit. The call can create a name that no ref write
/// accepts.
fn copy_ref_file(repo_dir: &Path, from: &str, to: &str) {
    let heads = repo_dir.join("refs/heads");
    let target = heads.join(to);
    std::fs::create_dir_all(target.parent().unwrap()).unwrap();
    std::fs::copy(heads.join(from), target).unwrap();
}

/// A selector selects the refs that its patterns match. `a/*` takes one name
/// part and `a/**` takes one or more. A negative entry removes refs, and a
/// selector with no positive entry starts from each ref. The order of the
/// entries has no effect, so a positive `a/b` does not bring back a ref that
/// `!a/**` removes. Each set of entries lists the same names as the
/// matcher gives over `list_refs`, each ref one time.
///
/// The cases cover a pattern that is a ref file, a directory, an alias, a
/// dangling alias, or missing, and a pattern below a ref file, below an
/// alias, and below a missing directory. A pattern below a symlink to a
/// directory selects nothing, because a walk of the refs does not descend
/// into a symlink.
#[test]
fn a_ref_listing_selects_refs_by_pattern() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-patterns");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (main, _) = add_prefix_refs(&repo).await;
        let heads = repo_dir.join("refs/heads");
        std::os::unix::fs::symlink("absent", heads.join("x/dangling")).unwrap();
        let all = ["a/b", "a/bc", "a/c/d", "ab", "main", "other", "x/al", "x/y"];
        let cases: [(&[&str], Vec<&str>); 31] = [
            (&["a/b"], vec!["a/b"]),
            (&["main"], vec!["main"]),
            (&["a"], vec![]),
            (&["a/*"], vec!["a/b", "a/bc"]),
            (&["a/**"], vec!["a/b", "a/bc", "a/c/d"]),
            (&["ab"], vec!["ab"]),
            (&["a/**", "ab"], vec!["a/b", "a/bc", "a/c/d", "ab"]),
            (&["a/c/*"], vec!["a/c/d"]),
            (&["a/c"], vec![]),
            (&["a/*/d"], vec!["a/c/d"]),
            (&["a/**/d"], vec!["a/c/d"]),
            (&["a/*/c"], vec![]),
            (&["**/d"], vec!["a/c/d"]),
            (&["*/*"], vec!["a/b", "a/bc", "x/al", "x/y"]),
            (&["*"], vec!["ab", "main", "other"]),
            (&["**"], all.to_vec()),
            (&["*/y"], vec!["x/y"]),
            (&["x/**", "main"], vec!["main", "x/al", "x/y"]),
            (&["x/al"], vec!["x/al"]),
            (&["x/*"], vec!["x/al", "x/y"]),
            (&["x/dangling"], vec![]),
            (&[], all.to_vec()),
            (&["!a/**"], vec!["ab", "main", "other", "x/al", "x/y"]),
            (&["!a/**", "a/b"], vec![]),
            (&["a/b", "!a/**"], vec![]),
            (&["a/**", "!a/c/**"], vec!["a/b", "a/bc"]),
            (&["!*"], vec!["a/b", "a/bc", "a/c/d", "x/al", "x/y"]),
            (&["!**"], vec![]),
            (
                &["**", "!a/*", "!x/y"],
                vec!["a/c/d", "ab", "main", "other", "x/al"],
            ),
            (
                &["a/b", "a/b", "a/*", "a/**", "a/b"],
                vec!["a/b", "a/bc", "a/c/d"],
            ),
            (
                &[
                    "absent", "a/b/c", "main/x", "x/al/q", "absent/q", "*/*/*/*", "absent/*",
                ],
                vec![],
            ),
        ];
        for (entries, want) in cases {
            let listing = list(&repo, entries).await.unwrap();
            let names = listed_names(&listing);
            assert_eq!(names, want, "{entries:?}");
            assert_eq!(names, oracle(&repo, entries).await, "{entries:?}");
        }

        // The alias is listed under its own name, with the commit of its
        // target.
        let listing = list(&repo, &["x/al"]).await.unwrap();
        assert_eq!(Summary::parse(&listing).unwrap().lookup("x/al"), Some(main));

        // A walk reports a symlink to a directory as one entry. The alias
        // names no regular file, so the listing leaves it out, as the archive
        // view does not serve it, and `list_refs` leaves it out too. A
        // pattern below it selects nothing.
        std::os::unix::fs::symlink("a", heads.join("ln")).unwrap();
        assert!(repo.list_refs(Some("ln")).await.unwrap().is_empty());
        for (entries, want) in [
            (&["ln"][..], vec![]),
            (&["a/**", "ln"][..], vec!["a/b", "a/bc", "a/c/d"]),
            (&["*"][..], vec!["ab", "main", "other"]),
            (&["**"][..], all.to_vec()),
            (&[][..], all.to_vec()),
            (&["!a/**"][..], vec!["ab", "main", "other", "x/al", "x/y"]),
        ] {
            let listing = list(&repo, entries).await.unwrap();
            assert_eq!(listed_names(&listing), want, "{entries:?}");
        }
        for entries in [
            &["ln/*"][..],
            &["ln/**"][..],
            &["ln/b"][..],
            &["ln/*/d"][..],
        ] {
            let listing = list(&repo, entries).await.unwrap();
            assert_eq!(listed_names(&listing), Vec::<String>::new(), "{entries:?}");
        }
        let listing = list(&repo, &["ln/b", "ln/c", "a/c/**"]).await.unwrap();
        assert_eq!(listed_names(&listing), ["a/c/d"]);
        let listing = list(&repo, &["!ln"]).await.unwrap();
        assert_eq!(listed_names(&listing), all);
    });
}

/// A pattern with a part longer than 255 bytes, which no file name can have,
/// selects no ref, as an absent name does. This holds for a long first part,
/// a long last part, and a long part under a ref directory, with a literal
/// or with a wildcard before and after it.
#[test]
fn a_ref_listing_of_a_too_long_part_selects_nothing() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-long-part");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let long = "l".repeat(256);
        let absent = list(&repo, &["absent"]).await.unwrap();
        let only_a = list(&repo, &["a/**"]).await.unwrap();
        for pattern in [
            long.clone(),
            format!("a/{long}"),
            format!("{long}/b"),
            format!("*/{long}"),
            format!("{long}/*"),
            format!("a/*/{long}"),
        ] {
            let listing = list(&repo, &[pattern.as_str()]).await;
            assert_eq!(listing.unwrap(), absent, "{pattern}");
            let listing = list(&repo, &["a/**", pattern.as_str()]).await;
            assert_eq!(listing.unwrap(), only_a, "{pattern}");
        }
    });
}

/// A name that the ref-name rule refuses is still on disk. A wildcard
/// selects it, as `list_refs` lists it. No literal pattern can name it.
#[test]
fn a_ref_listing_enumerates_names_that_the_name_rule_refuses() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-refused-names");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        for odd in ["odd~1", "q/a b", "q/main^", ".hidden", "q/-dash"] {
            copy_ref_file(&repo_dir, "main", odd);
        }
        let odd = [".hidden", "odd~1", "q/-dash", "q/a b", "q/main^"];
        let listing = list(&repo, &["**", "!main", "!other"]).await.unwrap();
        assert_eq!(listed_names(&listing), odd);
        let listing = list(&repo, &["*", "!main", "!other"]).await.unwrap();
        assert_eq!(listed_names(&listing), [".hidden", "odd~1"]);
        let listing = list(&repo, &["q/*"]).await.unwrap();
        assert_eq!(listed_names(&listing), ["q/-dash", "q/a b", "q/main^"]);
        let listing = list(&repo, &["q/**", "!q/*"]).await.unwrap();
        assert_eq!(listed_names(&listing), Vec::<String>::new());
        assert_eq!(
            listed_names(&list(&repo, &[]).await.unwrap()),
            oracle(&repo, &[]).await
        );
        assert!(RefSelector::parse(["odd~1"]).is_err());
    });
}

/// Entries that overlap, repeat, or come in another order give one entry for
/// each ref and the same bytes. Two builds of one state give the same bytes.
#[test]
fn a_ref_listing_of_overlapping_patterns_is_deterministic() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-overlap");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let one = list(&repo, &["a/**"]).await.unwrap();
        for entries in [
            &["a/**", "a/*", "a/b", "a/c/d", "a/**"][..],
            &["a/c/d", "a/b", "a/bc", "a/**", "a/*/d"][..],
            &["**", "!ab", "!main", "!other", "!x/**"][..],
            &["!ab", "!x/**", "!main", "!other"][..],
        ] {
            let listing = list(&repo, entries).await.unwrap();
            assert_eq!(listing, one, "{entries:?}");
            assert_eq!(list(&repo, entries).await.unwrap(), listing);
        }
        let parsed = Summary::parse(&one).unwrap();
        let names: Vec<&str> = parsed.refs.iter().map(|r| r.name.as_str()).collect();
        assert_eq!(names, ["a/b", "a/bc", "a/c/d"]);
    });
}

/// Each entry of a listing has the bytes of the entry of the same ref in the
/// summary. The listing is in normal form, so equal values are equal bytes.
#[test]
fn a_ref_listing_entry_has_the_bytes_of_the_summary_entry() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-entries");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let summary = regenerate_with(&repo, Vec::new()).await;
        for prefixes in [&[][..], &["a/**"][..], &["x/**", "other"][..]] {
            let listing = list(&repo, prefixes).await.unwrap();
            assert_normal_form(&listing);
            let parsed = Summary::parse(&listing).unwrap();
            assert!(!parsed.refs.is_empty(), "{prefixes:?}");
            for entry in &parsed.refs {
                let stored = summary
                    .refs
                    .iter()
                    .find(|stored| stored.name == entry.name)
                    .expect("the summary lists each listed ref");
                assert_eq!(entry, stored);
            }
        }
    });
}

/// The metadata of a listing holds the mode and, after an index pass, the
/// deltas that the index files advertise on the paths back from the listed
/// commits. A prefix that leaves a ref out leaves its deltas out. Two builds
/// of one state give the same bytes.
#[test]
fn a_ref_listing_advertises_the_indexed_deltas_of_its_commits() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-deltas");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let listing = list(&repo, &[]).await.unwrap();
        let parsed = Summary::parse(&listing).unwrap();
        assert_eq!(metadata_keys(&parsed), ["ostree.summary.mode"]);
        assert_eq!(
            parsed.metadata_value("ostree.summary.mode"),
            Some(&Value::Str("archive-z2".into()))
        );

        let refs = repo.list_refs(None).await.unwrap();
        let (main, other) = (refs[0].1, refs[1].1);
        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        for (from, to) in [(None, &main), (Some(&other), &main), (None, &other)] {
            repo.generate_static_delta(from, to, &opts).await.unwrap();
        }
        // The deltas have no index file yet, so the listing names none.
        let listing = list(&repo, &[]).await.unwrap();
        assert_eq!(
            metadata_keys(&Summary::parse(&listing).unwrap()),
            ["ostree.summary.mode"]
        );

        repo.reindex_static_deltas().await.unwrap();
        let summary = regenerate_with(&repo, Vec::new()).await;
        let listing = list(&repo, &[]).await.unwrap();
        assert_eq!(listing, list(&repo, &[]).await.unwrap());
        assert_normal_form(&listing);
        let parsed = Summary::parse(&listing).unwrap();
        assert_eq!(
            metadata_keys(&parsed),
            ["ostree.summary.mode", "ostree.static-deltas"]
        );
        // The map has the value of the summary map, so the same bytes.
        assert_eq!(
            parsed.metadata_value("ostree.static-deltas"),
            summary.metadata_value("ostree.static-deltas")
        );
        assert_eq!(parsed.static_deltas().unwrap().len(), 3);

        // `main` reaches the delta to `other` through its delta from `other`.
        let listing = list(&repo, &["main"]).await.unwrap();
        assert_eq!(
            Summary::parse(&listing).unwrap().static_deltas().unwrap(),
            summary.static_deltas().unwrap()
        );

        // `other` reaches its own delta alone.
        let listing = list(&repo, &["other"]).await.unwrap();
        let deltas = Summary::parse(&listing).unwrap().static_deltas().unwrap();
        assert_eq!(deltas.len(), 1);
        assert_eq!((deltas[0].from, deltas[0].to), (None, other));

        // No listed commit gives no delta map.
        let listing = list(&repo, &["absent"]).await.unwrap();
        assert_eq!(
            metadata_keys(&Summary::parse(&listing).unwrap()),
            ["ostree.summary.mode"]
        );
    });
}

/// The ref listing states `archive-z2` in each mode. In `archive` mode it
/// names the indexed delta, and a `delta-indexes` that is a regular file
/// fails it. In `bare-user` mode it names no delta and reads nothing under
/// `delta-indexes/`, so the same file does not fail it.
#[test]
fn a_ref_listing_names_deltas_in_archive_mode_alone() {
    let tmp = TmpDir::new("listing-modes");
    let src = build_tree(tmp.path());
    block_on(async {
        for mode in [RepoMode::Archive, RepoMode::BareUser] {
            let (path, repo, commit) = repo_of(tmp.path(), mode, &src).await;
            let opts = DeltaOptions {
                timestamp: Some(FIXED_EPOCH),
                ..DeltaOptions::default()
            };
            repo.generate_static_delta(None, &commit, &opts)
                .await
                .unwrap();
            repo.reindex_static_deltas().await.unwrap();
            let listing = Summary::parse(&list(&repo, &[]).await.unwrap()).unwrap();
            assert_eq!(
                listing.metadata_value("ostree.summary.mode"),
                Some(&Value::Str("archive-z2".into())),
                "{mode:?}"
            );
            if mode == RepoMode::Archive {
                assert_eq!(delta_names(&listing), [commit.to_hex()]);
            } else {
                assert_eq!(metadata_keys(&listing), ["ostree.summary.mode"]);
            }

            std::fs::remove_dir_all(path.join("delta-indexes")).unwrap();
            std::fs::write(path.join("delta-indexes"), b"").unwrap();
            let listing = list(&repo, &[]).await;
            if mode == RepoMode::Archive {
                assert!(
                    matches!(&listing, Err(ostrya::Error::InvalidFormat(m))
                        if m == "delta-indexes is not a directory"),
                    "{listing:?}"
                );
            } else {
                let listing = Summary::parse(&listing.unwrap()).unwrap();
                assert_eq!(metadata_keys(&listing), ["ostree.summary.mode"]);
            }
        }
    });
}

/// A repository with a collection id names it in the listing metadata after
/// the mode. The listing holds no mirror ref and no collection map. The build
/// takes no lock, so a held guard does not delay it.
#[test]
fn a_ref_listing_names_the_collection_and_no_mirror_ref() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("listing-collection");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, commit) = repo.list_refs(None).await.unwrap()[0].clone();
        repo.set_ref_immediate(
            &ostrya::Ref::collection("org.ostrya.Other", "mirrored"),
            Some(&commit),
        )
        .await
        .unwrap();
        let summary = regenerate_with(&repo, Vec::new()).await;
        assert_eq!(summary.collection_map().unwrap().len(), 1);

        let guard = repo.begin_update().await.unwrap();
        let listing = list(&repo, &[]).await.unwrap();
        guard.finish().await.unwrap();
        let parsed = Summary::parse(&listing).unwrap();
        assert_eq!(
            metadata_keys(&parsed),
            ["ostree.summary.mode", "ostree.summary.collection-id"]
        );
        assert_eq!(
            parsed.metadata_value("ostree.summary.collection-id"),
            Some(&Value::Str(COLLECTION_ID.into()))
        );
        assert_eq!(listed_names(&listing), ["main", "ostree-metadata"]);
    });
}

/// The walk reads no ref outside the subtrees that the patterns can match,
/// and no ref that a negative entry removes. A ref file with no checksum, and
/// a ref that names a missing commit, fail only a listing that selects them.
#[test]
fn a_ref_listing_reads_only_the_refs_that_it_selects() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-bad-refs");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let missing = Checksum::from_bytes([7; 32]);
        repo.set_ref_immediate(&Ref::local("broken"), Some(&missing))
            .await
            .unwrap();
        let heads = repo_dir.join("refs/heads");
        std::fs::write(heads.join("garbage"), "no checksum\n").unwrap();
        std::fs::write(heads.join("a/c/bad"), "no checksum\n").unwrap();

        // A listing that selects a bad ref fails. A ref file with no
        // checksum is `Core`, and a ref with a missing commit fails later.
        for entries in [
            &[][..],
            &["*"][..],
            &["**"][..],
            &["garbage"][..],
            &["garbage", "main"][..],
            &["a/**"][..],
            &["a/c/*"][..],
            &["a/c/bad"][..],
            &["a/**/bad"][..],
            &["!main"][..],
            &["**", "!a/b"][..],
        ] {
            let outcome = list(&repo, entries).await;
            assert!(
                matches!(outcome, Err(ostrya::Error::Core(_))),
                "{entries:?}: {outcome:?}"
            );
        }
        let outcome = list(&repo, &["broken"]).await;
        assert!(
            matches!(outcome, Err(ostrya::Error::ObjectNotFound { .. })),
            "{outcome:?}"
        );

        // A listing that selects no bad ref succeeds. The bad file at the
        // top is not read by a pattern with a literal or wildcard first
        // part and more parts after it, and the bad file below `a/c` is not
        // read by a pattern that stops above it or names another ref.
        for (entries, want) in [
            (&["*/y"][..], vec!["x/y"]),
            (&["*/*"][..], vec!["a/b", "a/bc", "x/al", "x/y"]),
            (&["a/*"][..], vec!["a/b", "a/bc"]),
            (&["a/b", "a/c/d"][..], vec!["a/b", "a/c/d"]),
            (&["a/*/d"][..], vec!["a/c/d"]),
            (&["x/**", "main"][..], vec!["main", "x/al", "x/y"]),
            (&["main"][..], vec!["main"]),
            (
                &["!garbage", "!broken", "!a/c/bad"][..],
                vec!["a/b", "a/bc", "a/c/d", "ab", "main", "other", "x/al", "x/y"],
            ),
            (
                &["**", "!garbage", "!broken", "!a/c/bad"][..],
                vec!["a/b", "a/bc", "a/c/d", "ab", "main", "other", "x/al", "x/y"],
            ),
            (&["a/**", "!a/c/*"][..], vec!["a/b", "a/bc"]),
            (&["a/**", "!a/**/bad"][..], vec!["a/b", "a/bc", "a/c/d"]),
        ] {
            let listing = list(&repo, entries).await.unwrap();
            assert_eq!(listed_names(&listing), want, "{entries:?}");
        }
    });
}

/// The listing holds the selected refs that the group of the item can
/// read. A ref that the client cannot read is not read, so a broken ref of
/// that kind fails no listing of this client. The same ref fails the
/// listing of a client that reads it.
#[test]
fn a_ref_listing_holds_the_readable_refs_alone() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-rights");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let heads = repo_dir.join("refs/heads");
        std::fs::write(heads.join("garbage"), "no checksum\n").unwrap();
        let missing = Checksum::from_bytes([7; 32]);
        repo.set_ref_immediate(&Ref::local("broken"), Some(&missing))
            .await
            .unwrap();
        let reader = read_access(
            "[ex-ostrya client \"c\"]\nauth=ssh:u\nallow=r:a/**;w:main;d:ab\ndeny=a/c/**\n",
            "ssh:u",
        );
        for (entries, want) in [
            (&[][..], vec!["a/b", "a/bc", "main"]),
            (&["*"][..], vec!["main"]),
            (&["a/**", "ab", "garbage"][..], vec!["a/b", "a/bc"]),
            (&["!a/bc"][..], vec!["a/b", "main"]),
        ] {
            let listing = repo
                .build_ref_listing(&selector(entries), None, &reader)
                .await
                .unwrap()
                .bytes;
            assert_eq!(listed_names(&listing), want, "{entries:?}");
        }
        let stranger = read_access(
            "[ex-ostrya client \"c\"]\nauth=ssh:u\nallow=r:**\n",
            "ssh:v",
        );
        let listing = repo
            .build_ref_listing(&selector(&[]), None, &stranger)
            .await
            .unwrap()
            .bytes;
        assert!(listed_names(&listing).is_empty());
        let outcome = list(&repo, &["garbage"]).await;
        assert!(
            matches!(outcome, Err(ostrya::Error::Core(_))),
            "{outcome:?}"
        );
        let all = read_access(
            "[ex-ostrya client \"c\"]\nauth=ssh:u\nallow=r:**\n",
            "ssh:u",
        );
        let outcome = repo
            .build_ref_listing(&selector(&["broken"]), None, &all)
            .await;
        assert!(
            matches!(outcome, Err(ostrya::Error::ObjectNotFound { .. })),
            "{outcome:?}"
        );
    });
}

/// A client with no group, a client whose group has items of a collection
/// alone, and a client whose group gives no `r` on a local ref, read no
/// entry of `refs/heads`. The listing
/// of each one is empty also when `refs/heads` is a regular file, which
/// fails the listing of a client that reads local refs.
#[test]
fn a_client_that_reads_no_local_ref_reads_no_entry_of_refs_heads() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-no-local");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let heads = repo_dir.join("refs/heads");
        std::fs::remove_dir_all(&heads).unwrap();
        std::fs::write(&heads, "").unwrap();
        let groups = "[ex-ostrya client \"mirrors\"]\nauth=ssh:m\nallow=r:@org.example.M:**\n\
                      [ex-ostrya client \"delete\"]\nauth=ssh:d\nallow=d:**\n\
                      [ex-ostrya client \"all\"]\nauth=ssh:a\nallow=r:**\n";
        for item in ["ssh:m", "ssh:d", "ssh:other"] {
            let listing = repo
                .build_ref_listing(&selector(&[]), None, &read_access(groups, item))
                .await
                .unwrap()
                .bytes;
            assert!(listed_names(&listing).is_empty(), "{item}");
        }
        let outcome = repo
            .build_ref_listing(&selector(&[]), None, &read_access(groups, "ssh:a"))
            .await;
        assert!(
            matches!(&outcome, Err(ostrya::Error::InvalidFormat(m)) if m == "refs/heads is not a directory"),
            "{outcome:?}"
        );
    });
}

/// An alias is in the listing when the client reads its name and its
/// target, and the alias resolves by the rule of the archive view: a
/// relative body inside `refs/`, one link, and a regular file at the
/// target. An absolute body, an alias of an alias, and an alias to a ref
/// under `refs/remotes/` are left out, also under the implicit group.
#[test]
fn the_listing_applies_the_alias_rule() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-alias-rule");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (main, _) = add_prefix_refs(&repo).await;
        let heads = repo_dir.join("refs/heads");
        let remotes = repo_dir.join("refs/remotes/o");
        std::fs::create_dir_all(&remotes).unwrap();
        std::fs::copy(heads.join("main"), remotes.join("x")).unwrap();
        let absolute = heads.join("a/b").canonicalize().unwrap();
        for (alias, body) in [
            ("x/hidden", "../ab"),
            ("x/abs", absolute.to_str().unwrap()),
            ("x/chain", "al"),
            ("x/remote", "../../remotes/o/x"),
            ("x/out", "../../../config"),
            ("zz", "a/b"),
        ] {
            std::os::unix::fs::symlink(body, heads.join(alias)).unwrap();
        }
        let reader = read_access(
            "[ex-ostrya client \"c\"]\nauth=anonymous\nallow=r:x/**;r:a/b\n",
            "anonymous",
        );
        let listing = repo
            .build_ref_listing(&selector(&["x/**", "zz"]), None, &reader)
            .await
            .unwrap()
            .bytes;
        assert_eq!(listed_names(&listing), ["x/al", "x/y"]);
        assert_eq!(Summary::parse(&listing).unwrap().lookup("x/al"), Some(main));
        let listing = list(&repo, &["x/**", "zz"]).await.unwrap();
        assert_eq!(listed_names(&listing), ["x/al", "x/hidden", "x/y", "zz"]);
    });
}

/// The walk does not read a directory that a negative entry covers. A
/// directory with mode 0 fails a listing that reads it and not a listing
/// that skips it. The test returns at once for a user that ignores the mode.
#[test]
fn a_ref_listing_skips_a_directory_that_a_negative_entry_covers() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-skip-dir");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        add_prefix_refs(&repo).await;
        let locked = repo_dir.join("refs/heads/a/c");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let restore = || {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        if std::fs::read_dir(&locked).is_ok() {
            restore();
            return;
        }
        for entries in [&["a/**"][..], &["**"][..], &["a/*/d"][..], &[][..]] {
            assert!(list(&repo, entries).await.is_err(), "{entries:?}");
        }
        for (entries, want) in [
            (&["a/**", "!a/c/**"][..], vec!["a/b", "a/bc"]),
            (&["a/**", "!a/*/**"][..], vec!["a/b", "a/bc"]),
            (&["a/**", "!**"][..], vec![]),
            (
                &["**", "!a/c/**"][..],
                vec!["a/b", "a/bc", "ab", "main", "other", "x/al", "x/y"],
            ),
            (
                &["!a/c/**"][..],
                vec!["a/b", "a/bc", "ab", "main", "other", "x/al", "x/y"],
            ),
        ] {
            let listing = list(&repo, entries).await.unwrap();
            assert_eq!(listed_names(&listing), want, "{entries:?}");
        }
        restore();
    });
}

/// A selector of the local refs with the negative entry `**` does not read
/// `refs/heads`, and no listing reads the mirror directory of the
/// collection id of the repository. A listing with that selector succeeds
/// with both directories unreadable, with or without collection refs. A
/// listing that reads `refs/heads` fails. The test returns at once for a
/// user that ignores the mode.
#[test]
fn a_listing_with_no_local_ref_reads_no_local_directory() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, repo_dir) = writable_fixture("summary-collection", "listing-no-local-dir");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let main = repo.list_refs(None).await.unwrap()[0].1;
        write_mirror_file(
            &repo_dir,
            &format!("{COLLECTION_ID}/own"),
            &format!("{main}\n"),
        );
        set_mirror(&repo, "org.a", "main", &main).await;
        let access = collection_access("", "anonymous");
        let locked = [
            repo_dir.join("refs/heads"),
            repo_dir.join("refs/mirrors").join(COLLECTION_ID),
        ];
        for dir in &locked {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let restore = || {
            for dir in &locked {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        if locked.iter().any(|dir| std::fs::read_dir(dir).is_ok()) {
            restore();
            return;
        }
        for collections in [None, Some(selector(&[]))] {
            let all = repo
                .build_ref_listing(&selector(&[]), collections.as_ref(), &access)
                .await;
            assert!(all.is_err(), "{collections:?}");
        }
        let none = list_with(&repo, &["!**"], None, &access).await;
        assert!(listed_names(&none.bytes).is_empty());
        let some = list_with(&repo, &["!**"], Some(&[]), &access).await;
        assert!(listed_names(&some.bytes).is_empty());
        assert_eq!(
            collection_names(&some.bytes),
            names_of(&[("org.a", &["main"])])
        );
        let some = list_with(&repo, &["a/**", "!**"], Some(&["org.a/**"]), &access).await;
        assert!(listed_names(&some.bytes).is_empty());
        assert_eq!(
            collection_names(&some.bytes),
            names_of(&[("org.a", &["main"])])
        );
        restore();
    });
}

/// With no positive entry, the walk of a namespace reads only the
/// directories that an allow item that gives `r` can match, and it skips a
/// directory that a deny item of the group covers. A directory with mode 0
/// outside these directories fails no listing of the client, and the
/// listing holds the refs that the client reads. A positive entry walks by
/// its patterns. The test returns at once for a user that ignores the mode.
#[test]
fn a_ref_listing_walks_the_directories_that_the_client_reads() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-readable-dirs");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (main, other) = add_prefix_refs(&repo).await;
        for (name, commit) in [
            ("pub/a", main),
            ("pub/b/c", other),
            ("pub/b/d/e", main),
            ("pub/secret/s", other),
            ("pub/x", main),
            ("priv/p", other),
            ("locked/l", main),
        ] {
            repo.set_ref_immediate(&Ref::local(name), Some(&commit))
                .await
                .unwrap();
        }
        repo.set_ref_alias_immediate(&Ref::local("pub/al"), &Ref::local("main"))
            .await
            .unwrap();
        repo.set_ref_alias_immediate(&Ref::local("pub/hid"), &Ref::local("priv/p"))
            .await
            .unwrap();
        for name in ["c/a", "c/b/c", "c/no/b", "z/x"] {
            set_mirror(&repo, "org.example.M", name, &main).await;
        }
        let groups = "[ex-ostrya client \"pub\"]\nauth=ssh:u\n\
                      allow=r:pub/**;w:main;d:priv/**;r:@org.example.M:c/**\n\
                      deny=pub/secret/**;pub/x;@org.example.M:c/no/**\n";
        let reader = read_access(groups, "ssh:u");
        let check = |listing: ostrya::RefListing, local: Names<'_>, map: Map<'_>| {
            assert_eq!(listed_names(&listing.bytes), local);
            assert_eq!(collection_names(&listing.bytes), names_of(map));
        };
        let readable = ["main", "pub/a", "pub/al", "pub/b/c", "pub/b/d/e"];
        let map: Map<'_> = &[("org.example.M", &["c/a", "c/b/c"])];
        check(
            list_with(&repo, &[], Some(&[]), &reader).await,
            &readable,
            map,
        );

        let locked = [
            repo_dir.join("refs/heads/locked"),
            repo_dir.join("refs/heads/pub/secret"),
            repo_dir.join("refs/mirrors/org.example.M/c/no"),
            repo_dir.join("refs/mirrors/org.example.M/z"),
        ];
        for dir in &locked {
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        }
        let restore = || {
            for dir in &locked {
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755)).unwrap();
            }
        };
        if std::fs::read_dir(&locked[0]).is_ok() {
            restore();
            return;
        }
        check(
            list_with(&repo, &[], Some(&[]), &reader).await,
            &readable,
            map,
        );
        check(
            list_with(&repo, &["!pub/b/**"], Some(&["!*/c/b/**"]), &reader).await,
            &["main", "pub/a", "pub/al"],
            &[("org.example.M", &["c/a"])],
        );
        for (refs, collections) in [(&["**"][..], &[][..]), (&[][..], &["*/**"][..])] {
            let outcome = repo
                .build_ref_listing(&selector(refs), Some(&selector(collections)), &reader)
                .await;
            assert!(
                matches!(outcome, Err(ostrya::Error::Io(_))),
                "{refs:?} {collections:?}: {outcome:?}"
            );
        }
        restore();
    });
}

/// An entry that `RefSelector::parse` refuses never reaches a listing. The
/// parse comes before each read, so a repository with a bad ref gives the
/// same refusal.
#[test]
fn a_bad_entry_is_refused_by_the_parser() {
    for bad in [
        "", "/", "/a", "a/", "a//b", ".", "..", "a/./b", "a/../b", "a\0b", "a b", "-a", "a*",
        "a/.b", "a!", "!!a", "!", "!/a", "**x", "x**", "***", "a/b*c", "~a",
    ] {
        for entries in [&[bad][..], &["main", bad][..], &["!main", bad][..]] {
            let outcome = RefSelector::parse(entries.iter().copied());
            assert!(
                matches!(outcome, Err(ostrya_core::Error::InvalidRefPattern(_))),
                "{entries:?}: {outcome:?}"
            );
        }
    }
}

/// Returns the SHA-256 digest of `bytes` in hex.
fn digest(bytes: &[u8]) -> String {
    Checksum::sha256(bytes).to_hex()
}

/// Builds the ref listing of the selectors that `refs` and `collections`
/// give, with the rights `access`.
async fn list_with(
    repo: &Repo,
    refs: &[&str],
    collections: Option<&[&str]>,
    access: &ostrya::access::ReadAccess,
) -> ostrya::RefListing {
    let collections = collections.map(selector);
    repo.build_ref_listing(&selector(refs), collections.as_ref(), access)
        .await
        .unwrap()
}

/// Returns the collections of the collection map of `listing`, each with the
/// names of its refs, in stored order.
fn collection_names(listing: &[u8]) -> Vec<(String, Vec<String>)> {
    Summary::parse(listing)
        .unwrap()
        .collection_map()
        .unwrap()
        .into_iter()
        .map(|(id, refs)| (id, refs.into_iter().map(|entry| entry.name).collect()))
        .collect()
}

/// A list of ref names or of selector entries.
type Names<'a> = &'a [&'a str];

/// The collections of a collection map, each with the names of its refs.
type Map<'a> = &'a [(&'a str, Names<'a>)];

/// Returns the map that `collection_names` gives, from string slices.
fn names_of(map: Map<'_>) -> Vec<(String, Vec<String>)> {
    map.iter()
        .map(|(id, names)| {
            let names = names.iter().map(|name| (*name).to_owned()).collect();
            ((*id).to_owned(), names)
        })
        .collect()
}

/// Sets the mirror ref `id/name` of `repo` to `commit`.
async fn set_mirror(repo: &Repo, id: &str, name: &str, commit: &Checksum) {
    repo.set_ref_immediate(&ostrya::Ref::collection(id, name), Some(commit))
        .await
        .unwrap();
}

/// Writes `body` to the file `refs/mirrors/<path>` of the repository at
/// `repo_dir`, and creates its parents. The path can name a directory that
/// no ref write accepts.
fn write_mirror_file(repo_dir: &Path, path: &str, body: &str) {
    let file = repo_dir.join("refs/mirrors").join(path);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, body).unwrap();
}

/// Returns the read rights of the client with the auth item `item` under
/// the client groups `groups`, in a repository with the collection id of
/// the collection fixture.
fn collection_access(groups: &str, item: &str) -> ostrya::access::ReadAccess {
    let text =
        format!("[core]\nrepo_version=1\nmode=archive-z2\ncollection-id={COLLECTION_ID}\n{groups}");
    let config = ostrya::RepoConfig::parse(&text).unwrap();
    let access = ostrya::access::ClientAccess::from_config(&config).unwrap();
    let item = ostrya::access::AuthItem::parse(item).unwrap();
    ostrya::access::ReadAccess::new(std::sync::Arc::new(access), item, None)
}

/// A request with no selector of the collection refs has the bytes of the
/// listing before collection refs entered the listing. The SHA-256 digests
/// below pin those bytes, for the `summary` fixture with several selectors,
/// with more refs, with rights, with deltas, and for the collection fixture
/// before and after its first summary. Mirror refs of other collections and
/// a directory that is no collection change no byte, and a selector of the
/// collection refs that selects nothing gives the same bytes.
#[test]
fn a_listing_without_collections_keeps_its_bytes() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-pinned-bytes");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (main, other) = {
            let refs = repo.list_refs(None).await.unwrap();
            (refs[0].1, refs[1].1)
        };
        set_mirror(&repo, "org.other", "x", &main).await;
        set_mirror(&repo, "org.other", "y/z", &other).await;
        write_mirror_file(&repo_dir, "bad/x", "no checksum\n");
        write_mirror_file(&repo_dir, "file", "no checksum\n");
        let anyone = anyone();
        let check = |repo: &Repo, refs: &'static [&'static str], want: &'static str| {
            let repo = repo.clone();
            let anyone = anyone.clone();
            async move {
                let plain = list_with(&repo, refs, None, &anyone).await;
                assert_eq!(digest(&plain.bytes), want, "{refs:?}");
                assert!(plain.invalid_collection_dirs.is_empty());
                let none = list_with(&repo, refs, Some(&["!**"]), &anyone).await;
                assert_eq!(none.bytes, plain.bytes, "{refs:?}");
                assert_eq!(none.invalid_collection_dirs, ["bad"]);
            }
        };
        let cases: [(&[&str], &str); 4] = [
            (
                &[],
                "a4d5a9eeb9ef261850b4b7005e7e8e8c50322e3003257ea89e16b2088c12b6f5",
            ),
            (
                &["main"],
                "371e66dc81781e8837b85e89c58098dc764405d98fcaeb3a2a358760ae69285f",
            ),
            (
                &["!main"],
                "fc5552356bdd83513ca1f5d849ad52c88176f1626aa230f3c9b8a90535088659",
            ),
            (
                &["**"],
                "a4d5a9eeb9ef261850b4b7005e7e8e8c50322e3003257ea89e16b2088c12b6f5",
            ),
        ];
        for (refs, want) in cases {
            check(&repo, refs, want).await;
        }

        add_prefix_refs(&repo).await;
        let cases: [(&[&str], &str); 4] = [
            (
                &[],
                "299fe13ac4273c6d4a5372870004bde38e4d284d887106371553f794a2acb7ae",
            ),
            (
                &["a/**"],
                "dfa5a07c6d06da621484232a02ba4a40792f46e2d722f96559aef254bbae4a2d",
            ),
            (
                &["x/**", "main"],
                "f776a1efcc603212dec0855f05e1815b733854bdd32ab7d6b962e540597415c9",
            ),
            (
                &["!a/**"],
                "0ee45df0f1a4baa1f81dafa789d57da2cc9eec94ddc8c8756819914d5cc160ca",
            ),
        ];
        for (refs, want) in cases {
            check(&repo, refs, want).await;
        }
        let reader = read_access(
            "[ex-ostrya client \"c\"]\nauth=ssh:u\nallow=r:a/**;w:main\n",
            "ssh:u",
        );
        let listing = list_with(&repo, &[], None, &reader).await;
        assert_eq!(
            digest(&listing.bytes),
            "0c4bd6287f9d8470eca9aae719423dad3079def94f3915c2953c693865a0c203"
        );

        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        for (from, to) in [(None, &main), (Some(&other), &main), (None, &other)] {
            repo.generate_static_delta(from, to, &opts).await.unwrap();
        }
        repo.reindex_static_deltas().await.unwrap();
        let cases: [(&[&str], &str); 2] = [
            (
                &[],
                "56f6755238adb6aba5aedbdfe427d90335ae27938bf34586959ee64bb814a3cf",
            ),
            (
                &["other"],
                "6b1973202aa00771ed99b949b25d82aa941fce0fc98529fe1cb60780c0205a99",
            ),
        ];
        for (refs, want) in cases {
            check(&repo, refs, want).await;
        }
    });

    let (_tmp, repo_dir) = collection_fixture_with_no_wait("listing-pinned-collection");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, commit) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.ostrya.Other", "mirrored", &commit).await;
        write_mirror_file(&repo_dir, "a..b/x", "no checksum\n");
        let listing = list_with(&repo, &[], None, &anyone()).await;
        assert_eq!(
            digest(&listing.bytes),
            "d95d180e87476907feee797a1aa16edc3a340d975e746eb72420cd90450d724b"
        );
        // The summary writer reads each mirror ref, so the bad directory is
        // out of the tree while it runs.
        std::fs::remove_dir_all(repo_dir.join("refs/mirrors/a..b")).unwrap();
        regenerate_with(&repo, Vec::new()).await;
        write_mirror_file(&repo_dir, "a..b/x", "no checksum\n");
        let listing = list_with(&repo, &[], None, &anyone()).await;
        assert_eq!(
            digest(&listing.bytes),
            "db34fc4fc0a5350df8a518828906cf7f775f5fa03306cc760786647ae99f519a"
        );
        let none = list_with(&repo, &[], Some(&["!**"]), &anyone()).await;
        assert_eq!(none.bytes, listing.bytes);
        assert_eq!(none.invalid_collection_dirs, ["a..b"]);
    });
}

/// A selector of the collection refs selects them by `ID/NAME`. Field 0
/// stays the listing of the local refs. The map holds each collection with
/// a selected ref, both levels sorted byte-wise, and a selector that selects
/// no collection ref gives no map. An entry of one part selects nothing.
#[test]
fn a_listing_selects_collection_refs_by_id_and_name() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-collections");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = repo.list_refs(None).await.unwrap();
        let (main, other) = (refs[0].1, refs[1].1);
        for (id, name, commit) in [
            ("org.b", "main", &main),
            ("org.b", "dev", &other),
            ("org.a", "x/y", &other),
            ("org.a", "main", &main),
        ] {
            set_mirror(&repo, id, name, commit).await;
        }
        let local = list_with(&repo, &[], None, &anyone()).await.bytes;
        let both: &[(&str, &[&str])] = &[("org.a", &["main", "x/y"]), ("org.b", &["dev", "main"])];
        let cases: [(Names, Map); 10] = [
            (&[], both),
            (&["**"], both),
            (&["*/main"], &[("org.a", &["main"]), ("org.b", &["main"])]),
            (&["org.a/**"], &[("org.a", &["main", "x/y"])]),
            (&["org.a/*"], &[("org.a", &["main"])]),
            (&["!org.b/**"], &[("org.a", &["main", "x/y"])]),
            (
                &["**", "!*/main"],
                &[("org.a", &["x/y"]), ("org.b", &["dev"])],
            ),
            (
                &["org.a/x/y", "org.b/dev"],
                &[("org.a", &["x/y"]), ("org.b", &["dev"])],
            ),
            (&["org.a"], &[]),
            (&["org.c/**", "main"], &[]),
        ];
        for (collections, want) in cases {
            let listing = list_with(&repo, &[], Some(collections), &anyone()).await;
            assert_normal_form(&listing.bytes);
            assert_eq!(
                collection_names(&listing.bytes),
                names_of(want),
                "{collections:?}"
            );
            let parsed = Summary::parse(&listing.bytes).unwrap();
            assert_eq!(listed_names(&listing.bytes), ["main", "other"]);
            let keys = metadata_keys(&parsed);
            if want.is_empty() {
                assert_eq!(listing.bytes, local, "{collections:?}");
            } else {
                assert_eq!(
                    keys,
                    ["ostree.summary.mode", "ostree.summary.collection-map"],
                    "{collections:?}"
                );
            }
        }
        let listing = list_with(&repo, &["!**"], Some(&[]), &anyone()).await;
        let parsed = Summary::parse(&listing.bytes).unwrap();
        assert!(parsed.refs.is_empty());
        let map = parsed.collection_map().unwrap();
        assert_eq!(map[0].1[1].commit, other);
        assert_eq!(map[1].1[1].commit, main);
    });
}

/// Each collection entry of a listing has the bytes of the entry of the
/// same ref in the collection map of a summary of the same state, and a
/// listing of all collection refs has the map of the summary.
#[test]
fn a_collection_entry_has_the_bytes_of_the_summary_entry() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-collection-entries");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = repo.list_refs(None).await.unwrap();
        let (main, other) = (refs[0].1, refs[1].1);
        for (id, name, commit) in [
            ("org.a", "main", &main),
            ("org.a", "x/y", &other),
            ("org.b", "dev", &other),
        ] {
            set_mirror(&repo, id, name, commit).await;
        }
        let summary = regenerate_with(&repo, Vec::new()).await;
        let stored = summary.collection_map().unwrap();
        let listing = list_with(&repo, &[], Some(&[]), &anyone()).await;
        let parsed = Summary::parse(&listing.bytes).unwrap();
        assert_eq!(parsed.collection_map().unwrap(), stored);
        assert_eq!(
            parsed.metadata_value("ostree.summary.collection-map"),
            summary.metadata_value("ostree.summary.collection-map")
        );
        let listing = list_with(&repo, &[], Some(&["org.a/x/**"]), &anyone()).await;
        let map = Summary::parse(&listing.bytes)
            .unwrap()
            .collection_map()
            .unwrap();
        assert_eq!(map, [(stored[0].0.clone(), vec![stored[0].1[1].clone()])]);
    });
}

/// Each collection takes the items of the group of the item for that
/// collection. A deny item wins, `d` alone gives no read, a collection with
/// no item is left out, and an item whose group has no collection item gets
/// no map. In a group with `tls-accept-claim=true`, the claims of a
/// namespace replace the rules of the group for that namespace alone. Field
/// 0 keeps the rights of the local refs.
#[test]
fn the_collection_map_follows_the_items_of_each_namespace() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-collection-rights");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        for (id, name) in [
            ("org.a", "main"),
            ("org.a", "x/y"),
            ("org.b", "main"),
            ("org.b", "dev"),
            ("org.c", "main"),
        ] {
            set_mirror(&repo, id, name, &main).await;
        }
        let groups = "[ex-ostrya client \"u\"]\nauth=ssh:u\n\
                      allow=r:main;r:@org.a:x/**;r:@org.b:main;d:@org.b:dev;r:@org.c:main\n\
                      [ex-ostrya client \"deny\"]\nauth=ssh:v\n\
                      allow=r:@org.a:**;r:@org.b:**;r:@org.c:**\ndeny=@org.b:dev\n\
                      [ex-ostrya client \"only-local\"]\nauth=ssh:w\nallow=r:**\n\
                      [ex-ostrya client \"one\"]\nauth=ssh:x\nallow=w:@org.b:**\n";
        let cases: [(&str, Names, Map); 4] = [
            (
                "ssh:u",
                &["main"],
                &[
                    ("org.a", &["x/y"]),
                    ("org.b", &["main"]),
                    ("org.c", &["main"]),
                ],
            ),
            (
                "ssh:v",
                &[],
                &[
                    ("org.a", &["main", "x/y"]),
                    ("org.b", &["main"]),
                    ("org.c", &["main"]),
                ],
            ),
            ("ssh:w", &["main", "other"], &[]),
            ("ssh:x", &[], &[("org.b", &["dev", "main"])]),
        ];
        for (item, local, map) in cases {
            let access = read_access(groups, item);
            let listing = list_with(&repo, &[], Some(&[]), &access).await;
            assert_eq!(listed_names(&listing.bytes), local, "{item}");
            assert_eq!(collection_names(&listing.bytes), names_of(map), "{item}");
        }

        let config = ostrya::RepoConfig::parse(
            "[core]\nrepo_version=1\nmode=archive-z2\n\
             [ex-ostrya client \"certs\"]\nauth=tls:*\ntls-accept-claim=true\n\
             allow=r:main;r:@org.a:main;r:@org.b:main;r:@org.c:main\n",
        )
        .unwrap();
        let access = ostrya::access::ClientAccess::from_config(&config).unwrap();
        let claims = ostrya::access::Claims::parse(["ostrya:ref:r:@org.a:x/**"]).unwrap();
        let access = ostrya::access::ReadAccess::new(
            std::sync::Arc::new(access),
            ostrya::access::AuthItem::TlsAny,
            Some(std::sync::Arc::new(claims)),
        );
        let listing = list_with(&repo, &[], Some(&[]), &access).await;
        assert_eq!(listed_names(&listing.bytes), ["main"]);
        assert_eq!(
            collection_names(&listing.bytes),
            names_of(&[
                ("org.a", &["x/y"]),
                ("org.b", &["main"]),
                ("org.c", &["main"]),
            ])
        );
    });
}

/// A directory under `refs/mirrors/` whose name fails the collection-id rule
/// is left out of the listing, and its ref files are not read, so their
/// content fails no listing. The listing names each such directory one time,
/// sorted byte-wise, whatever its selector selects. A file at the top level,
/// and a name that is not UTF-8, are left out with no report, also when the
/// name passes the collection-id rule. A symlink at the top level fails each
/// listing with a selector of the collection refs, whatever its selector
/// selects and whatever the link names. A listing with no selector of the
/// collection refs reads none of them.
/// The archive view does not serve a ref of such a directory.
/// On macOS, the part with a name that is not UTF-8 does not run, because APFS
/// refuses such a name.
#[test]
fn a_listing_leaves_out_an_invalid_collection_directory() {
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStrExt;
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-invalid-dirs");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.a", "main", &main).await;
        for path in [
            "bad/x",
            "bad/y/z",
            "a..b/x",
            "1a.b/main",
            "file",
            "org.file",
        ] {
            write_mirror_file(&repo_dir, path, "no checksum\n");
        }
        let mirrors = repo_dir.join("refs/mirrors");
        #[cfg(target_os = "linux")]
        {
            let raw = mirrors.join(std::ffi::OsStr::from_bytes(b"\xff.b"));
            std::fs::create_dir(&raw).unwrap();
            std::fs::write(raw.join("main"), "no checksum\n").unwrap();
        }

        let selectors = [&[][..], &["**"], &["org.a/**"], &["*/main"], &["!**"]];
        for collections in selectors {
            let listing = list_with(&repo, &[], Some(collections), &anyone()).await;
            assert_eq!(
                listing.invalid_collection_dirs,
                ["1a.b", "a..b", "bad"],
                "{collections:?}"
            );
            let want: &[(&str, &[&str])] = if collections == ["!**"] {
                &[]
            } else {
                &[("org.a", &["main"])]
            };
            assert_eq!(
                collection_names(&listing.bytes),
                names_of(want),
                "{collections:?}"
            );
        }
        let listing = list_with(&repo, &[], None, &anyone()).await;
        assert!(listing.invalid_collection_dirs.is_empty());
        assert!(collection_names(&listing.bytes).is_empty());

        let view = ostrya::ArchiveView::new(repo.clone());
        for path in ["refs/mirrors/bad/x", "refs/mirrors/1a.b/main"] {
            let answer = view.get(path, &anyone()).await.unwrap();
            assert!(
                matches!(
                    answer,
                    ostrya::ArchiveAnswer::NotFound | ostrya::ArchiveAnswer::Refused
                ),
                "{path}"
            );
        }

        for (name, target) in [
            ("link", "bad"),
            ("org.link", "org.a"),
            ("org.gone", "org.absent"),
        ] {
            let link = mirrors.join(name);
            std::os::unix::fs::symlink(target, &link).unwrap();
            let refused = format!("refs/mirrors/{name} passes through a symlink");
            for collections in selectors {
                let outcome = repo
                    .build_ref_listing(&selector(&[]), Some(&selector(collections)), &anyone())
                    .await;
                assert!(
                    matches!(&outcome, Err(ostrya::Error::InvalidFormat(m)) if m.starts_with(&refused)),
                    "{name} {collections:?}: {outcome:?}"
                );
            }
            let listing = list_with(&repo, &[], None, &anyone()).await;
            assert!(collection_names(&listing.bytes).is_empty(), "{name}");
            std::fs::remove_file(&link).unwrap();
        }
    });
}

/// A collection ref that the client cannot read is not read: a ref file with
/// no checksum in a collection with no item of the group, or under a name
/// that the group denies, fails no listing of that client, and fails the
/// listing of a client that reads it. The directory of a collection whose
/// items give no `r` is not opened: a directory with mode 0 fails only the
/// listing of a client that reads it. The second part returns at once for a
/// user that ignores the mode.
#[test]
fn a_collection_ref_that_the_client_cannot_read_is_not_read() {
    use std::os::unix::fs::PermissionsExt;
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-collection-unread");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.a", "main", &main).await;
        write_mirror_file(&repo_dir, "org.a/secret", "no checksum\n");
        write_mirror_file(&repo_dir, "org.b/x", "no checksum\n");
        let groups = "[ex-ostrya client \"a\"]\nauth=ssh:u\nallow=r:@org.a:**;d:@org.b:**\n\
                      deny=@org.a:secret\n\
                      [ex-ostrya client \"all\"]\nauth=ssh:all\nallow=r:@org.a:**;r:@org.b:**\n";
        let reader = read_access(groups, "ssh:u");
        let listing = list_with(&repo, &[], Some(&[]), &reader).await;
        assert_eq!(
            collection_names(&listing.bytes),
            names_of(&[("org.a", &["main"])])
        );
        let all = read_access(groups, "ssh:all");
        for collections in [&["org.a/secret"][..], &["org.b/**"]] {
            let outcome = repo
                .build_ref_listing(&selector(&[]), Some(&selector(collections)), &all)
                .await;
            assert!(
                matches!(outcome, Err(ostrya::Error::Core(_))),
                "{collections:?}: {outcome:?}"
            );
        }

        std::fs::remove_file(repo_dir.join("refs/mirrors/org.b/x")).unwrap();
        let locked = repo_dir.join("refs/mirrors/org.b");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let restore = || {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        };
        if std::fs::read_dir(&locked).is_ok() {
            restore();
            return;
        }
        let listing = list_with(&repo, &[], Some(&[]), &reader).await;
        assert_eq!(
            collection_names(&listing.bytes),
            names_of(&[("org.a", &["main"])])
        );
        let outcome = repo
            .build_ref_listing(&selector(&[]), Some(&selector(&["org.b/**"])), &all)
            .await;
        assert!(matches!(outcome, Err(ostrya::Error::Io(_))), "{outcome:?}");
        restore();
    });
}

/// The delta map of a listing holds the deltas that the index files
/// advertise from the commits of field 0 and of the collection map. A
/// selector of the collection refs that selects nothing adds no delta.
#[test]
fn a_listing_with_collections_advertises_the_deltas_of_collection_commits() {
    let (_tmp, repo_dir) = writable_fixture("summary", "listing-collection-deltas");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = repo.list_refs(None).await.unwrap();
        let (main, other) = (refs[0].1, refs[1].1);
        set_mirror(&repo, "org.a", "x", &other).await;
        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        for to in [&main, &other] {
            repo.generate_static_delta(None, to, &opts).await.unwrap();
        }
        repo.reindex_static_deltas().await.unwrap();
        let targets = |listing: &[u8]| -> Vec<Checksum> {
            let parsed = Summary::parse(listing).unwrap();
            let mut to: Vec<Checksum> = parsed
                .static_deltas()
                .unwrap()
                .into_iter()
                .map(|delta| delta.to)
                .collect();
            to.sort_by_key(Checksum::to_hex);
            to
        };
        let mut both = vec![main, other];
        both.sort_by_key(Checksum::to_hex);
        let cases: [(Names, Option<Names>, Vec<Checksum>); 5] = [
            (&["main"], None, vec![main]),
            (&["main"], Some(&["org.b/**"]), vec![main]),
            (&["main"], Some(&["org.a/**"]), both.clone()),
            (&["!**"], Some(&[]), vec![other]),
            (&["!**"], None, Vec::new()),
        ];
        for (refs, collections, want) in cases {
            let listing = list_with(&repo, refs, collections, &anyone()).await;
            assert_eq!(targets(&listing.bytes), want, "{refs:?} {collections:?}");
        }
        let listing = list_with(&repo, &["main"], Some(&[]), &anyone()).await;
        let summary = regenerate_with(&repo, Vec::new()).await;
        let parsed = Summary::parse(&listing.bytes).unwrap();
        assert_eq!(
            metadata_keys(&parsed),
            [
                "ostree.summary.mode",
                "ostree.static-deltas",
                "ostree.summary.collection-map"
            ]
        );
        assert_eq!(
            parsed.metadata_value("ostree.static-deltas"),
            summary.metadata_value("ostree.static-deltas")
        );
    });
}

/// In a repository with a collection id, field 0 holds the refs of
/// `refs/heads` alone. The refs under `refs/mirrors/ID/` of that id are in
/// no listing, and such a ref does not hide the ref of `refs/heads` of the
/// same name. The `ostree` command puts these refs into field 0 of a
/// summary, so this is a divergence. The id is no key of the collection
/// map.
#[test]
fn own_id_mirror_refs_are_in_no_listing() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("listing-own-mirrors");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        regenerate_with(&repo, Vec::new()).await;
        let anchor = repo
            .resolve_rev("ostree-metadata", false)
            .await
            .unwrap()
            .unwrap();
        assert_ne!(anchor, main);
        write_mirror_file(
            &repo_dir,
            &format!("{COLLECTION_ID}/main"),
            &format!("{anchor}\n"),
        );
        write_mirror_file(
            &repo_dir,
            &format!("{COLLECTION_ID}/extra/x"),
            &format!("{main}\n"),
        );
        set_mirror(&repo, "org.ostrya.Other", "m", &main).await;

        let all = collection_access("", "anonymous");
        for collections in [None, Some(&[][..])] {
            let listing = list_with(&repo, &[], collections, &all).await;
            let parsed = Summary::parse(&listing.bytes).unwrap();
            assert_eq!(listed_names(&listing.bytes), ["main", "ostree-metadata"]);
            assert_eq!(parsed.lookup("main"), Some(main));
            let want: &[(&str, &[&str])] = match collections {
                Some(_) => &[("org.ostrya.Other", &["m"])],
                None => &[],
            };
            assert_eq!(collection_names(&listing.bytes), names_of(want));
        }
        let listing = list_with(&repo, &[], Some(&["org.ostrya.Test/**"]), &all).await;
        assert!(collection_names(&listing.bytes).is_empty());

        let groups = "[ex-ostrya client \"local\"]\nauth=ssh:u\n\
                      allow=r:main;r:@org.ostrya.Other:**\n\
                      [ex-ostrya client \"mirrors\"]\nauth=ssh:m\nallow=r:@org.ostrya.Other:**\n";
        let listing = list_with(&repo, &[], Some(&[]), &collection_access(groups, "ssh:u")).await;
        assert_eq!(listed_names(&listing.bytes), ["main"]);
        let parsed = Summary::parse(&listing.bytes).unwrap();
        assert_eq!(parsed.lookup("main"), Some(main));
        let listing = list_with(&repo, &[], Some(&[]), &collection_access(groups, "ssh:m")).await;
        assert!(listed_names(&listing.bytes).is_empty());
        assert_eq!(
            collection_names(&listing.bytes),
            names_of(&[("org.ostrya.Other", &["m"])])
        );
    });
}

// ---------------------------------------------------------------------------
// The summaries of the auth items.
// ---------------------------------------------------------------------------

/// Appends `groups` to the config of the repository at `repo_dir`, and
/// opens the repository again so its config holds the groups.
async fn with_groups(repo_dir: &Path, groups: &str) -> Repo {
    let config = repo_dir.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(groups);
    std::fs::write(&config, text).unwrap();
    Repo::open(repo_dir).await.unwrap()
}

/// Returns the auth item of `text`.
fn item(text: &str) -> ostrya::access::AuthItem {
    ostrya::access::AuthItem::parse(text).unwrap()
}

/// Returns the path of a file of the summary of the item `text` under
/// `extensions/ostrya/summary/`, with `suffix`.
fn item_file(repo_dir: &Path, text: &str, suffix: &str) -> std::path::PathBuf {
    let stem = Checksum::sha256(text.as_bytes());
    repo_dir.join(format!("extensions/ostrya/summary/{stem}{suffix}"))
}

/// Returns the parsed summary of the item `text`.
async fn summary_of(repo: &Repo, text: &str) -> Summary {
    let bytes = repo.read_summary_of(&item(text)).await.unwrap().unwrap();
    Summary::parse(&bytes).unwrap()
}

/// Returns the names of the refs in field 0 of `summary`.
fn ref_names(summary: &Summary) -> Vec<String> {
    summary
        .refs
        .iter()
        .map(|entry| entry.name.clone())
        .collect()
}

/// Returns the names of the deltas that `summary` lists.
fn delta_names(summary: &Summary) -> Vec<String> {
    summary
        .static_deltas()
        .unwrap()
        .into_iter()
        .map(|delta| match delta.from {
            Some(from) => format!("{from}-{}", delta.to),
            None => delta.to.to_hex(),
        })
        .collect()
}

/// The options of each regeneration of the item tests.
fn fixed() -> SummaryOptions {
    SummaryOptions {
        last_modified: Some(FIXED_EPOCH),
        ..SummaryOptions::default()
    }
}

/// Each item whose group has `summary=true` gets the refs that the group
/// reads: the local refs in field 0, and the collection refs
/// in the collection map. The root summary holds each ref, and each summary
/// has the same `ostree.summary.last-modified`. An item with no summary gets
/// no file, and each `.access` file holds the digest of its item.
#[test]
fn each_item_gets_the_summary_of_its_groups() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-groups");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.example.M", "m", &main).await;
        let repo = with_groups(
            &repo_dir,
            "[ex-ostrya client \"public\"]\nauth=anonymous\n\
             allow=r:main;r:@org.example.M:**\nsummary=true\n\
             [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n\
             [ex-ostrya client \"ops\"]\nauth=ssh:ops\nallow=r:**\n",
        )
        .await;
        let report = repo.regenerate_summaries(&fixed(), &[]).await.unwrap();
        assert!(report.invalid_collection_dirs.is_empty());

        let root = Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap();
        assert_eq!(ref_names(&root), ["main", "other"]);
        let map = root.collection_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].0, "org.example.M");

        let anonymous = summary_of(&repo, "anonymous").await;
        assert_eq!(ref_names(&anonymous), ["main"]);
        let map = anonymous.collection_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].0, "org.example.M");
        assert_eq!(map[0].1[0].name, "m");

        let ci = summary_of(&repo, "ssh:ci").await;
        assert_eq!(ref_names(&ci), ["main", "other"]);
        assert!(ci.metadata_value("ostree.summary.collection-map").is_none());
        for summary in [&root, &anonymous, &ci] {
            assert_eq!(
                summary.metadata_value("ostree.summary.last-modified"),
                anonymous.metadata_value("ostree.summary.last-modified")
            );
        }
        assert!(
            repo.read_summary_of(&item("ssh:ops"))
                .await
                .unwrap()
                .is_none()
        );
        assert!(!item_file(&repo_dir, "ssh:ops", ".access").exists());

        let access = ostrya::access::ClientAccess::from_config(repo.config()).unwrap();
        for text in ["anonymous", "ssh:ci"] {
            let digest = access.summary_digest(&item(text)).unwrap();
            assert_eq!(
                std::fs::read(item_file(&repo_dir, text, ".access")).unwrap(),
                format!("{digest}\n").into_bytes(),
                "{text}"
            );
        }
    });
}

/// The client groups do not change the root summary: with groups that hide
/// refs from each item, the root summary has the bytes of the root summary
/// with no client group, and its signature file.
#[test]
fn the_root_summary_does_not_follow_the_client_groups() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-root");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.example.M", "m", &main).await;
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        let summary = std::fs::read(repo_dir.join("summary")).unwrap();
        let sig = std::fs::read(repo_dir.join("summary.sig")).unwrap();

        let repo = with_groups(
            &repo_dir,
            "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:main\nsummary=true\n\
             [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:other\nsummary=true\n",
        )
        .await;
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        assert_eq!(std::fs::read(repo_dir.join("summary")).unwrap(), summary);
        assert_eq!(std::fs::read(repo_dir.join("summary.sig")).unwrap(), sig);
        assert_eq!(ref_names(&summary_of(&repo, "anonymous").await), ["main"]);
        assert_eq!(ref_names(&summary_of(&repo, "ssh:ci").await), ["other"]);
    });
}

/// A summary of each local ref and each collection ref lists each delta.
/// Each other summary lists the deltas to the commits of its refs, also
/// when it holds each local ref and the repository holds a collection ref.
#[test]
fn the_delta_map_follows_the_refs_of_the_summary() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-deltas");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let refs = repo.list_refs(None).await.unwrap();
        let (main, other) = (refs[0].1, refs[1].1);
        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        repo.generate_static_delta(None, &main, &opts)
            .await
            .unwrap();
        repo.generate_static_delta(Some(&other), &main, &opts)
            .await
            .unwrap();
        repo.generate_static_delta(None, &other, &opts)
            .await
            .unwrap();
        // No ref names `other` now, so only a summary of each ref lists the
        // delta to it.
        repo.set_ref_immediate(&Ref::local("other"), Some(&main))
            .await
            .unwrap();
        set_mirror(&repo, "org.example.M", "m", &main).await;
        let repo = with_groups(
            &repo_dir,
            "[ex-ostrya client \"all\"]\nauth=anonymous\n\
             allow=r:**;r:@org.example.M:**\nsummary=true\n\
             [ex-ostrya client \"local\"]\nauth=ssh:local\nallow=r:**\nsummary=true\n\
             [ex-ostrya client \"none\"]\nauth=ssh:none\nallow=r:nothing\nsummary=true\n",
        )
        .await;
        repo.regenerate_summary(&fixed()).await.unwrap();

        let every = [main.to_hex(), other.to_hex(), format!("{other}-{main}")];
        let mut sorted = every.to_vec();
        sorted.sort();
        assert_eq!(delta_names(&summary_of(&repo, "anonymous").await), sorted);
        let mut to_main = vec![main.to_hex(), format!("{other}-{main}")];
        to_main.sort();
        assert_eq!(delta_names(&summary_of(&repo, "ssh:local").await), to_main);
        let none = summary_of(&repo, "ssh:none").await;
        assert!(none.refs.is_empty());
        assert!(none.metadata_value("ostree.static-deltas").is_none());
    });
}

/// In each mode, the root summary states the mode of the repository, and the
/// summary of `anonymous` states `archive-z2`, the mode of the archive view
/// that serves it.
#[test]
fn the_summary_of_an_item_states_archive_z2_in_each_mode() {
    let tmp = TmpDir::new("items-modes");
    let src = build_tree(tmp.path());
    block_on(async {
        for mode in ALL_MODES {
            let (_, repo, _) = repo_of(tmp.path(), mode, &src).await;
            repo.regenerate_summary(&fixed()).await.unwrap();
            let root = Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap();
            assert_eq!(
                root.metadata_value("ostree.summary.mode"),
                Some(&Value::Str(mode.as_mode_str().into())),
                "{mode:?}"
            );
            let served = summary_of(&repo, "anonymous").await;
            assert_eq!(
                served.metadata_value("ostree.summary.mode"),
                Some(&Value::Str("archive-z2".into())),
                "{mode:?}"
            );
        }
    });
}

/// In a `bare-user` repository with an indexed delta, the root summary names
/// the delta and holds `ostree.summary.indexed-deltas`. The summary of
/// `anonymous` holds neither key, and it drops the caller keys of the two
/// names. Both summaries keep each other caller key.
#[test]
fn the_summary_of_an_item_outside_archive_mode_names_no_delta() {
    let tmp = TmpDir::new("items-bare-deltas");
    let src = build_tree(tmp.path());
    block_on(async {
        let (_, repo, commit) = repo_of(tmp.path(), RepoMode::BareUser, &src).await;
        let opts = DeltaOptions {
            timestamp: Some(FIXED_EPOCH),
            ..DeltaOptions::default()
        };
        repo.generate_static_delta(None, &commit, &opts)
            .await
            .unwrap();
        repo.reindex_static_deltas().await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            additional_metadata: vec![
                string_entry("ostree.static-deltas", "x"),
                string_entry("ostree.summary.indexed-deltas", "x"),
                string_entry("k", "v"),
            ],
            ..fixed()
        })
        .await
        .unwrap();

        let root = Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap();
        assert_eq!(delta_names(&root), [commit.to_hex()]);
        assert_eq!(
            metadata_keys(&root),
            [
                "ostree.summary.mode",
                "ostree.summary.last-modified",
                "ostree.summary.tombstone-commits",
                "ostree.static-deltas",
                "ostree.summary.indexed-deltas",
                "k",
            ]
        );
        let served = summary_of(&repo, "anonymous").await;
        assert!(delta_names(&served).is_empty());
        assert_eq!(
            metadata_keys(&served),
            [
                "ostree.summary.mode",
                "ostree.summary.last-modified",
                "ostree.summary.tombstone-commits",
                "k",
            ]
        );
    });
}

/// With no client group, the root summary holds each local ref and each
/// collection ref. The summary directory holds the summary of `anonymous`,
/// with the bytes of the root summary, and its `.access` file. A directory
/// under `refs/mirrors/` whose name is not a collection id is in the report
/// and in no summary.
#[test]
fn with_no_client_group_the_root_summary_holds_each_ref() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-implicit");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        set_mirror(&repo, "org.example.M", "m", &main).await;
        write_mirror_file(&repo_dir, "bad/x", &format!("{main}\n"));
        let report = repo.regenerate_summaries(&fixed(), &[]).await.unwrap();
        assert_eq!(report.invalid_collection_dirs, ["bad"]);
        let summary = Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap();
        assert_eq!(ref_names(&summary), ["main", "other"]);
        let map = summary.collection_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].0, "org.example.M");
        let mut dir: Vec<String> = std::fs::read_dir(repo_dir.join("extensions/ostrya/summary"))
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        dir.sort();
        let stem = Checksum::sha256(b"anonymous");
        assert_eq!(dir, [stem.to_hex(), format!("{stem}.access")]);
        assert_eq!(
            repo.read_summary_of(&item("anonymous")).await.unwrap(),
            repo.read_summary().await.unwrap()
        );
    });
}

/// A write removes the files of each item that has no summary: the
/// `.access` file, the summary, and its signature file. With no summary of
/// `anonymous`, it still writes the root summary. It removes a temp file of
/// a summary file, and leaves each other entry.
#[test]
fn the_files_of_an_item_with_no_summary_are_removed() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-removed");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        let item_files: Vec<_> = ["ssh:ci", "anonymous"]
            .into_iter()
            .flat_map(|text| {
                ["", ".sig", ".access"].map(|suffix| item_file(&repo_dir, text, suffix))
            })
            .collect();
        for file in &item_files {
            assert!(file.exists(), "{file:?}");
        }
        assert!(repo_dir.join("summary.sig").exists());
        let dir = repo_dir.join("extensions/ostrya/summary");
        std::fs::write(dir.join("notes"), b"keep").unwrap();
        let temp = format!("{}.sig.tmp-1-2", Checksum::sha256(b"ssh:ci"));
        std::fs::write(dir.join(&temp), b"temp").unwrap();
        let other = format!("{}.access", Checksum::sha256(b"ssh:other"));
        std::fs::write(dir.join(&other), b"x\n").unwrap();

        let text = std::fs::read_to_string(repo_dir.join("config")).unwrap();
        let text = text
            .replace(
                "[ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n",
                "",
            )
            .replace("allow=r:**\nsummary=true\n", "allow=r:**\nsummary=false\n");
        std::fs::write(repo_dir.join("config"), text).unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        for file in &item_files {
            assert!(!file.exists(), "{file:?}");
        }
        let root = Summary::parse(&repo.read_summary().await.unwrap().unwrap()).unwrap();
        assert_eq!(ref_names(&root), ["main", "other"]);
        // An unsigned write removes the old signatures.
        assert!(!repo_dir.join("summary.sig").exists());
        assert!(!dir.join(&temp).exists());
        assert!(!dir.join(&other).exists());
        assert_eq!(std::fs::read(dir.join("notes")).unwrap(), b"keep");
    });
}

/// A new group name keeps the `.access` file, and a change to `deny` changes
/// it.
#[test]
fn a_new_group_name_keeps_the_access_file() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-rename");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        repo.regenerate_summary(&fixed()).await.unwrap();
        let access = item_file(&repo_dir, "anonymous", ".access");
        let before = std::fs::read(&access).unwrap();
        let config = repo_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(&config, text.replace("\"public\"", "\"renamed\"")).unwrap();
        Repo::open(&repo_dir)
            .await
            .unwrap()
            .regenerate_summary(&fixed())
            .await
            .unwrap();
        assert_eq!(std::fs::read(&access).unwrap(), before);
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(
            &config,
            text.replace("summary=true\n", "deny=other\nsummary=true\n"),
        )
        .unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        assert_ne!(std::fs::read(&access).unwrap(), before);
        assert_eq!(ref_names(&summary_of(&repo, "anonymous").await), ["main"]);
    });
}

/// A write with signers signs the root summary and each summary of an item,
/// `anonymous` included. A signing with no write adds a signature to each
/// existing summary.
#[test]
fn each_summary_is_signed() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-signed");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:main\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let first = ostrya::DummySigner::new(b"first-signature".to_vec());
        repo.regenerate_summaries(&fixed(), &[&first])
            .await
            .unwrap();
        let holds = |path: &Path, needle: &[u8]| {
            let bytes = std::fs::read(path).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle)
        };
        let sigs = [
            repo_dir.join("summary.sig"),
            item_file(&repo_dir, "anonymous", ".sig"),
            item_file(&repo_dir, "ssh:ci", ".sig"),
        ];
        for sig in &sigs {
            assert!(holds(sig, b"first-signature"), "{sig:?}");
        }
        let second = ostrya::DummySigner::new(b"second-signature".to_vec());
        repo.sign_summary_all(&[&second]).await.unwrap();
        for sig in &sigs {
            assert!(holds(sig, b"first-signature"), "{sig:?}");
            assert!(holds(sig, b"second-signature"), "{sig:?}");
        }
        repo.regenerate_summary(&fixed()).await.unwrap();
        for sig in &sigs {
            assert!(!sig.exists(), "{sig:?}");
        }
    });
}

/// A write of the summaries of the auth items alone writes and signs the
/// summary of each item, and removes the files of each item with no
/// summary. It leaves `summary` and `summary.sig` at the root as they are.
#[test]
fn the_summaries_of_the_auth_items_alone_leave_the_root_summary() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-alone");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:main\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ops\"]\nauth=ssh:ops\nallow=r:**\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let first = ostrya::DummySigner::new(b"first-signature".to_vec());
        repo.regenerate_summaries(&fixed(), &[&first])
            .await
            .unwrap();
        let summary = std::fs::read(repo_dir.join("summary")).unwrap();
        let sig = std::fs::read(repo_dir.join("summary.sig")).unwrap();
        let ops: Vec<_> = ["", ".sig", ".access"]
            .map(|suffix| item_file(&repo_dir, "ssh:ops", suffix))
            .into();
        for file in &ops {
            assert!(file.exists(), "{file:?}");
        }

        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        repo.set_ref_immediate(&Ref::local("added"), Some(&main))
            .await
            .unwrap();
        let config = repo_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        let text = text.replace(
            "[ex-ostrya client \"ops\"]\nauth=ssh:ops\nallow=r:**\nsummary=true\n",
            "",
        );
        std::fs::write(&config, text).unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        let second = ostrya::DummySigner::new(b"second-signature".to_vec());
        let opts = SummaryOptions {
            last_modified: Some(FIXED_EPOCH + 1),
            auth_items_only: true,
            ..SummaryOptions::default()
        };
        repo.regenerate_summaries(&opts, &[&second]).await.unwrap();

        assert_eq!(std::fs::read(repo_dir.join("summary")).unwrap(), summary);
        assert_eq!(std::fs::read(repo_dir.join("summary.sig")).unwrap(), sig);
        let root = Summary::parse(&summary).unwrap();
        assert_eq!(ref_names(&root), ["main", "other"]);
        let ci = summary_of(&repo, "ssh:ci").await;
        assert_eq!(ref_names(&ci), ["added", "main", "other"]);
        let anonymous = summary_of(&repo, "anonymous").await;
        assert_eq!(ref_names(&anonymous), ["main"]);
        let last_modified = |summary: &Summary| {
            summary
                .metadata_value("ostree.summary.last-modified")
                .and_then(Value::as_u64)
                .map(u64::swap_bytes)
        };
        assert_eq!(last_modified(&ci), Some(FIXED_EPOCH + 1));
        assert_eq!(last_modified(&anonymous), Some(FIXED_EPOCH + 1));
        assert_eq!(last_modified(&root), Some(FIXED_EPOCH));
        let holds = |path: &Path, needle: &[u8]| {
            let bytes = std::fs::read(path).unwrap();
            bytes.windows(needle.len()).any(|w| w == needle)
        };
        for text in ["anonymous", "ssh:ci"] {
            let sig = item_file(&repo_dir, text, ".sig");
            assert!(holds(&sig, b"second-signature"), "{sig:?}");
            assert!(!holds(&sig, b"first-signature"), "{sig:?}");
        }
        for file in &ops {
            assert!(!file.exists(), "{file:?}");
        }
        let access = ostrya::access::ClientAccess::from_config(repo.config()).unwrap();
        for text in ["anonymous", "ssh:ci"] {
            let digest = access.summary_digest(&item(text)).unwrap();
            assert_eq!(
                std::fs::read(item_file(&repo_dir, text, ".access")).unwrap(),
                format!("{digest}\n").into_bytes(),
                "{text}"
            );
        }
    });
}

/// A write of the summaries of the auth items alone in a repository with no
/// root summary writes the summary of each item, and no `summary` and no
/// `summary.sig`.
#[test]
fn the_summaries_of_the_auth_items_alone_write_no_root_summary() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-alone-no-root");
    block_on(async {
        assert!(!repo_dir.join("summary").exists());
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            auth_items_only: true,
            ..fixed()
        })
        .await
        .unwrap();
        assert_eq!(
            ref_names(&summary_of(&repo, "anonymous").await),
            ["main", "other"]
        );
        assert!(item_file(&repo_dir, "anonymous", ".access").exists());
        assert!(!repo_dir.join("summary").exists());
        assert!(!repo_dir.join("summary.sig").exists());
    });
}

/// A write of the summaries of the auth items alone with no item that has a
/// summary removes the files of each item. It leaves `summary` and
/// `summary.sig` at the root as they are.
#[test]
fn the_summaries_of_the_auth_items_alone_with_no_summary_remove_the_item_files() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-alone-none");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        let summary = std::fs::read(repo_dir.join("summary")).unwrap();
        let sig = std::fs::read(repo_dir.join("summary.sig")).unwrap();
        let item_files: Vec<_> = ["ssh:ci", "anonymous"]
            .into_iter()
            .flat_map(|text| {
                ["", ".sig", ".access"].map(|suffix| item_file(&repo_dir, text, suffix))
            })
            .collect();
        for file in &item_files {
            assert!(file.exists(), "{file:?}");
        }

        let config = repo_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(&config, text.replace("summary=true\n", "summary=false\n")).unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summaries(
            &SummaryOptions {
                auth_items_only: true,
                ..fixed()
            },
            &[&signer],
        )
        .await
        .unwrap();
        for file in &item_files {
            assert!(!file.exists(), "{file:?}");
        }
        assert_eq!(std::fs::read(repo_dir.join("summary")).unwrap(), summary);
        assert_eq!(std::fs::read(repo_dir.join("summary.sig")).unwrap(), sig);
    });
}

/// In a repository with a collection id, a write of the summaries of the
/// auth items alone writes no anchor commit, and ignores the timestamp of
/// the anchor commit. The summary of `anonymous` lists the anchor commit
/// that is in place.
#[test]
fn the_summaries_of_the_auth_items_alone_write_no_anchor_commit() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("items-alone-anchor");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        let tip = repo
            .resolve_ref_tip(&Ref::local("ostree-metadata"))
            .await
            .unwrap();
        let tip = tip.expect("the anchor was written");
        let summary = std::fs::read(repo_dir.join("summary")).unwrap();
        let refs = common::file_inventory(&repo_dir, "refs");

        repo.regenerate_summary(&SummaryOptions {
            metadata_commit_timestamp: Some(FIXED_EPOCH + 1),
            auth_items_only: true,
            ..fixed()
        })
        .await
        .unwrap();
        assert_eq!(
            repo.resolve_ref_tip(&Ref::local("ostree-metadata"))
                .await
                .unwrap(),
            Some(tip)
        );
        assert_eq!(common::file_inventory(&repo_dir, "refs"), refs);
        assert_eq!(std::fs::read(repo_dir.join("summary")).unwrap(), summary);
        let anonymous = summary_of(&repo, "anonymous").await;
        let entry = anonymous
            .refs
            .iter()
            .find(|entry| entry.name == "ostree-metadata")
            .expect("the summary lists the anchor");
        assert_eq!(entry.commit, tip);
    });
}

/// In a repository with a collection id, a write of the root summary alone
/// writes `summary`, removes `summary.sig`, writes no anchor commit, and
/// writes no file of an auth item. The summary lists no anchor ref.
#[test]
fn the_root_summary_alone_writes_no_anchor_commit_and_no_item_summary() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("root-alone");
    block_on(async {
        std::fs::write(repo_dir.join("summary.sig"), b"stale").unwrap();
        let refs = common::file_inventory(&repo_dir, "refs");
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            root_summary_only: true,
            ..fixed()
        })
        .await
        .unwrap();
        assert_eq!(common::file_inventory(&repo_dir, "refs"), refs);
        assert_eq!(
            repo.resolve_ref_tip(&Ref::local("ostree-metadata"))
                .await
                .unwrap(),
            None
        );
        let summary = Summary::parse(&std::fs::read(repo_dir.join("summary")).unwrap()).unwrap();
        assert!(!ref_names(&summary).is_empty());
        assert!(
            !ref_names(&summary)
                .iter()
                .any(|name| name == "ostree-metadata")
        );
        assert!(!repo_dir.join("summary.sig").exists());
        assert!(!item_file(&repo_dir, "anonymous", "").exists());
        assert!(!item_file(&repo_dir, "anonymous", ".access").exists());
    });
}

/// A write of the root summary alone leaves the files of each auth item as
/// they are.
#[test]
fn the_root_summary_alone_keeps_the_item_files() {
    let (_tmp, repo_dir) = writable_fixture("summary", "root-alone-items");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        let files = common::file_inventory(&repo_dir, "extensions");
        assert!(!files.is_empty());
        let summary = std::fs::read(repo_dir.join("summary")).unwrap();
        let config = repo_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(
            &config,
            format!("{text}[ex-ostrya client \"none\"]\nauth=anonymous\nsummary=false\n"),
        )
        .unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&SummaryOptions {
            last_modified: Some(FIXED_EPOCH + 1),
            root_summary_only: true,
            ..SummaryOptions::default()
        })
        .await
        .unwrap();
        assert_eq!(common::file_inventory(&repo_dir, "extensions"), files);
        assert_ne!(std::fs::read(repo_dir.join("summary")).unwrap(), summary);
    });
}

/// A write that asks for the auth items alone and for the root summary alone
/// is refused, and writes nothing.
#[test]
fn the_root_summary_alone_with_the_auth_items_alone_is_refused() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("root-alone-refused");
    block_on(async {
        let before = common::file_inventory(&repo_dir, "");
        let repo = Repo::open(&repo_dir).await.unwrap();
        let err = repo
            .regenerate_summary(&SummaryOptions {
                auth_items_only: true,
                root_summary_only: true,
                ..fixed()
            })
            .await
            .unwrap_err();
        assert!(matches!(err, ostrya::Error::InvalidInput(_)), "{err:?}");
        assert_eq!(common::file_inventory(&repo_dir, ""), before);
    });
}

/// The mirror refs of the own collection id are in no summary, and such a
/// ref does not hide the ref of `refs/heads` of the same name. The own id is
/// no key of the map.
#[test]
fn a_summary_leaves_out_the_mirror_refs_of_the_own_id() {
    let (_tmp, repo_dir) = collection_fixture_with_no_wait("items-own-mirrors");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let (_, main) = repo.list_refs(None).await.unwrap()[0].clone();
        regenerate_with(&repo, Vec::new()).await;
        let anchor = repo
            .resolve_rev("ostree-metadata", false)
            .await
            .unwrap()
            .unwrap();
        write_mirror_file(
            &repo_dir,
            &format!("{COLLECTION_ID}/main"),
            &format!("{anchor}\n"),
        );
        write_mirror_file(
            &repo_dir,
            &format!("{COLLECTION_ID}/extra/x"),
            &format!("{main}\n"),
        );
        set_mirror(&repo, "org.ostrya.Other", "m", &main).await;
        let summary = regenerate_with(&repo, Vec::new()).await;
        assert_eq!(ref_names(&summary), ["main", "ostree-metadata"]);
        assert_eq!(summary.lookup("main"), Some(main));
        let map = summary.collection_map().unwrap();
        assert_eq!(map.len(), 1);
        assert_eq!(map[0].0, "org.ostrya.Other");
    });
}

/// A signer that counts its signatures, for the tests of the summaries with
/// the same bytes.
struct CountingSigner {
    count: std::sync::atomic::AtomicUsize,
}

impl ostrya::Signer for CountingSigner {
    fn name(&self) -> &str {
        "dummy"
    }

    fn metadata_key(&self) -> &str {
        "ostree.sign.dummy"
    }

    fn sign<'a>(&'a self, _: &'a [u8]) -> ostrya::SignFuture<'a> {
        self.count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { Ok(b"counted-signature".to_vec()) })
    }
}

/// Two summaries with the same bytes get one signature of each signer, in
/// a write and in a signing with no write. Each signature file holds it.
#[test]
fn summaries_with_the_same_bytes_are_signed_one_time() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-same-bytes");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"main\"]\nauth=ssh:main\nallow=r:main\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let counting = || CountingSigner {
            count: std::sync::atomic::AtomicUsize::new(0),
        };
        let signer = counting();
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        assert_eq!(signer.count.into_inner(), 2);
        assert_eq!(
            repo.read_summary().await.unwrap(),
            repo.read_summary_of(&item("ssh:ci")).await.unwrap()
        );
        let sigs = [
            repo_dir.join("summary.sig"),
            item_file(&repo_dir, "ssh:ci", ".sig"),
            item_file(&repo_dir, "ssh:main", ".sig"),
        ];
        let signer = counting();
        repo.sign_summary_all(&[&signer]).await.unwrap();
        assert_eq!(signer.count.into_inner(), 2);
        for sig in &sigs {
            let bytes = std::fs::read(sig).unwrap();
            let needle = b"counted-signature";
            let found = bytes.windows(needle.len()).filter(|w| w == needle).count();
            assert_eq!(found, 2, "{sig:?}");
        }
    });
}

/// When the access digest of an item changes, the write removes the old
/// `.access` file before it writes the summary. So a write that fails at the
/// summary leaves no `.access` file of the old digest.
#[test]
fn a_changed_access_file_goes_before_the_summary() {
    let (_tmp, repo_dir) = writable_fixture("summary", "items-access-first");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        repo.regenerate_summary(&fixed()).await.unwrap();
        let access = item_file(&repo_dir, "anonymous", ".access");
        let before = std::fs::read(&access).unwrap();

        // The same digest keeps the file through a failed write.
        let file = item_file(&repo_dir, "anonymous", "");
        std::fs::remove_file(&file).unwrap();
        std::fs::create_dir_all(file.join("block")).unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap_err();
        assert_eq!(std::fs::read(&access).unwrap(), before);

        let config = repo_dir.join("config");
        let text = std::fs::read_to_string(&config).unwrap();
        std::fs::write(
            &config,
            text.replace("summary=true\n", "deny=other\nsummary=true\n"),
        )
        .unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap_err();
        assert!(!access.exists());

        std::fs::remove_dir_all(&file).unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        let after = std::fs::read(&access).unwrap();
        assert_ne!(after, before);
        assert_eq!(ref_names(&summary_of(&repo, "anonymous").await), ["main"]);
    });
}

/// A write keeps the `.access` file of an item that holds the access digest
/// of the item: the file is not written again.
#[test]
fn an_access_file_that_holds_the_digest_is_not_written_again() {
    use std::os::unix::fs::MetadataExt;

    let (_tmp, repo_dir) = writable_fixture("summary", "items-access-kept");
    block_on(async {
        let groups = "[ex-ostrya client \"public\"]\nauth=anonymous\nallow=r:**\nsummary=true\n\
                      [ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:main\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        repo.regenerate_summary(&fixed()).await.unwrap();
        let files = [
            item_file(&repo_dir, "anonymous", ".access"),
            item_file(&repo_dir, "ssh:ci", ".access"),
        ];
        let before: Vec<(u64, Vec<u8>)> = files
            .iter()
            .map(|file| {
                (
                    std::fs::metadata(file).unwrap().ino(),
                    std::fs::read(file).unwrap(),
                )
            })
            .collect();
        repo.set_ref_immediate(&Ref::local("main"), None)
            .await
            .unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        for (file, (ino, bytes)) in files.iter().zip(&before) {
            assert_eq!(std::fs::metadata(file).unwrap().ino(), *ino, "{file:?}");
            assert_eq!(&std::fs::read(file).unwrap(), bytes, "{file:?}");
        }
        assert!(ref_names(&summary_of(&repo, "ssh:ci").await).is_empty());
    });
}

/// Returns the names of the entries of the directory `dir`.
fn entry_names(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect()
}

/// Each write of a summary makes its temp file in `tmp/`, and the open of
/// `tmp/` follows no symlink. A symlink at `tmp` fails the write of the
/// summaries, the write of the summaries of the items alone, and the signing
/// of the summaries with `tmp passes through a symlink`. The failure comes
/// before each change: each summary, each signature file, and each `.access`
/// file keeps its bytes, also an `.access` file that holds another digest.
/// The target of the symlink gets no entry.
#[test]
fn a_symlink_at_tmp_fails_each_summary_write() {
    let (tmp, repo_dir) = writable_fixture("summary", "summary-tmp-link");
    let other = tmp.path().join("other");
    std::fs::create_dir(&other).unwrap();
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        let access = item_file(&repo_dir, "anonymous", ".access");
        std::fs::write(&access, b"another digest\n").unwrap();
        let files = [
            repo_dir.join("summary"),
            repo_dir.join("summary.sig"),
            item_file(&repo_dir, "anonymous", ""),
            item_file(&repo_dir, "anonymous", ".sig"),
            access,
        ];
        let before: Vec<Vec<u8>> = files.iter().map(|f| std::fs::read(f).unwrap()).collect();
        std::fs::remove_dir_all(repo_dir.join("tmp")).unwrap();
        std::os::unix::fs::symlink(&other, repo_dir.join("tmp")).unwrap();
        let repo = Repo::open(&repo_dir).await.unwrap();

        let symlinked = |result: ostrya::Result<()>, what: &str| match result {
            Err(ostrya::Error::InvalidFormat(m)) => {
                assert!(m.starts_with("tmp passes through a symlink"), "{what}: {m}");
            }
            other => panic!("{what}: {other:?}"),
        };
        let later = SummaryOptions {
            last_modified: Some(FIXED_EPOCH + 1),
            ..SummaryOptions::default()
        };
        symlinked(
            repo.regenerate_summaries(&later, &[&signer])
                .await
                .map(|_| ()),
            "regenerate",
        );
        symlinked(
            repo.regenerate_summaries(
                &SummaryOptions {
                    auth_items_only: true,
                    ..later.clone()
                },
                &[&signer],
            )
            .await
            .map(|_| ()),
            "regenerate the items",
        );
        symlinked(repo.sign_summary_all(&[&signer]).await, "sign");
        for (file, before) in files.iter().zip(&before) {
            assert_eq!(&std::fs::read(file).unwrap(), before, "{file:?}");
        }
        assert!(entry_names(&other).is_empty(), "{:?}", entry_names(&other));
    });
}

/// A write of the summaries and a signing leave no temp file: not at the
/// repository root, not in `extensions/ostrya/summary`, and not in `tmp/`.
#[test]
fn a_summary_write_leaves_no_temp_file() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-no-temp");
    block_on(async {
        let groups = "[ex-ostrya client \"ci\"]\nauth=ssh:ci\nallow=r:main\nsummary=true\n";
        let repo = with_groups(&repo_dir, groups).await;
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        repo.sign_summary_all(&[&signer]).await.unwrap();
        assert!(item_file(&repo_dir, "ssh:ci", ".sig").exists());
        for dir in [
            repo_dir.clone(),
            repo_dir.join("extensions/ostrya/summary"),
            repo_dir.join("tmp"),
        ] {
            let names = entry_names(&dir);
            assert!(
                !names.iter().any(|name| name.contains(".tmp-")),
                "{dir:?}: {names:?}"
            );
        }
    });
}

/// A read of a summary or of a signature file refuses a FIFO at once and a
/// symlink, with `InvalidFormat` and the path of the file, on the handle of a
/// plain open.
#[test]
fn a_summary_read_refuses_a_fifo_and_a_symlink() {
    let (_tmp, repo_dir) = writable_fixture("summary", "summary-read-fifo");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        let file = item_file(&repo_dir, "anonymous", "");
        let rel = file.strip_prefix(&repo_dir).unwrap().display().to_string();

        std::fs::remove_file(&file).unwrap();
        common::mkfifo(&file);
        let err = repo.read_summary_of(&item("anonymous")).await;
        assert!(
            matches!(&err, Err(ostrya::Error::InvalidFormat(m))
                if *m == format!("{rel} is not a regular file")),
            "{err:?}"
        );
        std::fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink("summary", &file).unwrap();
        let err = repo.read_summary_of(&item("anonymous")).await;
        assert!(
            matches!(&err, Err(ostrya::Error::InvalidFormat(m))
            if *m == format!(
                "{rel} passes through a symlink; ostrya refuses a symlink in the repository"
            )),
            "{err:?}"
        );

        common::mkfifo(&repo_dir.join("summary.sig"));
        let err = repo.read_summary_signature().await;
        assert!(
            matches!(&err, Err(ostrya::Error::InvalidFormat(m))
                if m == "summary.sig is not a regular file"),
            "{err:?}"
        );
        std::fs::remove_file(repo_dir.join("summary.sig")).unwrap();
        std::fs::rename(repo_dir.join("summary"), repo_dir.join("moved")).unwrap();
        std::os::unix::fs::symlink("moved", repo_dir.join("summary")).unwrap();
        let err = repo.read_summary().await;
        assert!(
            matches!(&err, Err(ostrya::Error::InvalidFormat(m))
                if m.starts_with("summary passes through a symlink")),
            "{err:?}"
        );
    });
}

/// An `.access` file that is a symlink or a FIFO holds no digest: the write
/// removes it and writes a regular file with the digest. The target of the
/// symlink does not change.
#[test]
fn an_access_entry_that_is_no_regular_file_is_written_again() {
    let (tmp, repo_dir) = writable_fixture("summary", "summary-access-entry");
    block_on(async {
        let repo = Repo::open(&repo_dir).await.unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        let access = item_file(&repo_dir, "anonymous", ".access");
        let want = std::fs::read(&access).unwrap();
        let target = tmp.path().join("target");
        std::fs::write(&target, &want).unwrap();

        std::fs::remove_file(&access).unwrap();
        std::os::unix::fs::symlink(&target, &access).unwrap();
        repo.regenerate_summary(&fixed()).await.unwrap();
        assert!(std::fs::symlink_metadata(&access).unwrap().is_file());
        assert_eq!(std::fs::read(&access).unwrap(), want);
        assert_eq!(std::fs::read(&target).unwrap(), want);

        std::fs::remove_file(&access).unwrap();
        common::mkfifo(&access);
        repo.regenerate_summary(&fixed()).await.unwrap();
        assert!(std::fs::symlink_metadata(&access).unwrap().is_file());
        assert_eq!(std::fs::read(&access).unwrap(), want);
    });
}

/// In a `bare-user-shared` repository, the directories that the write of the
/// summaries makes get the mode `02770`, and each summary file gets the mode
/// `0644`.
#[test]
fn the_summary_files_take_the_shared_modes() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TmpDir::new("summary-shared");
    let repo_dir = tmp.path().join("repo");
    block_on(async {
        let repo = Repo::create(
            &repo_dir,
            ostrya::CreateOptions::new(RepoMode::BareUserShared),
        )
        .await
        .unwrap();
        let signer = ostrya::DummySigner::new(b"sig".to_vec());
        repo.regenerate_summaries(&fixed(), &[&signer])
            .await
            .unwrap();
        let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
        for dir in ["extensions/ostrya", "extensions/ostrya/summary"] {
            assert_eq!(mode(&repo_dir.join(dir)), 0o2770, "{dir}");
        }
        let files = [
            repo_dir.join("summary"),
            repo_dir.join("summary.sig"),
            item_file(&repo_dir, "anonymous", ""),
            item_file(&repo_dir, "anonymous", ".sig"),
            item_file(&repo_dir, "anonymous", ".access"),
        ];
        for file in &files {
            assert_eq!(mode(file), 0o644, "{file:?}");
        }
    });
}

/// In a `bare-user-private` repository, the directories and the files that the
/// write of the summaries makes get the same modes as in a `bare-user`
/// repository in the same process. No directory gets the set-group-ID bit or
/// the shared mode `02770`. The root summary states the mode
/// `bare-user-private`.
#[test]
fn the_summary_files_take_the_default_modes_in_a_private_repository() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = TmpDir::new("summary-private");
    let plain = tmp.path().join("bare-user");
    let private = tmp.path().join("bare-user-private");
    block_on(async {
        for (repo_dir, mode) in [
            (&plain, RepoMode::BareUser),
            (&private, RepoMode::BareUserPrivate),
        ] {
            let repo = Repo::create(repo_dir, ostrya::CreateOptions::new(mode))
                .await
                .unwrap();
            let signer = ostrya::DummySigner::new(b"sig".to_vec());
            repo.regenerate_summaries(&fixed(), &[&signer])
                .await
                .unwrap();
        }
    });
    let mode = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    for dir in ["extensions/ostrya", "extensions/ostrya/summary"] {
        let got = mode(&private.join(dir));
        assert_eq!(got, mode(&plain.join(dir)), "{dir}");
        assert_eq!(got & 0o2000, 0, "set-group-ID bit on {dir}");
        assert_ne!(got, 0o2770, "shared mode on {dir}");
    }
    let files = |repo_dir: &Path| {
        [
            repo_dir.join("summary"),
            repo_dir.join("summary.sig"),
            item_file(repo_dir, "anonymous", ""),
            item_file(repo_dir, "anonymous", ".sig"),
            item_file(repo_dir, "anonymous", ".access"),
        ]
    };
    for (file, reference) in files(&private).iter().zip(files(&plain)) {
        assert_eq!(mode(file), mode(&reference), "{file:?}");
    }

    let bytes = std::fs::read(private.join("summary")).unwrap();
    let summary = Summary::parse(&bytes).unwrap();
    assert_eq!(
        summary.metadata_value("ostree.summary.mode"),
        Some(&Value::Str("bare-user-private".into()))
    );
}

// ---------------------------------------------------------------------------
// The summary write under `[core] auto-update-summary`.
// ---------------------------------------------------------------------------

/// The bytes that a test writes into `summary.sig` before a call, so that a
/// removal and a keep of the file are visible.
const MARKER: &[u8] = b"marker signature";

/// Copies the fixture `fixture`, appends `config` to its config, writes
/// [`MARKER`] into `summary.sig`, and opens the copy.
///
/// The config of each summary fixture ends in `[core]`, so a key at the start
/// of `config` goes into `[core]`.
async fn auto_fixture(
    fixture: &str,
    tag: &str,
    config: &str,
) -> (TmpDir, std::path::PathBuf, Repo) {
    let (tmp, repo_dir) = writable_fixture(fixture, tag);
    std::fs::write(repo_dir.join("summary.sig"), MARKER).unwrap();
    let repo = with_groups(&repo_dir, config).await;
    (tmp, repo_dir, repo)
}

/// Writes the ed25519 secret key `secret_b64` to `path` as one line.
fn write_secret(path: &Path, secret_b64: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, format!("\n{secret_b64}\n")).unwrap();
}

/// An ed25519 key group `name` whose key is `file`.
fn ed25519_group(name: &str, file: &Path) -> String {
    format!(
        "[ex-ostrya key \"{name}\"]\ntype=ed25519\nsecret-key-file={}\n",
        file.display()
    )
}

/// Returns the keys of the dict in `summary.sig` of `repo_dir`, in stored
/// order.
fn signature_keys(repo_dir: &Path) -> Vec<String> {
    let bytes = std::fs::read(repo_dir.join("summary.sig")).unwrap();
    let dict = ostrya::from_bytes(&ostrya::Type::parse("a{sv}").unwrap(), &bytes).unwrap();
    dict.as_array()
        .unwrap()
        .iter()
        .map(|entry| entry.as_tuple().unwrap()[0].as_str().unwrap().to_owned())
        .collect()
}

/// With the key absent or false, the call returns `None` and writes nothing.
/// It reads no other group, so a `sign-summary` value that names no key
/// group does not stop it.
#[test]
fn an_auto_update_with_the_key_off_writes_nothing() {
    for (case, config) in [
        ("absent", ""),
        ("false", "auto-update-summary=false\n"),
        ("alias-false", "commit-update-summary=false\n"),
        (
            "both-false",
            "auto-update-summary=false\ncommit-update-summary=false\n",
        ),
    ] {
        let config = format!("{config}[ex-ostrya server]\nsign-summary=nosuch\n");
        block_on(async {
            let (_tmp, repo_dir, repo) =
                auto_fixture("summary", &format!("auto-off-{case}"), &config).await;
            let report = repo.regenerate_summaries_if_configured().await.unwrap();
            assert!(report.is_none(), "{case}");
            assert!(!repo_dir.join("summary").exists(), "{case}");
            assert_eq!(
                std::fs::read(repo_dir.join("summary.sig")).unwrap(),
                MARKER,
                "{case}"
            );
        });
    }
}

/// With the key true, the call writes the summary of each ref and removes
/// the old `summary.sig`. A value of `commit-update-summary` does not change
/// the result.
#[test]
fn an_auto_update_with_the_key_on_writes_the_summary() {
    for (case, config) in [
        ("key", "auto-update-summary=true\n"),
        (
            "key-and-alias-false",
            "auto-update-summary=true\ncommit-update-summary=false\n",
        ),
        (
            "key-and-alias-yes",
            "auto-update-summary=true\ncommit-update-summary=yes\n",
        ),
    ] {
        block_on(async {
            let (_tmp, repo_dir, repo) =
                auto_fixture("summary", &format!("auto-on-{case}"), config).await;
            let report = repo.regenerate_summaries_if_configured().await.unwrap();
            let report = report.expect("the key is on");
            assert!(report.invalid_collection_dirs.is_empty(), "{case}");
            let summary =
                Summary::parse(&std::fs::read(repo_dir.join("summary")).unwrap()).unwrap();
            assert_eq!(ref_names(&summary), ["main", "other"], "{case}");
            assert!(!repo_dir.join("summary.sig").exists(), "{case}");
        });
    }
}

/// The call does not read `commit-update-summary`. With that key alone, true
/// or not a boolean, the call returns `None` and writes nothing.
#[test]
fn an_auto_update_ignores_commit_update_summary() {
    for (case, config) in [
        ("true", "commit-update-summary=true\n"),
        ("yes", "commit-update-summary=yes\n"),
    ] {
        block_on(async {
            let (_tmp, repo_dir, repo) =
                auto_fixture("summary", &format!("auto-alias-{case}"), config).await;
            let report = repo.regenerate_summaries_if_configured().await.unwrap();
            assert!(report.is_none(), "{case}");
            assert!(!repo_dir.join("summary").exists(), "{case}");
            assert_eq!(
                std::fs::read(repo_dir.join("summary.sig")).unwrap(),
                MARKER,
                "{case}"
            );
        });
    }
}

/// A value of the key that is not a boolean is an `Error::Core`, also when
/// `commit-update-summary` is true. The call writes nothing.
#[test]
fn an_auto_update_refuses_a_value_that_is_not_a_boolean() {
    for (case, config) in [
        ("key", "auto-update-summary=yes\n"),
        (
            "key-alias-true",
            "auto-update-summary=yes\ncommit-update-summary=true\n",
        ),
    ] {
        block_on(async {
            let (_tmp, repo_dir, repo) =
                auto_fixture("summary", &format!("auto-bad-{case}"), config).await;
            let err = repo.regenerate_summaries_if_configured().await.unwrap_err();
            assert!(matches!(err, ostrya::Error::Core(_)), "{case}: {err}");
            assert!(!repo_dir.join("summary").exists(), "{case}");
            assert_eq!(
                std::fs::read(repo_dir.join("summary.sig")).unwrap(),
                MARKER,
                "{case}"
            );
        });
    }
}

/// The key group that `sign-summary` names signs the summary. The new
/// `summary.sig` holds its signature alone, and the signature verifies.
#[test]
fn an_auto_update_signs_with_the_sign_summary_groups() {
    let tmp = TmpDir::new("auto-sign-key");
    let key = tmp.path().join("secret.ed25519");
    write_secret(&key, SECRET_B64);
    let config = format!(
        "auto-update-summary=true\n[ex-ostrya server]\nsign-summary=e\n{}",
        ed25519_group("e", &key)
    );
    block_on(async {
        let (_fixture, repo_dir, repo) = auto_fixture("summary", "auto-sign", &config).await;
        repo.regenerate_summaries_if_configured()
            .await
            .unwrap()
            .expect("the key is on");
        assert_eq!(signature_keys(&repo_dir), ["ostree.sign.ed25519"]);
        let public = base64::decode(PUBLIC_B64).unwrap();
        let trusted = Ed25519Verifier::new([public], Vec::<Vec<u8>>::new()).unwrap();
        let outcome = repo.verify_summary(&[Arc::new(trusted)]).await.unwrap();
        assert!(outcome.valid);
    });
}

/// A GPG key group signs before an ed25519 key group, also when
/// `sign-summary` names the ed25519 group first.
#[cfg(feature = "sign-gpg")]
#[test]
fn an_auto_update_signs_with_the_gpg_keys_first() {
    if !common::gnupg_available(&["gpg", "gpgconf"]) {
        return;
    }
    let tmp = TmpDir::new("auto-sign-gpg");
    let home = common::GnupgHome::new(&tmp.path().join("gnupg"), "Signer <signer@example.org>");
    let key = tmp.path().join("secret.ed25519");
    write_secret(&key, SECRET_B64);
    let config = format!(
        "auto-update-summary=true\n[ex-ostrya server]\nsign-summary=e;g\n{}\
         [ex-ostrya key \"g\"]\ntype=gpg\ngpg-key=signer@example.org\ngpg-homedir={}\n",
        ed25519_group("e", &key),
        home.dir.display()
    );
    block_on(async {
        let (_fixture, repo_dir, repo) = auto_fixture("summary", "auto-gpg", &config).await;
        repo.regenerate_summaries_if_configured()
            .await
            .unwrap()
            .expect("the key is on");
        assert_eq!(
            signature_keys(&repo_dir),
            ["ostree.gpgsigs", "ostree.sign.ed25519"]
        );
    });
}

/// A key group that `sign-summary` does not name is not built, so a broken
/// definition of such a group does not stop the call.
#[test]
fn an_auto_update_builds_no_key_group_that_sign_summary_does_not_name() {
    let tmp = TmpDir::new("auto-sign-other");
    let key = tmp.path().join("secret.ed25519");
    write_secret(&key, SECRET_B64);
    let config = format!(
        "auto-update-summary=true\n[ex-ostrya server]\nsign-summary=e\n{}\
         [ex-ostrya key \"broken\"]\ntype=dummy\nsecret-key-file=/nonexistent\n\
         [ex-ostrya key \"absent\"]\ntype=ed25519\nsecret-key-file=/nonexistent\n",
        ed25519_group("e", &key)
    );
    block_on(async {
        let (_fixture, repo_dir, repo) = auto_fixture("summary", "auto-other", &config).await;
        repo.regenerate_summaries_if_configured()
            .await
            .unwrap()
            .expect("the key is on");
        assert_eq!(signature_keys(&repo_dir), ["ostree.sign.ed25519"]);
    });
}

/// A `sign-summary` value that names no key group, and a named key group
/// that cannot be built, are errors. The call writes nothing.
#[test]
fn an_auto_update_with_a_bad_sign_summary_group_writes_nothing() {
    let tmp = TmpDir::new("auto-sign-bad");
    let key = tmp.path().join("secret.ed25519");
    write_secret(&key, SECRET_B64);
    let absent = tmp.path().join("absent.ed25519");
    let cases = [
        (
            "unknown",
            "auto-update-summary=true\n[ex-ostrya server]\nsign-summary=nosuch\n".to_owned(),
        ),
        (
            "no-key-file",
            format!(
                "auto-update-summary=true\n[ex-ostrya server]\nsign-summary=e;a\n{}{}",
                ed25519_group("e", &key),
                ed25519_group("a", &absent)
            ),
        ),
    ];
    for (case, config) in &cases {
        block_on(async {
            let (_fixture, repo_dir, repo) =
                auto_fixture("summary", &format!("auto-bad-group-{case}"), config).await;
            let err = repo.regenerate_summaries_if_configured().await.unwrap_err();
            match *case {
                "unknown" => assert!(
                    matches!(&err, ostrya::Error::InvalidFormat(m) if m.contains("nosuch")),
                    "{err}"
                ),
                _ => assert!(
                    matches!(&err, ostrya::Error::Signature(m)
                        if m.starts_with("[ex-ostrya key \"a\"]: ")),
                    "{err}"
                ),
            }
            assert!(!repo_dir.join("summary").exists(), "{case}");
            assert_eq!(
                std::fs::read(repo_dir.join("summary.sig")).unwrap(),
                MARKER,
                "{case}"
            );
        });
    }
}

/// With a collection id, the call writes no new anchor commit. The
/// `ostree-metadata` ref stays, no commit object is added, and the summary
/// lists `ostree-metadata` at its current commit. A summary update with
/// `regenerate_summaries` still writes a new anchor commit.
#[test]
fn an_auto_update_with_a_collection_id_writes_no_anchor_commit() {
    block_on(async {
        let (_tmp, repo_dir, repo) = auto_fixture(
            "summary-collection",
            "auto-collection",
            "auto-update-summary=true\n",
        )
        .await;
        repo.regenerate_summary(&fixed()).await.unwrap();
        let anchor = Ref::local("ostree-metadata");
        let tip = repo.resolve_ref_tip(&anchor).await.unwrap();
        let tip = tip.expect("the anchor was written");
        let objects = common::file_inventory(&repo_dir, "objects");
        let refs = common::file_inventory(&repo_dir, "refs");
        std::fs::write(repo_dir.join("summary.sig"), MARKER).unwrap();

        repo.regenerate_summaries_if_configured()
            .await
            .unwrap()
            .expect("the key is on");
        assert_eq!(repo.resolve_ref_tip(&anchor).await.unwrap(), Some(tip));
        assert_eq!(common::file_inventory(&repo_dir, "objects"), objects);
        assert_eq!(common::file_inventory(&repo_dir, "refs"), refs);
        assert!(!repo_dir.join("summary.sig").exists());
        let summary = Summary::parse(&std::fs::read(repo_dir.join("summary")).unwrap()).unwrap();
        let entry = summary
            .refs
            .iter()
            .find(|entry| entry.name == "ostree-metadata")
            .expect("the summary lists the anchor");
        assert_eq!(entry.commit, tip);
        assert!(ref_names(&summary).iter().any(|name| name == "main"));

        repo.regenerate_summary(&fixed()).await.unwrap();
        let next = repo.resolve_ref_tip(&anchor).await.unwrap();
        assert!(next.is_some_and(|next| next != tip));
    });
}
