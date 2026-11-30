//! The pull of one remote at a `file://` address with `Repo::pull`.
//!
//! The remote is a local repository that ostrya builds. The pull reads it
//! through the file system, with the names, the refs, and the checks of a
//! pull over HTTP, and the import of `Repo::pull_local`.

mod common;

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use common::TmpDir;
use ostrya::endpoint::EndpointOverrides;
use ostrya::{
    Checksum, CommitModifier, CommitModifierFlags, CommitOptions, CreateOptions, DeltaOptions,
    Ed25519Signer, Error, FileKind, FsckOptions, MutableTree, ObjectName, ObjectType, PullFlags,
    PullOptions, PullVerify, Ref, Repo, RepoMode, SummaryOptions, TimestampCheck, Type, Value,
    commit_operand,
};
use ostrya_rt::block_on;

/// The collection of the source repositories.
const ID: &str = "org.example.Os";
/// Another collection.
const OTHER: &str = "org.example.Other";
/// The ref that the tests pull.
const MAIN: &str = "test/main";
/// A second ref of the source.
const SECOND: &str = "test/other";
/// The timestamp of the commits.
const TS: u64 = 1_700_000_000;
/// A fixed ed25519 keypair. A destination trusts its public key.
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";

/// The bindings of a test commit.
#[derive(Clone, Copy, Default)]
struct Bind<'a> {
    /// The `ostree.collection-binding`, or `None` for no key.
    collection: Option<&'a str>,
    /// The `ostree.ref-binding`, or `None` for no key.
    refs: Option<&'a [&'a str]>,
}

/// Returns a metadata entry `key` with the value `value` of type `ty`.
fn entry(key: &str, ty: &str, value: Value) -> Value {
    Value::Tuple(vec![
        Value::Str(key.to_owned()),
        Value::Variant(Box::new((Type::parse(ty).unwrap(), value))),
    ])
}

/// Creates a repository of `mode` at `dir/name` with the collection id `own`.
async fn create(dir: &Path, name: &str, mode: RepoMode, own: Option<&str>) -> Repo {
    let mut opts = CreateOptions::new(mode);
    if let Some(id) = own {
        opts = opts.collection_id(id);
    }
    Repo::create(&dir.join(name), opts).await.unwrap()
}

/// Commits a small tree with the content `marker` into `repo` with the
/// timestamp `timestamp` and the bindings `bind`, and sets the ref `r` to the
/// commit if it is set.
async fn commit(
    repo: &Repo,
    dir: &Path,
    marker: &str,
    r: Option<&Ref>,
    timestamp: u64,
    bind: Bind<'_>,
) -> Checksum {
    let sub = format!("tree-{marker}");
    let tree = dir.join(&sub);
    std::fs::create_dir_all(tree.join("sub")).unwrap();
    std::fs::write(tree.join("file"), marker.as_bytes()).unwrap();
    std::fs::write(tree.join("sub/nested"), b"nested\n").unwrap();
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let mut modifier = CommitModifier::new(
        CommitModifierFlags::SKIP_XATTRS | CommitModifierFlags::CANONICAL_PERMISSIONS,
    );
    let dfd = std::fs::File::open(dir).unwrap();
    txn.write_dfd_to_mtree(
        dfd.as_fd(),
        Path::new(&sub),
        &mut mtree,
        Some(&mut modifier),
    )
    .await
    .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let mut metadata = Vec::new();
    if let Some(id) = bind.collection {
        metadata.push(entry(
            "ostree.collection-binding",
            "s",
            Value::Str(id.to_owned()),
        ));
    }
    if let Some(refs) = bind.refs {
        let refs = refs.iter().map(|r| Value::Str((*r).to_owned())).collect();
        metadata.push(entry("ostree.ref-binding", "as", Value::Array(refs)));
    }
    let checksum = txn
        .write_commit(
            CommitOptions {
                subject: Some(marker.to_owned()),
                timestamp: Some(timestamp),
                metadata: Some(Value::Array(metadata)),
                ..CommitOptions::default()
            },
            &root,
        )
        .await
        .unwrap();
    if let Some(r) = r {
        txn.set_ref(r, Some(&checksum));
    }
    txn.commit().await.unwrap();
    checksum
}

/// Writes the summary of `repo`.
async fn summarize(repo: &Repo) {
    repo.regenerate_summary(&SummaryOptions {
        last_modified: Some(TS),
        ..SummaryOptions::default()
    })
    .await
    .unwrap();
}

/// Returns the `file://` address of the repository at `dir/name`.
fn file_url(dir: &Path, name: &str) -> String {
    format!("file://{}", dir.join(name).display())
}

/// Creates the destination repository of `mode` at `dir/<name>`, with the
/// collection id `own` and the remote `loc` at the source `dir/src`. The
/// remote sets `gpg-verify=false` and the keys of `extra`.
async fn dest_named(
    dir: &Path,
    name: &str,
    mode: RepoMode,
    own: Option<&str>,
    extra: &str,
) -> Repo {
    drop(create(dir, name, mode, own).await);
    let path = dir.join(name);
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str(&format!(
        "\n[remote \"loc\"]\nurl={}\ngpg-verify=false\n{extra}",
        file_url(dir, "src")
    ));
    std::fs::write(&config, text).unwrap();
    Repo::open(&path).await.unwrap()
}

/// Creates the `bare-user` destination at `dir/dest`, as [`dest_named`]
/// does.
async fn dest(dir: &Path, extra: &str) -> Repo {
    dest_named(dir, "dest", RepoMode::BareUser, None, extra).await
}

/// Returns the options of a pull of `refs`.
fn refs(names: &[&str]) -> PullOptions {
    PullOptions {
        refs: names.iter().map(|name| (*name).to_owned()).collect(),
        ..PullOptions::default()
    }
}

/// Returns the commit of the remote ref `loc:NAME` in `repo`.
async fn remote_ref(repo: &Repo, name: &str) -> Option<Checksum> {
    repo.resolve_rev(&format!("loc:{name}"), true)
        .await
        .unwrap()
}

/// Returns the commit of the ref `r` in `repo`.
async fn tip(repo: &Repo, r: &Ref) -> Option<Checksum> {
    repo.resolve_ref_tip(r).await.unwrap()
}

/// Asserts that `repo` holds no ref and no object.
async fn assert_nothing_written(repo: &Repo) {
    assert!(repo.list_refs(None).await.unwrap().is_empty());
    assert!(repo.list_mirror_refs().await.unwrap().is_empty());
    assert!(repo.list_remote_refs().await.unwrap().is_empty());
    let objects = repo.list_objects().await.unwrap();
    assert!(objects.is_empty(), "{objects:?}");
}

/// Returns the path of `repo` at `dir/name`.
fn path(dir: &Path, name: &str) -> PathBuf {
    dir.join(name)
}

/// A pull of a ref writes `refs/remotes/REMOTE/REF`, or the ref of
/// `remote` of the options. An `@ID:NAME` ref writes the collection ref,
/// or the local ref if `ID` is the collection id of the destination, and
/// its tip must state the collection binding `ID`. A pull with
/// `no_ref_writes` writes no ref. The report lists each changed ref.
#[test]
fn a_file_remote_writes_the_refs_of_an_http_pull() {
    block_on(async {
        let dir = TmpDir::new("pull-file-refs");
        let src = create(dir.path(), "src", RepoMode::Archive, Some(ID)).await;
        let main = commit(
            &src,
            dir.path(),
            "main",
            Some(&Ref::local(MAIN)),
            TS,
            Bind {
                refs: Some(&[MAIN]),
                ..Bind::default()
            },
        )
        .await;
        let bound = commit(
            &src,
            dir.path(),
            "os",
            Some(&Ref::local("os/x")),
            TS,
            Bind {
                collection: Some(ID),
                refs: Some(&["os/x"]),
            },
        )
        .await;
        summarize(&src).await;

        let d = dest(dir.path(), "").await;
        let report = d.pull_with_report("loc", refs(&[MAIN])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(main));
        assert_eq!(report.changed_refs.len(), 1);
        assert_eq!(report.changed_refs[0].new, main);
        assert_eq!(report.changed_refs[0].old, None);
        assert!(report.stats.metadata_imported > 0);
        assert_eq!(report.stats.metadata_fetched, 0);
        assert!(d.resolve_rev(MAIN, true).await.unwrap().is_none());
        assert!(d.fsck(&FsckOptions::default()).await.unwrap().is_ok());

        let opts = PullOptions {
            remote: Some("x".to_owned()),
            ..refs(&[MAIN])
        };
        d.pull("loc", opts).await.unwrap();
        assert_eq!(
            d.resolve_rev(&format!("x:{MAIN}"), true).await.unwrap(),
            Some(main)
        );

        let at = format!("@{ID}:os/x");
        d.pull("loc", refs(&[&at])).await.unwrap();
        assert_eq!(tip(&d, &Ref::collection(ID, "os/x")).await, Some(bound));

        let own = dest_named(dir.path(), "own", RepoMode::BareUser, Some(ID), "").await;
        own.pull("loc", refs(&[&at])).await.unwrap();
        assert_eq!(tip(&own, &Ref::local("os/x")).await, Some(bound));

        // The tip of `test/main` states no collection binding.
        let unbound = dest_named(dir.path(), "unbound", RepoMode::BareUser, None, "").await;
        let err = unbound
            .pull("loc", refs(&[&format!("@{ID}:{MAIN}")]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err:?}");
        assert_nothing_written(&unbound).await;

        let none = dest_named(dir.path(), "none", RepoMode::BareUser, None, "").await;
        let opts = PullOptions {
            no_ref_writes: true,
            ..refs(&[MAIN])
        };
        none.pull("loc", opts).await.unwrap();
        assert!(none.list_remote_refs().await.unwrap().is_empty());
        assert!(none.load_commit(&main).await.is_ok());
    });
}

/// With no ref and no `MIRROR`, the pull takes each ref of `branches` and
/// each ref of the summary that `pull-branches` selects, a ref of both keys
/// one time. A remote with neither key fails the pull, and so does
/// `pull-branches` with no summary of the source.
#[test]
fn a_file_remote_with_no_ref_takes_branches_and_pull_branches() {
    block_on(async {
        let dir = TmpDir::new("pull-file-branches");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let main = commit(
            &src,
            dir.path(),
            "main",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        let second = commit(
            &src,
            dir.path(),
            "second",
            Some(&Ref::local(SECOND)),
            TS,
            Bind::default(),
        )
        .await;
        summarize(&src).await;
        for (name, keys, expected) in [
            ("branches", "branches=test/main;\n", vec![(MAIN, main)]),
            (
                "selected",
                "pull-branches=test/other\n",
                vec![(SECOND, second)],
            ),
            (
                "both",
                "branches=test/main;\npull-branches=test/*\n",
                vec![(MAIN, main), (SECOND, second)],
            ),
        ] {
            let d = dest_named(dir.path(), name, RepoMode::BareUser, None, keys).await;
            d.pull("loc", PullOptions::default()).await.unwrap();
            let mut listed = d.list_remote_refs().await.unwrap();
            listed.sort();
            let expected: Vec<(String, Checksum)> = expected
                .into_iter()
                .map(|(name, commit)| (format!("loc:{name}"), commit))
                .collect();
            assert_eq!(listed, expected, "{name}");
        }

        let d = dest_named(dir.path(), "neither", RepoMode::BareUser, None, "").await;
        let err = d.pull("loc", PullOptions::default()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m == "no configured branches for remote loc"),
            "{err:?}"
        );
        assert_nothing_written(&d).await;

        std::fs::remove_file(path(dir.path(), "src/summary")).unwrap();
        let d = dest_named(
            dir.path(),
            "nosummary",
            RepoMode::BareUser,
            None,
            "branches=test/main;\npull-branches=test/*\n",
        )
        .await;
        let err = d.pull("loc", PullOptions::default()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m.contains("pull-branches selects refs of the summary")),
            "{err:?}"
        );
        assert_nothing_written(&d).await;
    });
}

/// A `MIRROR` pull of every ref writes the refs in the collection that the
/// summary of the source states, and copies `summary` and `summary.sig`
/// byte for byte. A source with no `summary.sig` leaves the `summary.sig`
/// of the destination as it is. A mirror pull of a named ref and a pull
/// that writes no ref copy no summary. A source with no summary fails a
/// mirror pull of every ref.
#[test]
fn a_mirror_pull_from_a_file_remote() {
    block_on(async {
        let dir = TmpDir::new("pull-file-mirror");
        let src = create(dir.path(), "src", RepoMode::Archive, Some(ID)).await;
        let bind = Bind {
            collection: Some(ID),
            refs: None,
        };
        let main = commit(&src, dir.path(), "main", Some(&Ref::local(MAIN)), TS, bind).await;
        let second = commit(
            &src,
            dir.path(),
            "second",
            Some(&Ref::local(SECOND)),
            TS,
            bind,
        )
        .await;
        summarize(&src).await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_summary(&signer).await.unwrap();
        let mirror = |refs: &[&str]| PullOptions {
            flags: PullFlags::MIRROR,
            remote: Some("ignored".to_owned()),
            ..self::refs(refs)
        };
        let read = |name: &str, file: &str| std::fs::read(dir.path().join(name).join(file)).ok();

        let d = dest_named(dir.path(), "dest", RepoMode::Archive, None, "").await;
        d.pull("loc", mirror(&[])).await.unwrap();
        assert_eq!(tip(&d, &Ref::collection(ID, MAIN)).await, Some(main));
        assert_eq!(tip(&d, &Ref::collection(ID, SECOND)).await, Some(second));
        assert!(d.list_remote_refs().await.unwrap().is_empty());
        let signature = read("src", "summary.sig");
        assert!(signature.is_some());
        assert_eq!(read("dest", "summary"), read("src", "summary"));
        assert_eq!(read("dest", "summary.sig"), signature);

        let own = dest_named(dir.path(), "own", RepoMode::Archive, Some(ID), "").await;
        own.pull("loc", mirror(&[])).await.unwrap();
        assert_eq!(tip(&own, &Ref::local(MAIN)).await, Some(main));

        // A new summary with no signature: the copy keeps the old signature.
        let newer = commit(
            &src,
            dir.path(),
            "newer",
            Some(&Ref::local(MAIN)),
            TS + 1,
            bind,
        )
        .await;
        summarize(&src).await;
        assert!(read("src", "summary.sig").is_none());
        d.pull("loc", mirror(&[])).await.unwrap();
        assert_eq!(tip(&d, &Ref::collection(ID, MAIN)).await, Some(newer));
        assert_eq!(read("dest", "summary"), read("src", "summary"));
        assert_eq!(read("dest", "summary.sig"), signature);

        for (name, opts) in [
            ("named", mirror(&[MAIN])),
            (
                "no-writes",
                PullOptions {
                    no_ref_writes: true,
                    ..mirror(&[])
                },
            ),
        ] {
            let d = dest_named(dir.path(), name, RepoMode::Archive, None, "").await;
            d.pull("loc", opts).await.unwrap();
            assert!(read(name, "summary").is_none(), "{name}");
        }

        std::fs::remove_file(path(dir.path(), "src/summary")).unwrap();
        let d = dest_named(dir.path(), "nosummary", RepoMode::Archive, None, "").await;
        let err = d.pull("loc", mirror(&[])).await.unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m.contains("fetching all refs was requested in mirror mode")),
            "{err:?}"
        );
        assert_nothing_written(&d).await;
    });
}

/// A `CHECKSUM` operand writes no ref, and `NAME@CHECKSUM` writes the remote
/// ref `loc:NAME`. With the remote key `collection-id`, the commit of a
/// `CHECKSUM` operand must state that collection. With no key, the pull
/// makes no such check, whatever the `[core] collection-id` of the source
/// states. A pull of commit operands alone reads no summary.
#[test]
fn a_commit_operand_from_a_file_remote() {
    block_on(async {
        let dir = TmpDir::new("pull-file-commit");
        let src = create(dir.path(), "src", RepoMode::Archive, Some(ID)).await;
        let free = commit(&src, dir.path(), "free", None, TS, Bind::default()).await;
        let bound = commit(
            &src,
            dir.path(),
            "bound",
            None,
            TS,
            Bind {
                collection: Some(ID),
                refs: None,
            },
        )
        .await;
        // A summary that does not parse.
        std::fs::write(path(dir.path(), "src/summary"), b"not a summary").unwrap();

        let d = dest(dir.path(), "").await;
        d.pull("loc", refs(&[&free.to_hex()])).await.unwrap();
        assert!(d.load_commit(&free).await.is_ok());
        assert!(d.list_remote_refs().await.unwrap().is_empty());
        let at = commit_operand(&Ref::local(MAIN), &free);
        d.pull("loc", refs(&[&at])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(free));
        // A name reads the summary, which does not parse.
        assert!(d.pull("loc", refs(&[MAIN])).await.is_err());

        let keyed = dest_named(
            dir.path(),
            "keyed",
            RepoMode::BareUser,
            None,
            &format!("collection-id={OTHER}\n"),
        )
        .await;
        let err = keyed
            .pull("loc", refs(&[&bound.to_hex()]))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err:?}");
        assert_nothing_written(&keyed).await;

        let absent = Checksum::from_hex(&"ab".repeat(32)).unwrap();
        let err = d.pull("loc", refs(&[&absent.to_hex()])).await.unwrap_err();
        assert!(matches!(err, Error::ObjectNotFound { .. }), "{err:?}");
    });
}

/// The pull makes the timestamp check of the options. `CurrentRef` refuses
/// an older tip and takes the same tip. `Rev` refuses a tip older than its
/// commit, and a commit that this repository does not hold fails the pull.
/// With no check, the ref moves back.
#[test]
fn the_timestamp_check_of_a_file_remote() {
    block_on(async {
        let dir = TmpDir::new("pull-file-timestamp");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let r = Ref::local(MAIN);
        let newer = commit(
            &src,
            dir.path(),
            "newer",
            Some(&r),
            TS + 10,
            Bind::default(),
        )
        .await;
        summarize(&src).await;
        let d = dest(dir.path(), "").await;
        d.pull("loc", refs(&[MAIN])).await.unwrap();
        let check = |check| PullOptions {
            timestamp_check: check,
            ..refs(&[MAIN])
        };
        d.pull("loc", check(TimestampCheck::CurrentRef))
            .await
            .unwrap();

        let older = commit(&src, dir.path(), "older", Some(&r), TS, Bind::default()).await;
        summarize(&src).await;
        for (name, opts) in [
            ("current", check(TimestampCheck::CurrentRef)),
            ("rev", check(TimestampCheck::Rev(newer))),
        ] {
            let err = d.pull("loc", opts).await.unwrap_err();
            assert!(matches!(err, Error::Pull(_)), "{name}: {err:?}");
            assert_eq!(remote_ref(&d, MAIN).await, Some(newer), "{name}");
        }
        let absent = Checksum::from_hex(&"ab".repeat(32)).unwrap();
        let err = d
            .pull("loc", check(TimestampCheck::Rev(absent)))
            .await
            .unwrap_err();
        assert!(matches!(err, Error::ObjectNotFound { .. }), "{err:?}");
        d.pull("loc", refs(&[MAIN])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(older));
    });
}

/// The pull takes the trust of the remote: the keys of the section, of the
/// trust group that the key `trust` names, and of the option
/// `trust_group`. A commit that the keys do not verify fails the pull, and
/// the pull writes nothing. A summary policy needs a signed summary.
#[test]
fn a_file_remote_takes_the_trust_of_the_remote() {
    block_on(async {
        let dir = TmpDir::new("pull-file-trust");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let signed = commit(
            &src,
            dir.path(),
            "signed",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        commit(
            &src,
            dir.path(),
            "unsigned",
            Some(&Ref::local(SECOND)),
            TS,
            Bind::default(),
        )
        .await;
        let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
        src.sign_commit(&signed, &signer).await.unwrap();
        summarize(&src).await;
        let keys = format!("verification-ed25519-key={PUBLIC_B64}\n");
        let group = format!("[ex-ostrya trust \"t\"]\nsign-verify=ed25519\n{keys}");
        for (name, extra, trust_group) in [
            ("section", format!("sign-verify=ed25519\n{keys}"), None),
            ("key", format!("trust=t\n{group}"), None),
            ("option", group.clone(), Some("t")),
        ] {
            let d = dest_named(dir.path(), name, RepoMode::BareUser, None, &extra).await;
            let opts = |name: &str| PullOptions {
                trust_group: trust_group.map(str::to_owned),
                ..refs(&[name])
            };
            d.pull("loc", opts(MAIN)).await.unwrap();
            assert_eq!(remote_ref(&d, MAIN).await, Some(signed), "{name}");
            let err = d.pull("loc", opts(SECOND)).await.unwrap_err();
            assert!(matches!(err, Error::Signature(_)), "{name}: {err:?}");
            assert_eq!(remote_ref(&d, SECOND).await, None, "{name}");
        }

        let policy = format!("sign-verify-summary=ed25519\n{keys}");
        let d = dest_named(dir.path(), "nosig", RepoMode::BareUser, None, &policy).await;
        let err = d.pull("loc", refs(&[MAIN])).await.unwrap_err();
        assert!(matches!(err, Error::Signature(_)), "{err:?}");
        assert_nothing_written(&d).await;
        src.sign_summary(&signer).await.unwrap();
        let d = dest_named(dir.path(), "sig", RepoMode::BareUser, None, &policy).await;
        d.pull("loc", refs(&[MAIN])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(signed));
    });
}

/// Writes the bytes of one regular content object of `commit` in the
/// source at `dir/src` under the name of another, and returns the checksum
/// of the replaced object.
async fn swap_content(dir: &Path, repo: &Repo, commit: &Checksum) -> Checksum {
    let mut names: Vec<Checksum> = repo
        .traverse_commit(commit, 0)
        .await
        .unwrap()
        .into_iter()
        .filter(|name| name.ty == ObjectType::File)
        .map(|name| name.checksum)
        .collect();
    names.sort_by_key(Checksum::to_hex);
    let mut regular = Vec::new();
    for checksum in names {
        let file = repo.load_file(&checksum).await.unwrap();
        if matches!(file.kind, FileKind::Regular { .. }) {
            regular.push(checksum);
        }
    }
    let path = |checksum: Checksum| {
        dir.join("src/objects")
            .join(ObjectName::new(checksum, ObjectType::File).loose_path(RepoMode::Archive))
    };
    std::fs::remove_file(path(regular[0])).unwrap();
    std::fs::copy(path(regular[1]), path(regular[0])).unwrap();
    regular[0]
}

/// A signature covers the commit and not the objects of its tree. So a
/// pull whose keys check signatures hashes each object that it imports, on
/// the hardlink path and on the copy path of `FORCE_COPY`, and a source
/// object under the name of another object fails the pull. A summary policy
/// alone, with a signed summary and no commit key, turns the hash on too.
/// With no key, the
/// pull links the object into a destination of the mode of the source as
/// `Repo::pull_local` does, and `UNTRUSTED` of the caller makes that pull
/// fail. The copy path hashes each object that it writes in each case.
#[test]
fn a_signature_policy_hashes_each_object_of_a_file_remote() {
    block_on(async {
        let keys = format!("sign-verify=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        let summary_keys =
            format!("sign-verify-summary=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        for copy in [PullFlags::empty(), PullFlags::FORCE_COPY] {
            for case in ["keys", "summary keys", "no keys", "untrusted"] {
                let dir = TmpDir::new("pull-file-hash");
                let src = create(dir.path(), "src", RepoMode::Archive, None).await;
                let main = commit(
                    &src,
                    dir.path(),
                    "main",
                    Some(&Ref::local(MAIN)),
                    TS,
                    Bind::default(),
                )
                .await;
                let signer = Ed25519Signer::from_base64(SECRET_B64).unwrap();
                src.sign_commit(&main, &signer).await.unwrap();
                summarize(&src).await;
                src.sign_summary(&signer).await.unwrap();
                let target = swap_content(dir.path(), &src, &main).await;
                let extra = match case {
                    "keys" => keys.as_str(),
                    "summary keys" => summary_keys.as_str(),
                    _ => "",
                };
                let d = dest_named(dir.path(), "dest", RepoMode::Archive, None, extra).await;
                let mut opts = refs(&[MAIN]);
                opts.flags = copy;
                if case == "untrusted" {
                    opts.flags |= PullFlags::UNTRUSTED;
                }
                let pulled = d.pull("loc", opts).await;
                if case == "no keys" && copy == PullFlags::empty() {
                    pulled.unwrap();
                    let report = d.fsck(&FsckOptions::default()).await.unwrap();
                    let bad: Vec<Checksum> =
                        report.errors.iter().map(|e| e.object.checksum).collect();
                    assert_eq!(bad, [target], "{copy:?}");
                } else {
                    let err = pulled.unwrap_err();
                    assert!(
                        matches!(err, Error::ChecksumMismatch { expected, .. } if expected == target),
                        "{copy:?} {case}: {err:?}"
                    );
                    assert_nothing_written(&d).await;
                }
            }
        }
    });
}

/// The source can have each repository mode that a process with no
/// privilege writes. The pull from it into a `bare-user` and an `archive`
/// destination gives a repository that passes fsck. A pull that requires
/// static deltas refuses a source outside `archive` mode.
#[test]
fn a_file_remote_in_each_source_mode() {
    block_on(async {
        for source in [
            RepoMode::Archive,
            RepoMode::BareUser,
            RepoMode::BareUserOnly,
        ] {
            for target in [RepoMode::BareUser, RepoMode::Archive] {
                let dir = TmpDir::new("pull-file-modes");
                let src = create(dir.path(), "src", source, None).await;
                let main = commit(
                    &src,
                    dir.path(),
                    "main",
                    Some(&Ref::local(MAIN)),
                    TS,
                    Bind::default(),
                )
                .await;
                summarize(&src).await;
                let d = dest_named(dir.path(), "dest", target, None, "").await;
                d.pull("loc", refs(&[MAIN])).await.unwrap();
                assert_eq!(remote_ref(&d, MAIN).await, Some(main));
                assert!(
                    d.fsck(&FsckOptions::default()).await.unwrap().is_ok(),
                    "{source:?} -> {target:?}"
                );
                if source != RepoMode::Archive {
                    let opts = PullOptions {
                        require_static_deltas: true,
                        ..refs(&[MAIN])
                    };
                    let err = d.pull("loc", opts).await.unwrap_err();
                    assert!(matches!(err, Error::Unsupported(_)), "{err:?}");
                }
            }
        }
    });
}

/// A ref of the source that is an alias reads the commit of its target,
/// with and without a summary. The pull writes the remote ref of the alias
/// as a regular file. The ref-binding check reads the name of the alias. An
/// alias that breaks the alias rule fails the pull.
#[test]
fn an_alias_ref_of_a_file_remote() {
    block_on(async {
        for summary in [true, false] {
            for bound in [false, true] {
                let dir = TmpDir::new("pull-file-alias");
                let src = create(dir.path(), "src", RepoMode::Archive, None).await;
                let bind = Bind {
                    refs: bound.then_some(&[MAIN][..]),
                    ..Bind::default()
                };
                let main =
                    commit(&src, dir.path(), "main", Some(&Ref::local(MAIN)), TS, bind).await;
                std::os::unix::fs::symlink(
                    "../test/main",
                    dir.path().join("src/refs/heads/test/alias"),
                )
                .unwrap();
                if summary {
                    summarize(&src).await;
                }
                let d = dest(dir.path(), "").await;
                let pulled = d.pull("loc", refs(&["test/alias"])).await;
                if bound {
                    let err = pulled.unwrap_err();
                    assert!(matches!(err, Error::Pull(_)), "{err:?}");
                    assert_nothing_written(&d).await;
                } else {
                    pulled.unwrap();
                    assert_eq!(remote_ref(&d, "test/alias").await, Some(main));
                    let written = dir.path().join("dest/refs/remotes/loc/test/alias");
                    assert!(std::fs::symlink_metadata(written).unwrap().is_file());
                }
            }
        }

        let dir = TmpDir::new("pull-file-alias-bad");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        commit(
            &src,
            dir.path(),
            "main",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join("src/refs/heads/test/bad"))
            .unwrap();
        let d = dest(dir.path(), "").await;
        let err = d.pull("loc", refs(&["test/bad"])).await.unwrap_err();
        assert!(matches!(err, Error::NotARef { .. }), "{err:?}");
        assert_nothing_written(&d).await;
    });
}

/// The pull reads the commit of a ref from the summary of the source, also
/// when the ref file names a newer commit. A ref that the summary does not
/// list, and a ref of a source with no summary, come from the ref file. A
/// ref that the source does not hold fails the pull.
#[test]
fn a_file_remote_reads_the_summary_first() {
    block_on(async {
        let dir = TmpDir::new("pull-file-summary-first");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let listed = commit(
            &src,
            dir.path(),
            "listed",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        summarize(&src).await;
        let stale = commit(
            &src,
            dir.path(),
            "stale",
            Some(&Ref::local(MAIN)),
            TS + 1,
            Bind::default(),
        )
        .await;
        let new = commit(
            &src,
            dir.path(),
            "new",
            Some(&Ref::local("test/new")),
            TS,
            Bind::default(),
        )
        .await;
        let d = dest(dir.path(), "").await;
        d.pull("loc", refs(&[MAIN, "test/new"])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(listed));
        assert_eq!(remote_ref(&d, "test/new").await, Some(new));

        let err = d.pull("loc", refs(&["test/absent"])).await.unwrap_err();
        assert!(
            matches!(&err, Error::RefNotFound(name) if name == "test/absent"),
            "{err:?}"
        );

        std::fs::remove_file(path(dir.path(), "src/summary")).unwrap();
        d.pull("loc", refs(&[MAIN])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(stale));
    });
}

/// Under `sign-verify-summary`, the checked summary of the source is the
/// list of its refs. The pull takes the commit of the summary, also when the
/// ref file names a newer commit. A ref that the summary does not list fails
/// the pull with `Error::RefNotFound`, also when the source holds a ref file
/// for it: an operand, a name of `branches`, and an `@ID:NAME` operand. The
/// ref file of `test/garbage` holds no checksum, so a read of it fails with
/// another error. Each refusal writes nothing.
#[test]
fn a_checked_summary_of_a_file_remote_is_the_list_of_refs() {
    block_on(async {
        let dir = TmpDir::new("pull-file-summary-list");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let listed = commit(
            &src,
            dir.path(),
            "listed",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        summarize(&src).await;
        src.sign_summary(&Ed25519Signer::from_base64(SECRET_B64).unwrap())
            .await
            .unwrap();
        commit(
            &src,
            dir.path(),
            "stale",
            Some(&Ref::local(MAIN)),
            TS + 1,
            Bind::default(),
        )
        .await;
        commit(
            &src,
            dir.path(),
            "new",
            Some(&Ref::local("test/new")),
            TS,
            Bind::default(),
        )
        .await;
        commit(
            &src,
            dir.path(),
            "other",
            Some(&Ref::collection(OTHER, "x")),
            TS,
            Bind {
                collection: Some(OTHER),
                refs: None,
            },
        )
        .await;
        std::fs::write(
            path(dir.path(), "src/refs/heads/test/garbage"),
            b"no checksum\n",
        )
        .unwrap();
        let policy =
            format!("sign-verify-summary=ed25519\nverification-ed25519-key={PUBLIC_B64}\n");
        let collection = format!("@{OTHER}:x");
        for (i, (opts, keys, missing)) in [
            (refs(&["test/new"]), "", "test/new"),
            (refs(&["test/garbage"]), "", "test/garbage"),
            (refs(&[&collection]), "", collection.as_str()),
            (PullOptions::default(), "branches=test/new;\n", "test/new"),
        ]
        .into_iter()
        .enumerate()
        {
            let d = dest_named(
                dir.path(),
                &format!("dest-{i}"),
                RepoMode::BareUser,
                None,
                &format!("{policy}{keys}"),
            )
            .await;
            let err = d.pull("loc", opts).await.unwrap_err();
            assert!(
                matches!(&err, Error::RefNotFound(name) if name == missing),
                "{missing}: {err:?}"
            );
            assert_nothing_written(&d).await;
        }

        let d = dest(dir.path(), &policy).await;
        d.pull("loc", refs(&[MAIN])).await.unwrap();
        assert_eq!(remote_ref(&d, MAIN).await, Some(listed));
    });
}

/// The pull refuses a field of `overrides` that applies to another
/// transport, and a push field, before it opens the source. It refuses a
/// subpath after the check of the form of the subpath. The path of the
/// remote holds no repository, so a later step gives another error.
#[test]
fn a_file_remote_refuses_the_fields_of_another_transport() {
    block_on(async {
        let dir = TmpDir::new("pull-file-refusals");
        let d = dest(dir.path(), "").await;
        let cases: Vec<(&str, EndpointOverrides)> = vec![
            (
                "http_headers",
                EndpointOverrides {
                    http_headers: vec![("A".to_owned(), "b".to_owned())],
                    ..EndpointOverrides::default()
                },
            ),
            (
                "max_retries",
                EndpointOverrides {
                    max_retries: Some(1),
                    ..EndpointOverrides::default()
                },
            ),
            (
                "tls_ca_path",
                EndpointOverrides {
                    tls_ca_path: Some(PathBuf::from("/ca.pem")),
                    ..EndpointOverrides::default()
                },
            ),
            (
                "ssh_command",
                EndpointOverrides {
                    ssh_command: Some(vec!["ssh".to_owned()]),
                    ..EndpointOverrides::default()
                },
            ),
            (
                "s3_region",
                EndpointOverrides {
                    s3_region: Some("eu-west-1".to_owned()),
                    ..EndpointOverrides::default()
                },
            ),
            (
                "push_user",
                EndpointOverrides {
                    push_user: Some("u".to_owned()),
                    ..EndpointOverrides::default()
                },
            ),
        ];
        for (name, overrides) in cases {
            let opts = PullOptions {
                overrides,
                ..refs(&[MAIN])
            };
            let err = d.pull("loc", opts).await.unwrap_err();
            assert!(matches!(err, Error::InvalidInput(_)), "{name}: {err:?}");
        }
        let opts = PullOptions {
            subpaths: vec!["/sub".to_owned()],
            ..refs(&[MAIN])
        };
        let err = d.pull("loc", opts).await.unwrap_err();
        assert!(
            matches!(&err, Error::Unsupported(m) if m == "the pull address of remote 'loc' is a \
                local repository, and a pull from a local repository takes no subpath"),
            "{err:?}"
        );
        let opts = PullOptions {
            subpaths: vec!["sub".to_owned()],
            ..refs(&[MAIN])
        };
        let err = d.pull("loc", opts).await.unwrap_err();
        assert!(matches!(err, Error::Pull(_)), "{err:?}");
        // The checks pass, and the open of the path fails.
        let err = d.pull("loc", refs(&[MAIN])).await.unwrap_err();
        assert!(matches!(err, Error::Io(_)), "{err:?}");
        assert_nothing_written(&d).await;
    });
}

/// The `url` of `overrides` can give a `file://` address for a remote that
/// the config does not name. The pull writes the refs under that name.
#[test]
fn the_url_override_reads_a_file_address() {
    block_on(async {
        let dir = TmpDir::new("pull-file-url");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let main = commit(
            &src,
            dir.path(),
            "main",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        summarize(&src).await;
        let d = create(dir.path(), "dest", RepoMode::BareUser, None).await;
        let opts = PullOptions {
            overrides: EndpointOverrides {
                url: Some(file_url(dir.path(), "src")),
                ..EndpointOverrides::default()
            },
            verify: PullVerify {
                gpg: Some(false),
                ..PullVerify::default()
            },
            ..refs(&[MAIN])
        };
        d.pull("nosection", opts).await.unwrap();
        assert_eq!(
            d.resolve_rev(&format!("nosection:{MAIN}"), true)
                .await
                .unwrap(),
            Some(main)
        );
    });
}

/// A pull that requires static deltas reads the deltas that the summary of
/// the source advertises, and counts them as a fetch, as
/// `Repo::pull_local` does. A summary that advertises no delta for the
/// target fails the pull.
#[test]
fn a_file_remote_takes_static_deltas_as_pull_local() {
    block_on(async {
        let dir = TmpDir::new("pull-file-deltas");
        let src = create(dir.path(), "src", RepoMode::Archive, None).await;
        let main = commit(
            &src,
            dir.path(),
            "main",
            Some(&Ref::local(MAIN)),
            TS,
            Bind::default(),
        )
        .await;
        let opts = PullOptions {
            require_static_deltas: true,
            ..refs(&[MAIN])
        };
        summarize(&src).await;
        let d = dest_named(dir.path(), "none", RepoMode::BareUser, None, "").await;
        let err = d.pull("loc", opts.clone()).await.unwrap_err();
        assert!(
            matches!(&err, Error::Pull(m) if m.starts_with("Static deltas required, but none found for")),
            "{err:?}"
        );
        assert_nothing_written(&d).await;

        src.generate_static_delta(None, &main, &DeltaOptions::default())
            .await
            .unwrap();
        summarize(&src).await;
        let d = dest_named(dir.path(), "dest", RepoMode::BareUser, None, "").await;
        let stats = d.pull("loc", opts).await.unwrap();
        assert!(stats.delta_parts > 0, "{stats:?}");
        assert_eq!(remote_ref(&d, MAIN).await, Some(main));
        assert!(d.fsck(&FsckOptions::default()).await.unwrap().is_ok());
    });
}
