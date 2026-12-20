//! Integration tests of the resolution of a revision chain.
//!
//! `Repo::resolve_rev_chain` resolves the base of a revision chain and
//! follows each entry through field 2 of the commits of the path. It accepts
//! a partial commit. `Repo::resolve_rev_chain_strict` also refuses a partial
//! commit of the path. Both read each commit object of the path and its
//! `.commitpartial` marker alone. The `ostree` command has no counterpart, so
//! the tests use ostrya alone.

mod common;

use std::path::Path;

use common::{
    CHAIN_C, CHAIN_D, Chain, Field2Entry, TmpDir, file_inventory, mark_partial, write_chain,
};
use ostrya::rev_chain::{ResolvedRevChain, RevChain, RevChainBase};
use ostrya::{Checksum, CommitState, CreateOptions, Error, ObjectType, Ref, Repo, RepoMode};
use ostrya_rt::block_on;

/// The collection id of the collection ref of these tests.
const ID: &str = "com.example.Os";

/// Creates an archive repository under `base/repo` and writes the chain
/// R -> C -> D into it. `main` names R.
async fn setup(base: &Path) -> (Repo, Chain) {
    let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Archive))
        .await
        .unwrap();
    let chain = write_chain(&repo, &base.join("trees"), "main").await;
    (repo, chain)
}

/// Stores a copy of the commit `source` with the parent `parent` and field 2
/// set to `related`, with no check of the entries, and returns its checksum.
async fn derive(
    repo: &Repo,
    source: &Checksum,
    parent: Option<Checksum>,
    related: &[Field2Entry<'_>],
) -> Checksum {
    let (mut commit, _) = repo.load_commit(source).await.unwrap();
    commit.parent = parent;
    commit.related = related
        .iter()
        .map(|(name, bytes)| ((*name).to_owned(), bytes.to_vec()))
        .collect();
    let bytes = commit.serialize().unwrap();
    let txn = repo.transaction().await.unwrap();
    let written = txn
        .write_metadata(ObjectType::Commit, None, &bytes)
        .await
        .unwrap();
    txn.commit().await.unwrap();
    written
}

/// Points the local ref `name` at `commit`.
async fn set(repo: &Repo, name: &str, commit: &Checksum) {
    repo.set_ref_immediate(&Ref::local(name), Some(commit))
        .await
        .unwrap();
}

/// Parses `text` as a revision chain.
fn chain(text: &str) -> RevChain {
    text.parse()
        .unwrap_or_else(|err| panic!("{text} does not parse: {err}"))
}

/// Resolves `text` with metadata resolution.
async fn resolve(repo: &Repo, text: &str) -> ostrya::Result<ResolvedRevChain> {
    repo.resolve_rev_chain(&chain(text)).await
}

/// Resolves `text` with strict resolution.
async fn resolve_strict(repo: &Repo, text: &str) -> ostrya::Result<ResolvedRevChain> {
    repo.resolve_rev_chain_strict(&chain(text)).await
}

/// Returns the commits of the steps of `resolved`.
fn step_commits(resolved: &ResolvedRevChain) -> Vec<Checksum> {
    resolved.steps.iter().map(|step| step.commit).collect()
}

/// Returns a checksum that names no object of the tests.
fn absent() -> Checksum {
    Checksum::from_hex(&"5a".repeat(32)).unwrap()
}

#[test]
fn a_chain_with_no_entry_resolves_to_its_base() {
    let tmp = TmpDir::new("rev-chain-zero");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let resolved = resolve(&repo, "main").await.unwrap();
        assert_eq!(
            resolved.base,
            RevChainBase::Revision {
                name: "main".to_owned(),
                ancestry: 0,
            }
        );
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolved.base_state, CommitState::Normal);
        assert!(resolved.steps.is_empty());
        assert_eq!(resolved.commit, ch.r);
        assert_eq!(resolve_strict(&repo, "main").await.unwrap(), resolved);
    });
}

#[test]
fn each_entry_selects_one_attachment() {
    let tmp = TmpDir::new("rev-chain-entries");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;

        let one = resolve(&repo, &format!("main#{CHAIN_C}")).await.unwrap();
        assert_eq!(one.base_commit, ch.r);
        assert_eq!(one.steps.len(), 1);
        assert_eq!(one.steps[0].entry, CHAIN_C);
        assert_eq!(one.steps[0].commit, ch.c);
        assert_eq!(one.steps[0].state, CommitState::Normal);
        assert_eq!(one.commit, ch.c);

        let text = format!("main#{CHAIN_C}#{CHAIN_D}");
        let two = resolve(&repo, &text).await.unwrap();
        assert_eq!(two.base_commit, ch.r);
        assert_eq!(step_commits(&two), [ch.c, ch.d]);
        assert_eq!(two.steps[1].entry, CHAIN_D);
        assert_eq!(two.commit, ch.d);
        assert_eq!(resolve_strict(&repo, &text).await.unwrap(), two);
    });
}

#[test]
fn a_remote_and_a_collection_base_resolve() {
    let tmp = TmpDir::new("rev-chain-forms");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        repo.set_ref_immediate(&Ref::remote("origin", "os"), Some(&ch.r))
            .await
            .unwrap();
        repo.set_ref_immediate(&Ref::collection(ID, "os"), Some(&ch.r))
            .await
            .unwrap();

        let remote = resolve(&repo, &format!("origin:os#{CHAIN_C}#{CHAIN_D}"))
            .await
            .unwrap();
        assert_eq!(remote.base_commit, ch.r);
        assert_eq!(remote.commit, ch.d);

        let collection = resolve(&repo, &format!("@{ID}:os#{CHAIN_C}"))
            .await
            .unwrap();
        assert_eq!(collection.base_commit, ch.r);
        assert_eq!(collection.commit, ch.c);
    });
}

#[test]
fn a_checksum_base_and_a_checksum_shaped_entry_resolve() {
    let tmp = TmpDir::new("rev-chain-hex-entry");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        // The entry has the name of D and names C.
        let name = ch.d.to_hex();
        let x = derive(&repo, &ch.r, None, &[(&name, ch.c.as_bytes())]).await;

        let resolved = resolve(&repo, &format!("{x}#{name}")).await.unwrap();
        assert_eq!(resolved.base, RevChainBase::Checksum(x));
        assert_eq!(resolved.base_commit, x);
        assert_eq!(resolved.commit, ch.c);
    });
}

#[test]
fn a_ref_base_reads_the_ref_store_alone() {
    let tmp = TmpDir::new("rev-chain-ref-base");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;

        // A ref with the name of C names R. The text reads the name as the
        // checksum C, and the ref base reads the ref.
        let full = ch.c.to_hex();
        set(&repo, &full, &ch.r).await;
        let by_ref = RevChain::from_ref(Ref::local(full.as_str()))
            .unwrap()
            .with_entry(CHAIN_C)
            .unwrap();
        let resolved = repo.resolve_rev_chain(&by_ref).await.unwrap();
        assert_eq!(resolved.base, RevChainBase::Ref(Ref::local(full.as_str())));
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolved.commit, ch.c);
        let by_text = resolve(&repo, &full).await.unwrap();
        assert_eq!(by_text.base_commit, ch.c);

        // A ref with a prefix of the checksum of C names R. The text reads the
        // name as an abbreviated checksum.
        let prefix = &full[..12];
        set(&repo, prefix, &ch.r).await;
        let by_ref = RevChain::from_ref(Ref::local(prefix)).unwrap();
        let resolved = repo.resolve_rev_chain(&by_ref).await.unwrap();
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolve(&repo, prefix).await.unwrap().base_commit, ch.c);

        // An absent ref base.
        let absent = RevChain::from_ref(Ref::local("absent")).unwrap();
        assert!(
            matches!(
                repo.resolve_rev_chain(&absent).await,
                Err(Error::RefNotFound(name)) if name == "absent"
            ),
            "an absent ref base"
        );
    });
}

#[test]
fn the_ancestry_of_the_base_comes_before_the_entries() {
    let tmp = TmpDir::new("rev-chain-ancestry");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let parent = derive(&repo, &ch.r, None, &[("x", ch.c.as_bytes())]).await;
        let child = derive(&repo, &ch.r, Some(parent), &[]).await;
        set(&repo, "line", &child).await;

        let resolved = resolve(&repo, "line^#x").await.unwrap();
        assert_eq!(
            resolved.base,
            RevChainBase::Revision {
                name: "line".to_owned(),
                ancestry: 1,
            }
        );
        assert_eq!(resolved.base_commit, parent);
        assert_eq!(resolved.commit, ch.c);

        // A `^` of the base steps through the child. Strict resolution does
        // not check that commit.
        mark_partial(&repo, &child);
        assert_eq!(resolve_strict(&repo, "line^#x").await.unwrap(), resolved);

        // R has no parent.
        assert!(
            matches!(
                resolve(&repo, &format!("main^#{CHAIN_C}")).await,
                Err(Error::NoParentCommit(c)) if c == ch.r
            ),
            "a root commit"
        );

        // The parent object is absent.
        let orphan = derive(&repo, &ch.r, Some(absent()), &[]).await;
        set(&repo, "orphan", &orphan).await;
        match resolve(&repo, "orphan^#x").await {
            Err(Error::ObjectNotFound { checksum, ty }) => {
                assert_eq!(checksum, absent());
                assert_eq!(ty, ObjectType::Commit);
            }
            other => panic!("expected ObjectNotFound, got {other:?}"),
        }
    });
}

#[test]
fn an_abbreviated_base_resolves_and_an_ambiguous_one_fails() {
    let tmp = TmpDir::new("rev-chain-abbrev");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let r_hex = ch.r.to_hex();
        let prefix = &r_hex[..10];
        let resolved = resolve(&repo, &format!("{prefix}#{CHAIN_C}"))
            .await
            .unwrap();
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolved.commit, ch.c);

        // Seventeen more commits make two commits share a first hex
        // character.
        let mut commits = vec![ch.r, ch.c, ch.d];
        for n in 0..17u8 {
            let bytes = [n; 32];
            commits.push(derive(&repo, &ch.r, None, &[("x", &bytes)]).await);
        }
        let shared = commits
            .iter()
            .map(|c| c.to_hex()[..1].to_owned())
            .find(|head| {
                commits
                    .iter()
                    .filter(|c| c.to_hex().starts_with(head.as_str()))
                    .count()
                    > 1
            })
            .unwrap();
        assert!(
            matches!(
                resolve(&repo, &format!("{shared}#x")).await,
                Err(Error::AmbiguousRefspec(rev)) if rev == shared
            ),
            "an ambiguous prefix"
        );
    });
}

#[test]
fn a_missing_entry_names_the_step_the_commit_and_the_names() {
    let tmp = TmpDir::new("rev-chain-missing");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let cases = [
            ("main#nope".to_owned(), 0, ch.r, vec![CHAIN_C.to_owned()]),
            (
                format!("main#{CHAIN_C}#nope"),
                1,
                ch.c,
                vec![CHAIN_D.to_owned()],
            ),
            (format!("main#{CHAIN_C}#{CHAIN_D}#nope"), 2, ch.d, vec![]),
        ];
        for (text, want_step, want_commit, want_names) in cases {
            let err = resolve(&repo, &text).await.unwrap_err();
            let message = err.to_string();
            match err {
                Error::RevChainEntryNotFound {
                    chain,
                    step,
                    commit,
                    entry,
                    available,
                } => {
                    assert_eq!(chain, text);
                    assert_eq!(step, want_step, "{text}");
                    assert_eq!(commit, want_commit, "{text}");
                    assert_eq!(entry, "nope");
                    assert_eq!(available, want_names, "{text}");
                }
                other => panic!("expected RevChainEntryNotFound, got {other:?}"),
            }
            if want_names.is_empty() {
                assert!(message.contains("has no attachments"), "{message}");
            }
            assert!(
                matches!(
                    resolve_strict(&repo, &text).await,
                    Err(Error::RevChainEntryNotFound { .. })
                ),
                "{text}"
            );
        }
        let err: std::io::Error = resolve(&repo, "main#nope").await.unwrap_err().into();
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound);
    });
}

#[test]
fn the_names_of_a_missing_entry_keep_the_stored_field() {
    let tmp = TmpDir::new("rev-chain-names");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let x = derive(
            &repo,
            &ch.r,
            None,
            &[
                ("z", ch.c.as_bytes()),
                ("a=b", ch.c.as_bytes()),
                ("z", ch.d.as_bytes()),
            ],
        )
        .await;
        match resolve(&repo, &format!("{x}#a")).await {
            Err(Error::RevChainEntryNotFound { available, .. }) => {
                assert_eq!(available, ["z", "a=b", "z"]);
            }
            other => panic!("expected RevChainEntryNotFound, got {other:?}"),
        }
        // A stored name that fails the ref-name rule is not a valid entry.
        assert!(matches!(
            format!("{x}#a=b").parse::<RevChain>(),
            Err(Error::InvalidRevChain { .. })
        ));
    });
}

#[test]
fn a_requested_name_that_occurs_two_times_fails() {
    let tmp = TmpDir::new("rev-chain-duplicate");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let x = derive(
            &repo,
            &ch.r,
            None,
            &[
                ("a", ch.c.as_bytes()),
                ("a", ch.d.as_bytes()),
                ("b", ch.d.as_bytes()),
            ],
        )
        .await;

        // A duplicate of another name does not matter.
        assert_eq!(
            resolve(&repo, &format!("{x}#b")).await.unwrap().commit,
            ch.d
        );

        let text = format!("{x}#a");
        match resolve(&repo, &text).await {
            Err(Error::RevChainDuplicateEntry {
                chain,
                step,
                commit,
                entry,
            }) => {
                assert_eq!(chain, text);
                assert_eq!(step, 0);
                assert_eq!(commit, x);
                assert_eq!(entry, "a");
            }
            other => panic!("expected RevChainDuplicateEntry, got {other:?}"),
        }
        assert!(matches!(
            resolve_strict(&repo, &text).await,
            Err(Error::RevChainDuplicateEntry { .. })
        ));
    });
}

#[test]
fn a_defective_field_2_fails_before_the_final_commit_alone() {
    let tmp = TmpDir::new("rev-chain-defective");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let bad = derive(
            &repo,
            &ch.r,
            None,
            &[("ok", ch.c.as_bytes()), ("short", &[1, 2, 3])],
        )
        .await;
        let (commit, _) =
            common::attachment_error(resolve(&repo, &format!("{bad}#ok")).await.unwrap_err());
        assert_eq!(commit, Some(bad));

        // The resolution does not check field 2 of the final commit.
        let above = derive(&repo, &ch.r, None, &[("next", bad.as_bytes())]).await;
        let resolved = resolve(&repo, &format!("{above}#next")).await.unwrap();
        assert_eq!(resolved.commit, bad);
        assert_eq!(resolve(&repo, &bad.to_hex()).await.unwrap().commit, bad);
    });
}

#[test]
fn a_supplement_is_not_an_entry() {
    let tmp = TmpDir::new("rev-chain-supplement");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        repo.add_supplement(&ch.r, "src", &ch.d).await.unwrap();
        match resolve(&repo, "main#src").await {
            Err(Error::RevChainEntryNotFound {
                commit, available, ..
            }) => {
                assert_eq!(commit, ch.r);
                assert_eq!(available, [CHAIN_C]);
            }
            other => panic!("expected RevChainEntryNotFound, got {other:?}"),
        }
    });
}

#[test]
fn the_resolution_reads_commit_objects_and_markers_alone() {
    let tmp = TmpDir::new("rev-chain-reads");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let text = format!("main#{CHAIN_C}#{CHAIN_D}");
        let before = resolve(&repo, &text).await.unwrap();

        // Each other object goes, and the detached metadata of each commit
        // of the path does not parse.
        let objects = repo.path().join("objects");
        for fanout in std::fs::read_dir(&objects).unwrap() {
            for object in std::fs::read_dir(fanout.unwrap().path()).unwrap() {
                let path = object.unwrap().path();
                if path.extension().and_then(|e| e.to_str()) != Some("commit") {
                    std::fs::remove_file(&path).unwrap();
                }
            }
        }
        for commit in [ch.r, ch.c, ch.d] {
            let path = objects.join(ostrya::loose_path(
                &commit,
                ObjectType::CommitMeta,
                RepoMode::Archive,
            ));
            std::fs::write(path, b"\xff\x00 not a dict").unwrap();
        }

        assert_eq!(resolve(&repo, &text).await.unwrap(), before);
        assert_eq!(resolve_strict(&repo, &text).await.unwrap(), before);
    });
}

#[test]
fn an_absent_commit_of_the_path_fails() {
    let tmp = TmpDir::new("rev-chain-absent");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let x = derive(&repo, &ch.r, None, &[("gone", absent().as_bytes())]).await;
        for text in [format!("{x}#gone"), absent().to_hex()] {
            match resolve(&repo, &text).await {
                Err(Error::ObjectNotFound { checksum, ty }) => {
                    assert_eq!(checksum, absent(), "{text}");
                    assert_eq!(ty, ObjectType::Commit);
                }
                other => panic!("expected ObjectNotFound for {text}, got {other:?}"),
            }
        }
        assert!(
            matches!(
                resolve(&repo, "absent#x").await,
                Err(Error::RefNotFound(name)) if name == "absent"
            ),
            "an absent base ref"
        );
    });
}

#[test]
fn a_partial_commit_resolves_and_strict_resolution_refuses_it() {
    let tmp = TmpDir::new("rev-chain-partial");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let text = format!("main#{CHAIN_C}#{CHAIN_D}");
        let cases = [(ch.c, Some(0)), (ch.d, Some(1)), (ch.r, None)];
        for (partial, want_step) in cases {
            mark_partial(&repo, &partial);
            let inventory = file_inventory(repo.path(), "state");

            let resolved = resolve(&repo, &text).await.unwrap();
            assert_eq!(resolved.commit, ch.d);
            let state_of = |commit: Checksum| {
                if commit == partial {
                    CommitState::Partial
                } else {
                    CommitState::Normal
                }
            };
            assert_eq!(resolved.base_state, state_of(ch.r));
            assert_eq!(resolved.steps[0].state, state_of(ch.c));
            assert_eq!(resolved.steps[1].state, state_of(ch.d));

            match resolve_strict(&repo, &text).await {
                Err(Error::PartialCommit { commit, step }) => {
                    assert_eq!(commit, partial);
                    assert_eq!(step, want_step);
                }
                other => panic!("expected PartialCommit, got {other:?}"),
            }

            // The marker keeps its bytes, and no state entry comes or goes.
            assert_eq!(file_inventory(repo.path(), "state"), inventory);
            std::fs::remove_file(repo.path().join(format!("state/{partial}.commitpartial")))
                .unwrap();
        }
    });
}

#[test]
fn strict_resolution_refuses_a_partial_ref_base_and_checksum_base() {
    let tmp = TmpDir::new("rev-chain-partial-typed");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        mark_partial(&repo, &ch.r);
        let by_ref = RevChain::from_ref(Ref::local("main"))
            .unwrap()
            .with_entry(CHAIN_C)
            .unwrap();
        let by_checksum = RevChain::from(ch.r).with_entry(CHAIN_C).unwrap();
        for chain in [by_ref, by_checksum] {
            let resolved = repo.resolve_rev_chain(&chain).await.unwrap();
            assert_eq!(resolved.base_state, CommitState::Partial, "{chain}");
            assert_eq!(resolved.commit, ch.c, "{chain}");
            match repo.resolve_rev_chain_strict(&chain).await {
                Err(Error::PartialCommit { commit, step }) => {
                    assert_eq!(commit, ch.r, "{chain}");
                    assert_eq!(step, None, "{chain}");
                }
                other => panic!("expected PartialCommit for {chain}, got {other:?}"),
            }
        }
    });
}

#[test]
fn a_commit_of_the_path_that_does_not_parse_keeps_its_cause() {
    let tmp = TmpDir::new("rev-chain-garbage");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let txn = repo.transaction().await.unwrap();
        let garbage = txn
            .write_metadata(ObjectType::Commit, None, b"\xff\x00 not a commit")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let above = derive(&repo, &ch.r, None, &[("bad", garbage.as_bytes())]).await;

        for text in [garbage.to_hex(), format!("{above}#bad")] {
            match resolve(&repo, &text).await {
                Err(err @ Error::Core(_)) => {
                    assert!(std::error::Error::source(&err).is_some(), "{text}: {err}");
                }
                other => panic!("expected Error::Core for {text}, got {other:?}"),
            }
        }
    });
}

#[test]
fn a_collection_base_with_the_own_collection_id_resolves() {
    let tmp = TmpDir::new("rev-chain-own-id");
    block_on(async {
        let repo = Repo::create(
            &tmp.path().join("repo"),
            CreateOptions::new(RepoMode::Archive).collection_id(ID),
        )
        .await
        .unwrap();
        let ch = write_chain(&repo, &tmp.path().join("trees"), "main").await;

        // The own collection id reads `refs/heads`.
        let text = format!("@{ID}:main#{CHAIN_C}#{CHAIN_D}");
        let resolved = resolve(&repo, &text).await.unwrap();
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolved.commit, ch.d);

        let by_ref = RevChain::from_ref(Ref::collection(ID, "main"))
            .unwrap()
            .with_entry(CHAIN_C)
            .unwrap();
        let resolved = repo.resolve_rev_chain_strict(&by_ref).await.unwrap();
        assert_eq!(resolved.base_commit, ch.r);
        assert_eq!(resolved.commit, ch.c);
    });
}

#[test]
fn resolve_rev_reads_a_revision_chain() {
    let tmp = TmpDir::new("rev-chain-resolve-rev");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        let one = format!("main#{CHAIN_C}");
        let two = format!("main#{CHAIN_C}#{CHAIN_D}");
        assert_eq!(repo.resolve_rev(&one, false).await.unwrap(), Some(ch.c));
        assert_eq!(repo.resolve_rev(&two, false).await.unwrap(), Some(ch.d));
        assert_eq!(
            repo.resolve_rev(&format!("{}#{CHAIN_C}", ch.r), false)
                .await
                .unwrap(),
            Some(ch.c)
        );

        // A partial commit before the final commit does not stop the
        // resolution, and the final commit can be partial too.
        mark_partial(&repo, &ch.r);
        mark_partial(&repo, &ch.c);
        mark_partial(&repo, &ch.d);
        assert_eq!(repo.resolve_rev(&two, false).await.unwrap(), Some(ch.d));

        // A revision with no `#` does not load its commit. A revision chain
        // loads each commit of its path.
        assert_eq!(
            repo.resolve_rev(&absent().to_hex(), false).await.unwrap(),
            Some(absent())
        );
        assert!(matches!(
            repo.resolve_rev(&format!("{}#x", absent()), false).await,
            Err(Error::ObjectNotFound { checksum, .. }) if checksum == absent()
        ));

        for text in ["main#", "main#a=b", "main#x^", "main##x"] {
            assert!(
                matches!(
                    repo.resolve_rev(text, false).await,
                    Err(Error::InvalidRevChain { chain, .. }) if chain == text
                ),
                "{text}"
            );
        }
        assert!(matches!(
            repo.resolve_rev("@bad:main#x", false).await,
            Err(Error::InvalidRefspec(text)) if text == "@bad:main#x"
        ));

        // The readers of a revision take a revision chain.
        let (d, _) = repo.load_commit(&ch.d).await.unwrap();
        let (tree, commit) = repo.read_commit(&two).await.unwrap();
        assert_eq!(commit, ch.d);
        assert_eq!(tree.dirtree_checksum(), &d.root_dirtree);
        let mut mtree = ostrya::MutableTree::from_commit(&repo, &two).await.unwrap();
        let txn = repo.transaction().await.unwrap();
        let written = txn.write_mtree(&mut mtree).await.unwrap();
        assert_eq!(written.dirtree_checksum(), &d.root_dirtree);
        drop(txn);
    });
}

#[test]
fn allow_noent_of_resolve_rev_covers_the_base_ref_alone() {
    let tmp = TmpDir::new("rev-chain-resolve-rev-noent");
    block_on(async {
        let (repo, ch) = setup(tmp.path()).await;
        assert_eq!(repo.resolve_rev("absent#x", true).await.unwrap(), None);
        assert!(matches!(
            repo.resolve_rev("absent#x", false).await,
            Err(Error::RefNotFound(name)) if name == "absent"
        ));

        // A missing entry, a duplicate entry, and an absent commit of the
        // path give an error also with `allow_noent`.
        assert!(matches!(
            repo.resolve_rev("main#nope", true).await,
            Err(Error::RevChainEntryNotFound { chain, .. }) if chain == "main#nope"
        ));
        let x = derive(
            &repo,
            &ch.r,
            None,
            &[
                ("a", ch.c.as_bytes()),
                ("a", ch.d.as_bytes()),
                ("gone", absent().as_bytes()),
            ],
        )
        .await;
        set(&repo, "x", &x).await;
        assert!(matches!(
            repo.resolve_rev("x#a", true).await,
            Err(Error::RevChainDuplicateEntry { chain, .. }) if chain == "x#a"
        ));
        assert!(matches!(
            repo.resolve_rev("x#gone", true).await,
            Err(Error::ObjectNotFound { checksum, .. }) if checksum == absent()
        ));

        // `MutableTree::from_commit` names the whole revision chain for an
        // absent base ref.
        assert!(matches!(
            ostrya::MutableTree::from_commit(&repo, "absent#x").await,
            Err(Error::RefNotFound(name)) if name == "absent#x"
        ));
    });
}
