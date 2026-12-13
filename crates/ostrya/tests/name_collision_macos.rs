//! Writes of refs and of remotes on a file system that does not tell apart
//! names that differ only in letter case or in Unicode normalization.
//!
//! APFS by default finds the entry `Foo` for a lookup of `foo`, and the
//! entry of a composed name for a lookup of its decomposed form. A write of
//! the ref `foo` after the ref `Foo` would replace the content of `Foo`, and
//! a removal of the ref `foo` would remove `Foo`. The tests check that each
//! write path refuses such a name, writes nothing, and leaves no temp file,
//! that each removal path refuses such a name and removes nothing, and that
//! a write or a removal of the same name succeeds.

#![cfg(target_os = "macos")]

mod common;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use common::TmpDir;
use ostrya::config::repo;
use ostrya::{
    Checksum, CreateOptions, Error, OpenOptions, Ref, RemotesDir, Repo, RepoMode, UpdateGuard,
};
use ostrya_rt::block_on;

/// The start of the reason of a refused ref write.
const COLLIDES: &str = "collides with the existing entry";

/// Fails the test unless the file system of `dir` does not tell apart names
/// that differ only in letter case, as APFS by default.
fn assert_case_insensitive(dir: &Path) {
    let probe = dir.join("case-probe");
    std::fs::write(&probe, b"").unwrap();
    let found = dir.join("CASE-PROBE").exists();
    std::fs::remove_file(&probe).unwrap();
    assert!(
        found,
        "the test needs a file system that does not tell apart names that differ only in \
         letter case, such as APFS by default, at {}",
        dir.display()
    );
}

/// Creates a `bare-user` repository at `<tmp>/repo` and returns its path.
fn create(tmp: &TmpDir) -> PathBuf {
    assert_case_insensitive(tmp.path());
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::BareUser))).unwrap();
    path
}

fn open(path: &Path) -> Repo {
    block_on(Repo::open(path)).unwrap()
}

fn checksum(byte: u8) -> Checksum {
    Checksum::from_bytes([byte; 32])
}

/// Returns the names of the entries of `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

/// Checks that `tmp/` of the repository at `path` holds no temp file.
fn assert_no_temp_file(path: &Path) {
    let temps: Vec<String> = names(&path.join("tmp"))
        .into_iter()
        .filter(|name| name.starts_with(".ostrya-tmp-"))
        .collect();
    assert!(temps.is_empty(), "{temps:?}");
}

/// Checks that `result` is [`Error::RefNotWritable`] for the ref `name`, with
/// a reason that names the existing entry `existing`.
fn assert_refused(result: ostrya::Result<()>, name: &str, existing: &str) {
    match result {
        Err(Error::RefNotWritable { name: n, reason }) => {
            assert_eq!(n, name);
            assert!(
                reason.starts_with(&format!("{COLLIDES} {existing}:")),
                "{reason}"
            );
        }
        other => panic!("{name}: {other:?}"),
    }
}

/// Writes `checksum` to the local ref `name` outside a transaction.
fn put_local(repo: &Repo, name: &str, checksum: &Checksum) -> ostrya::Result<()> {
    block_on(repo.set_ref_immediate(&Ref::local(name), Some(checksum)))
}

/// Writes `checksum` to the ref `r` through a transaction.
fn put_in_transaction(repo: &Repo, r: &Ref, checksum: &Checksum) -> ostrya::Result<()> {
    block_on(async {
        let txn = repo.transaction().await?;
        txn.set_ref(r, Some(checksum));
        txn.commit().await.map(drop)
    })
}

/// Removes the ref `r` through a transaction.
fn remove_in_transaction(repo: &Repo, r: &Ref) -> ostrya::Result<()> {
    block_on(async {
        let txn = repo.transaction().await?;
        txn.set_ref(r, None);
        txn.commit().await.map(drop)
    })
}

/// Runs `edit` on a guard of `repo`, finishes the guard, and returns the
/// result of `edit`.
fn guarded<T>(repo: &Repo, edit: impl AsyncFnOnce(&UpdateGuard) -> T) -> T {
    block_on(async {
        let guard = repo.begin_update().await.unwrap();
        let result = edit(&guard).await;
        guard.finish().await.unwrap();
        result
    })
}

fn resolve(repo: &Repo, r: &Ref) -> Option<Checksum> {
    block_on(repo.resolve_ref_tip(r)).unwrap()
}

fn local_refs(repo: &Repo) -> Vec<(String, Checksum)> {
    block_on(repo.list_refs(None)).unwrap()
}

#[test]
fn a_ref_that_differs_from_a_ref_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("case-ref");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();

    assert_refused(
        put_local(&repo, "foo", &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    assert_refused(
        put_in_transaction(&repo, &Ref::local("foo"), &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    let alias = block_on(repo.set_ref_alias_immediate(&Ref::local("FOO"), &Ref::local("Foo")));
    assert_refused(alias, "FOO", "refs/heads/Foo");
    assert_refused(
        guarded(&repo, async |guard| {
            guard.set_ref(&Ref::local("foo"), Some(&checksum(2))).await
        }),
        "foo",
        "refs/heads/Foo",
    );

    assert_eq!(names(&heads), ["Foo"]);
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(1)));
    assert_eq!(local_refs(&repo), [("Foo".to_owned(), checksum(1))]);
    assert_no_temp_file(&path);
}

#[test]
fn a_ref_below_a_directory_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("case-dir");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "A/x", &checksum(1)).unwrap();

    assert_refused(put_local(&repo, "a/y", &checksum(2)), "a/y", "refs/heads/A");
    assert_refused(
        put_local(&repo, "a/b/c", &checksum(2)),
        "a/b/c",
        "refs/heads/A",
    );
    assert_refused(
        put_in_transaction(&repo, &Ref::local("a/y"), &checksum(2)),
        "a/y",
        "refs/heads/A",
    );

    assert_eq!(names(&heads), ["A"]);
    assert_eq!(names(&heads.join("A")), ["x"]);
    assert_eq!(local_refs(&repo), [("A/x".to_owned(), checksum(1))]);
    assert_no_temp_file(&path);
}

#[test]
fn a_ref_that_differs_in_unicode_normalization_alone_is_refused() {
    let tmp = TmpDir::new("case-nfd");
    let path = create(&tmp);
    let repo = open(&path);
    let composed = "\u{AC00}";
    let decomposed = "\u{1100}\u{1161}";
    // HFS+ stores a composed name in the decomposed form, so the test writes
    // the decomposed name first.
    put_local(&repo, decomposed, &checksum(1)).unwrap();

    assert_refused(
        put_local(&repo, composed, &checksum(2)),
        composed,
        &format!("refs/heads/{decomposed}"),
    );
    assert_eq!(names(&path.join("refs/heads")), [decomposed]);
    assert_eq!(resolve(&repo, &Ref::local(decomposed)), Some(checksum(1)));
    assert_no_temp_file(&path);
}

#[test]
fn a_write_of_the_same_name_replaces_the_ref() {
    let tmp = TmpDir::new("case-same");
    let path = create(&tmp);
    let repo = open(&path);
    put_local(&repo, "Foo", &checksum(1)).unwrap();
    put_local(&repo, "Foo", &checksum(2)).unwrap();
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(2)));

    guarded(&repo, async |guard| {
        guard.set_ref(&Ref::local("Foo"), Some(&checksum(3))).await
    })
    .unwrap();
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(3)));

    put_in_transaction(&repo, &Ref::local("Foo"), &checksum(4)).unwrap();
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(4)));

    put_local(&repo, "A/x", &checksum(5)).unwrap();
    put_local(&repo, "A/y", &checksum(6)).unwrap();
    assert_eq!(names(&path.join("refs/heads")), ["A", "Foo"]);
    assert_eq!(names(&path.join("refs/heads/A")), ["x", "y"]);
    assert_no_temp_file(&path);
}

#[test]
fn a_remote_ref_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("case-remote");
    let path = create(&tmp);
    let repo = open(&path);
    let remotes = path.join("refs/remotes");
    block_on(repo.set_ref_immediate(&Ref::remote("origin", "main"), Some(&checksum(1)))).unwrap();

    let result =
        block_on(repo.set_ref_immediate(&Ref::remote("Origin", "main"), Some(&checksum(2))));
    assert_refused(result, "Origin:main", "refs/remotes/origin");
    let result =
        block_on(repo.set_ref_immediate(&Ref::remote("origin", "Main"), Some(&checksum(2))));
    assert_refused(result, "origin:Main", "refs/remotes/origin/main");

    assert_eq!(names(&remotes), ["origin"]);
    assert_eq!(names(&remotes.join("origin")), ["main"]);
    assert_eq!(
        resolve(&repo, &Ref::remote("origin", "main")),
        Some(checksum(1))
    );
    assert_no_temp_file(&path);
}

#[test]
fn a_remote_file_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("case-remotes-dir");
    let path = create(&tmp);
    let dir = tmp.path().join("remotes.d");
    let repo = block_on(
        OpenOptions::new()
            .remotes_dir(RemotesDir::path(&dir))
            .fallback::<repo::AddRemotesConfigDir>(true)
            .open(&path),
    )
    .unwrap();
    guarded(&repo, async |guard| {
        guard
            .add_remote("origin", &[("url", "https://example.invalid/a")])
            .await
    })
    .unwrap();
    let before = std::fs::read(dir.join("origin.conf")).unwrap();

    let result = guarded(&repo, async |guard| {
        guard
            .add_remote("Origin", &[("url", "https://example.invalid/b")])
            .await
    });
    match result {
        Err(Error::Io(e)) => {
            assert_eq!(e.kind(), ErrorKind::AlreadyExists, "{e}");
            let text = e.to_string();
            let want = format!(
                "{} {COLLIDES} {}:",
                dir.join("Origin.conf").display(),
                dir.join("origin.conf").display()
            );
            assert!(text.starts_with(&want), "{text}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(names(&dir), ["origin.conf"]);
    assert_eq!(std::fs::read(dir.join("origin.conf")).unwrap(), before);
}

/// Returns `true` if the file system of `dir` keeps the composed name
/// U+AC00 as it is, as APFS does, and `false` if it stores the decomposed
/// form U+1100 U+1161, as HFS+ does.
fn keeps_composed_names(dir: &Path) -> bool {
    let probe = dir.join("\u{AC00}-probe");
    std::fs::write(&probe, b"").unwrap();
    let kept = names(dir).iter().any(|name| name == "\u{AC00}-probe");
    std::fs::remove_file(&probe).unwrap();
    kept
}

/// Checks that `result` is [`Error::RefNotWritable`] for the ref `name`, with
/// a reason that names the stored path `stored`.
fn assert_stored_as(result: ostrya::Result<()>, name: &str, stored: &str) {
    match result {
        Err(Error::RefNotWritable { name: n, reason }) => {
            assert_eq!(n, name);
            assert!(
                reason.starts_with(&format!("is stored as {stored}: ")),
                "{reason}"
            );
        }
        other => panic!("{name}: {other:?}"),
    }
}

#[test]
fn a_ref_that_the_file_system_stores_in_another_form_is_refused() {
    let tmp = TmpDir::new("form-ref");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    let composed = "\u{AC00}";
    let decomposed = "\u{1100}\u{1161}";
    let below = format!("{composed}-dir/x");
    let alias = format!("{composed}-alias");

    if keeps_composed_names(tmp.path()) {
        for _ in 0..2 {
            put_local(&repo, composed, &checksum(1)).unwrap();
            put_local(&repo, &below, &checksum(2)).unwrap();
        }
        assert_eq!(resolve(&repo, &Ref::local(composed)), Some(checksum(1)));
        assert_eq!(resolve(&repo, &Ref::local(&below)), Some(checksum(2)));
        return;
    }

    let stored = format!("refs/heads/{decomposed}");
    assert_stored_as(put_local(&repo, composed, &checksum(1)), composed, &stored);
    assert_stored_as(
        put_local(&repo, &below, &checksum(1)),
        &below,
        &format!("{stored}-dir"),
    );
    assert_stored_as(
        put_in_transaction(&repo, &Ref::local(composed), &checksum(1)),
        composed,
        &stored,
    );
    put_local(&repo, "target", &checksum(1)).unwrap();
    let result = block_on(repo.set_ref_alias_immediate(&Ref::local(&alias), &Ref::local("target")));
    assert_stored_as(result, &alias, &format!("refs/heads/{decomposed}-alias"));
    assert_eq!(names(&heads), ["target"]);
    assert_no_temp_file(&path);

    // A decomposed name keeps its bytes, so each write of it succeeds.
    for _ in 0..2 {
        put_local(&repo, decomposed, &checksum(2)).unwrap();
    }
    assert_eq!(resolve(&repo, &Ref::local(decomposed)), Some(checksum(2)));
    assert_eq!(names(&heads), ["target", decomposed]);
}

#[test]
fn a_remote_file_that_the_file_system_stores_in_another_form_is_refused() {
    let tmp = TmpDir::new("form-remotes-dir");
    let path = create(&tmp);
    let dir = tmp.path().join("remotes.d");
    let repo = block_on(
        OpenOptions::new()
            .remotes_dir(RemotesDir::path(&dir))
            .fallback::<repo::AddRemotesConfigDir>(true)
            .open(&path),
    )
    .unwrap();
    let keeps = keeps_composed_names(tmp.path());
    let result = guarded(&repo, async |guard| {
        guard
            .add_remote("\u{AC00}", &[("url", "https://example.invalid/a")])
            .await
    });
    if keeps {
        result.unwrap();
        assert_eq!(names(&dir), ["\u{AC00}.conf"]);
        return;
    }
    match result {
        Err(Error::Io(e)) => {
            assert_eq!(e.kind(), ErrorKind::InvalidFilename, "{e}");
            let text = e.to_string();
            let want = format!(
                "{} is stored as {}:",
                dir.join("\u{AC00}.conf").display(),
                dir.join("\u{1100}\u{1161}.conf").display()
            );
            assert!(text.starts_with(&want), "{text}");
        }
        other => panic!("{other:?}"),
    }
    assert!(names(&dir).is_empty());
}

/// The number of the removal paths of [`remove_by`].
const REMOVAL_WAYS: usize = 5;

/// Removes the ref `r` by the removal path `way`: outside a transaction with
/// `None` (0) and with `remove_refs_immediate` (1), through a guard (2), and
/// through a transaction with no expected state (3) and with the expected
/// state `expected` (4).
fn remove_by(repo: &Repo, r: &Ref, expected: &Checksum, way: usize) -> ostrya::Result<()> {
    match way {
        0 => block_on(repo.set_ref_immediate(r, None)),
        1 => block_on(repo.remove_refs_immediate(std::slice::from_ref(r))),
        2 => guarded(repo, async |guard| guard.set_ref(r, None).await),
        3 => remove_in_transaction(repo, r),
        _ => block_on(async {
            let txn = repo.transaction().await?;
            txn.set_ref_expecting(r, Some(expected), None);
            txn.commit().await.map(drop)
        }),
    }
}

#[test]
fn a_removal_by_a_name_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("case-remove");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();

    for way in 0..REMOVAL_WAYS {
        let result = remove_by(&repo, &Ref::local("foo"), &checksum(1), way);
        assert_refused(result, "foo", "refs/heads/Foo");
    }
    assert_eq!(names(&heads), ["Foo"]);
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(1)));

    block_on(repo.set_ref_alias_immediate(&Ref::local("Bar"), &Ref::local("Foo"))).unwrap();
    let bar = Ref::local("bar");
    assert_refused(
        block_on(repo.remove_ref_alias_immediate(&bar)),
        "bar",
        "refs/heads/Bar",
    );
    assert_refused(
        guarded(&repo, async |guard| guard.remove_ref_alias(&bar).await),
        "bar",
        "refs/heads/Bar",
    );
    assert_eq!(names(&heads), ["Bar", "Foo"]);
    assert!(heads.join("Bar").is_symlink());

    put_local(&repo, "A/x", &checksum(2)).unwrap();
    for way in 0..REMOVAL_WAYS {
        let result = remove_by(&repo, &Ref::local("a/x"), &checksum(2), way);
        assert_refused(result, "a/x", "refs/heads/A");
    }
    assert_eq!(names(&heads.join("A")), ["x"]);
    assert_eq!(resolve(&repo, &Ref::local("A/x")), Some(checksum(2)));

    let remotes = path.join("refs/remotes");
    let main = Ref::remote("origin", "main");
    block_on(repo.set_ref_immediate(&main, Some(&checksum(3)))).unwrap();
    for way in 0..REMOVAL_WAYS {
        let result = remove_by(&repo, &Ref::remote("Origin", "main"), &checksum(3), way);
        assert_refused(result, "Origin:main", "refs/remotes/origin");
        let result = remove_by(&repo, &Ref::remote("origin", "Main"), &checksum(3), way);
        assert_refused(result, "origin:Main", "refs/remotes/origin/main");
    }
    assert_eq!(names(&remotes), ["origin"]);
    assert_eq!(names(&remotes.join("origin")), ["main"]);
    assert_eq!(resolve(&repo, &main), Some(checksum(3)));
}

#[test]
fn a_removal_of_the_same_name_removes_the_ref() {
    let tmp = TmpDir::new("case-remove-same");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    let foo = Ref::local("Foo");
    for way in 0..REMOVAL_WAYS {
        put_local(&repo, "Foo", &checksum(1)).unwrap();
        remove_by(&repo, &foo, &checksum(1), way).unwrap_or_else(|e| panic!("{way}: {e:?}"));
        assert!(names(&heads).is_empty(), "{way}");
    }

    put_local(&repo, "Foo", &checksum(1)).unwrap();
    block_on(repo.set_ref_alias_immediate(&Ref::local("Bar"), &foo)).unwrap();
    block_on(repo.remove_ref_alias_immediate(&Ref::local("Bar"))).unwrap();
    block_on(repo.set_ref_alias_immediate(&Ref::local("Bar"), &foo)).unwrap();
    guarded(&repo, async |guard| {
        guard.remove_ref_alias(&Ref::local("Bar")).await
    })
    .unwrap();
    assert_eq!(names(&heads), ["Foo"]);

    // The removal of an absent ref is success.
    block_on(repo.set_ref_immediate(&Ref::local("Foo"), None)).unwrap();
    assert!(names(&heads).is_empty());
    block_on(repo.set_ref_immediate(&Ref::local("foo"), None)).unwrap();
    block_on(repo.remove_refs_immediate(&[Ref::local("foo")])).unwrap();
    remove_in_transaction(&repo, &Ref::local("foo")).unwrap();
    assert!(names(&heads).is_empty());
}

#[test]
fn a_removal_by_a_name_in_another_normalization_is_refused() {
    let tmp = TmpDir::new("form-remove");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    let composed = "\u{AC00}";
    let decomposed = "\u{1100}\u{1161}";
    // A decomposed name keeps its bytes on APFS and on HFS+.
    put_local(&repo, decomposed, &checksum(1)).unwrap();

    for way in 0..REMOVAL_WAYS {
        let result = remove_by(&repo, &Ref::local(composed), &checksum(1), way);
        assert_refused(result, composed, &format!("refs/heads/{decomposed}"));
    }
    assert_eq!(names(&heads), [decomposed]);
    assert_eq!(resolve(&repo, &Ref::local(decomposed)), Some(checksum(1)));

    block_on(repo.set_ref_immediate(&Ref::local(decomposed), None)).unwrap();
    assert!(names(&heads).is_empty());
}

/// Commits one transaction that queues the ref writes and removals `edits`
/// in order, and the detached metadata `meta` for the commit `checksum(9)`.
fn commit_refs(
    repo: &Repo,
    edits: &[(Ref, Option<Checksum>)],
    meta: Option<ostrya::Value>,
) -> ostrya::Result<()> {
    block_on(async {
        let txn = repo.transaction().await?;
        if let Some(meta) = meta {
            txn.set_commit_detached_metadata(&checksum(9), meta);
        }
        for (r, value) in edits {
            txn.set_ref(r, value.as_ref());
        }
        txn.commit().await.map(drop)
    })
}

fn note() -> ostrya::Value {
    let mut builder = ostrya_core::DictBuilder::new();
    builder.insert_bytes("test.note", b"note");
    builder.build()
}

#[test]
fn a_commit_with_a_colliding_ref_writes_no_ref() {
    let tmp = TmpDir::new("precheck-leaf");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();

    let edits = [
        (Ref::local("bar"), Some(checksum(2))),
        (Ref::local("foo"), Some(checksum(3))),
    ];
    assert_refused(
        commit_refs(&repo, &edits, Some(note())),
        "foo",
        "refs/heads/Foo",
    );
    assert_eq!(names(&heads), ["Foo"]);
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(1)));
    assert_eq!(
        block_on(repo.read_commit_detached_metadata(&checksum(9))).unwrap(),
        None
    );
    assert_no_temp_file(&path);
}

#[test]
fn a_commit_with_a_ref_below_a_colliding_directory_writes_no_ref() {
    let tmp = TmpDir::new("precheck-dir");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "A/x", &checksum(1)).unwrap();

    let edits = [
        (Ref::local("bar"), Some(checksum(2))),
        (Ref::local("a/y"), Some(checksum(3))),
    ];
    assert_refused(commit_refs(&repo, &edits, None), "a/y", "refs/heads/A");
    assert_eq!(names(&heads), ["A"]);
    assert_eq!(names(&heads.join("A")), ["x"]);
    assert_no_temp_file(&path);
}

#[test]
fn a_commit_with_a_colliding_ref_removes_no_ref() {
    let tmp = TmpDir::new("precheck-remove");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();
    put_local(&repo, "bar", &checksum(2)).unwrap();

    let edits = [
        (Ref::local("bar"), None),
        (Ref::local("foo"), Some(checksum(3))),
    ];
    assert_refused(commit_refs(&repo, &edits, None), "foo", "refs/heads/Foo");
    assert_eq!(names(&heads), ["Foo", "bar"]);
    assert_eq!(resolve(&repo, &Ref::local("bar")), Some(checksum(2)));

    let refs = [Ref::local("bar"), Ref::local("foo")];
    assert_refused(
        block_on(repo.remove_refs_immediate(&refs)),
        "foo",
        "refs/heads/Foo",
    );
    assert_eq!(names(&heads), ["Foo", "bar"]);
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(1)));
    assert_no_temp_file(&path);
}

#[test]
fn a_commit_that_removes_a_ref_can_write_it_in_another_case() {
    let tmp = TmpDir::new("precheck-replace");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();

    let edits = [
        (Ref::local("Foo"), None),
        (Ref::local("foo"), Some(checksum(2))),
    ];
    commit_refs(&repo, &edits, None).unwrap();
    assert_eq!(names(&heads), ["foo"]);
    assert_eq!(local_refs(&repo), [("foo".to_owned(), checksum(2))]);
    assert_no_temp_file(&path);
}

#[test]
fn a_commit_that_removes_an_absent_ref_below_a_colliding_directory_succeeds() {
    let tmp = TmpDir::new("precheck-absent");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "A/x", &checksum(1)).unwrap();

    commit_refs(&repo, &[(Ref::local("a/z"), None)], None).unwrap();
    block_on(repo.remove_refs_immediate(&[Ref::local("a/z")])).unwrap();
    assert_eq!(names(&heads.join("A")), ["x"]);
    assert_eq!(resolve(&repo, &Ref::local("A/x")), Some(checksum(1)));
}

#[test]
fn a_commit_that_writes_the_same_names_succeeds() {
    let tmp = TmpDir::new("precheck-same");
    let path = create(&tmp);
    let repo = open(&path);
    put_local(&repo, "Foo", &checksum(1)).unwrap();
    put_local(&repo, "A/x", &checksum(1)).unwrap();

    let edits = [
        (Ref::local("Foo"), Some(checksum(2))),
        (Ref::local("bar"), Some(checksum(3))),
        (Ref::local("A/y"), Some(checksum(4))),
    ];
    commit_refs(&repo, &edits, None).unwrap();
    assert_eq!(
        local_refs(&repo),
        [
            ("A/x".to_owned(), checksum(1)),
            ("A/y".to_owned(), checksum(4)),
            ("Foo".to_owned(), checksum(2)),
            ("bar".to_owned(), checksum(3)),
        ]
    );
    assert_no_temp_file(&path);
}

#[test]
fn a_commit_with_a_ref_in_another_normalization_writes_no_ref() {
    let tmp = TmpDir::new("precheck-nfd");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    let composed = "\u{AC00}";
    let decomposed = "\u{1100}\u{1161}";
    // A decomposed name keeps its bytes on APFS and on HFS+.
    put_local(&repo, decomposed, &checksum(1)).unwrap();

    let edits = [
        (Ref::local("bar"), Some(checksum(2))),
        (Ref::local(composed), Some(checksum(3))),
    ];
    assert_refused(
        commit_refs(&repo, &edits, None),
        composed,
        &format!("refs/heads/{decomposed}"),
    );
    assert_eq!(names(&heads), [decomposed]);
    assert_eq!(resolve(&repo, &Ref::local(decomposed)), Some(checksum(1)));
    assert_no_temp_file(&path);
}

/// Sets the mode of the file at `path`.
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

/// Returns `true` if the process runs as the root user, and prints the skip
/// of the test.
fn skipped_as_root() -> bool {
    let root = rustix::process::geteuid().is_root();
    if root {
        eprintln!("skipped: the root user opens a file whatever its mode");
    }
    root
}

#[test]
fn a_commit_updates_and_removes_refs_with_the_mode_000() {
    if skipped_as_root() {
        return;
    }
    let tmp = TmpDir::new("locked-update");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    for name in ["Foo", "bar", "baz", "A/x"] {
        put_local(&repo, name, &checksum(1)).unwrap();
        set_mode(&heads.join(name), 0o000);
    }

    let edits = [
        (Ref::local("Foo"), Some(checksum(2))),
        (Ref::local("bar"), Some(checksum(3))),
        (Ref::local("A/x"), None),
    ];
    commit_refs(&repo, &edits, None).unwrap();
    block_on(repo.remove_refs_immediate(&[Ref::local("baz")])).unwrap();

    assert_eq!(names(&heads), ["A", "Foo", "bar"]);
    assert!(names(&heads.join("A")).is_empty());
    assert_eq!(
        local_refs(&repo),
        [
            ("Foo".to_owned(), checksum(2)),
            ("bar".to_owned(), checksum(3)),
        ]
    );
    assert_no_temp_file(&path);
}

#[test]
fn a_collision_with_a_ref_with_the_mode_000_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    if skipped_as_root() {
        return;
    }
    let tmp = TmpDir::new("locked-collision");
    let path = create(&tmp);
    let repo = open(&path);
    let heads = path.join("refs/heads");
    put_local(&repo, "Foo", &checksum(1)).unwrap();
    set_mode(&heads.join("Foo"), 0o000);

    assert_refused(
        put_local(&repo, "foo", &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    assert_refused(
        put_in_transaction(&repo, &Ref::local("foo"), &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    let edits = [
        (Ref::local("bar"), Some(checksum(2))),
        (Ref::local("foo"), Some(checksum(3))),
    ];
    assert_refused(commit_refs(&repo, &edits, None), "foo", "refs/heads/Foo");
    for way in 0..REMOVAL_WAYS - 1 {
        let result = remove_by(&repo, &Ref::local("foo"), &checksum(1), way);
        assert_refused(result, "foo", "refs/heads/Foo");
    }
    // The removal with an expected state reads the ref first, and the mode
    // 000 refuses the read.
    match remove_by(&repo, &Ref::local("foo"), &checksum(1), REMOVAL_WAYS - 1) {
        Err(Error::Io(e)) if e.kind() == ErrorKind::PermissionDenied => {}
        other => panic!("{other:?}"),
    }

    assert_eq!(names(&heads), ["Foo"]);
    let mode = std::fs::symlink_metadata(heads.join("Foo"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(mode & 0o777, 0);
    set_mode(&heads.join("Foo"), 0o644);
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(1)));
    assert_no_temp_file(&path);
}

/// Makes a chain of directories below `dir` whose path is longer than
/// `MAXPATHLEN`, 1024 bytes, and returns the last directory, open. The
/// kernel then gives no path of a directory below it.
fn long_chain(dir: &Path) -> std::os::fd::OwnedFd {
    use rustix::fs::{Mode, OFlags};

    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
    let component = "d".repeat(200);
    let mut at = rustix::fs::open(dir, flags, Mode::empty()).unwrap();
    for _ in 0..6 {
        rustix::fs::mkdirat(&at, component.as_str(), Mode::from_raw_mode(0o755)).unwrap();
        at = rustix::fs::openat(&at, component.as_str(), flags, Mode::empty()).unwrap();
    }
    assert!(rustix::fs::getpath(&at).is_err());
    at
}

#[test]
fn the_ref_checks_work_below_a_path_longer_than_maxpathlen() {
    use std::os::fd::AsFd;

    let tmp = TmpDir::new("long-path");
    assert_case_insensitive(tmp.path());
    let deep = long_chain(tmp.path());
    let opts = CreateOptions::new(RepoMode::BareUser);
    let repo = block_on(Repo::create_at(deep.as_fd(), Path::new("repo"), opts)).unwrap();
    put_local(&repo, "Foo", &checksum(1)).unwrap();
    put_local(&repo, "A/x", &checksum(1)).unwrap();

    assert_refused(
        put_local(&repo, "foo", &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    assert_refused(
        put_in_transaction(&repo, &Ref::local("foo"), &checksum(2)),
        "foo",
        "refs/heads/Foo",
    );
    assert_refused(put_local(&repo, "a/y", &checksum(2)), "a/y", "refs/heads/A");
    let edits = [
        (Ref::local("bar"), Some(checksum(2))),
        (Ref::local("a/y"), Some(checksum(3))),
    ];
    assert_refused(commit_refs(&repo, &edits, None), "a/y", "refs/heads/A");
    for way in 0..REMOVAL_WAYS {
        let result = remove_by(&repo, &Ref::local("foo"), &checksum(1), way);
        assert_refused(result, "foo", "refs/heads/Foo");
        let result = remove_by(&repo, &Ref::local("a/x"), &checksum(1), way);
        assert_refused(result, "a/x", "refs/heads/A");
    }
    assert_eq!(
        local_refs(&repo),
        [
            ("A/x".to_owned(), checksum(1)),
            ("Foo".to_owned(), checksum(1)),
        ]
    );

    let edits = [
        (Ref::local("Foo"), Some(checksum(2))),
        (Ref::local("A/y"), Some(checksum(3))),
    ];
    commit_refs(&repo, &edits, None).unwrap();
    assert_eq!(resolve(&repo, &Ref::local("Foo")), Some(checksum(2)));
    for way in 0..REMOVAL_WAYS {
        put_local(&repo, "Foo", &checksum(2)).unwrap();
        remove_by(&repo, &Ref::local("Foo"), &checksum(2), way)
            .unwrap_or_else(|e| panic!("{way}: {e:?}"));
        assert_eq!(resolve(&repo, &Ref::local("Foo")), None, "{way}");
    }
    assert_eq!(
        local_refs(&repo),
        [
            ("A/x".to_owned(), checksum(1)),
            ("A/y".to_owned(), checksum(3)),
        ]
    );
}
