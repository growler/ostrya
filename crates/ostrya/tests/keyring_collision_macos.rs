//! The trusted keyrings of remotes on a file system that does not tell apart
//! names that differ only in letter case or in Unicode normalization.
//!
//! The keyring of a remote is `<remote>.trustedkeys.gpg`. The remotes
//! `origin` and `Origin` are two remotes, but APFS by default finds the file
//! `origin.trustedkeys.gpg` for a lookup of `Origin.trustedkeys.gpg`. The
//! tests check that a read and an import of keys for `Origin` refuse the
//! keyring of `origin` and name both entries, that the import writes nothing
//! and leaves no temp file, and that a removal for `Origin` keeps the keyring
//! of `origin`. They also check that each call for `origin` works.

#![cfg(all(target_os = "macos", feature = "verify-gpg"))]

mod common;

use std::path::{Path, PathBuf};

use common::TmpDir;
use ostrya::{
    CreateOptions, Error, FromOstreeKeyrings, GpgVerifier, OpenOptions, RemotesDir, Repo, RepoMode,
    UpdateGuard,
};
use ostrya_rt::block_on;

/// The text of a refused keyring after its name.
const COLLIDES: &str = "collides with the existing entry";

/// The keyring of the remote `origin` at the repository root.
const ORIGIN_KEYRING: &str = "origin.trustedkeys.gpg";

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

/// Fails the test unless the file system of `dir` finds a name with `ß` for a
/// lookup of the name with `SS` in its place. APFS folds `ß` to `SS`. HFS+
/// and exFAT do not tell apart names that differ only in letter case, but do
/// not fold `ß`.
fn assert_sharp_s_folds(dir: &Path) {
    let probe = dir.join("straße-probe");
    std::fs::write(&probe, b"").unwrap();
    let found = dir.join("STRASSE-PROBE").exists();
    std::fs::remove_file(&probe).unwrap();
    assert!(
        found,
        "the test needs a file system that folds 'ß' to 'SS', such as APFS, at {}",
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

/// Returns the names of the entries of `dir`, sorted.
fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort_unstable();
    names
}

/// Returns the names of the keyring files at the root of the repository at
/// `path`.
fn keyrings(path: &Path) -> Vec<String> {
    let mut names = names(path);
    names.retain(|name| name.ends_with(".gpg"));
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

/// Adds a remote for each name of `remotes` to the config of `repo`.
fn add_remotes(repo: &Repo, remotes: &[&str]) {
    for name in remotes {
        guarded(repo, async |guard| {
            guard
                .add_remote(name, &[("url", "https://example.invalid/repo")])
                .await
        })
        .unwrap();
    }
}

/// Returns the config of the repository at `path` as text.
fn config_text(path: &Path) -> String {
    std::fs::read_to_string(path.join("config")).unwrap()
}

/// Checks that `result` is [`Error::Signature`] for the keyring `keyring`,
/// with a message that names the existing entry `existing`.
fn assert_refused<T: std::fmt::Debug>(result: ostrya::Result<T>, keyring: &str, existing: &str) {
    match result {
        Err(Error::Signature(message)) => {
            let want = format!("the keyring '{keyring}' {COLLIDES} '{existing}': ");
            assert!(message.starts_with(&want), "{message}");
        }
        other => panic!("{keyring}: {other:?}"),
    }
}

#[test]
fn a_read_of_a_keyring_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("kr-read");
    let path = create(&tmp);
    let repo = open(&path);
    add_remotes(&repo, &["origin", "Origin"]);
    std::fs::write(path.join(ORIGIN_KEYRING), b"").unwrap();

    let keyring = "Origin.trustedkeys.gpg";
    assert_refused(
        block_on(repo.gpg_list_keys("Origin")),
        keyring,
        ORIGIN_KEYRING,
    );
    assert_refused(
        GpgVerifier::for_remote_in(&repo, "Origin"),
        keyring,
        ORIGIN_KEYRING,
    );

    assert!(block_on(repo.gpg_list_keys("origin")).unwrap().is_empty());
    GpgVerifier::for_remote_in(&repo, "origin").unwrap();
    assert_eq!(keyrings(&path), [ORIGIN_KEYRING]);
}

/// The test needs APFS, which folds `ß` to `SS`. HFS+ and exFAT keep
/// `straße` and `STRASSE` as two names, so the test fails there with a
/// message that names the need.
#[test]
fn a_read_of_a_keyring_that_differs_in_unicode_case_folding_is_refused() {
    let tmp = TmpDir::new("kr-fold");
    let path = create(&tmp);
    assert_sharp_s_folds(&path);
    let repo = open(&path);
    add_remotes(&repo, &["straße", "STRASSE"]);
    std::fs::write(path.join("straße.trustedkeys.gpg"), b"").unwrap();

    assert_refused(
        block_on(repo.gpg_list_keys("STRASSE")),
        "STRASSE.trustedkeys.gpg",
        "straße.trustedkeys.gpg",
    );
    assert!(block_on(repo.gpg_list_keys("straße")).unwrap().is_empty());
}

#[test]
fn a_removal_of_a_keyring_that_differs_in_letter_case_alone_removes_nothing() {
    let tmp = TmpDir::new("kr-remove");
    let path = create(&tmp);
    let repo = open(&path);
    add_remotes(&repo, &["origin", "Origin"]);
    std::fs::write(path.join(ORIGIN_KEYRING), b"keys").unwrap();

    block_on(repo.remove_remote_keyring("Origin")).unwrap();
    assert_eq!(keyrings(&path), [ORIGIN_KEYRING]);

    guarded(&repo, async |guard| guard.delete_remote("Origin").await).unwrap();
    assert_eq!(keyrings(&path), [ORIGIN_KEYRING]);
    assert_eq!(std::fs::read(path.join(ORIGIN_KEYRING)).unwrap(), b"keys");
    let config = config_text(&path);
    assert!(config.contains("[remote \"origin\"]"), "{config}");
    assert!(!config.contains("[remote \"Origin\"]"), "{config}");
}

#[test]
fn a_keyring_of_one_remote_is_read_and_removed() {
    let tmp = TmpDir::new("kr-one");
    let path = create(&tmp);
    let repo = open(&path);
    add_remotes(&repo, &["origin"]);
    std::fs::write(path.join(ORIGIN_KEYRING), b"").unwrap();

    assert!(block_on(repo.gpg_list_keys("origin")).unwrap().is_empty());
    block_on(repo.remove_remote_keyring("origin")).unwrap();
    assert!(keyrings(&path).is_empty());

    std::fs::write(path.join(ORIGIN_KEYRING), b"").unwrap();
    guarded(&repo, async |guard| guard.delete_remote("origin").await).unwrap();
    assert!(keyrings(&path).is_empty());
    assert!(!config_text(&path).contains("[remote \"origin\"]"));
}

#[test]
fn a_read_of_a_keyring_of_the_remotes_directory_that_differs_in_letter_case_is_refused() {
    let tmp = TmpDir::new("kr-dir");
    let path = create(&tmp);
    let dir = tmp.path().join("remotes.d");
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(
        dir.join("Origin.conf"),
        b"[remote \"Origin\"]\nurl=https://example.invalid/repo\n",
    )
    .unwrap();
    std::fs::write(dir.join(ORIGIN_KEYRING), b"").unwrap();
    let repo = block_on(
        OpenOptions::new()
            .remotes_dir(RemotesDir::path(&dir))
            .open(&path),
    )
    .unwrap();

    let existing = dir.join(ORIGIN_KEYRING);
    let refused = |result: ostrya::Result<()>| match result {
        Err(Error::Signature(message)) => {
            let want = format!(
                "the keyring '{}' of the remotes directory {COLLIDES} '{}': ",
                dir.join("Origin.trustedkeys.gpg").display(),
                existing.display()
            );
            assert!(message.starts_with(&want), "{message}");
        }
        other => panic!("{other:?}"),
    };
    refused(block_on(repo.gpg_list_keys("Origin")).map(drop));
    refused(GpgVerifier::for_remote_in(&repo, "Origin").map(drop));

    assert!(block_on(repo.gpg_list_keys("origin")).unwrap().is_empty());
    assert_eq!(names(&dir), ["Origin.conf", ORIGIN_KEYRING]);
}

/// Returns the public key of a new signing key in binary form, or `None` if
/// the `gpg` binary is not available. The GnuPG home is `<tmp>/gpg`.
fn new_public_key(tmp: &TmpDir) -> Option<Vec<u8>> {
    if !common::gnupg_available(&["gpg"]) {
        return None;
    }
    let home = common::GnupgHome::new(&tmp.path().join("gpg"), "Test <test@example.invalid>");
    Some(home.export())
}

#[test]
fn an_import_into_a_keyring_that_differs_in_letter_case_alone_is_refused() {
    let tmp = TmpDir::new("kri");
    let Some(key) = new_public_key(&tmp) else {
        return;
    };
    let path = create(&tmp);
    let repo = open(&path);
    add_remotes(&repo, &["origin", "Origin"]);
    std::fs::write(path.join(ORIGIN_KEYRING), b"").unwrap();

    let result = block_on(repo.gpg_import_keys("Origin", &[&key], &[]));
    assert_refused(result, "Origin.trustedkeys.gpg", ORIGIN_KEYRING);
    assert_eq!(keyrings(&path), [ORIGIN_KEYRING]);
    assert!(std::fs::read(path.join(ORIGIN_KEYRING)).unwrap().is_empty());
    assert_no_temp_file(&path);

    assert_eq!(
        block_on(repo.gpg_import_keys("origin", &[&key], &[])).unwrap(),
        1
    );
    assert_eq!(block_on(repo.gpg_list_keys("origin")).unwrap().len(), 1);
    assert_refused(
        block_on(repo.gpg_list_keys("Origin")),
        "Origin.trustedkeys.gpg",
        ORIGIN_KEYRING,
    );
    assert_eq!(keyrings(&path), [ORIGIN_KEYRING]);
    assert_no_temp_file(&path);
}
