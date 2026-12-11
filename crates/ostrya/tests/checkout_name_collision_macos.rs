//! Checkouts on a file system that does not tell apart names that differ only
//! in letter case or in Unicode normalization.
//!
//! APFS by default finds the entry `Aa` for a lookup of `aa`, and the entry of
//! a decomposed name for a lookup of its composed form. A union checkout that
//! writes `aa` over `Aa` would replace, keep, or remove an entry of another
//! name. The tests check that each overwrite mode refuses such a name, that a
//! union mode names both entries, and that the checkout keeps the existing
//! entry. They also check that a union checkout over the same names succeeds.

#![cfg(target_os = "macos")]

mod common;

use std::future::Future;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::pin::Pin;

use common::TmpDir;
use ostrya::{
    CheckoutMode, CheckoutOptions, Checksum, CommitOptions, CreateOptions, DirMeta, Error,
    FileMeta, MutableTree, OverwriteMode, Repo, RepoMode, Transaction,
};
use ostrya_core::Xattrs;
use ostrya_rt::block_on;

/// The file-type bits of a regular file, a directory, and a symlink.
const S_IFREG: u32 = 0o100000;
const S_IFDIR: u32 = 0o040000;
const S_IFLNK: u32 = 0o120000;

/// The text of a name collision that follows the path of the tree entry.
const COLLIDES: &str = "collides with the existing entry";

/// The three union modes.
const UNION_MODES: [OverwriteMode; 3] = [
    OverwriteMode::UnionFiles,
    OverwriteMode::AddFiles,
    OverwriteMode::UnionIdentical,
];

/// Each overwrite mode.
const ALL_MODES: [OverwriteMode; 4] = [
    OverwriteMode::None,
    OverwriteMode::UnionFiles,
    OverwriteMode::AddFiles,
    OverwriteMode::UnionIdentical,
];

/// A node of a commit tree.
enum Node {
    /// A regular file with its content.
    File(&'static str, &'static [u8]),
    /// A symlink with its target.
    Link(&'static str, &'static str),
    /// A directory with its children.
    Dir(&'static str, Vec<Node>),
}

/// Fails the test unless the file system of `dir` finds an entry for a name
/// in another letter case, as APFS by default.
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

/// Fails the test unless the file system of `dir` finds an entry with a
/// decomposed name for the composed form of the name, as APFS by default.
fn assert_normalization_insensitive(dir: &Path) {
    let probe = dir.join("probe-e\u{301}");
    std::fs::write(&probe, b"").unwrap();
    let found = dir.join("probe-\u{e9}").exists();
    std::fs::remove_file(&probe).unwrap();
    assert!(
        found,
        "the test needs a file system that does not tell apart names that differ only in \
         Unicode normalization, such as APFS by default, at {}",
        dir.display()
    );
}

/// Creates a `bare-user` repository at `<tmp>/repo` with
/// `min-free-space-percent=0`.
fn create(tmp: &TmpDir) -> Repo {
    assert_case_insensitive(tmp.path());
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::BareUser))).unwrap();
    // The tests check names, and the host of the tests can have little free
    // space.
    let config = path.join("config");
    let mut text = std::fs::read_to_string(&config).unwrap();
    text.push_str("min-free-space-percent=0\n");
    std::fs::write(&config, text).unwrap();
    block_on(Repo::open(&path)).unwrap()
}

/// Adds `nodes` to `mtree`. Each directory gets the dirmeta `dirmeta`.
fn fill<'a>(
    txn: &'a Transaction,
    mtree: &'a mut MutableTree,
    dirmeta: Checksum,
    nodes: &'a [Node],
) -> Pin<Box<dyn Future<Output = ()> + 'a>> {
    Box::pin(async move {
        for node in nodes {
            match node {
                Node::File(name, content) => {
                    let meta = FileMeta {
                        uid: 0,
                        gid: 0,
                        mode: S_IFREG | 0o644,
                        xattrs: Xattrs::empty(),
                    };
                    let checksum = txn
                        .write_regfile_inline(None, &meta, content)
                        .await
                        .unwrap();
                    mtree.replace_file(name, checksum).unwrap();
                }
                Node::Link(name, target) => {
                    let meta = FileMeta {
                        uid: 0,
                        gid: 0,
                        mode: S_IFLNK | 0o777,
                        xattrs: Xattrs::empty(),
                    };
                    let checksum = txn.write_symlink(target, &meta, None).await.unwrap();
                    mtree.replace_file(name, checksum).unwrap();
                }
                Node::Dir(name, children) => {
                    let sub = mtree.ensure_dir(name).await.unwrap();
                    sub.set_metadata_checksum(dirmeta);
                    fill(txn, sub, dirmeta, children).await;
                }
            }
        }
    })
}

/// Writes a commit of the tree `nodes` and returns its checksum.
fn commit(repo: &Repo, nodes: &[Node]) -> Checksum {
    block_on(async {
        let txn = repo.transaction().await.unwrap();
        let dirmeta = txn
            .write_dirmeta(&DirMeta {
                uid: 0,
                gid: 0,
                mode: S_IFDIR | 0o755,
                xattrs: Xattrs::empty(),
            })
            .await
            .unwrap();
        let mut mtree = MutableTree::new();
        mtree.set_metadata_checksum(dirmeta);
        fill(&txn, &mut mtree, dirmeta, nodes).await;
        let root = txn.write_mtree(&mut mtree).await.unwrap();
        let commit = txn
            .write_commit(CommitOptions::default(), &root)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        commit
    })
}

/// Returns the options of a `User` checkout under `overwrite`.
/// [`OverwriteMode::UnionIdentical`] gets `require_hardlinks`, which it needs.
fn options(overwrite: OverwriteMode) -> CheckoutOptions {
    let mut opts = CheckoutOptions::new(CheckoutMode::User);
    opts.overwrite = overwrite;
    opts.require_hardlinks = overwrite == OverwriteMode::UnionIdentical;
    opts
}

/// Checks out `commit` with `opts` to `dest` under the directory `base`.
fn checkout_with(
    repo: &Repo,
    mut opts: CheckoutOptions,
    base: &Path,
    dest: &str,
    commit: &Checksum,
) -> ostrya::Result<()> {
    let base_fd = std::fs::File::open(base).unwrap();
    block_on(repo.checkout_at(&mut opts, base_fd.as_fd(), Path::new(dest), commit))
}

/// Checks out `commit` under `overwrite` to `dest` under the directory `base`.
fn checkout(
    repo: &Repo,
    overwrite: OverwriteMode,
    base: &Path,
    dest: &str,
    commit: &Checksum,
) -> ostrya::Result<()> {
    checkout_with(repo, options(overwrite), base, dest, commit)
}

/// Returns a new directory `<tmp>/<tag>-<overwrite>`.
fn dest_dir(tmp: &TmpDir, tag: &str, overwrite: OverwriteMode) -> PathBuf {
    let dir = tmp.path().join(format!("{tag}-{overwrite:?}"));
    std::fs::create_dir(&dir).unwrap();
    dir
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

/// Checks the refusal of a checkout under `overwrite`.
///
/// Under [`OverwriteMode::None`], the refusal is the message `none` that an
/// existing entry gives. Under a union mode, it is the collision of the tree
/// path `path` with the existing entry `existing`.
fn assert_refused(
    result: ostrya::Result<()>,
    overwrite: OverwriteMode,
    none: &str,
    path: &str,
    existing: &str,
) {
    let message = match result {
        Err(Error::Checkout(message)) => message,
        other => panic!("{overwrite:?}: expected a checkout error, got {other:?}"),
    };
    if overwrite == OverwriteMode::None {
        assert_eq!(message, none, "{overwrite:?}");
    } else {
        assert!(
            message.starts_with(&format!("{path} {COLLIDES} {existing}: ")),
            "{overwrite:?}: {message}"
        );
    }
}

#[test]
fn two_names_of_one_file_in_a_commit_are_refused() {
    let tmp = TmpDir::new("co-case-files");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File("Aa", b"A"), Node::File("aa", b"a")]);
    for overwrite in ALL_MODES {
        let dest = format!("dest-{overwrite:?}");
        let result = checkout(&repo, overwrite, tmp.path(), &dest, &commit);
        assert_refused(
            result,
            overwrite,
            "aa: destination entry already exists",
            "/aa",
            "/Aa",
        );
        let dest = tmp.path().join(&dest);
        assert_eq!(names(&dest), ["Aa"], "{overwrite:?}");
        assert_eq!(
            std::fs::read(dest.join("Aa")).unwrap(),
            b"A",
            "{overwrite:?}"
        );
    }
}

#[test]
fn a_file_over_an_existing_entry_of_another_case_is_refused() {
    let tmp = TmpDir::new("co-case-file");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File("Aa", b"new")]);
    for overwrite in ALL_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::fs::write(dest.join("aa"), b"old").unwrap();
        let result = checkout(&repo, overwrite, &dest, ".", &commit);
        assert_refused(
            result,
            overwrite,
            "Aa: destination entry already exists",
            "/Aa",
            "/aa",
        );
        assert_eq!(names(&dest), ["aa"], "{overwrite:?}");
        assert_eq!(
            std::fs::read(dest.join("aa")).unwrap(),
            b"old",
            "{overwrite:?}"
        );
    }
}

#[test]
fn a_symlink_over_an_existing_entry_of_another_case_is_refused() {
    let tmp = TmpDir::new("co-case-link");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::Link("Aa", "target")]);
    for overwrite in ALL_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::fs::write(dest.join("aa"), b"old").unwrap();
        let result = checkout(&repo, overwrite, &dest, ".", &commit);
        assert_refused(
            result,
            overwrite,
            "Aa: destination entry already exists",
            "/Aa",
            "/aa",
        );
        assert_eq!(names(&dest), ["aa"], "{overwrite:?}");
        let meta = std::fs::symlink_metadata(dest.join("aa")).unwrap();
        assert!(meta.is_file(), "{overwrite:?}: the file stays");
        assert_eq!(
            std::fs::read(dest.join("aa")).unwrap(),
            b"old",
            "{overwrite:?}"
        );
    }
}

#[test]
fn a_file_subpath_over_an_existing_entry_of_another_case_is_refused() {
    let tmp = TmpDir::new("co-case-subpath");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File("Aa", b"new")]);
    for overwrite in UNION_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::fs::write(dest.join("aa"), b"old").unwrap();
        let mut opts = options(overwrite);
        opts.subpath = Some(PathBuf::from("/Aa"));
        let base = dest.parent().unwrap();
        let name = dest.file_name().unwrap().to_str().unwrap();
        let result = checkout_with(&repo, opts, base, name, &commit);
        assert_refused(result, overwrite, "", "/Aa", "/aa");
        assert_eq!(names(&dest), ["aa"], "{overwrite:?}");
    }
}

#[test]
fn two_names_of_one_directory_in_a_commit_are_refused() {
    let tmp = TmpDir::new("co-case-dirs");
    let repo = create(&tmp);
    let commit = commit(
        &repo,
        &[
            Node::Dir("Aa", vec![Node::File("x", b"x")]),
            Node::Dir("aa", vec![Node::File("y", b"y")]),
        ],
    );
    for overwrite in ALL_MODES {
        let dest = format!("dest-{overwrite:?}");
        let result = checkout(&repo, overwrite, tmp.path(), &dest, &commit);
        assert_refused(
            result,
            overwrite,
            "aa: destination directory already exists",
            "/aa",
            "/Aa",
        );
        let dest = tmp.path().join(&dest);
        assert_eq!(names(&dest), ["Aa"], "{overwrite:?}");
        assert_eq!(names(&dest.join("Aa")), ["x"], "{overwrite:?}");
    }
}

#[test]
fn a_directory_over_an_existing_directory_of_another_case_is_refused() {
    let tmp = TmpDir::new("co-case-dir");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::Dir("Aa", vec![Node::File("x", b"x")])]);
    for overwrite in ALL_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::fs::create_dir(dest.join("aa")).unwrap();
        std::fs::write(dest.join("aa/keep"), b"keep").unwrap();
        let result = checkout(&repo, overwrite, &dest, ".", &commit);
        assert_refused(
            result,
            overwrite,
            "Aa: destination directory already exists",
            "/Aa",
            "/aa",
        );
        assert_eq!(names(&dest), ["aa"], "{overwrite:?}");
        assert_eq!(names(&dest.join("aa")), ["keep"], "{overwrite:?}");
    }
}

#[test]
fn a_file_and_a_directory_of_one_name_under_whiteouts_are_refused() {
    let tmp = TmpDir::new("co-case-whiteouts");
    let repo = create(&tmp);
    let whiteouts = || {
        let mut opts = options(OverwriteMode::UnionFiles);
        opts.process_whiteouts = true;
        opts
    };

    // A file and a directory of one commit: the walk writes the file first.
    // The type rule of the whiteout switch would remove the file to make the
    // directory.
    let commit_both = commit(
        &repo,
        &[
            Node::File("aa", b"a"),
            Node::Dir("Aa", vec![Node::File("x", b"x")]),
        ],
    );
    let result = checkout_with(&repo, whiteouts(), tmp.path(), "both", &commit_both);
    assert_refused(result, OverwriteMode::UnionFiles, "", "/Aa", "/aa");
    let both = tmp.path().join("both");
    assert_eq!(names(&both), ["aa"]);
    assert_eq!(std::fs::read(both.join("aa")).unwrap(), b"a");

    // A file over an existing directory: the type rule of the whiteout switch
    // would remove the directory and its subtree.
    let commit_file = commit(&repo, &[Node::File("Aa", b"new")]);
    let over = tmp.path().join("over");
    std::fs::create_dir_all(over.join("aa")).unwrap();
    std::fs::write(over.join("aa/keep"), b"keep").unwrap();
    let result = checkout_with(&repo, whiteouts(), &over, ".", &commit_file);
    assert_refused(result, OverwriteMode::UnionFiles, "", "/Aa", "/aa");
    assert_eq!(names(&over), ["aa"]);
    assert_eq!(names(&over.join("aa")), ["keep"]);
}

#[test]
fn a_composed_name_over_a_decomposed_entry_is_refused() {
    let tmp = TmpDir::new("co-nfc");
    let repo = create(&tmp);
    assert_normalization_insensitive(tmp.path());
    let composed = "caf\u{e9}";
    let decomposed = "cafe\u{301}";
    let commit = commit(&repo, &[Node::File("caf\u{e9}", b"new")]);
    for overwrite in ALL_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::fs::write(dest.join(decomposed), b"old").unwrap();
        let result = checkout(&repo, overwrite, &dest, ".", &commit);
        assert_refused(
            result,
            overwrite,
            &format!("{composed}: destination entry already exists"),
            &format!("/{composed}"),
            &format!("/{decomposed}"),
        );
        assert_eq!(names(&dest), [decomposed], "{overwrite:?}");
        assert_eq!(
            std::fs::read(dest.join(decomposed)).unwrap(),
            b"old",
            "{overwrite:?}"
        );
    }
}

#[test]
fn a_union_over_the_same_names_is_accepted() {
    let tmp = TmpDir::new("co-case-same");
    let repo = create(&tmp);
    // `a` and `b` have the same content, so the checkout links both names to
    // one object. `C` has an upper-case name.
    let commit = commit(
        &repo,
        &[
            Node::File("a", b"same"),
            Node::File("b", b"same"),
            Node::File("C", b"upper"),
            Node::Link("l", "a"),
            Node::Dir("sub", vec![Node::File("x", b"x"), Node::Link("y", "x")]),
        ],
    );
    checkout(&repo, OverwriteMode::None, tmp.path(), "dest", &commit).unwrap();
    for overwrite in UNION_MODES {
        checkout(&repo, overwrite, tmp.path(), "dest", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
    }
    let dest = tmp.path().join("dest");
    assert_eq!(names(&dest), ["C", "a", "b", "l", "sub"]);
    assert_eq!(names(&dest.join("sub")), ["x", "y"]);
    assert_eq!(std::fs::read(dest.join("C")).unwrap(), b"upper");
}

#[test]
fn the_destination_root_is_not_checked() {
    let tmp = TmpDir::new("co-case-root");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File("a", b"a")]);
    for overwrite in UNION_MODES {
        // A directory target: the caller names the root `dest` in another
        // letter case than the existing directory.
        let base = dest_dir(&tmp, "dir", overwrite);
        std::fs::create_dir(base.join("Dest")).unwrap();
        checkout(&repo, overwrite, &base, "dest", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
        assert_eq!(names(&base), ["Dest"], "{overwrite:?}");
        assert_eq!(names(&base.join("Dest")), ["a"], "{overwrite:?}");

        // A file target: the caller names its destination directory in
        // another letter case than the existing directory.
        let base = dest_dir(&tmp, "file", overwrite);
        std::fs::create_dir(base.join("Dest")).unwrap();
        let mut opts = options(overwrite);
        opts.subpath = Some(PathBuf::from("/a"));
        checkout_with(&repo, opts, &base, "DEST", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
        assert_eq!(names(&base), ["Dest"], "{overwrite:?}");
        assert_eq!(names(&base.join("Dest")), ["a"], "{overwrite:?}");
    }
}

/// Returns the options of a checkout under `overwrite` with
/// `process_whiteouts`.
fn whiteout_options(overwrite: OverwriteMode) -> CheckoutOptions {
    let mut opts = options(overwrite);
    opts.process_whiteouts = true;
    opts
}

#[test]
fn a_whiteout_of_another_case_is_refused() {
    let tmp = TmpDir::new("co-case-wh");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File(".wh.foo", b"")]);
    for overwrite in UNION_MODES {
        // A directory with content: the removal would take its subtree.
        let dest = dest_dir(&tmp, "dir", overwrite);
        std::fs::create_dir(dest.join("Foo")).unwrap();
        std::fs::write(dest.join("Foo/keep"), b"keep").unwrap();
        let result = checkout_with(&repo, whiteout_options(overwrite), &dest, ".", &commit);
        assert_refused(result, overwrite, "", "/foo", "/Foo");
        assert_eq!(names(&dest), ["Foo"], "{overwrite:?}");
        assert_eq!(names(&dest.join("Foo")), ["keep"], "{overwrite:?}");

        // A file.
        let dest = dest_dir(&tmp, "file", overwrite);
        std::fs::write(dest.join("Foo"), b"old").unwrap();
        let result = checkout_with(&repo, whiteout_options(overwrite), &dest, ".", &commit);
        assert_refused(result, overwrite, "", "/foo", "/Foo");
        assert_eq!(names(&dest), ["Foo"], "{overwrite:?}");
        assert_eq!(
            std::fs::read(dest.join("Foo")).unwrap(),
            b"old",
            "{overwrite:?}"
        );
    }
}

#[test]
fn a_whiteout_of_the_same_name_removes_the_entry() {
    let tmp = TmpDir::new("co-case-wh-same");
    let repo = create(&tmp);
    let commit = commit(&repo, &[Node::File(".wh.foo", b"")]);
    for overwrite in UNION_MODES {
        let dest = dest_dir(&tmp, "dir", overwrite);
        std::fs::create_dir(dest.join("foo")).unwrap();
        std::fs::write(dest.join("foo/keep"), b"keep").unwrap();
        checkout_with(&repo, whiteout_options(overwrite), &dest, ".", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
        assert!(names(&dest).is_empty(), "{overwrite:?}");

        let dest = dest_dir(&tmp, "file", overwrite);
        std::fs::write(dest.join("foo"), b"old").unwrap();
        checkout_with(&repo, whiteout_options(overwrite), &dest, ".", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
        assert!(names(&dest).is_empty(), "{overwrite:?}");
    }
}

#[test]
fn a_directory_that_the_walk_wrote_through_a_symlink_is_accepted() {
    let tmp = TmpDir::new("co-case-alias");
    let repo = create(&tmp);
    // The walk follows `sub` to the root and writes `y` there. Then the root
    // entry `y` of the tree finds that directory.
    let commit = commit(
        &repo,
        &[
            Node::Dir("sub", vec![Node::Dir("y", vec![Node::File("f", b"f")])]),
            Node::Dir("y", vec![Node::File("g", b"g")]),
        ],
    );
    for overwrite in UNION_MODES {
        let dest = dest_dir(&tmp, "dest", overwrite);
        std::os::unix::fs::symlink(".", dest.join("sub")).unwrap();
        checkout(&repo, overwrite, &dest, ".", &commit)
            .unwrap_or_else(|e| panic!("{overwrite:?}: {e}"));
        assert_eq!(names(&dest), ["sub", "y"], "{overwrite:?}");
        assert_eq!(names(&dest.join("y")), ["f", "g"], "{overwrite:?}");
    }
}
