//! Copies that clone a loose object with `fclonefileat` on macOS.
//!
//! A copy checkout and a local pull between two modes of the bare family make
//! each new file as a clone of the object, which shares the blocks of the
//! object on APFS. The tests that measure the free space run on a new APFS
//! disk image that `hdiutil` attaches, so no other writer changes the free
//! space of the volume. Such a volume ignores the owners of its files, so
//! these tests use `bare-user` and the ids of the process. The other tests
//! run in the temp directory of the system.

#![cfg(target_os = "macos")]

mod common;

use std::io::{Read, Seek, SeekFrom, Write};

use futures_lite::io::AsyncWriteExt;
use std::os::fd::AsFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use common::{Attached, TmpDir};
use ostrya::{
    CheckoutMode, CheckoutOptions, Checksum, CommitOptions, CreateOptions, DirMeta, Error,
    FileMeta, FsckOptions, MutableTree, ObjectType, PullFlags, PullOptions, Ref, Repo, RepoMode,
    Transaction, TreeEntry, loose_path,
};
use ostrya_core::Xattrs;
use ostrya_rt::block_on;

/// The size of the file of the tests that measure the free space, 256 MiB.
const BIG: u64 = 256 << 20;

/// The size of each chunk of a write and of a compare, 1 MiB.
const CHUNK: usize = 1 << 20;

/// The largest drop of the free space for a copy that shares the blocks.
const SHARED_MAX: u64 = 16 << 20;

/// The smallest drop of the free space for a copy that writes the bytes of
/// [`BIG`].
const COPIED_MIN: u64 = 240 << 20;

/// The name of the xattr that the kernel adds to each file that the process
/// writes.
const PROVENANCE: &str = "com.apple.provenance";

/// The xattrs of the regular file of the small commits.
fn file_xattrs() -> Xattrs {
    Xattrs::new([(b"user.a\0".to_vec(), b"one".to_vec())]).unwrap()
}

/// The user id and the group id of the process.
fn process_ids() -> (u32, u32) {
    (
        rustix::process::geteuid().as_raw(),
        rustix::process::getegid().as_raw(),
    )
}

/// The content of a test file.
#[derive(Clone, Copy)]
enum Pattern {
    /// A fixed xorshift sequence, which DEFLATE cannot compress.
    Random,
    /// A block of 16 bytes that are not zero, again and again, which DEFLATE
    /// compresses fast.
    Repeated,
}

/// The block of [`Pattern::Repeated`].
const BLOCK: &[u8; 16] = b"ostrya-pattern-\n";

impl Pattern {
    /// Fills `buf` with the next bytes of the pattern, from the state
    /// `state`. The length of `buf` is a multiple of 16.
    fn fill(self, buf: &mut [u8], state: &mut u64) {
        match self {
            Pattern::Random => {
                for word in buf.as_chunks_mut::<8>().0 {
                    *state ^= *state << 13;
                    *state ^= *state >> 7;
                    *state ^= *state << 17;
                    word.copy_from_slice(&state.to_le_bytes());
                }
            }
            Pattern::Repeated => {
                for block in buf.as_chunks_mut::<16>().0 {
                    block.copy_from_slice(BLOCK);
                }
            }
        }
    }
}

/// The start state of the pattern.
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// Writes `len` bytes of [`Pattern::Random`] to a new file at `path`, in
/// chunks.
fn write_pattern(path: &Path, len: u64) {
    let mut file = std::fs::File::create_new(path).unwrap();
    let (mut state, mut buf, mut left) = (SEED, vec![0; CHUNK], len);
    while left > 0 {
        Pattern::Random.fill(&mut buf, &mut state);
        let n = left.min(CHUNK as u64) as usize;
        file.write_all(&buf[..n]).unwrap();
        left -= n as u64;
    }
}

/// Fails the test unless the file at `path` holds `len` bytes of `pattern`.
/// The compare reads the file in chunks.
fn assert_pattern(path: &Path, len: u64, pattern: Pattern) {
    let mut file = std::fs::File::open(path).unwrap();
    assert_eq!(file.metadata().unwrap().len(), len, "{}", path.display());
    let (mut state, mut want, mut got) = (SEED, vec![0; CHUNK], vec![0; CHUNK]);
    let mut left = len;
    while left > 0 {
        pattern.fill(&mut want, &mut state);
        let n = left.min(CHUNK as u64) as usize;
        file.read_exact(&mut got[..n]).unwrap();
        assert!(got[..n] == want[..n], "{} differs", path.display());
        left -= n as u64;
    }
}

/// Returns the free space of the volume at `point` after a sync of each
/// volume, in bytes.
fn free_space(point: &Path) -> u64 {
    rustix::fs::sync();
    let stat = rustix::fs::statvfs(point).unwrap();
    stat.f_bavail * stat.f_frsize
}

/// Returns the names of the xattrs of `path`, with no follow, other than
/// [`PROVENANCE`], sorted.
fn xattr_names(path: &Path) -> Vec<String> {
    let mut buf = vec![0; 4096];
    let len = rustix::fs::llistxattr(path, &mut buf).unwrap();
    let mut names: Vec<String> = buf[..len]
        .split(|&b| b == 0)
        .filter(|name| !name.is_empty())
        .map(|name| String::from_utf8(name.to_vec()).unwrap())
        .filter(|name| name != PROVENANCE)
        .collect();
    names.sort();
    names
}

/// Returns the device and the inode of `path`.
fn dev_ino(path: &Path) -> (u64, u64) {
    let meta = std::fs::symlink_metadata(path).unwrap();
    (meta.dev(), meta.ino())
}

/// Commits the directory `base/sub` into `repo` on `main`, and returns the
/// commit.
async fn commit_dir(repo: &Repo, base: &Path, sub: &str) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let mut mtree = MutableTree::new();
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(dfd.as_fd(), Path::new(sub), &mut mtree, None)
        .await
        .unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(CommitOptions::default(), &root)
        .await
        .unwrap();
    txn.set_ref(&Ref::local("main"), Some(&commit));
    txn.commit().await.unwrap();
    commit
}

/// Commits a tree of one regular file `file` with the content `data` and the
/// metadata `meta` into `repo` on `main`, and returns the commit. The root
/// directory has the owner of `meta` and the mode `0755`.
async fn commit_file(repo: &Repo, meta: &FileMeta, data: &[u8]) -> Checksum {
    let txn = repo.transaction().await.unwrap();
    let file = txn.write_regfile_inline(None, meta, data).await.unwrap();
    commit_tree(txn, meta, "file", file).await
}

/// Commits a tree of the one regular file `name`, the content object `file`,
/// in `txn` on `main`, and returns the commit. The root directory has the
/// owner of `meta` and the mode `0755`.
async fn commit_tree(txn: Transaction, meta: &FileMeta, name: &str, file: Checksum) -> Checksum {
    let dirmeta = DirMeta {
        uid: meta.uid,
        gid: meta.gid,
        mode: 0o40755,
        xattrs: Xattrs::empty(),
    };
    let mut mtree = MutableTree::new();
    mtree.set_metadata_checksum(txn.write_dirmeta(&dirmeta).await.unwrap());
    mtree.replace_file(name, file).unwrap();
    let root = txn.write_mtree(&mut mtree).await.unwrap();
    let commit = txn
        .write_commit(CommitOptions::default(), &root)
        .await
        .unwrap();
    txn.set_ref(&Ref::local("main"), Some(&commit));
    txn.commit().await.unwrap();
    commit
}

/// Commits a tree of the one regular file `big` with [`BIG`] bytes of
/// `pattern` into `repo` on `main`, and returns the commit. The content
/// writer of the transaction gets the bytes in chunks, so no source file is
/// written.
async fn commit_big(repo: &Repo, pattern: Pattern) -> Checksum {
    let (uid, gid) = process_ids();
    let meta = FileMeta {
        uid,
        gid,
        mode: 0o100644,
        xattrs: Xattrs::empty(),
    };
    let txn = repo.transaction().await.unwrap();
    let mut writer = txn.content_writer(None, &meta).await.unwrap();
    let (mut state, mut buf) = (SEED, vec![0; CHUNK]);
    for _ in 0..BIG / CHUNK as u64 {
        pattern.fill(&mut buf, &mut state);
        writer.write_all(&buf).await.unwrap();
    }
    let file = writer.finish().await.unwrap();
    commit_tree(txn, &meta, "big", file).await
}

/// Returns the checksum of the file `name` of `main` in `repo`.
async fn file_checksum(repo: &Repo, name: &str) -> Checksum {
    let (tree, _) = repo.read_commit("main").await.unwrap();
    match tree.lookup(Path::new(name)).await.unwrap() {
        Some(TreeEntry::File { checksum, .. }) => checksum,
        other => panic!("{name}: {other:?}"),
    }
}

/// Returns the path of the loose object of the file `name` of `main` in the
/// repository `repo` at `root`.
async fn object_of(repo: &Repo, root: &Path, name: &str) -> PathBuf {
    let checksum = file_checksum(repo, name).await;
    root.join("objects")
        .join(loose_path(&checksum, ObjectType::File, repo.mode()))
}

/// Checks out `commit` of `repo` to `parent/name` with a copy of each file,
/// in the mode `mode`, with an fsync of each file and each directory.
async fn checkout_copy(
    repo: &Repo,
    commit: &Checksum,
    parent: &Path,
    name: &str,
    mode: CheckoutMode,
) {
    let mut opts = CheckoutOptions::new(mode);
    opts.force_copy = true;
    opts.enable_fsync = true;
    let fd = std::fs::File::open(parent).unwrap();
    repo.checkout_at(&mut opts, fd.as_fd(), Path::new(name), commit)
        .await
        .unwrap();
}

/// Fails the test unless fsck of `repo` passes.
async fn assert_fsck(repo: &Repo) {
    let report = repo.fsck(&FsckOptions::new()).await.unwrap();
    assert!(report.is_ok(), "fsck reported {:?}", report.errors);
    assert_eq!(report.commits_partial, 0);
}

/// A copy checkout of a `bare-user` repository gives each file the content,
/// the mode, and the xattrs of the commit, and no `user.ostreemeta`. The file
/// is a new inode.
#[test]
fn a_copy_checkout_of_bare_user_matches_the_commit_and_drops_ostreemeta() {
    let (uid, gid) = process_ids();
    let tmp = TmpDir::new("clone-bare-user");
    let base = tmp.path();
    let root = base.join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let meta = FileMeta {
            uid,
            gid,
            mode: 0o100640,
            xattrs: file_xattrs(),
        };
        let commit = commit_file(&repo, &meta, b"cloned\n").await;
        checkout_copy(&repo, &commit, base, "co", CheckoutMode::None).await;
        let object = object_of(&repo, &root, "file").await;
        let file = base.join("co/file");
        assert_eq!(std::fs::read(&file).unwrap(), b"cloned\n");
        let stat = std::fs::symlink_metadata(&file).unwrap();
        assert_eq!(stat.mode(), 0o100640);
        assert_eq!((stat.uid(), stat.gid()), (uid, gid));
        assert_eq!(xattr_names(&file), ["user.a"]);
        assert_ne!(dev_ino(&file), dev_ino(&object));
        assert_eq!(xattr_names(&object), ["user.ostreemeta"]);
    });
}

/// A copy checkout on the volume of the repository shares the blocks of the
/// object: the free space goes down by less than [`SHARED_MAX`].
#[test]
fn a_copy_checkout_shares_the_blocks_of_the_object() {
    let Some(image) = Attached::apfs("1g") else {
        return;
    };
    let base = image.point();
    let root = base.join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let commit = commit_big(&repo, Pattern::Random).await;
        let before = free_space(base);
        checkout_copy(&repo, &commit, base, "co", CheckoutMode::User).await;
        let after = free_space(base);
        let drop = before.saturating_sub(after);
        assert!(drop < SHARED_MAX, "the checkout used {drop} bytes");
        assert_pattern(&base.join("co/big"), BIG, Pattern::Random);
        let object = object_of(&repo, &root, "big").await;
        assert_ne!(dev_ino(&base.join("co/big")), dev_ino(&object));
    });
}

/// A write to a file of a copy checkout leaves the object as it is, and fsck
/// passes.
#[test]
fn a_change_to_the_copy_leaves_the_object_unchanged() {
    let tmp = TmpDir::new("clone-change");
    let base = tmp.path();
    let root = base.join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let src = base.join("src");
        std::fs::create_dir(&src).unwrap();
        write_pattern(&src.join("big"), 4 << 20);
        let commit = commit_dir(&repo, base, "src").await;
        checkout_copy(&repo, &commit, base, "co", CheckoutMode::User).await;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .open(base.join("co/big"))
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"changed").unwrap();
        file.sync_all().unwrap();
        drop(file);
        let object = object_of(&repo, &root, "big").await;
        assert_pattern(&object, 4 << 20, Pattern::Random);
        assert_fsck(&repo).await;
    });
}

/// A copy checkout to another volume writes the bytes, and gives the same
/// tree.
#[test]
fn a_copy_checkout_to_another_volume_writes_the_bytes() {
    let Some(target) = Attached::apfs("1g") else {
        return;
    };
    let tmp = TmpDir::new("clone-other-volume");
    let root = tmp.path().join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let commit = commit_big(&repo, Pattern::Random).await;
        let before = free_space(target.point());
        checkout_copy(&repo, &commit, target.point(), "co", CheckoutMode::User).await;
        let after = free_space(target.point());
        let drop = before.saturating_sub(after);
        assert!(drop >= COPIED_MIN, "the checkout used {drop} bytes");
        assert_pattern(&target.point().join("co/big"), BIG, Pattern::Random);
    });
}

/// A copy checkout on an HFS+ volume, which has no clone, writes the bytes,
/// and gives the same tree.
#[test]
fn a_copy_checkout_on_an_hfs_volume_writes_the_bytes() {
    let Some(image) = Attached::hfs("64m") else {
        return;
    };
    let base = image.point();
    let root = base.join("repo");
    block_on(async {
        let repo = Repo::create(&root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let src = base.join("src");
        std::fs::create_dir(&src).unwrap();
        write_pattern(&src.join("big"), 1 << 20);
        let commit = commit_dir(&repo, base, "src").await;
        checkout_copy(&repo, &commit, base, "co", CheckoutMode::User).await;
        assert_pattern(&base.join("co/big"), 1 << 20, Pattern::Random);
        let object = object_of(&repo, &root, "big").await;
        assert_ne!(dev_ino(&base.join("co/big")), dev_ino(&object));
    });
}

/// A copy checkout of an `archive` repository writes the bytes, and gives
/// the same tree. The file has a pattern that DEFLATE compresses fast, so the
/// commit and the checkout spend little time in the deflate and the inflate.
#[test]
fn a_copy_checkout_of_archive_writes_the_bytes() {
    let Some(image) = Attached::apfs("1g") else {
        return;
    };
    let base = image.point();
    block_on(async {
        let repo = Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let commit = commit_big(&repo, Pattern::Repeated).await;
        let before = free_space(base);
        checkout_copy(&repo, &commit, base, "co", CheckoutMode::User).await;
        let after = free_space(base);
        let drop = before.saturating_sub(after);
        assert!(drop >= COPIED_MIN, "the checkout used {drop} bytes");
        assert_pattern(&base.join("co/big"), BIG, Pattern::Repeated);
    });
}

/// A local pull with a copy of each object between two `bare-user`
/// repositories on one volume shares the blocks of each object, and fsck of
/// the destination passes.
#[test]
fn a_local_pull_shares_the_blocks_of_each_object() {
    let Some(image) = Attached::apfs("1g") else {
        return;
    };
    let base = image.point();
    block_on(async {
        let src = Repo::create(
            &base.join("src-repo"),
            CreateOptions::new(RepoMode::BareUser),
        )
        .await
        .unwrap();
        let dst = Repo::create(
            &base.join("dst-repo"),
            CreateOptions::new(RepoMode::BareUser),
        )
        .await
        .unwrap();
        let commit = commit_big(&src, Pattern::Random).await;
        let before = free_space(base);
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                flags: PullFlags::FORCE_COPY,
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        let after = free_space(base);
        let drop = before.saturating_sub(after);
        assert!(drop < SHARED_MAX, "the pull used {drop} bytes");
        assert_eq!(dst.resolve_rev("main", false).await.unwrap(), Some(commit));
        assert_fsck(&dst).await;
    });
}

/// A local pull from `bare` into `bare-user`, and from `bare-user` into
/// `bare`, clones each regular file and applies the inode policy of the
/// destination. fsck of each destination passes. A `bare` object has no
/// `user.ostreemeta`, and a `bare-user` object has `user.ostreemeta` alone.
#[test]
fn a_pull_between_bare_and_bare_user_clones_and_keeps_fsck() {
    let (uid, gid) = process_ids();
    for (from, to) in [
        (RepoMode::Bare, RepoMode::BareUser),
        (RepoMode::BareUser, RepoMode::Bare),
    ] {
        let tmp = TmpDir::new("clone-pull");
        let base = tmp.path();
        let dst_root = base.join("dst");
        block_on(async {
            let src = Repo::create(&base.join("src"), CreateOptions::new(from))
                .await
                .unwrap();
            let dst = Repo::create(&dst_root, CreateOptions::new(to))
                .await
                .unwrap();
            let meta = FileMeta {
                uid,
                gid,
                mode: 0o100644,
                xattrs: file_xattrs(),
            };
            commit_file(&src, &meta, b"pulled\n").await;
            dst.pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await
            .unwrap();
            let object = object_of(&dst, &dst_root, "file").await;
            assert_eq!(std::fs::read(&object).unwrap(), b"pulled\n");
            let want: &[&str] = match to {
                RepoMode::Bare => &["user.a"],
                _ => &["user.ostreemeta"],
            };
            assert_eq!(xattr_names(&object), want, "{from:?} to {to:?}");
            let loaded = dst
                .load_file(&file_checksum(&dst, "file").await)
                .await
                .unwrap();
            assert_eq!(
                (loaded.uid, loaded.gid, loaded.mode),
                (uid, gid, 0o100644),
                "{from:?} to {to:?}"
            );
            assert_fsck(&dst).await;
        });
    }
}

/// A local pull from `bare-user` into `bare` of a file object that records
/// [`PROVENANCE`] gives `Error::Unsupported`. The kernel sets this xattr on
/// each file with its own value, so a `bare` object cannot hold the recorded
/// value. The pull writes no object and no ref.
#[test]
fn a_pull_into_bare_of_the_provenance_xattr_gives_unsupported() {
    let (uid, gid) = process_ids();
    let tmp = TmpDir::new("clone-pull-provenance");
    let base = tmp.path();
    let dst_root = base.join("dst");
    block_on(async {
        let src = Repo::create(&base.join("src"), CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        let dst = Repo::create(&dst_root, CreateOptions::new(RepoMode::Bare))
            .await
            .unwrap();
        let meta = FileMeta {
            uid,
            gid,
            mode: 0o100644,
            xattrs: Xattrs::new([(
                format!("{PROVENANCE}\0").into_bytes(),
                b"\x01\x02\x00\xf1\xd3\x09\x9e\xa7\xf6\xbd\x9b".to_vec(),
            )])
            .unwrap(),
        };
        commit_file(&src, &meta, b"pulled\n").await;
        let result = dst
            .pull_local(
                &src,
                PullOptions {
                    refs: vec!["main".to_owned()],
                    ..PullOptions::default()
                },
            )
            .await;
        let file = file_checksum(&src, "file").await;
        let Err(Error::Unsupported(message)) = result else {
            panic!("{result:?}");
        };
        assert!(
            message.contains(&file.to_string()) && message.contains(PROVENANCE),
            "{message}"
        );
        assert_eq!(dst.resolve_rev("main", true).await.unwrap(), None);
        let object =
            dst_root
                .join("objects")
                .join(loose_path(&file, ObjectType::File, RepoMode::Bare));
        assert!(
            std::fs::symlink_metadata(&object).is_err(),
            "{}",
            object.display()
        );
    });
}

/// Root makes each clone with the owner of the process: a copy checkout of a
/// `bare` object with the owner 1234:1234 gives a file of root, and a local
/// pull into `bare-user` gives objects of root.
#[test]
fn a_clone_as_root_takes_the_owner_of_the_process() {
    if !common::running_as_root() {
        return;
    }
    let tmp = TmpDir::new("clone-root");
    let base = tmp.path();
    let dst_root = base.join("dst");
    block_on(async {
        let src = Repo::create(&base.join("src"), CreateOptions::new(RepoMode::Bare))
            .await
            .unwrap();
        let meta = FileMeta {
            uid: 1234,
            gid: 1234,
            mode: 0o100644,
            xattrs: Xattrs::empty(),
        };
        let commit = commit_file(&src, &meta, b"owned\n").await;
        let object = object_of(&src, &base.join("src"), "file").await;
        let stat = std::fs::symlink_metadata(&object).unwrap();
        assert_eq!((stat.uid(), stat.gid()), (1234, 1234));

        checkout_copy(&src, &commit, base, "co", CheckoutMode::User).await;
        let stat = std::fs::symlink_metadata(base.join("co/file")).unwrap();
        assert_eq!(stat.uid(), 0);

        let dst = Repo::create(&dst_root, CreateOptions::new(RepoMode::BareUser))
            .await
            .unwrap();
        dst.pull_local(
            &src,
            PullOptions {
                refs: vec!["main".to_owned()],
                ..PullOptions::default()
            },
        )
        .await
        .unwrap();
        for object in common::regular_objects(&dst_root) {
            let stat = std::fs::symlink_metadata(&object).unwrap();
            assert_eq!(stat.uid(), 0, "{}", object.display());
        }
    });
}
