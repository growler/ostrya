#![forbid(unsafe_code)]

//! Tests of the shared steps before a mount: the open of a repository, the
//! resolution of a revision, and the selection, the open, or the build of the
//! image. The tests mount nothing and need no privilege.
//!
//! The strict open is the open of a caller that mounts in its own process.
//! The plain open is the open of a client of the daemon.

#![cfg(target_os = "linux")]

mod common;

use std::io::Read;
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use common::{
    Fixture, HELLO, Named, Scratch, commit_named, commit_over, fixture_root, image_commit_of,
    mark_partial, partial_text,
};
use ostrya::{
    COMPOSEFS_RELATION, Checksum, CommitOptions, ComposefsImageSource, ComposefsOptions,
    CreateOptions, FsckOptions, ObjectType, Ref, Repo, RepoMode, VerityPolicy,
};
use ostrya_mount::Verity;
use ostrya_mountd_shared::prepare::{ImageSource, Resolved};
use ostrya_mountd_shared::spec::parse_spec;
use rustix::fs::SealFlags;
use rustix::io::FdFlags;

/// Returns the text of the failure of `rev` with the strict open and with the
/// plain open of the repository at `path`.
async fn failures(path: &Path, rev: &str) -> [String; 2] {
    [
        Resolved::open_strict(path, rev).await.unwrap_err(),
        Resolved::open(path, rev).await.unwrap_err(),
    ]
}

/// Reads the whole file of `fd` from its start.
fn read_all(fd: impl AsFd) -> Vec<u8> {
    let mut file = std::fs::File::from(fd.as_fd().try_clone_to_owned().unwrap());
    std::io::Seek::rewind(&mut file).unwrap();
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

/// Sets the ref `main` of `repo` to `commit`.
async fn set_main(repo: &Repo, commit: &Checksum) {
    repo.set_ref_immediate(&Ref::local("main"), Some(commit))
        .await
        .unwrap();
}

/// Appends `text` to the config of the repository of `fx`.
fn append_config(fx: &Fixture, text: &str) {
    let path = fx.repo.join("config");
    let mut config = std::fs::read_to_string(&path).unwrap();
    config.push_str(text);
    std::fs::write(&path, config).unwrap();
}

/// Writes a commit of the fixture tree that names no image commit, and
/// returns it.
async fn unnamed_commit(fx: &Fixture) -> Checksum {
    let (repo, root) = fixture_root(fx).await;
    commit_named(&repo, &root, "prepare neither", Named::Neither)
        .await
        .0
}

#[test]
fn a_non_utf8_repository_path_opens_on_each_route() {
    let fx = Fixture::plain("prepare-path");
    let mut name = fx.repo.clone().into_os_string().into_vec();
    name.push(0xff);
    let path = PathBuf::from(std::ffi::OsString::from_vec(name));
    std::fs::rename(&fx.repo, &path).unwrap();
    let mut spec = path.clone().into_os_string();
    spec.push(format!(":{}", fx.commit));
    let (repo, rev) = parse_spec(&spec).unwrap();
    assert_eq!(repo.as_os_str().as_bytes(), path.as_os_str().as_bytes());
    ostrya_rt::block_on(async {
        let strict = Resolved::open_strict(&repo, &rev).await.unwrap();
        assert_eq!(strict.commit(), fx.commit);
        let plain = Resolved::open(&repo, &rev).await.unwrap();
        assert_eq!(plain.commit(), fx.commit);
    });
}

#[test]
fn an_invalid_revision_fails_with_the_text_of_the_resolver() {
    let fx = Fixture::plain("prepare-rev");
    ostrya_rt::block_on(async {
        let repo = Repo::open(&fx.repo).await.unwrap();
        set_main(&repo, &fx.commit).await;
        for rev in ["absent", "bad//ref", "main#", "main#absent", "main^"] {
            let reason = repo.resolve_rev(rev, false).await.unwrap_err();
            for text in failures(&fx.repo, rev).await {
                assert_eq!(text, format!("resolve {rev}: {reason}"));
            }
        }
    });
}

/// A full checksum and a ref resolve with no read of the commit object. A
/// partial marker with no commit object does not change the text.
#[test]
fn an_absent_commit_is_refused_on_each_route() {
    let fx = Fixture::plain("prepare-absent-commit");
    let absent = Checksum::from_hex(&"ab".repeat(32)).unwrap();
    std::fs::write(fx.repo.join("refs/heads/dangling"), format!("{absent}\n")).unwrap();
    ostrya_rt::block_on(async {
        for marker in [false, true] {
            if marker {
                mark_partial(&fx.repo, &absent);
            }
            for rev in [absent.to_hex(), "dangling".to_owned()] {
                for text in failures(&fx.repo, &rev).await {
                    assert_eq!(
                        text,
                        format!("resolve {rev}: object not found: Commit {absent}")
                    );
                }
            }
        }
    });
}

/// The repository holds each object of the commit and of its image commit, so
/// the marker alone gives the refusal.
#[test]
fn a_partial_commit_is_refused_on_each_route() {
    let fx = Fixture::plain("prepare-partial");
    ostrya_rt::block_on(async {
        let (repo, root) = fixture_root(&fx).await;
        let outer = commit_over(&repo, &root, "prepare outer", &fx.commit).await;
        set_main(&repo, &fx.commit).await;
        mark_partial(&fx.repo, &fx.commit);
        let hex = fx.commit.to_hex();
        let chain = format!("{outer}#role/mp");
        for rev in ["main", &hex, &hex[..32], &chain] {
            for text in failures(&fx.repo, rev).await {
                assert_eq!(text, partial_text(&fx.commit), "{rev}");
            }
        }
    });
}

/// `fsck` writes a partial marker for a commit whose tree is complete, if the
/// repository does not hold an attachment of the commit. The marker gives the
/// refusal.
#[test]
fn a_commit_that_fsck_marks_for_an_absent_attachment_is_refused() {
    let fx = Fixture::plain("prepare-fsck");
    ostrya_rt::block_on(async {
        let (repo, root) = fixture_root(&fx).await;
        let inner = commit_over(&repo, &root, "prepare inner", &fx.commit).await;
        let commit = commit_over(&repo, &root, "prepare fsck", &inner).await;
        let hex = inner.to_hex();
        let object = format!("objects/{}/{}.commit", &hex[..2], &hex[2..]);
        std::fs::remove_file(fx.repo.join(object)).unwrap();
        let rev = commit.to_hex();
        let before = Resolved::open(&fx.repo, &rev).await.unwrap();
        assert_eq!(before.commit(), commit);
        let report = repo.fsck(&FsckOptions::default()).await.unwrap();
        assert_eq!(report.marked_partial, [commit]);
        for text in failures(&fx.repo, &rev).await {
            assert_eq!(text, partial_text(&commit));
        }
    });
}

/// Each commit that the resolution reads before the final commit is partial:
/// the base and the step of a revision chain, and the child of a parent.
#[test]
fn a_partial_commit_before_the_final_commit_is_accepted() {
    let fx = Fixture::plain("prepare-partial-path");
    ostrya_rt::block_on(async {
        let (repo, root) = fixture_root(&fx).await;
        let middle = commit_over(&repo, &root, "prepare middle", &fx.commit).await;
        let outer = commit_over(&repo, &root, "prepare outer", &middle).await;
        let txn = repo.transaction().await.unwrap();
        let opts = CommitOptions {
            parent: Some(fx.commit),
            timestamp: Some(2),
            ..CommitOptions::default()
        };
        let child = txn.write_commit(opts, &root).await.unwrap();
        txn.commit().await.unwrap();
        for commit in [&middle, &outer, &child] {
            mark_partial(&fx.repo, commit);
        }
        for rev in [format!("{outer}#role/mp#role/mp"), format!("{child}^")] {
            let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
            assert_eq!(strict.commit(), fx.commit, "{rev}");
            let plain = Resolved::open(&fx.repo, &rev).await.unwrap();
            assert_eq!(plain.commit(), fx.commit, "{rev}");
        }
    });
}

#[test]
fn an_absent_repository_names_its_path() {
    let scratch = Scratch::new("prepare-absent");
    let path = scratch.path().join("absent");
    for text in ostrya_rt::block_on(failures(&path, "main")) {
        let start = format!("open the repository {}: ", path.display());
        assert!(
            text.starts_with(&start) && text.len() > start.len(),
            "{text}"
        );
    }
}

/// The plain open reads the remotes directory that the config names. The
/// strict open does not use the key.
#[test]
fn the_plain_open_alone_uses_the_remotes_directory() {
    let fx = Fixture::plain("prepare-remotes");
    append_config(&fx, "\n[ex-ostrya]\nremotes-config-dir=\n");
    let rev = fx.commit.to_hex();
    ostrya_rt::block_on(async {
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        assert_eq!(strict.commit(), fx.commit);
        let text = Resolved::open(&fx.repo, &rev).await.unwrap_err();
        let start = format!("open the repository {}: ", fx.repo.display());
        assert!(
            text.starts_with(&start) && text.contains("remotes-config-dir"),
            "{text}"
        );
    });
}

#[test]
fn a_named_image_is_selected_on_each_route() {
    let fx = Fixture::plain("prepare-named");
    let (attachment, _) = image_commit_of(&fx.repo, &fx.commit);
    ostrya_rt::block_on(async {
        let (repo, root) = fixture_root(&fx).await;
        let (supplemented, supplement) =
            commit_named(&repo, &root, "prepare supplement", Named::Supplement).await;
        for (commit, field, image_commit) in [
            (fx.commit, ComposefsImageSource::Attachment, attachment),
            (supplemented, ComposefsImageSource::Supplement, supplement),
        ] {
            let rev = commit.to_hex();
            let source = ImageSource::Named(field, image_commit);
            let plain = Resolved::open(&fx.repo, &rev).await.unwrap();
            assert_eq!(plain.image_source().await.unwrap(), source);
            let expected = repo
                .export_composefs(&commit, &ComposefsOptions::RECORDED, None)
                .await
                .unwrap()
                .bytes;
            for fake in [false, true] {
                let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
                let direct = strict.prepare_image(fake).await.unwrap();
                assert_eq!(direct.commit, commit);
                assert_eq!(direct.source, source);
                assert_eq!(read_all(direct.image.unwrap()), expected);
            }
        }
    });
}

#[test]
fn the_attachment_comes_before_the_supplement() {
    let fx = Fixture::plain("prepare-both");
    let (attachment, _) = image_commit_of(&fx.repo, &fx.commit);
    ostrya_rt::block_on(async {
        let repo = Repo::open(&fx.repo).await.unwrap();
        let supplement = common::write_image_commit(&repo, &[0; 4096]).await;
        let txn = repo.transaction().await.unwrap();
        txn.add_supplement(&fx.commit, COMPOSEFS_RELATION, &supplement)
            .unwrap();
        txn.commit().await.unwrap();
        let relations = repo.read_commit_relations(&fx.commit).await.unwrap();
        assert_eq!(
            relations.supplements,
            [(COMPOSEFS_RELATION.to_owned(), supplement)]
        );
        let rev = fx.commit.to_hex();
        let source = ImageSource::Named(ComposefsImageSource::Attachment, attachment);
        let plain = Resolved::open(&fx.repo, &rev).await.unwrap();
        assert_eq!(plain.image_source().await.unwrap(), source);
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        assert_eq!(strict.prepare_image(false).await.unwrap().source, source);
    });
}

#[test]
fn a_commit_with_no_image_commit_gets_a_built_image() {
    let fx = Fixture::plain("prepare-built");
    ostrya_rt::block_on(async {
        let commit = unnamed_commit(&fx).await;
        let rev = commit.to_hex();
        let plain = Resolved::open(&fx.repo, &rev).await.unwrap();
        assert_eq!(plain.image_source().await.unwrap(), ImageSource::Built);
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        let direct = strict.prepare_image(false).await.unwrap();
        assert_eq!(direct.source, ImageSource::Built);
        assert_eq!(direct.verity, Verity::Off);
        let image = direct.image.unwrap();
        let opts = ComposefsOptions {
            verity: VerityPolicy::Disabled,
        };
        let expected = plain
            .repo()
            .export_composefs(&commit, &opts, None)
            .await
            .unwrap()
            .bytes;
        assert_eq!(read_all(&image), expected);
        let seals = rustix::fs::fcntl_get_seals(&image).unwrap();
        assert!(
            seals
                .contains(SealFlags::WRITE | SealFlags::GROW | SealFlags::SHRINK | SealFlags::SEAL),
            "{seals:?}"
        );
    });
}

#[test]
fn fake_builds_no_image() {
    let fx = Fixture::plain("prepare-fake");
    ostrya_rt::block_on(async {
        let rev = unnamed_commit(&fx).await.to_hex();
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        let direct = strict.prepare_image(true).await.unwrap();
        assert_eq!(direct.source, ImageSource::Built);
        assert!(direct.image.is_none());
    });
}

/// With `fake`, the test needs no file system with fs-verity, because the
/// call opens and builds no image.
#[test]
fn a_repository_with_verity_requires_it_in_the_overlay() {
    let fx = Fixture::plain("prepare-verity");
    ostrya_rt::block_on(async {
        let rev = unnamed_commit(&fx).await.to_hex();
        append_config(&fx, "\n[ex-integrity]\nfsverity=yes\n");
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        let direct = strict.prepare_image(true).await.unwrap();
        assert_eq!(direct.verity, Verity::Require);
    });
}

#[test]
fn the_objects_descriptor_is_the_objects_directory() {
    let fx = Fixture::plain("prepare-objects");
    let direct = ostrya_rt::block_on(async {
        let strict = Resolved::open_strict(&fx.repo, &fx.commit.to_hex())
            .await
            .unwrap();
        strict.prepare_image(false).await.unwrap()
    });
    let held = std::fs::File::from(direct.objects).metadata().unwrap();
    let objects = std::fs::metadata(fx.repo.join("objects")).unwrap();
    assert_eq!((held.dev(), held.ino()), (objects.dev(), objects.ino()));
}

/// A caller reads the repository through the resolved value, and a ref that
/// moves after the resolution changes neither the commit nor the image.
#[test]
fn the_commit_stays_when_the_ref_moves() {
    let fx = Fixture::plain("prepare-move");
    let (image_commit, _) = image_commit_of(&fx.repo, &fx.commit);
    ostrya_rt::block_on(async {
        let other = unnamed_commit(&fx).await;
        let repo = Repo::open(&fx.repo).await.unwrap();
        set_main(&repo, &fx.commit).await;
        let strict = Resolved::open_strict(&fx.repo, "main").await.unwrap();
        let plain = Resolved::open(&fx.repo, "main").await.unwrap();
        set_main(&repo, &other).await;
        let source = ImageSource::Named(ComposefsImageSource::Attachment, image_commit);
        for resolved in [&strict, &plain] {
            assert_eq!(resolved.commit(), fx.commit);
            let (commit, _) = resolved
                .repo()
                .load_commit(&resolved.commit())
                .await
                .unwrap();
            assert_eq!(commit.subject, "mountd tree");
        }
        assert_eq!(plain.image_source().await.unwrap(), source);
        let direct = strict.prepare_image(false).await.unwrap();
        assert_eq!(direct.commit, fx.commit);
        assert_eq!(direct.source, source);
    });
}

/// The in-process route refuses an `archive` repository, and only after the
/// resolution. The client of the daemon leaves the refusal to the daemon.
#[test]
fn an_archive_repository_is_refused_after_the_resolution() {
    let scratch = Scratch::new("prepare-archive");
    let path = scratch.path().join("repo");
    std::fs::create_dir(scratch.path().join("src")).unwrap();
    std::fs::write(scratch.path().join("src/hello.txt"), HELLO).unwrap();
    ostrya_rt::block_on(async {
        let repo = Repo::create(&path, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let root = common::write_source(&repo, scratch.path()).await;
        let txn = repo.transaction().await.unwrap();
        let commit = txn
            .write_commit(CommitOptions::default(), &root)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let rev = commit.to_hex();
        for fake in [false, true] {
            let strict = Resolved::open_strict(&path, &rev).await.unwrap();
            assert_eq!(
                strict.prepare_image(fake).await.unwrap_err(),
                format!(
                    "a repository of the mode {} cannot be mounted",
                    RepoMode::Archive.as_mode_str()
                )
            );
        }
        for text in failures(&path, "absent").await {
            assert!(text.starts_with("resolve absent: "), "{text}");
        }
        let plain = Resolved::open(&path, &rev).await.unwrap();
        assert_eq!(plain.image_source().await.unwrap(), ImageSource::Built);
    });
}

/// For a commit with two attachments `composefs`, the client of the daemon
/// selects the first one, and the in-process route refuses the commit.
#[test]
fn a_duplicate_entry_is_left_to_the_daemon() {
    let fx = Fixture::plain("prepare-duplicate");
    ostrya_rt::block_on(async {
        let repo = Repo::open(&fx.repo).await.unwrap();
        let (mut commit, _) = repo.load_commit(&fx.commit).await.unwrap();
        let first = common::write_image_commit(&repo, &[0; 4096]).await;
        commit.related.insert(
            0,
            (COMPOSEFS_RELATION.to_owned(), first.as_bytes().to_vec()),
        );
        assert_eq!(commit.related.len(), 2);
        let txn = repo.transaction().await.unwrap();
        let duplicate = txn
            .write_metadata(ObjectType::Commit, None, &commit.serialize().unwrap())
            .await
            .unwrap();
        txn.commit().await.unwrap();
        let rev = duplicate.to_hex();
        let plain = Resolved::open(&fx.repo, &rev).await.unwrap();
        assert_eq!(
            plain.image_source().await.unwrap(),
            ImageSource::Named(ComposefsImageSource::Attachment, first)
        );
        let reason = repo.open_composefs_image(&duplicate).await.unwrap_err();
        let strict = Resolved::open_strict(&fx.repo, &rev).await.unwrap();
        assert_eq!(
            strict.prepare_image(false).await.unwrap_err(),
            reason.to_string()
        );
    });
}

#[test]
fn each_descriptor_closes_on_exec() {
    let fx = Fixture::plain("prepare-cloexec");
    ostrya_rt::block_on(async {
        let built = unnamed_commit(&fx).await;
        for commit in [fx.commit, built] {
            let strict = Resolved::open_strict(&fx.repo, &commit.to_hex())
                .await
                .unwrap();
            let direct = strict.prepare_image(false).await.unwrap();
            for fd in [direct.objects, direct.image.unwrap()] {
                let flags = rustix::io::fcntl_getfd(&fd).unwrap();
                assert!(flags.contains(FdFlags::CLOEXEC), "{}", direct.source);
            }
        }
    });
}
