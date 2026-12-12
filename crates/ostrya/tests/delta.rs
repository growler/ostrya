//! Tests of offline static-delta application and signature verification.
//!
//! These tests run the `ostree` command as a black box. The command creates an
//! archive repository, commits two trees, and generates static deltas. ostrya
//! then applies the deltas offline, and the tests check the objects that it
//! writes. The tests cover both directions: ostrya applies a delta of the
//! `ostree` command, and `ostree fsck` verifies the objects that ostrya writes.
//!
//! The deltas cover these paths:
//!
//! - The from-scratch delta carries a 512 KiB object. It covers the path that
//!   writes a part payload to a temp file and maps it with mmap.
//! - One from-to delta covers the bspatch path over a 20 000-byte file with a
//!   small edit.
//! - Another from-to delta covers the rollsum `write` op, which copies from the
//!   source object, over a 2 MiB file edited in place.
//! - A signed delta, which the ed25519 engine verifies.
//!
//! If the `ostree` command is absent, each test that runs it skips itself, as
//! the other interop tests do. The signed-delta test also needs the ed25519
//! engine of the `ostree` command. If the build has no such engine, the test
//! skips itself. The removal tests build their delta entries by hand and do
//! not need the `ostree` command.

mod common;

use std::path::{Path, PathBuf};
use std::process::Command;
#[cfg(target_os = "linux")]
use std::sync::Arc;

use common::TmpDir;
#[cfg(target_os = "linux")]
use common::{ostree_available, ostree_supports_ed25519};
#[cfg(target_os = "linux")]
use futures_lite::AsyncReadExt;
use ostrya::{Checksum, CreateOptions, Error, Repo, RepoMode, static_delta_relative_dir};
#[cfg(target_os = "linux")]
use ostrya::{
    CommitState, DeltaEndianness, DeltaSuperblock, Ed25519Verifier, FileKind, Ref, TreeEntry,
    base64,
};
use ostrya_rt::block_on;

/// The fixed ed25519 key pair that the other signing tests also use.
#[cfg(target_os = "linux")]
const SECRET_B64: &str =
    "o74ME/dmhvDeYf64dDJQY8kX2piK0M/nyIRWVi30i6DCOzRsHVcvgYToz6zOb5OvK/v8nH6KfLR3dfdsn6ZSyQ==";
#[cfg(target_os = "linux")]
const PUBLIC_B64: &str = "wjs0bB1XL4GE6M+szm+Tryv7/Jx+iny0d3X3bJ+mUsk=";

/// The v1 and v2 contents of the small file that changes between the commits.
#[cfg(target_os = "linux")]
const APP_V1: &[u8] = b"hello world version one\n";
#[cfg(target_os = "linux")]
const APP_V2: &[u8] = b"hello world version two changed\n";

/// Runs the `ostree` command, asserts that it succeeds, and returns its
/// standard output.
#[cfg(target_os = "linux")]
fn ostree(args: &[&str]) -> Vec<u8> {
    let out = Command::new("ostree")
        .args(args)
        .output()
        .expect("run ostree");
    assert!(
        out.status.success(),
        "ostree {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

/// Returns a 512 KiB data file that is the same in both commits.
///
/// The delta reader keeps a part payload of 128 KiB or less on the heap, and
/// maps a larger one with mmap. The file is larger than 128 KiB, so the
/// from-scratch delta splices its object from a mapped part payload. The file
/// does not change between the commits, so the from-to delta does not deliver
/// it again.
#[cfg(target_os = "linux")]
fn data_bin() -> Vec<u8> {
    (0..512u32 * 1024)
        .map(|i| ((i * 7 + 3) % 256) as u8)
        .collect()
}

/// Returns a 20 000-byte file that changes between the commits.
///
/// The size makes the `ostree` command write the from-to delta as a compact
/// bspatch. If `edit` is `true`, three bytes near the middle change.
#[cfg(target_os = "linux")]
fn patch_bin(edit: bool) -> Vec<u8> {
    let mut v: Vec<u8> = (0..20_000u32).map(|i| ((i * 7 + 3) % 256) as u8).collect();
    if edit {
        v[10_000] = 0x00;
        v[10_001] = 0x01;
        v[10_002] = 0x02;
    }
    v
}

/// Builds the v1 and v2 source trees under `base` and returns their paths.
#[cfg(target_os = "linux")]
fn build_trees(base: &Path) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let make = |dir: &Path, app: &[u8], conf: &[u8], patch: &[u8]| {
        std::fs::create_dir_all(dir.join("usr/bin")).unwrap();
        std::fs::create_dir_all(dir.join("usr/share")).unwrap();
        std::fs::create_dir_all(dir.join("etc")).unwrap();
        std::fs::write(dir.join("usr/bin/app"), app).unwrap();
        std::fs::set_permissions(
            dir.join("usr/bin/app"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        symlink("app", dir.join("usr/bin/applink")).unwrap();
        std::fs::write(dir.join("usr/share/data.bin"), data_bin()).unwrap();
        std::fs::write(dir.join("usr/share/patch.bin"), patch).unwrap();
        std::fs::write(dir.join("etc/conf"), conf).unwrap();
    };

    let v1 = base.join("t1");
    let v2 = base.join("t2");
    make(&v1, APP_V1, b"line a\nline b\nline c\n", &patch_bin(false));
    make(
        &v2,
        APP_V2,
        b"line a\nline B\nline c\nline d\n",
        &patch_bin(true),
    );
    (v1, v2)
}

/// Creates an archive repository, commits both trees, and generates both
/// deltas. Returns the repository path and the two commit checksums in hex.
#[cfg(target_os = "linux")]
fn build_source_repo(base: &Path) -> (PathBuf, String, String) {
    let (v1, v2) = build_trees(base);
    let repo = base.join("srcrepo");
    let repo_arg = format!("--repo={}", repo.display());
    ostree(&[&repo_arg, "init", "--mode=archive"]);
    let c1 = String::from_utf8(ostree(&[
        &repo_arg,
        "commit",
        "-b",
        "test",
        "--owner-uid=0",
        "--owner-gid=0",
        "--no-xattrs",
        "--timestamp=@1700000000",
        &format!("--tree=dir={}", v1.display()),
    ]))
    .unwrap()
    .trim()
    .to_owned();
    let c2 = String::from_utf8(ostree(&[
        &repo_arg,
        "commit",
        "-b",
        "test",
        "--owner-uid=0",
        "--owner-gid=0",
        "--no-xattrs",
        "--timestamp=@1700000100",
        &format!("--tree=dir={}", v2.display()),
    ]))
    .unwrap()
    .trim()
    .to_owned();
    ostree(&[
        &repo_arg,
        "static-delta",
        "generate",
        "--empty",
        "--to",
        &c1,
    ]);
    ostree(&[
        &repo_arg,
        "static-delta",
        "generate",
        "--from",
        &c1,
        "--to",
        &c2,
    ]);
    (repo, c1, c2)
}

/// Returns the from-scratch and the from-to delta directories under
/// `repo/deltas`. A leaf name with a `-` is a from-to delta, and a leaf name
/// with no `-` is a from-scratch delta.
#[cfg(target_os = "linux")]
fn find_delta_dirs(repo: &Path) -> (Option<PathBuf>, Option<PathBuf>) {
    let mut scratch = None;
    let mut fromto = None;
    let deltas = repo.join("deltas");
    for fanout in std::fs::read_dir(&deltas).into_iter().flatten().flatten() {
        for leaf in std::fs::read_dir(fanout.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let name = leaf.file_name();
            let name = name.to_string_lossy();
            if name.contains('-') {
                fromto = Some(leaf.path());
            } else {
                scratch = Some(leaf.path());
            }
        }
    }
    (scratch, fromto)
}

/// Returns the content of the file at `path` in the tree of `rev`.
#[cfg(target_os = "linux")]
async fn read_file(repo: &Repo, rev: &str, path: &str) -> Vec<u8> {
    let (tree, _) = repo.read_commit(rev).await.unwrap();
    let entry = tree
        .lookup(Path::new(path))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("{path} not found in {rev}"));
    let checksum = match entry {
        TreeEntry::File { checksum, .. } => checksum,
        _ => panic!("{path} is not a file"),
    };
    let file = repo.load_file(&checksum).await.unwrap();
    let mut reader = file.reader().await.unwrap();
    let mut buf = Vec::new();
    reader.read_to_end(&mut buf).await.unwrap();
    buf
}

/// Returns the target of the symlink at `path` in the tree of `rev`.
#[cfg(target_os = "linux")]
async fn read_symlink(repo: &Repo, rev: &str, path: &str) -> String {
    let (tree, _) = repo.read_commit(rev).await.unwrap();
    let entry = tree.lookup(Path::new(path)).await.unwrap().unwrap();
    let checksum = match entry {
        TreeEntry::File { checksum, .. } => checksum,
        _ => panic!("{path} is not a file"),
    };
    match repo.load_file(&checksum).await.unwrap().kind {
        FileKind::Symlink { target } => target,
        _ => panic!("{path} is not a symlink"),
    }
}

#[cfg(target_os = "linux")]
#[test]
fn applies_from_scratch_delta() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-scratch");
    let base = tmp.path();
    let (src_repo, c1, _c2) = build_source_repo(base);
    let (scratch, _) = find_delta_dirs(&src_repo);
    let scratch = scratch.expect("from-scratch delta dir");

    let dst = base.join("dst");
    block_on(async {
        let repo = Repo::create(&dst, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let to = repo.apply_static_delta_offline(&scratch).await.unwrap();
        assert_eq!(
            to.to_hex(),
            c1,
            "applied delta reproduces the target commit"
        );

        let (_commit, state) = repo.load_commit(&to).await.unwrap();
        assert_eq!(state, CommitState::Normal);
        assert_eq!(read_file(&repo, &c1, "usr/bin/app").await, APP_V1);
        // The delta splices the 512 KiB object from a mapped part payload.
        assert_eq!(
            read_file(&repo, &c1, "usr/share/data.bin").await,
            data_bin()
        );

        // `ostree fsck` verifies the objects that ostrya wrote.
        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    ostree(&[&format!("--repo={}", dst.display()), "fsck"]);
}

#[cfg(target_os = "linux")]
#[test]
fn applies_from_to_delta_with_bspatch() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-fromto");
    let base = tmp.path();
    let (src_repo, c1, c2) = build_source_repo(base);
    let (_, fromto) = find_delta_dirs(&src_repo);
    let fromto = fromto.expect("from->to delta dir");

    // A destination repository that holds only the objects of the source
    // commit.
    let dst = base.join("dst");
    let dst_arg = format!("--repo={}", dst.display());
    ostree(&[&dst_arg, "init", "--mode=archive"]);
    ostree(&[&dst_arg, "pull-local", &src_repo.to_string_lossy(), &c1]);

    block_on(async {
        let repo = Repo::open(&dst).await.unwrap();
        let to = repo.apply_static_delta_offline(&fromto).await.unwrap();
        assert_eq!(
            to.to_hex(),
            c2,
            "applied delta reproduces the target commit"
        );

        let (_commit, state) = repo.load_commit(&to).await.unwrap();
        assert_eq!(state, CommitState::Normal);
        // The object that bspatch writes has the exact v2 content.
        assert_eq!(
            read_file(&repo, &c2, "usr/share/patch.bin").await,
            patch_bin(true)
        );
        assert_eq!(read_file(&repo, &c2, "usr/bin/app").await, APP_V2);
        // The unchanged 512 KiB object comes from the source commit and is
        // readable.
        assert_eq!(
            read_file(&repo, &c2, "usr/share/data.bin").await,
            data_bin()
        );
        // The unchanged symlink comes from the source commit and resolves.
        assert_eq!(read_symlink(&repo, &c2, "usr/bin/applink").await, "app");

        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    ostree(&[&dst_arg, "fsck"]);
}

#[cfg(target_os = "linux")]
#[test]
fn verifies_signed_delta() {
    if !ostree_supports_ed25519() {
        eprintln!("skipping: ostree tool has no ed25519 engine");
        return;
    }
    let tmp = TmpDir::new("delta-signed");
    let base = tmp.path();
    let (src_repo, c1, c2) = build_source_repo(base);

    // A separate repository that holds both commits and a signed from-to
    // delta.
    let srepo = base.join("srepo");
    let srepo_arg = format!("--repo={}", srepo.display());
    ostree(&[&srepo_arg, "init", "--mode=archive"]);
    ostree(&[&srepo_arg, "pull-local", &src_repo.to_string_lossy(), &c1]);
    ostree(&[&srepo_arg, "pull-local", &src_repo.to_string_lossy(), &c2]);
    ostree(&[
        &srepo_arg,
        "static-delta",
        "generate",
        "--from",
        &c1,
        "--to",
        &c2,
        "--sign-type=ed25519",
        &format!("--sign={SECRET_B64}"),
    ]);
    let (_, signed) = find_delta_dirs(&srepo);
    let signed = signed.expect("signed from->to delta dir");

    block_on(async {
        let repo = Repo::open(&srepo).await.unwrap();
        let trusted =
            Ed25519Verifier::new([base64::decode(PUBLIC_B64).unwrap()], Vec::<Vec<u8>>::new())
                .unwrap();
        let outcome = repo
            .verify_static_delta(&signed, &[Arc::new(trusted)])
            .await
            .unwrap();
        assert!(outcome.valid, "trusted key verifies the signed delta");
        assert!(outcome.signatures.iter().any(|s| s.valid));

        // A verifier that trusts a different key rejects the delta.
        let other = Ed25519Verifier::new([vec![0u8; 32]], Vec::<Vec<u8>>::new()).unwrap();
        let rejected = repo
            .verify_static_delta(&signed, &[Arc::new(other)])
            .await
            .unwrap();
        assert!(!rejected.valid, "untrusted key does not verify the delta");
    });
}

/// Returns a 2 MiB pseudo-random file (xorshift64).
///
/// The size makes the `ostree` command write an in-place edit as a rollsum
/// delta, which copies from the source object. If `edit` is `true`, a 512-byte
/// window near the middle is inverted. Much more than half of the
/// content-defined chunks stay the same, so the delta generator of the
/// `ostree` command uses rollsum `write` ops.
#[cfg(target_os = "linux")]
fn rollsum_bin(edit: bool) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut v: Vec<u8> = (0..2 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect();
    if edit {
        for b in &mut v[1_048_576..1_049_088] {
            *b = !*b;
        }
    }
    v
}

/// Returns the count for `key` (for example `"write="`) in the output of
/// `static-delta show`, or zero if the key is absent.
#[cfg(target_os = "linux")]
fn op_count(show: &str, key: &str) -> u64 {
    show.split_whitespace()
        .find_map(|tok| tok.strip_prefix(key).and_then(|n| n.parse().ok()))
        .unwrap_or(0)
}

/// Asserts that the output of `ostree static-delta show` for the delta in
/// `dir` agrees with the superblock accessors and with
/// `DeltaSuperblock::part_stats` over the same files.
#[cfg(target_os = "linux")]
fn assert_part_stats_match_the_tool(repo_arg: &str, name: &str, dir: &Path) {
    let show = String::from_utf8(ostree(&[repo_arg, "static-delta", "show", name])).unwrap();
    let lines: Vec<&str> = show.lines().collect();
    block_on(async {
        let sb = DeltaSuperblock::read(&dir.join("superblock"))
            .await
            .unwrap();
        assert!(lines.contains(&format!("To: {}", sb.to_commit()).as_str()));
        assert!(lines.contains(&format!("Timestamp: {}", sb.timestamp()).as_str()));
        assert!(lines.contains(&format!("Number of parts: {}", sb.parts().len()).as_str()));
        assert_eq!(sb.endianness(), DeltaEndianness::Little);
        for (i, part) in sb.parts().iter().enumerate() {
            let stats = sb.part_stats(i, dir).await.unwrap();
            let ops = stats.ops;
            let expected = [
                format!(
                    "PartMeta{i}: nobjects={} size={} usize={}",
                    part.objects().len(),
                    part.size(),
                    part.uncompressed_size()
                ),
                format!(
                    "PartPayload{i}: nmodes={} nxattrs={} blobsize={} opsize={}",
                    stats.modes, stats.xattrs, stats.blob_size, stats.ops_size
                ),
                format!(
                    "PartPayloadOps{i}: openspliceclose={} open={} write={} setread={} \
                     unsetread={} close={} bspatch={}",
                    ops.open_splice_close,
                    ops.open,
                    ops.write,
                    ops.set_read_source,
                    ops.unset_read_source,
                    ops.close,
                    ops.bspatch
                ),
            ];
            for line in &expected {
                assert!(lines.contains(&line.as_str()), "{line} not in:\n{show}");
            }
        }
    });
}

/// The part statistics that ostrya reads agree with the output of
/// `ostree static-delta show`, for a from-scratch delta and for a from-to delta
/// with a bspatch object.
#[cfg(target_os = "linux")]
#[test]
fn part_stats_match_the_tool_show() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-stats");
    let base = tmp.path();
    let (src_repo, c1, c2) = build_source_repo(base);
    let repo_arg = format!("--repo={}", src_repo.display());
    let (scratch, fromto) = find_delta_dirs(&src_repo);
    assert_part_stats_match_the_tool(&repo_arg, &c1, &scratch.unwrap());
    let show = String::from_utf8(ostree(&[
        &repo_arg,
        "static-delta",
        "show",
        &format!("{c1}-{c2}"),
    ]))
    .unwrap();
    assert!(op_count(&show, "bspatch=") > 0, "no bspatch op:\n{show}");
    assert_part_stats_match_the_tool(&repo_arg, &format!("{c1}-{c2}"), &fromto.unwrap());
}

/// Replaces the deltas of `src_repo` with the delta that the `ostree` command
/// generates with `args` and `--inline`, and returns its directory.
///
/// The `ostree` command keeps the part files of an earlier delta in place, so
/// the function first removes the `deltas/` tree. If a part file stays there,
/// a reader that ignores the inline parts can pass the test.
#[cfg(target_os = "linux")]
fn tool_inline_delta(src_repo: &Path, args: &[&str]) -> PathBuf {
    let _ = std::fs::remove_dir_all(src_repo.join("deltas"));
    let repo_arg = format!("--repo={}", src_repo.display());
    let all = [
        &[repo_arg.as_str(), "static-delta", "generate", "--inline"][..],
        args,
    ]
    .concat();
    ostree(&all);
    let (scratch, fromto) = find_delta_dirs(src_repo);
    let dir = scratch.or(fromto).expect("the inline delta directory");
    let names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(names, ["superblock"], "the tool wrote part files");
    dir
}

/// ostrya applies an inline delta of the `ostree` command, with one object in
/// each part, to `archive` and `bare-user` repositories that the command
/// created. The commit and the file contents agree, and `ostree fsck` passes
/// over the objects that ostrya wrote.
#[cfg(target_os = "linux")]
#[test]
fn the_port_applies_the_tools_inline_delta() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-inline");
    let base = tmp.path();
    let (src_repo, c1, _c2) = build_source_repo(base);
    // The `ostree` command reads a chunk size of 0 as one object for each part.
    let to = format!("--to={c1}");
    let dir = tool_inline_delta(
        &src_repo,
        &[
            "--empty",
            &to,
            "--min-fallback-size=0",
            "--max-chunk-size=0",
        ],
    );
    let sb = block_on(DeltaSuperblock::read(&dir.join("superblock"))).unwrap();
    assert!(sb.parts().len() > 3, "{} parts", sb.parts().len());

    for mode in [RepoMode::Archive, RepoMode::BareUser] {
        let dst = base.join(format!("dst-{mode:?}"));
        ostree(&[
            &format!("--repo={}", dst.display()),
            "init",
            &format!("--mode={}", mode.as_mode_str()),
        ]);
        block_on(async {
            let repo = Repo::open(&dst).await.unwrap();
            let to = repo.apply_static_delta_offline(&dir).await.unwrap();
            assert_eq!(to.to_hex(), c1);
            let (_commit, state) = repo.load_commit(&to).await.unwrap();
            assert_eq!(state, CommitState::Normal);
            assert_eq!(read_file(&repo, &c1, "usr/bin/app").await, APP_V1);
            assert_eq!(
                read_file(&repo, &c1, "usr/share/data.bin").await,
                data_bin()
            );
            assert_eq!(read_symlink(&repo, &c1, "usr/bin/applink").await, "app");
            repo.set_ref_immediate(&Ref::local("test"), Some(&to))
                .await
                .unwrap();
        });
        ostree(&[&format!("--repo={}", dst.display()), "fsck"]);
    }
}

/// ostrya applies an inline from-to delta that the `ostree` command writes with
/// `--set-endianness=B`. The sizes in the meta entries of this delta are
/// big-endian.
#[cfg(target_os = "linux")]
#[test]
fn the_port_applies_the_tools_big_endian_inline_delta() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-inline-big");
    let base = tmp.path();
    let (src_repo, c1, c2) = build_source_repo(base);
    let (from, to) = (format!("--from={c1}"), format!("--to={c2}"));
    let dir = tool_inline_delta(&src_repo, &[&from, &to, "--set-endianness=B"]);
    let sb = block_on(DeltaSuperblock::read(&dir.join("superblock"))).unwrap();
    assert_eq!(sb.endianness(), DeltaEndianness::Big);

    let dst = base.join("dst");
    let dst_arg = format!("--repo={}", dst.display());
    ostree(&[&dst_arg, "init", "--mode=bare-user"]);
    ostree(&[&dst_arg, "pull-local", &src_repo.to_string_lossy(), &c1]);
    block_on(async {
        let repo = Repo::open(&dst).await.unwrap();
        let to = repo.apply_static_delta_offline(&dir).await.unwrap();
        assert_eq!(to.to_hex(), c2);
        assert_eq!(
            read_file(&repo, &c2, "usr/share/patch.bin").await,
            patch_bin(true)
        );
        assert_eq!(read_file(&repo, &c2, "usr/bin/app").await, APP_V2);
        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    ostree(&[&dst_arg, "fsck"]);
}

/// ostrya does not read a part file next to an inline superblock. It applies
/// the inline part, as the `ostree` command does, so a garbage part file `0`
/// changes nothing.
#[cfg(target_os = "linux")]
#[test]
fn an_inline_part_wins_over_a_part_file() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-inline-wins");
    let base = tmp.path();
    let (src_repo, c1, _c2) = build_source_repo(base);
    let to = format!("--to={c1}");
    let dir = tool_inline_delta(&src_repo, &["--empty", &to]);
    std::fs::write(dir.join("0"), b"not a part").unwrap();
    block_on(async {
        let repo = Repo::create(&base.join("dst"), CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let to = repo.apply_static_delta_offline(&dir).await.unwrap();
        assert_eq!(to.to_hex(), c1);
        let sb = DeltaSuperblock::read(&dir.join("superblock"))
            .await
            .unwrap();
        let stats = sb.part_stats(0, &dir).await.unwrap();
        assert!(stats.ops.open_splice_close > 0);
    });
}

/// The listing of `delta-indexes/` returns, sorted, each regular file
/// `<2 chars>/<41 chars>.index` whose name decodes as a checksum. It skips
/// every other entry.
#[test]
fn static_delta_indexes_skip_what_is_not_an_index() {
    let tmp = TmpDir::new("delta-indexes");
    let base = tmp.path();
    let path = base.join("repo");
    block_on(async {
        let repo = Repo::create(&path, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        assert!(repo.list_static_delta_indexes().await.unwrap().is_empty());

        let indexes = path.join("delta-indexes");
        std::fs::create_dir_all(&indexes).unwrap();
        assert!(repo.list_static_delta_indexes().await.unwrap().is_empty());

        let targets = [
            Checksum::from_bytes([0xee; 32]),
            Checksum::from_bytes([0x01; 32]),
        ];
        for to in &targets {
            // An index file takes the names of the delta directory from
            // scratch.
            let dir = static_delta_relative_dir(None, to);
            let file = indexes.join(format!("{}.index", dir.strip_prefix("deltas/").unwrap()));
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, b"").unwrap();
        }

        let a41 = "A".repeat(41);
        let skipped = [
            format!("abc/{}.index", "A".repeat(40)),
            format!("abc/{a41}.index"),
            format!("AA/{}.index", "A".repeat(40)),
            format!("AA/{}.index", "A".repeat(42)),
            format!("AA/{a41}.INDEX"),
            format!("AA/{a41}.index.index"),
            format!("AA/{a41}.index~"),
            format!("AA/{a41}.idx"),
            // A last character with nonzero low bits, and one outside the
            // alphabet.
            format!("AA/{}B.index", "A".repeat(40)),
            format!("AA/{}!.index", "A".repeat(40)),
        ];
        for entry in &skipped {
            let file = indexes.join(entry);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(&file, b"").unwrap();
        }
        std::fs::create_dir_all(indexes.join("AB").join(format!("{a41}.index"))).unwrap();
        std::fs::create_dir_all(indexes.join("AC")).unwrap();
        std::os::unix::fs::symlink("/dev/null", indexes.join("AC").join(format!("{a41}.index")))
            .unwrap();
        std::os::unix::fs::symlink("AA", indexes.join("AD")).unwrap();
        std::fs::write(indexes.join("stray"), b"").unwrap();

        let mut expected = targets.to_vec();
        expected.sort();
        assert_eq!(repo.list_static_delta_indexes().await.unwrap(), expected);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn applies_from_to_delta_with_rollsum() {
    use std::os::unix::fs::PermissionsExt;

    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-rollsum");
    let base = tmp.path();

    // The test commits a tree with a large regular file. Then it overwrites the
    // file in place and commits again.
    let tree = base.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    let write_tree = |edit: bool, notes: &[u8]| {
        std::fs::write(tree.join("bigfile.dat"), rollsum_bin(edit)).unwrap();
        std::fs::set_permissions(
            tree.join("bigfile.dat"),
            std::fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        std::fs::write(tree.join("notes.txt"), notes).unwrap();
    };

    let src = base.join("srcrepo");
    let src_arg = format!("--repo={}", src.display());
    ostree(&[&src_arg, "init", "--mode=archive"]);
    let commit = |tree: &Path, ts: &str| {
        String::from_utf8(ostree(&[
            &src_arg,
            "commit",
            "-b",
            "test",
            "--owner-uid=0",
            "--owner-gid=0",
            "--no-xattrs",
            &format!("--timestamp={ts}"),
            &format!("--tree=dir={}", tree.display()),
        ]))
        .unwrap()
        .trim()
        .to_owned()
    };

    write_tree(false, b"notes v1\n");
    let c1 = commit(&tree, "@1700000000");
    write_tree(true, b"notes v2\n");
    let c2 = commit(&tree, "@1700000100");
    ostree(&[
        &src_arg,
        "static-delta",
        "generate",
        "--from",
        &c1,
        "--to",
        &c2,
    ]);

    // The delta must use rollsum `write` ops. If it uses none, the test does
    // not cover the rollsum path.
    let show = String::from_utf8(ostree(&[
        &src_arg,
        "static-delta",
        "show",
        &format!("{c1}-{c2}"),
    ]))
    .unwrap();
    assert!(
        op_count(&show, "write=") > 0,
        "the tool did not emit rollsum write ops:\n{show}"
    );

    let (_, fromto) = find_delta_dirs(&src);
    let fromto = fromto.expect("from->to delta dir");
    assert_part_stats_match_the_tool(&src_arg, &format!("{c1}-{c2}"), &fromto);

    // A destination repository that holds only the objects of the source
    // commit.
    let dst = base.join("dst");
    let dst_arg = format!("--repo={}", dst.display());
    ostree(&[&dst_arg, "init", "--mode=archive"]);
    ostree(&[&dst_arg, "pull-local", &src.to_string_lossy(), &c1]);

    block_on(async {
        let repo = Repo::open(&dst).await.unwrap();
        let to = repo.apply_static_delta_offline(&fromto).await.unwrap();
        assert_eq!(
            to.to_hex(),
            c2,
            "applied delta reproduces the target commit"
        );

        let (_commit, state) = repo.load_commit(&to).await.unwrap();
        assert_eq!(state, CommitState::Normal);
        // The 2 MiB object that rollsum rebuilds has the exact v2 content. The
        // unchanged runs come from the source object, and the edited window
        // comes from the delta payload.
        assert_eq!(
            read_file(&repo, &c2, "bigfile.dat").await,
            rollsum_bin(true)
        );
        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    ostree(&[&dst_arg, "fsck"]);
}

/// Returns a 4 MiB pseudo-random file (xorshift64) in which `edits` scattered
/// 512-byte windows are inverted.
///
/// Each edited window splits the rollsum match into one more contiguous run.
/// The `ostree` command writes one `r`/`R` pair for each run, so the op stream
/// names the same source object `edits` + 1 times.
#[cfg(target_os = "linux")]
fn scattered_bin(edits: usize) -> Vec<u8> {
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut v: Vec<u8> = (0..4 * 1024 * 1024)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x & 0xff) as u8
        })
        .collect();
    for k in 0..edits {
        let off = 100_000 + k * 100_000;
        for b in &mut v[off..off + 512] {
            *b = !*b;
        }
    }
    v
}

/// A delta that names its read source many times rebuilds the target object
/// with the correct content.
///
/// The delta reader keeps the loaded source across the `R`/`r` boundary. If
/// the checksum of the next source matches, the reader uses the kept source
/// again. This test shows that the reuse is correct. A stale or wrongly
/// indexed kept source corrupts the copied runs, and the `close` checksum
/// assertion fails.
///
/// Forty scattered edits make the `ostree` command write forty-one `r` ops for
/// one 4 MiB source object. Without the reuse, a load for each op reads and
/// spills the full object forty-one times.
#[cfg(target_os = "linux")]
#[test]
fn applies_delta_naming_one_read_source_many_times() {
    use std::os::unix::fs::PermissionsExt;

    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-resource");
    let base = tmp.path();
    let tree = base.join("tree");
    std::fs::create_dir_all(&tree).unwrap();

    let write_tree = |edits: usize| {
        std::fs::write(tree.join("big.dat"), scattered_bin(edits)).unwrap();
        std::fs::set_permissions(tree.join("big.dat"), std::fs::Permissions::from_mode(0o644))
            .unwrap();
    };

    let src = base.join("srcrepo");
    let src_arg = format!("--repo={}", src.display());
    ostree(&[&src_arg, "init", "--mode=archive"]);
    let commit = |ts: &str| {
        String::from_utf8(ostree(&[
            &src_arg,
            "commit",
            "-b",
            "test",
            "--owner-uid=0",
            "--owner-gid=0",
            "--no-xattrs",
            &format!("--timestamp={ts}"),
            &format!("--tree=dir={}", tree.display()),
        ]))
        .unwrap()
        .trim()
        .to_owned()
    };

    write_tree(0);
    let c1 = commit("@1700000000");
    write_tree(40);
    let c2 = commit("@1700000100");
    // `--min-fallback-size=999` keeps the 4 MiB object in a part, so the delta
    // does not deliver it as a fallback object.
    ostree(&[
        &src_arg,
        "static-delta",
        "generate",
        "--from",
        &c1,
        "--to",
        &c2,
        "--min-fallback-size=999",
    ]);

    let show = String::from_utf8(ostree(&[
        &src_arg,
        "static-delta",
        "show",
        &format!("{c1}-{c2}"),
    ]))
    .unwrap();
    let setread = op_count(&show, "setread=");
    assert!(
        setread > 10,
        "the tool must name the read source many times to exercise reuse:\n{show}"
    );
    assert_eq!(
        setread,
        op_count(&show, "unsetread="),
        "each read source is unset again, so reuse spans the R boundary:\n{show}"
    );

    let (_, fromto) = find_delta_dirs(&src);
    let fromto = fromto.expect("from->to delta dir");

    let dst = base.join("dst");
    let dst_arg = format!("--repo={}", dst.display());
    ostree(&[&dst_arg, "init", "--mode=archive"]);
    ostree(&[&dst_arg, "pull-local", &src.to_string_lossy(), &c1]);

    block_on(async {
        let repo = Repo::open(&dst).await.unwrap();
        let to = repo.apply_static_delta_offline(&fromto).await.unwrap();
        assert_eq!(to.to_hex(), c2);
        assert_eq!(
            read_file(&repo, &c2, "big.dat").await,
            scattered_bin(40),
            "every copied run lands, so the reused source stayed correct"
        );
        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    ostree(&[&dst_arg, "fsck"]);
}

/// Writes `size` bytes of a repeating 1 MiB block to `path` in bounded chunks.
///
/// A large fixture made this way uses little memory and compresses to a small
/// size on disk. Inside a delta part, it decompresses to its full size.
#[cfg(target_os = "linux")]
fn write_pattern(path: &Path, size: usize) {
    use std::io::Write;

    let mut block = vec![0u8; 1024 * 1024];
    for (i, b) in block.iter_mut().enumerate() {
        *b = (i * 31 + 7) as u8;
    }
    let file = std::fs::File::create(path).unwrap();
    let mut writer = std::io::BufWriter::new(file);
    let mut left = size;
    while left > 0 {
        let n = left.min(block.len());
        writer.write_all(&block[..n]).unwrap();
        left -= n;
    }
    writer.flush().unwrap();
}

/// A regular-file object larger than 512 MiB, in a delta part with no
/// fallback, applies and passes `ostree fsck`.
///
/// The delta reader writes the full decompressed part payload to a temp file
/// and maps it with mmap. As a result, a large object in a part uses space on
/// the file system of the staging directory, and no resident heap memory. No
/// fixed size limit refuses a delta that the `ostree` command wrote.
///
/// The test is ignored by default. It commits and applies more than half a
/// gigabyte, which takes too much time and disk space for the normal test run.
/// To run it, use `cargo test -p ostrya --test delta -- --ignored`.
#[cfg(target_os = "linux")]
#[test]
#[ignore = "creates a >512 MiB object; run with --ignored"]
fn applies_delta_with_object_over_half_gib_packed() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not available");
        return;
    }
    let tmp = TmpDir::new("delta-huge");
    let base = tmp.path();

    // One object of 520 MiB, which is more than 512 MiB.
    let size = 520 * 1024 * 1024;
    let tree = base.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    write_pattern(&tree.join("huge.bin"), size);

    let src = base.join("src");
    let src_arg = format!("--repo={}", src.display());
    ostree(&[&src_arg, "init", "--mode=archive"]);
    let c = String::from_utf8(ostree(&[
        &src_arg,
        "commit",
        "-b",
        "test",
        "--owner-uid=0",
        "--owner-gid=0",
        "--no-xattrs",
        "--timestamp=@1700000000",
        &format!("--tree=dir={}", tree.display()),
    ]))
    .unwrap()
    .trim()
    .to_owned();
    // A large `--min-fallback-size` turns the fallback off, so the object goes
    // into a part. This test covers that part path.
    ostree(&[
        &src_arg,
        "static-delta",
        "generate",
        "--empty",
        "--to",
        &c,
        "--min-fallback-size=99999",
    ]);
    let show = String::from_utf8(ostree(&[&src_arg, "static-delta", "show", &c])).unwrap();
    assert!(
        show.contains("Number of fallback entries: 0"),
        "the object must be packed, not a fallback:\n{show}"
    );

    let (scratch, _) = find_delta_dirs(&src);
    let scratch = scratch.expect("from-scratch delta dir");
    // The statistics walk reads the part as a stream three times and uses no
    // temp file. Its payload framing uses 4-byte offsets.
    assert_part_stats_match_the_tool(&src_arg, &c, &scratch);

    let dst = base.join("dst");
    let dst_arg = format!("--repo={}", dst.display());
    block_on(async {
        let repo = Repo::create(&dst, CreateOptions::new(RepoMode::Archive))
            .await
            .unwrap();
        let to = repo.apply_static_delta_offline(&scratch).await.unwrap();
        assert_eq!(to.to_hex(), c, "applied delta reproduces the target commit");
        repo.set_ref_immediate(&Ref::local("test"), Some(&to))
            .await
            .unwrap();
    });
    // `ostree fsck` verifies the checksums of the objects that ostrya wrote.
    ostree(&[&dst_arg, "fsck"]);
}

/// Returns two different commit checksums for the removal tests.
///
/// No commit object exists for them. The removal reads only the `deltas/`
/// tree, so it does not need one.
fn removal_checksums() -> (Checksum, Checksum) {
    (
        Checksum::from_hex(&"1a".repeat(32)).unwrap(),
        Checksum::from_hex(&"2b".repeat(32)).unwrap(),
    )
}

/// Creates an `archive` repository at `base/repo`.
async fn removal_repo(base: &Path) -> Repo {
    Repo::create(&base.join("repo"), CreateOptions::new(RepoMode::Archive))
        .await
        .unwrap()
}

/// Returns the absolute path of the `deltas/<fanout>/<rest>` entry of a delta.
fn delta_entry(base: &Path, from: Option<&Checksum>, to: &Checksum) -> PathBuf {
    base.join("repo").join(static_delta_relative_dir(from, to))
}

/// Writes a delta directory that holds a superblock and one part, as a delta
/// generator leaves it.
fn write_flat_delta(dir: &Path) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("superblock"), b"superblock").unwrap();
    std::fs::write(dir.join("0"), b"part").unwrap();
}

#[test]
fn list_static_deltas_lists_only_a_directory_holding_a_superblock() {
    let tmp = TmpDir::new("delta-list-superblock");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    let c3 = Checksum::from_hex(&"3c".repeat(32)).unwrap();
    block_on(async {
        let repo = removal_repo(base).await;
        write_flat_delta(&delta_entry(base, None, &c2));

        // An empty directory, a directory that holds a part and no superblock,
        // and a regular file.
        std::fs::create_dir_all(delta_entry(base, Some(&c1), &c2)).unwrap();
        let part_only = delta_entry(base, None, &c1);
        std::fs::create_dir_all(&part_only).unwrap();
        std::fs::write(part_only.join("0"), b"part").unwrap();
        let file = delta_entry(base, None, &c3);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"file").unwrap();

        assert_eq!(repo.list_static_deltas().await.unwrap(), vec![c2.to_hex()]);
    });
}

#[test]
fn list_static_deltas_follows_no_symlink_and_skips_a_file_in_the_tree() {
    let tmp = TmpDir::new("delta-list-symlinks");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    let c3 = Checksum::from_hex(&"3c".repeat(32)).unwrap();
    block_on(async {
        let repo = removal_repo(base).await;
        let real = delta_entry(base, None, &c2);
        write_flat_delta(&real);
        let deltas = base.join("repo/deltas");

        // A symlink at a delta path, to a directory that holds a superblock.
        let outside = base.join("outside");
        write_flat_delta(&outside.join("leaf"));
        let leaf = delta_entry(base, Some(&c1), &c2);
        std::fs::create_dir_all(leaf.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(outside.join("leaf"), &leaf).unwrap();

        // A symlink used as a fanout, to a directory that holds a delta.
        let scratch3 = delta_entry(base, None, &c3);
        write_flat_delta(&outside.join("fanout").join(scratch3.file_name().unwrap()));
        std::os::unix::fs::symlink(outside.join("fanout"), scratch3.parent().unwrap()).unwrap();

        // A regular file directly under `deltas/`, a symlink loop at a delta
        // path, and a symlink loop used as a fanout.
        std::fs::write(deltas.join("file"), b"file").unwrap();
        std::os::unix::fs::symlink("loop", real.parent().unwrap().join("loop")).unwrap();
        std::os::unix::fs::symlink("floop", deltas.join("floop")).unwrap();

        assert_eq!(repo.list_static_deltas().await.unwrap(), vec![c2.to_hex()]);
    });
}

/// Asserts that `result` is the refusal of a symlink at `path`.
fn assert_symlink_refusal<T: std::fmt::Debug>(result: ostrya::Result<T>, path: &str) {
    let err = result.unwrap_err();
    assert!(
        matches!(&err, Error::InvalidFormat(m) if m.starts_with(path)
            && m.contains("passes through a symlink")),
        "{path}: {err:?}"
    );
}

#[test]
fn a_symlink_at_deltas_or_delta_indexes_fails_each_call() {
    let tmp = TmpDir::new("delta-deltas-symlink");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let deltas = base.join("repo/deltas");
        let indexes = base.join("repo/delta-indexes");
        let outside = base.join("outside");
        write_flat_delta(
            &outside.join("deltas").join(
                delta_entry(base, Some(&c1), &c2)
                    .strip_prefix(&deltas)
                    .unwrap(),
            ),
        );
        let b64 = c2.to_base64_modified();
        let index_dir = outside.join("delta-indexes").join(&b64[..2]);
        std::fs::create_dir_all(&index_dir).unwrap();
        std::fs::write(index_dir.join(format!("{}.index", &b64[2..])), b"x").unwrap();
        let snapshot = || {
            let mut names: Vec<_> = walk(&outside);
            names.sort();
            names
        };
        let before = snapshot();

        // A symlink to a directory, and a dangling symlink.
        for target in [outside.join("deltas"), base.join("nowhere")] {
            std::os::unix::fs::symlink(&target, &deltas).unwrap();
            assert_symlink_refusal(repo.list_static_deltas().await, "deltas");
            assert_symlink_refusal(repo.delete_static_delta(Some(&c1), &c2).await, "deltas");
            assert_symlink_refusal(repo.read_static_delta(Some(&c1), &c2).await, "deltas");
            assert_symlink_refusal(repo.has_static_delta(Some(&c1), &c2).await, "deltas");
            assert_symlink_refusal(repo.reindex_static_deltas().await, "deltas");
            assert_symlink_refusal(repo.reindex_static_deltas_to(&c2).await, "deltas");
            std::fs::remove_file(&deltas).unwrap();
        }
        for target in [outside.join("delta-indexes"), base.join("nowhere")] {
            std::os::unix::fs::symlink(&target, &indexes).unwrap();
            assert_symlink_refusal(repo.list_static_delta_indexes().await, "delta-indexes");
            assert_symlink_refusal(repo.reindex_static_deltas().await, "delta-indexes");
            assert_symlink_refusal(repo.reindex_static_deltas_to(&c2).await, "delta-indexes");
            std::fs::remove_file(&indexes).unwrap();
        }
        assert_eq!(snapshot(), before, "the targets stay as they were");

        // A file at `deltas` is not a directory.
        std::fs::write(&deltas, b"file").unwrap();
        let err = repo.list_static_deltas().await.unwrap_err();
        assert_eq!(err.to_string(), "invalid format: deltas is not a directory");
    });
}

/// Returns the path of each entry below `dir`, relative to `dir`.
fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_owned()];
    while let Some(next) = stack.pop() {
        for entry in std::fs::read_dir(&next).unwrap() {
            let path = entry.unwrap().path();
            out.push(path.strip_prefix(dir).unwrap().to_owned());
            if path.symlink_metadata().unwrap().is_dir() {
                stack.push(path);
            }
        }
    }
    out
}

#[test]
fn a_symlink_at_superblock_fails_the_listing_and_the_reads() {
    let tmp = TmpDir::new("delta-list-superblock-loop");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let dir = delta_entry(base, None, &c2);
        std::fs::create_dir_all(&dir).unwrap();
        let outside = base.join("outside");
        std::fs::write(&outside, b"superblock").unwrap();
        let shown = format!("{}/superblock", static_delta_relative_dir(None, &c2));
        // A symlink to a file, a dangling symlink, and a symlink loop.
        for target in [
            outside.as_path(),
            Path::new("nowhere"),
            Path::new("superblock"),
        ] {
            std::os::unix::fs::symlink(target, dir.join("superblock")).unwrap();
            assert_symlink_refusal(repo.list_static_deltas().await, &shown);
            assert_symlink_refusal(repo.has_static_delta(None, &c2).await, &shown);
            assert_symlink_refusal(repo.read_static_delta(None, &c2).await, &shown);
            assert_symlink_refusal(repo.reindex_static_deltas().await, &shown);
            assert_symlink_refusal(repo.reindex_static_deltas_to(&c2).await, &shown);
            // A pass over another target does not read this superblock.
            repo.reindex_static_deltas_to(&c1).await.unwrap();
            std::fs::remove_file(dir.join("superblock")).unwrap();
        }
        assert_eq!(std::fs::read(&outside).unwrap(), b"superblock");
    });
}

#[test]
fn a_named_symlinked_fanout_or_delta_dir_fails_and_a_listing_skips_it() {
    let tmp = TmpDir::new("delta-named-fanout-symlink");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let outside = base.join("outside");
        let pair = delta_entry(base, Some(&c1), &c2);
        let fanout = pair.parent().unwrap().to_owned();
        let leaf = pair.file_name().unwrap().to_owned();
        write_flat_delta(&outside.join(&leaf));
        std::fs::create_dir_all(base.join("repo/deltas")).unwrap();
        let shown_fanout = static_delta_relative_dir(Some(&c1), &c2)
            .rsplit_once('/')
            .unwrap()
            .0
            .to_owned();
        let shown_leaf = static_delta_relative_dir(Some(&c1), &c2);

        // A symlinked fanout, then a symlinked delta directory.
        std::os::unix::fs::symlink(&outside, &fanout).unwrap();
        assert!(repo.list_static_deltas().await.unwrap().is_empty());
        assert_symlink_refusal(
            repo.delete_static_delta(Some(&c1), &c2).await,
            &format!("{shown_fanout} passes"),
        );
        assert_symlink_refusal(repo.read_static_delta(Some(&c1), &c2).await, &shown_fanout);
        assert_symlink_refusal(repo.has_static_delta(Some(&c1), &c2).await, &shown_fanout);
        std::fs::remove_file(&fanout).unwrap();
        std::fs::create_dir(&fanout).unwrap();
        std::os::unix::fs::symlink(outside.join(&leaf), &pair).unwrap();
        assert!(repo.list_static_deltas().await.unwrap().is_empty());
        assert_symlink_refusal(repo.read_static_delta(Some(&c1), &c2).await, &shown_leaf);
        assert_symlink_refusal(repo.has_static_delta(Some(&c1), &c2).await, &shown_leaf);
        assert!(outside.join(&leaf).join("superblock").is_file());
        assert!(outside.join(&leaf).join("0").is_file());
    });
}

#[test]
fn a_full_reindex_refuses_a_symlinked_index_fanout_and_unlinks_nothing_behind_it() {
    let tmp = TmpDir::new("delta-index-fanout-symlink");
    let base = tmp.path();
    let (_, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let outside = base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        let b64 = c2.to_base64_modified();
        let stale = outside.join(format!("{}.index", &b64[2..]));
        std::fs::write(&stale, b"stale").unwrap();
        let indexes = base.join("repo/delta-indexes");
        std::fs::create_dir(&indexes).unwrap();
        std::os::unix::fs::symlink(&outside, indexes.join(&b64[..2])).unwrap();

        // No delta is left, so the pass would remove each index file.
        assert!(repo.list_static_delta_indexes().await.unwrap().is_empty());
        assert_symlink_refusal(
            repo.reindex_static_deltas().await,
            &format!("delta-indexes/{}", &b64[..2]),
        );
        assert_eq!(std::fs::read(&stale).unwrap(), b"stale");
    });
}

#[test]
fn has_static_delta_follows_the_listing_rule() {
    let tmp = TmpDir::new("delta-has");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        assert!(!repo.has_static_delta(None, &c2).await.unwrap());
        let dir = delta_entry(base, None, &c2);
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!repo.has_static_delta(None, &c2).await.unwrap());
        // An empty file and a directory at `superblock` count, as in a listing.
        std::fs::write(dir.join("superblock"), b"").unwrap();
        assert!(repo.has_static_delta(None, &c2).await.unwrap());
        std::fs::remove_file(dir.join("superblock")).unwrap();
        std::fs::create_dir(dir.join("superblock")).unwrap();
        assert!(repo.has_static_delta(None, &c2).await.unwrap());
        assert!(!repo.has_static_delta(Some(&c1), &c2).await.unwrap());
    });
}

#[test]
fn list_static_deltas_skips_a_malformed_name_without_a_superblock() {
    let tmp = TmpDir::new("delta-list-malformed-bare");
    let base = tmp.path();
    block_on(async {
        let repo = removal_repo(base).await;
        std::fs::create_dir_all(base.join("repo/deltas/zz/garbage")).unwrap();
        assert_eq!(
            repo.list_static_deltas().await.unwrap(),
            Vec::<String>::new()
        );
        let (_, c2) = removal_checksums();
        repo.reindex_static_deltas_to(&c2).await.unwrap();
    });
}

#[test]
fn list_static_deltas_refuses_a_malformed_name_with_a_superblock() {
    let tmp = TmpDir::new("delta-list-malformed-superblock");
    let base = tmp.path();
    block_on(async {
        let repo = removal_repo(base).await;
        write_flat_delta(&base.join("repo/deltas/zz/garbage"));
        let err = repo.list_static_deltas().await.unwrap_err();
        assert!(matches!(err, Error::Core(_)), "{err:?}");
        // The name names no target, so a pass over one target also fails.
        let (_, c2) = removal_checksums();
        let err = repo.reindex_static_deltas_to(&c2).await.unwrap_err();
        assert!(matches!(err, Error::Core(_)), "{err:?}");
    });
}

#[test]
fn delete_static_delta_removes_the_entry_and_keeps_the_fanout() {
    #[cfg(target_os = "linux")]
    use std::ffi::OsStr;
    #[cfg(target_os = "linux")]
    use std::os::unix::ffi::OsStrExt;

    let tmp = TmpDir::new("delta-delete-tree");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let outside = base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file"), b"keep\n").unwrap();

        let scratch = delta_entry(base, None, &c2);
        let from_to = delta_entry(base, Some(&c1), &c2);
        write_flat_delta(&scratch);
        write_flat_delta(&from_to);
        std::fs::create_dir_all(scratch.join("n1/n2/n3")).unwrap();
        std::fs::write(scratch.join("n1/n2/n3/f"), b"nested").unwrap();
        std::os::unix::fs::symlink(&outside, scratch.join("n1/outside")).unwrap();
        std::os::unix::fs::symlink("nowhere", scratch.join("dangling")).unwrap();
        common::mkfifo(&scratch.join("fifo"));
        #[cfg(target_os = "linux")]
        std::fs::write(scratch.join(OsStr::from_bytes(b"n\xff\xfe")), b"bytes").unwrap();

        // An index file takes the names of the delta directory from scratch.
        let dir = static_delta_relative_dir(None, &c2);
        let index = base
            .join("repo/delta-indexes")
            .join(format!("{}.index", dir.strip_prefix("deltas/").unwrap()));
        std::fs::create_dir_all(index.parent().unwrap()).unwrap();
        std::fs::write(&index, b"index").unwrap();
        std::fs::write(base.join("repo/summary"), b"summary").unwrap();

        repo.delete_static_delta(None, &c2).await.unwrap();
        assert!(
            std::fs::symlink_metadata(&scratch).is_err(),
            "the entry goes"
        );
        assert!(scratch.parent().unwrap().is_dir(), "the fanout stays");
        assert_eq!(
            std::fs::read(outside.join("file")).unwrap(),
            b"keep\n",
            "no symlink below the entry is followed"
        );
        assert!(
            from_to.join("superblock").is_file(),
            "the other delta stays"
        );
        assert_eq!(std::fs::read(&index).unwrap(), b"index");
        assert_eq!(
            std::fs::read(base.join("repo/summary")).unwrap(),
            b"summary"
        );
        assert_eq!(
            repo.list_static_delta_indexes().await.unwrap(),
            vec![c2],
            "the index still names the target"
        );

        repo.delete_static_delta(Some(&c1), &c2).await.unwrap();
        assert!(std::fs::symlink_metadata(&from_to).is_err());
        assert!(repo.list_static_deltas().await.unwrap().is_empty());
    });
}

#[test]
fn delete_static_delta_removes_a_file_or_a_link_at_the_path() {
    let tmp = TmpDir::new("delta-delete-leaf");
    let base = tmp.path();
    let (_, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let outside = base.join("outside");
        std::fs::create_dir(&outside).unwrap();
        std::fs::write(outside.join("file"), b"keep\n").unwrap();
        let entry = delta_entry(base, None, &c2);
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();

        let cases: [(&str, &dyn Fn()); 6] = [
            ("a regular file", &|| {
                std::fs::write(&entry, b"file").unwrap()
            }),
            ("an empty directory", &|| {
                std::fs::create_dir(&entry).unwrap()
            }),
            ("a symlink to a directory", &|| {
                std::os::unix::fs::symlink(&outside, &entry).unwrap()
            }),
            ("a symlink to a file", &|| {
                std::os::unix::fs::symlink(outside.join("file"), &entry).unwrap()
            }),
            ("a dangling symlink", &|| {
                std::os::unix::fs::symlink("nowhere", &entry).unwrap()
            }),
            ("a symlink loop", &|| {
                std::os::unix::fs::symlink(entry.file_name().unwrap(), &entry).unwrap()
            }),
        ];
        for (case, make) in cases {
            make();
            repo.delete_static_delta(None, &c2)
                .await
                .unwrap_or_else(|e| panic!("{case}: {e}"));
            assert!(
                std::fs::symlink_metadata(&entry).is_err(),
                "{case} at the path is removed"
            );
            assert_eq!(
                std::fs::read(outside.join("file")).unwrap(),
                b"keep\n",
                "{case}: the link target stays"
            );
        }
    });
}

#[test]
fn delete_static_delta_refuses_a_file_at_the_fanout() {
    let tmp = TmpDir::new("delta-delete-fanout-file");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let fanout = delta_entry(base, Some(&c1), &c2)
            .parent()
            .unwrap()
            .to_owned();
        std::fs::create_dir_all(fanout.parent().unwrap()).unwrap();
        std::fs::write(&fanout, b"x").unwrap();
        let shown = static_delta_relative_dir(Some(&c1), &c2)
            .rsplit_once('/')
            .unwrap()
            .0
            .to_owned();
        let err = repo.delete_static_delta(Some(&c1), &c2).await.unwrap_err();
        assert_eq!(
            err.to_string(),
            format!("invalid format: {shown} is not a directory")
        );
        assert_eq!(std::fs::read(&fanout).unwrap(), b"x");
    });
}

#[test]
fn delete_static_delta_reports_an_absent_delta() {
    let tmp = TmpDir::new("delta-delete-absent");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let absent = |err: Error, from: Option<Checksum>| {
            let name = match from {
                Some(from) => format!("{}-{}", from.to_hex(), c2.to_hex()),
                None => c2.to_hex(),
            };
            assert_eq!(err.to_string(), format!("Can't find delta {name}"));
            assert!(
                matches!(&err, Error::StaticDeltaNotFound { from: f, to } if *f == from && *to == c2),
                "{err:?}"
            );
            assert_eq!(
                std::io::Error::from(err).kind(),
                std::io::ErrorKind::NotFound
            );
        };

        // No `deltas/` directory at all.
        let deltas = base.join("repo/deltas");
        if deltas.exists() {
            std::fs::remove_dir_all(&deltas).unwrap();
        }
        absent(repo.delete_static_delta(None, &c2).await.unwrap_err(), None);

        // `deltas/` with no fanout.
        std::fs::create_dir(&deltas).unwrap();
        absent(
            repo.delete_static_delta(Some(&c1), &c2).await.unwrap_err(),
            Some(c1),
        );

        // A fanout with no entry at the path.
        let entry = delta_entry(base, None, &c2);
        std::fs::create_dir_all(entry.parent().unwrap()).unwrap();
        absent(repo.delete_static_delta(None, &c2).await.unwrap_err(), None);
    });
}

/// The environment variable that marks the re-executed child of
/// [`delete_static_delta_removes_a_tree_deeper_than_the_descriptor_limit`].
/// Its value is the path of the file that the child writes to record that the
/// removal ran.
const DEEP_DELETE_CHILD: &str = "OSTRYA_DEEP_DELTA_DELETE_CHILD";
/// The soft file descriptor limit of the child. It is much more than the
/// number of descriptors that the repository, the runtime, and the blocking
/// pool open for themselves.
const DEEP_DELETE_NOFILE: usize = 256;
/// The depth of the tree that the child removes. It is much more than
/// [`DEEP_DELETE_NOFILE`], so a removal that holds one descriptor for each
/// level runs out of descriptors.
const DEEP_DELETE_DEPTH: usize = 1024;

#[test]
fn delete_static_delta_removes_a_tree_deeper_than_the_descriptor_limit() {
    // The limit applies to the whole process, and the tests of this binary run
    // in parallel threads. For this reason, only a child process gets the
    // lowered limit. The child is this test binary, run again for this test
    // alone through `sh` with `ulimit -n`.
    if let Some(marker) = std::env::var_os(DEEP_DELETE_CHILD) {
        delete_a_deep_delta();
        std::fs::write(marker, b"removed").expect("record that the deep removal ran");
        return;
    }
    let tmp = TmpDir::new("delta-delete-deep-marker");
    let marker = tmp.path().join("removed");
    let exe = std::env::current_exe().expect("the path of the running test binary");
    let status = Command::new("/bin/sh")
        .arg("-c")
        .arg(r#"ulimit -n "$1" || exit 111; shift; exec "$@""#)
        .arg("sh")
        .arg(DEEP_DELETE_NOFILE.to_string())
        .arg(&exe)
        .arg("--exact")
        .arg("delete_static_delta_removes_a_tree_deeper_than_the_descriptor_limit")
        .arg("--nocapture")
        .env(DEEP_DELETE_CHILD, &marker)
        .status()
        .expect("re-run the test binary under a lowered descriptor limit");
    assert!(
        status.success(),
        "the deep removal failed under a soft limit of {DEEP_DELETE_NOFILE} descriptors: {status}"
    );
    // If the test filter of the child matches no test, the child runs nothing
    // and exits 0. The marker file proves that the removal ran.
    assert!(
        marker.exists(),
        "the child ran no deep removal: the test name the filter names is stale"
    );
}

/// Removes a delta directory that is [`DEEP_DELETE_DEPTH`] levels deep. The
/// function runs in the child process, under the lowered descriptor limit.
fn delete_a_deep_delta() {
    use std::os::fd::AsFd;

    let tmp = TmpDir::new("delta-delete-deep");
    let base = tmp.path();
    let (_, c2) = removal_checksums();
    block_on(async {
        let repo = removal_repo(base).await;
        let entry = delta_entry(base, None, &c2);
        write_flat_delta(&entry);
        // The test builds the tree through a descriptor that moves down one
        // level at each step. As a result, no path that the test uses grows
        // past the path limit of the kernel.
        let mut dir: std::os::fd::OwnedFd = std::fs::File::open(&entry).unwrap().into();
        for _ in 0..DEEP_DELETE_DEPTH {
            rustix::fs::mkdirat(dir.as_fd(), "d", rustix::fs::Mode::from_raw_mode(0o755)).unwrap();
            dir = rustix::fs::openat(
                dir.as_fd(),
                "d",
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::DIRECTORY
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .unwrap();
        }
        rustix::fs::openat(
            dir.as_fd(),
            "marker",
            rustix::fs::OFlags::WRONLY | rustix::fs::OFlags::CREATE | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o644),
        )
        .unwrap();
        drop(dir);

        repo.delete_static_delta(None, &c2).await.unwrap();
        assert!(
            std::fs::symlink_metadata(&entry).is_err(),
            "the deep entry goes"
        );
    });
}

#[test]
fn delete_static_delta_removes_an_empty_directory_with_no_search_permission() {
    use std::os::unix::fs::PermissionsExt;

    if rustix::process::geteuid().is_root() {
        eprintln!("skipping: root ignores the directory permissions this test relies on");
        return;
    }
    let tmp = TmpDir::new("delta-delete-no-search");
    let base = tmp.path();
    let (c1, c2) = removal_checksums();
    let read_only = || std::fs::Permissions::from_mode(0o400);
    block_on(async {
        let repo = removal_repo(base).await;

        // An empty subdirectory with read permission and no search permission.
        let entry = delta_entry(base, None, &c2);
        write_flat_delta(&entry);
        std::fs::create_dir(entry.join("sub")).unwrap();
        std::fs::set_permissions(entry.join("sub"), read_only()).unwrap();
        repo.delete_static_delta(None, &c2).await.unwrap();
        assert!(
            std::fs::symlink_metadata(&entry).is_err(),
            "the entry with an empty mode-0400 subdirectory goes"
        );

        // The delta directory itself, empty, with no search permission.
        let entry = delta_entry(base, Some(&c1), &c2);
        std::fs::create_dir_all(&entry).unwrap();
        std::fs::set_permissions(&entry, read_only()).unwrap();
        repo.delete_static_delta(Some(&c1), &c2).await.unwrap();
        assert!(
            std::fs::symlink_metadata(&entry).is_err(),
            "the empty mode-0400 delta directory goes"
        );

        // The removal cannot empty a subdirectory that has no search
        // permission and holds an entry, so the removal fails.
        let entry = delta_entry(base, None, &c2);
        std::fs::create_dir_all(entry.join("sub")).unwrap();
        std::fs::write(entry.join("sub/f"), b"f").unwrap();
        std::fs::set_permissions(entry.join("sub"), read_only()).unwrap();
        let err = repo.delete_static_delta(None, &c2).await.unwrap_err();
        std::fs::set_permissions(entry.join("sub"), std::fs::Permissions::from_mode(0o755))
            .unwrap();
        assert_eq!(
            std::io::Error::from(err).kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert!(entry.join("sub/f").is_file(), "the unreachable entry stays");
    });
}
