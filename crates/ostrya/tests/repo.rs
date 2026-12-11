//! Integration tests of the open and the creation of a repository.
//!
//! The tests check three things:
//!
//! - ostrya opens a repository that the `ostree` command created, and reads its
//!   mode and its config.
//! - ostrya creates a repository with the same `config` bytes and the same
//!   layout as the `ostree` command writes.
//! - The `ostree` command opens a repository that ostrya creates, and operates
//!   on it.

mod common;

use std::ffi::OsStr;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use common::fixture_repo;
#[cfg(target_os = "linux")]
use common::ostree_available;
use futures_lite::future::poll_once;
use ostrya::config::{remote, repo};
use ostrya::{CreateOptions, Error, OpenOptions, RemotesDir, Repo, RepoMode};
use ostrya_rt::block_on;

/// A temporary directory. `Drop` removes it.
struct TmpDir(PathBuf);

impl TmpDir {
    fn new(tag: &str) -> TmpDir {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ostrya-test-{}-{tag}-{n}", std::process::id()));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create scratch dir");
        TmpDir(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn opens_fixture_repos_and_reads_mode() {
    for (mode_dir, expected) in [
        ("archive", RepoMode::Archive),
        ("bare-user", RepoMode::BareUser),
    ] {
        let repo_path = fixture_repo(mode_dir);
        let repo = block_on(Repo::open(&repo_path)).expect("open fixture repo");
        assert_eq!(repo.mode(), expected, "mode for {mode_dir}");
        assert_eq!(repo.config().repo_version(), 1);
    }
}

/// A create writes the exact bytes of `config` for each mode, and the handle
/// gives that mode. The default options create a `bare` repository.
#[test]
fn create_writes_exact_config_bytes() {
    let cases = [
        (
            CreateOptions::new(RepoMode::Archive),
            RepoMode::Archive,
            "[core]\nrepo_version=1\nmode=archive-z2\n",
        ),
        (
            CreateOptions::new(RepoMode::Bare),
            RepoMode::Bare,
            "[core]\nrepo_version=1\nmode=bare\n",
        ),
        (
            CreateOptions::default(),
            RepoMode::Bare,
            "[core]\nrepo_version=1\nmode=bare\n",
        ),
        (
            CreateOptions::new(RepoMode::Bare).collection_id("org.example.Foo"),
            RepoMode::Bare,
            "[core]\nrepo_version=1\nmode=bare\ncollection-id=org.example.Foo\n",
        ),
        (
            CreateOptions::new(RepoMode::BareUser),
            RepoMode::BareUser,
            "[core]\nrepo_version=1\nmode=bare-user\n",
        ),
        (
            CreateOptions::new(RepoMode::BareUserOnly),
            RepoMode::BareUserOnly,
            "[core]\nrepo_version=1\nmode=bare-user-only\n",
        ),
        (
            CreateOptions::new(RepoMode::BareUserShared),
            RepoMode::BareUserShared,
            "[core]\nrepo_version=1\nmode=bare-user-shared\n",
        ),
        (
            CreateOptions::new(RepoMode::BareUserPrivate),
            RepoMode::BareUserPrivate,
            "[core]\nrepo_version=1\nmode=bare-user-private\n",
        ),
    ];
    for (i, (opts, mode, expected)) in cases.into_iter().enumerate() {
        let tmp = TmpDir::new(&format!("cfg{i}"));
        let repo_path = tmp.path().join("repo");
        let repo = block_on(Repo::create(&repo_path, opts)).expect("create repo");
        assert_eq!(repo.mode(), mode, "mode for case {i}");
        let bytes = std::fs::read(repo_path.join("config")).expect("read config");
        assert_eq!(bytes, expected.as_bytes(), "config bytes for case {i}");
    }
}

#[test]
fn create_builds_expected_layout() {
    let tmp = TmpDir::new("layout");
    let repo_path = tmp.path().join("repo");
    let repo = block_on(Repo::create(&repo_path, CreateOptions::new(RepoMode::Bare)))
        .expect("create repo");
    assert_eq!(repo.mode(), RepoMode::Bare);

    for dir in [
        "objects",
        "refs/heads",
        "refs/remotes",
        "refs/mirrors",
        "state",
        "tmp",
        "tmp/cache",
        "extensions",
    ] {
        assert!(repo_path.join(dir).is_dir(), "missing directory {dir}");
    }

    let config_mode = std::fs::metadata(repo_path.join("config"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(config_mode, 0o644, "config file mode");
}

/// A create on an exFAT volume refuses each mode with `Unsupported` and
/// writes no `config`. exFAT on macOS has no exclusive rename and no hard
/// link. The test skips when `hdiutil` cannot attach the image, and fails
/// then if `OSTRYA_REQUIRE_HDIUTIL` is set.
#[cfg(target_os = "macos")]
#[test]
fn create_on_an_exfat_volume_refuses_each_mode() {
    let Some(attached) = common::Attached::exfat() else {
        return;
    };
    for mode in common::modes::ALL_MODES {
        let repo_path = attached.point().join(mode.as_mode_str());
        match block_on(Repo::create(&repo_path, CreateOptions::new(mode))) {
            Err(Error::Unsupported(message)) => assert!(
                message.starts_with(&format!(
                    "{}: the file system does not support an operation that the write of \
                     config needs: ",
                    repo_path.display()
                )),
                "message of {mode:?}: {message}"
            ),
            Err(other) => panic!("create of {mode:?}: {other:?}"),
            Ok(_) => panic!("create of {mode:?} succeeds"),
        }
        let entry = std::fs::symlink_metadata(repo_path.join("config"));
        assert_eq!(
            entry.map_err(|e| e.kind()).err(),
            Some(std::io::ErrorKind::NotFound),
            "config of {mode:?}"
        );
    }
}

/// A second create on one path refuses with `RepoExists` and the path as
/// given. It writes no mode, no collection id, and no remotes directory key
/// into `config`, and it creates no remotes directory.
#[test]
fn create_refuses_an_existing_repository() {
    let tmp = TmpDir::new("exists");
    let repo_path = tmp.path().join("repo");
    block_on(Repo::create(&repo_path, CreateOptions::new(RepoMode::Bare))).expect("first create");
    let remotes = tmp.path().join("remotes.d");
    let opts = CreateOptions::new(RepoMode::Archive)
        .collection_id("org.example.Os")
        .remotes_dir(RemotesDir::path(&remotes));
    let err = block_on(opts.create(&repo_path)).expect_err("second create refuses");
    assert!(
        matches!(&err, Error::RepoExists(p) if *p == repo_path),
        "{err:?}"
    );
    assert_eq!(
        err.to_string(),
        format!("repository exists: {}", repo_path.display())
    );
    let bytes = std::fs::read(repo_path.join("config")).unwrap();
    assert_eq!(bytes, b"[core]\nrepo_version=1\nmode=bare\n");
    assert!(!remotes.exists());
}

/// Returns the sorted names of the entries of `dir`.
fn entry_names(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

/// An entry `config` of each type makes a create refuse. The check does not
/// follow a symlink. The refusal writes no layout directory, and a
/// `bare-user-shared` create keeps the mode of the root.
#[test]
fn create_refuses_an_entry_config_of_each_type() {
    let tmp = TmpDir::new("cfgtype");
    for name in ["file", "link", "dangling", "dir", "fifo"] {
        let path = tmp.path().join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        let config = path.join("config");
        match name {
            "file" => std::fs::write(&config, b"not a key file").unwrap(),
            "link" => {
                std::fs::write(path.join("target"), b"[core]\n").unwrap();
                std::os::unix::fs::symlink("target", &config).unwrap();
            }
            "dangling" => std::os::unix::fs::symlink("absent", &config).unwrap(),
            "dir" => std::fs::create_dir(&config).unwrap(),
            _ => common::mkfifo(&config),
        }
        let before = entry_names(&path);
        let err = block_on(Repo::create(
            &path,
            CreateOptions::new(RepoMode::BareUserShared),
        ))
        .expect_err("create refuses");
        assert!(
            matches!(&err, Error::RepoExists(p) if *p == path),
            "{name}: {err:?}"
        );
        assert_eq!(entry_names(&path), before, "{name}");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(mode, 0o755, "{name}");
    }
}

/// A refusal of `create_at` names the path relative to the directory fd.
#[test]
fn create_at_refuses_with_the_relative_path() {
    let tmp = TmpDir::new("atexists");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let opts = CreateOptions::new(RepoMode::Archive);
    block_on(Repo::create_at(
        parent.as_fd(),
        Path::new("repo"),
        opts.clone(),
    ))
    .expect("first create_at");
    let err = block_on(Repo::create_at(parent.as_fd(), Path::new("repo"), opts))
        .expect_err("second create_at refuses");
    assert!(
        matches!(&err, Error::RepoExists(p) if p == Path::new("repo")),
        "{err:?}"
    );
    assert_eq!(err.to_string(), "repository exists: repo");
}

/// A directory that has entries and no `config` takes the layout and a new
/// `config`, and keeps its entries.
#[test]
fn create_fills_a_directory_with_no_config() {
    let tmp = TmpDir::new("noconfig");
    let path = tmp.path().join("repo");
    std::fs::create_dir_all(path.join("objects")).unwrap();
    std::fs::write(path.join("foo"), b"keep").unwrap();
    let repo =
        block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    assert_eq!(repo.mode(), RepoMode::Archive);
    let bytes = std::fs::read(path.join("config")).unwrap();
    assert_eq!(bytes, b"[core]\nrepo_version=1\nmode=archive-z2\n");
    assert_eq!(std::fs::read(path.join("foo")).unwrap(), b"keep");
    assert!(path.join("refs/heads").is_dir());
}

#[test]
fn create_then_reopen_roundtrip() {
    let tmp = TmpDir::new("roundtrip");
    let repo_path = tmp.path().join("repo");
    block_on(Repo::create(
        &repo_path,
        CreateOptions::new(RepoMode::BareUser),
    ))
    .expect("create");
    let repo = block_on(Repo::open(&repo_path)).expect("reopen");
    assert_eq!(repo.mode(), RepoMode::BareUser);
}

#[test]
fn create_then_reopen_roundtrip_bare_user_private() {
    let tmp = TmpDir::new("roundtrip-private");
    let repo_path = tmp.path().join("repo");
    block_on(Repo::create(
        &repo_path,
        CreateOptions::new(RepoMode::BareUserPrivate),
    ))
    .expect("create");
    let repo = block_on(Repo::open(&repo_path)).expect("reopen");
    assert_eq!(repo.mode(), RepoMode::BareUserPrivate);
}

/// A `bare-user-private` create forces no directory mode. The root and each
/// directory of the layout get the same mode as in a `bare-user` create in
/// the same process, with no set-group-ID bit.
#[test]
fn bare_user_private_forces_no_directory_mode() {
    let tmp = TmpDir::new("private-dirs");
    let plain = tmp.path().join("bare-user");
    let private = tmp.path().join("bare-user-private");
    block_on(Repo::create(&plain, CreateOptions::new(RepoMode::BareUser))).expect("create");
    block_on(Repo::create(
        &private,
        CreateOptions::new(RepoMode::BareUserPrivate),
    ))
    .expect("create");
    let mode_of = |path: &Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o7777;
    for dir in [
        "",
        "objects",
        "refs/heads",
        "refs/remotes",
        "refs/mirrors",
        "state",
        "tmp",
        "tmp/cache",
        "extensions",
    ] {
        let mode = mode_of(&private.join(dir));
        assert_eq!(mode, mode_of(&plain.join(dir)), "mode of {dir:?}");
        assert_eq!(mode & 0o2000, 0, "set-group-ID bit on {dir:?}");
        assert_ne!(mode, 0o2770, "shared mode on {dir:?}");
    }
}

#[test]
fn open_at_and_create_at_use_the_dir_fd() {
    let tmp = TmpDir::new("atfd");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let parent_fd = std::os::fd::AsFd::as_fd(&parent);

    block_on(Repo::create_at(
        parent_fd,
        Path::new("repo"),
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create_at");

    let repo = block_on(Repo::open_at(parent_fd, Path::new("repo"))).expect("open_at");
    assert_eq!(repo.mode(), RepoMode::Archive);
}

/// Returns a path that names `target` relative to the current working
/// directory. Each component of the working directory becomes one `..`, and the
/// components of `target` come after them. The result resolves to `target`.
/// The function does not change the working directory of the process, because
/// all tests in this binary share it.
///
/// Both paths must be absolute, so the first component of each is the root
/// directory, and `skip(1)` drops it. If the working directory is the root, it
/// gives no `..`, and the result is still relative.
fn relative_to_cwd(target: &Path) -> PathBuf {
    let cwd = std::env::current_dir().expect("current dir");
    assert!(cwd.is_absolute(), "the working directory is absolute");
    assert!(target.is_absolute(), "the target is absolute: {target:?}");
    let mut rel = PathBuf::new();
    for _ in cwd.components().skip(1) {
        rel.push("..");
    }
    for part in target.components().skip(1) {
        rel.push(part);
    }
    rel
}

/// `Repo::path` returns the argument that `create` and `open` got, with no
/// resolution. A relative path stays relative, with its `..` components. The
/// `config` file under the absolute path shows that the relative path names the
/// intended directory.
#[test]
fn path_reports_the_relative_argument_create_and_open_were_given() {
    let tmp = TmpDir::new("relpath");
    let absolute = tmp.path().join("repo");
    let relative = relative_to_cwd(&absolute);
    assert!(relative.is_relative(), "the test path is relative");

    let created = block_on(Repo::create(
        &relative,
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create through the relative path");
    assert_eq!(
        created.path(),
        relative.as_path(),
        "create stores the relative argument unchanged"
    );
    assert!(
        absolute.join("config").is_file(),
        "the relative path named the intended directory"
    );

    let opened = block_on(Repo::open(&relative)).expect("open through the relative path");
    assert_eq!(opened.mode(), RepoMode::Archive, "the repository opened");
    assert_eq!(
        opened.path(),
        relative.as_path(),
        "open stores the relative argument unchanged"
    );
}

/// `Repo::path` returns the `dir`-relative argument that `create_at` and
/// `open_at` got. Only that fd resolves the path.
#[test]
fn path_reports_the_dir_relative_argument_the_at_constructors_were_given() {
    let tmp = TmpDir::new("atpath");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let parent_fd = std::os::fd::AsFd::as_fd(&parent);

    let created = block_on(Repo::create_at(
        parent_fd,
        Path::new("repo"),
        CreateOptions::new(RepoMode::Bare),
    ))
    .expect("create_at");
    assert_eq!(
        created.path(),
        Path::new("repo"),
        "create_at stores the dir-relative argument unchanged"
    );
    assert!(
        tmp.path().join("repo").join("config").is_file(),
        "the dir-relative path named the intended directory"
    );

    let opened = block_on(Repo::open_at(parent_fd, Path::new("repo"))).expect("open_at");
    assert_eq!(
        opened.path(),
        Path::new("repo"),
        "open_at stores the dir-relative argument unchanged"
    );
}

#[test]
fn open_rejects_unsupported_repo_version() {
    let tmp = TmpDir::new("badver");
    let repo_path = tmp.path().join("repo");
    block_on(Repo::create(&repo_path, CreateOptions::new(RepoMode::Bare))).expect("create");
    std::fs::write(
        repo_path.join("config"),
        b"[core]\nrepo_version=2\nmode=bare\n",
    )
    .unwrap();
    let err = block_on(Repo::open(&repo_path)).unwrap_err();
    assert!(err.to_string().contains("version 2"), "got: {err}");
}

#[test]
fn open_missing_repo_is_io_error() {
    let tmp = TmpDir::new("missing");
    let err = block_on(Repo::open(&tmp.path().join("nope"))).unwrap_err();
    assert!(matches!(err, ostrya::Error::Io(_)));
}

#[cfg(target_os = "linux")]
#[test]
fn tool_operates_on_created_repo() {
    if !ostree_available() {
        eprintln!("skipping: ostree tool not on PATH");
        return;
    }
    let tmp = TmpDir::new("toolop");
    let repo_path = tmp.path().join("repo");
    block_on(Repo::create(
        &repo_path,
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create");

    let mode = Command::new("ostree")
        .arg(format!("--repo={}", repo_path.display()))
        .args(["config", "get", "core.mode"])
        .output()
        .expect("run ostree config get");
    assert!(mode.status.success(), "ostree config get failed: {mode:?}");
    assert_eq!(String::from_utf8_lossy(&mode.stdout).trim(), "archive-z2");

    // The `ostree` command accepts the repository for a write operation. A
    // commit of an empty tree succeeds, and this needs a well-formed layout.
    let src = tmp.path().join("tree");
    std::fs::create_dir_all(&src).unwrap();
    let commit = Command::new("ostree")
        .arg(format!("--repo={}", repo_path.display()))
        .args(["commit", "--branch=test", "--subject=x", "--orphan"])
        .arg(&src)
        .output()
        .expect("run ostree commit");
    assert!(
        commit.status.success(),
        "ostree commit failed: {}",
        String::from_utf8_lossy(&commit.stderr)
    );
}

/// `Repo::write_config` replaces `config` with an edited document and keeps
/// the mode of the file. A reopen reads the new values.
#[test]
fn write_config_replaces_the_document_and_keeps_the_mode() {
    let tmp = TmpDir::new("write-config");
    let repo_path = tmp.path().join("repo");
    let repo = block_on(Repo::create(
        &repo_path,
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create");

    let mut keyfile = repo.config().keyfile().clone();
    keyfile.set_string("core", "fsync", "false").expect("set");
    keyfile
        .set_string("remote \"origin\"", "url", "https://example.invalid/r")
        .expect("set");
    keyfile.set_string("core", "gone", "x").expect("set");
    assert!(keyfile.remove_key("core", "gone"));
    block_on(repo.write_config(&keyfile)).expect("write config");

    let config = repo_path.join("config");
    assert_eq!(
        std::fs::read_to_string(&config).expect("read config"),
        "[core]\nrepo_version=1\nmode=archive-z2\nfsync=false\n\n\
         [remote \"origin\"]\nurl=https://example.invalid/r\n"
    );
    assert_eq!(
        std::fs::metadata(&config).unwrap().permissions().mode() & 0o777,
        0o644,
        "the rewritten config keeps mode 0644"
    );

    // The handle that wrote the config keeps the config that it opened with. A
    // reopen reads the new config.
    assert!(repo.config().get::<repo::Fsync>().expect("fsync"));
    let reopened = block_on(Repo::open(&repo_path)).expect("reopen");
    assert!(!reopened.config().get::<repo::Fsync>().expect("fsync"));
    assert_eq!(
        reopened
            .config()
            .section::<remote::Group>("origin")
            .expect("the remote section")
            .get::<remote::Url>()
            .expect("url")
            .as_deref(),
        Some("https://example.invalid/r")
    );

    // The keyring of a remote goes with its section. `remove_remote_keyring`
    // deletes it.
    let keyring = repo_path.join("origin.trustedkeys.gpg");
    std::fs::write(&keyring, b"not a real keyring").unwrap();
    block_on(reopened.remove_remote_keyring("origin")).expect("remove keyring");
    assert!(!keyring.exists());
    // If the keyring is already absent, the removal succeeds.
    block_on(reopened.remove_remote_keyring("origin")).expect("remove keyring again");
}

/// `Repo::remove_remote_keyring` refuses a remote name that
/// `valid_remote_name` refuses, with `Error::InvalidInput`. The file that the
/// join of the name to the repository reaches stays. The call refuses the name
/// at its first poll, before it takes a lock.
#[test]
fn remove_remote_keyring_refuses_an_invalid_remote_name() {
    let tmp = TmpDir::new("remove-keyring-invalid");
    let outside = tmp.path().join("x.trustedkeys.gpg");
    std::fs::write(&outside, b"outside").unwrap();
    let repo = block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create");

    let err = block_on(repo.remove_remote_keyring("../x")).unwrap_err();
    assert!(
        matches!(&err, Error::InvalidInput(m) if m == "invalid remote name: ../x"),
        "{err:?}"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");

    let first = block_on(poll_once(repo.remove_remote_keyring("../x")));
    assert!(
        matches!(&first, Some(Err(Error::InvalidInput(m))) if m == "invalid remote name: ../x"),
        "{first:?}"
    );
    assert_eq!(std::fs::read(&outside).unwrap(), b"outside");
}

/// `Repo::remove_remote_keyring` removes a symlink at the keyring, and the
/// target of the link keeps its bytes.
#[test]
fn remove_remote_keyring_removes_a_symlink_and_keeps_its_target() {
    let tmp = TmpDir::new("remove-keyring-link");
    let target = tmp.path().join("target.gpg");
    std::fs::write(&target, b"target bytes").unwrap();
    let repo = block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create");
    let keyring = tmp.path().join("repo").join("origin.trustedkeys.gpg");
    std::os::unix::fs::symlink(&target, &keyring).unwrap();

    block_on(repo.remove_remote_keyring("origin")).expect("remove keyring");
    assert!(std::fs::symlink_metadata(&keyring).is_err());
    assert_eq!(std::fs::read(&target).unwrap(), b"target bytes");
}

/// Creates a `bare-user` repository `repo` under `tmp` and returns a
/// descriptor of `tmp`.
fn strict_fixture(tmp: &TmpDir) -> std::fs::File {
    block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::BareUser),
    ))
    .expect("create");
    std::fs::File::open(tmp.path()).unwrap()
}

/// Runs `open` on a new thread and waits at most 10 seconds for it, so that
/// an open that blocks fails the test.
fn open_in_time(
    open: impl FnOnce() -> ostrya::Result<Repo> + Send + 'static,
) -> ostrya::Result<Repo> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(open());
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the open returns in time")
}

/// The text that follows the path in the refusal of a symlink in a
/// repository.
const SYMLINK_TEXT: &str = "passes through a symlink; ostrya refuses a symlink in the repository";

/// Runs each open of the repository `repo` under `tmp`:
/// [`Repo::open_at`], [`Repo::open`], and [`Repo::open_at_strict`].
fn each_open(tmp: &TmpDir) -> [(&'static str, ostrya::Result<Repo>); 3] {
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let fd = parent.as_fd();
    [
        ("open_at", block_on(Repo::open_at(fd, Path::new("repo")))),
        ("open", block_on(Repo::open(&tmp.path().join("repo")))),
        (
            "open_at_strict",
            block_on(Repo::open_at_strict(fd, Path::new("repo"))),
        ),
    ]
}

/// Asserts that each open of the repository `repo` under `tmp` fails with
/// `Error::InvalidFormat` and the message `text`.
fn assert_each_open_invalid(tmp: &TmpDir, text: &str) {
    for (open, result) in each_open(tmp) {
        match result {
            Err(Error::InvalidFormat(m)) => assert_eq!(m, text, "{open}"),
            Err(other) => panic!("{open}: {other}"),
            Ok(_) => panic!("{open}: the open succeeds"),
        }
    }
}

/// Asserts that each open of the repository `repo` under `tmp` fails with
/// `Error::Io` of kind `NotFound` and the message `text`.
fn assert_each_open_not_found(tmp: &TmpDir, text: &str) {
    for (open, result) in each_open(tmp) {
        let err = io_error(result);
        assert_eq!(err.kind(), std::io::ErrorKind::NotFound, "{open}: {err}");
        assert_eq!(err.to_string(), text, "{open}");
    }
}

/// Each open refuses the mode `bare-split-xattrs` as an unknown mode.
#[test]
fn each_open_refuses_the_mode_bare_split_xattrs() {
    let tmp = TmpDir::new("split-xattrs-mode");
    strict_fixture(&tmp);
    let config = tmp.path().join("repo/config");
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("mode=bare-user\n"), "{text}");
    std::fs::write(
        &config,
        text.replace("mode=bare-user\n", "mode=bare-split-xattrs\n"),
    )
    .unwrap();

    assert_each_open_invalid(&tmp, "unknown repository mode 'bare-split-xattrs'");
}

/// Each open refuses a `config` that is a symlink, and the target keeps its
/// bytes.
#[test]
fn each_open_refuses_a_symlinked_config() {
    let tmp = TmpDir::new("link-config");
    strict_fixture(&tmp);
    let repo = tmp.path().join("repo");
    let real = tmp.path().join("real-config");
    std::fs::rename(repo.join("config"), &real).unwrap();
    let bytes = std::fs::read(&real).unwrap();
    std::os::unix::fs::symlink("../real-config", repo.join("config")).unwrap();

    assert_each_open_invalid(&tmp, &format!("config {SYMLINK_TEXT}"));
    assert_eq!(std::fs::read(&real).unwrap(), bytes);
}

/// Each open refuses a `config` that is a FIFO, and the open does not wait
/// for a writer.
#[test]
fn each_open_refuses_a_fifo_config() {
    let tmp = TmpDir::new("fifo-config");
    let parent = Arc::new(strict_fixture(&tmp));
    let repo = tmp.path().join("repo");
    std::fs::remove_file(repo.join("config")).unwrap();
    common::mkfifo(&repo.join("config"));

    for strict in [false, true] {
        let parent = Arc::clone(&parent);
        let err = open_in_time(move || {
            let fd = parent.as_fd();
            match strict {
                false => block_on(Repo::open_at(fd, Path::new("repo"))),
                true => block_on(Repo::open_at_strict(fd, Path::new("repo"))),
            }
        })
        .unwrap_err();
        match err {
            Error::InvalidFormat(m) => assert_eq!(m, "config is not a regular file", "{strict}"),
            other => panic!("{strict}: {other}"),
        }
    }
}

/// Each open refuses an `objects` that is a symlink, relative or absolute.
#[test]
fn each_open_refuses_a_symlinked_objects() {
    for absolute in [false, true] {
        let tmp = TmpDir::new("link-objects");
        strict_fixture(&tmp);
        let repo = tmp.path().join("repo");
        let real = tmp.path().join("real-objects");
        std::fs::rename(repo.join("objects"), &real).unwrap();
        let target = match absolute {
            false => PathBuf::from("../real-objects"),
            true => real.clone(),
        };
        std::os::unix::fs::symlink(&target, repo.join("objects")).unwrap();

        assert_each_open_invalid(&tmp, &format!("objects {SYMLINK_TEXT}"));
    }
}

/// Each open refuses an `objects` that is a file, and names a missing
/// `objects`.
#[test]
fn each_open_refuses_a_file_at_objects_and_names_a_missing_objects() {
    let tmp = TmpDir::new("file-objects");
    strict_fixture(&tmp);
    let objects = tmp.path().join("repo/objects");
    std::fs::remove_dir_all(&objects).unwrap();
    assert_each_open_not_found(&tmp, "objects does not exist");

    std::fs::write(&objects, b"x").unwrap();
    assert_each_open_invalid(&tmp, "objects is not a directory");
}

/// Each open names a missing `config`.
#[test]
fn open_names_a_missing_config() {
    let tmp = TmpDir::new("no-config");
    strict_fixture(&tmp);
    std::fs::remove_file(tmp.path().join("repo/config")).unwrap();
    assert_each_open_not_found(&tmp, "config does not exist");
}

/// An open refuses a root that is a file, and names the path as given.
#[test]
fn open_refuses_a_root_that_is_a_file() {
    let tmp = TmpDir::new("file-root");
    let path = tmp.path().join("repo");
    std::fs::write(&path, b"x").unwrap();
    for (open, result) in each_open(&tmp) {
        // `Repo::open` gets the full path, and the others get `repo`.
        let want = match open {
            "open" => format!("{} is not a directory", path.display()),
            _ => "repo is not a directory".to_owned(),
        };
        match result {
            Err(Error::InvalidFormat(m)) => assert_eq!(m, want, "{open}"),
            Err(other) => panic!("{open}: {other}"),
            Ok(_) => panic!("{open}: the open succeeds"),
        }
    }
}

/// An open follows a symlink in the path of the root, in each open mode.
#[test]
fn open_follows_a_symlink_at_the_root() {
    let tmp = TmpDir::new("link-root");
    let parent = strict_fixture(&tmp);
    std::os::unix::fs::symlink("repo", tmp.path().join("link")).unwrap();
    let fd = parent.as_fd();

    block_on(Repo::open(&tmp.path().join("link"))).expect("open");
    block_on(Repo::open_at(fd, Path::new("link"))).expect("open_at");
    block_on(Repo::open_at_strict(fd, Path::new("link"))).expect("open_at_strict");
}

/// Each open refuses a `config` over the cap of 1048576 bytes, with the text
/// of the cap.
#[test]
fn open_refuses_a_config_over_the_cap_with_the_cap_text() {
    let tmp = TmpDir::new("config-cap");
    strict_fixture(&tmp);
    let config = tmp.path().join("repo/config");
    let mut bytes = std::fs::read(&config).unwrap();
    bytes.resize(1024 * 1024 + 1, b'\n');
    std::fs::write(&config, &bytes).unwrap();
    assert_each_open_invalid(&tmp, "config is larger than its cap of 1048576 bytes");
}

/// A symlink at each directory of the layout fails the create before it
/// writes `config`. The target of the symlink stays empty.
#[test]
fn create_refuses_a_symlink_at_each_layout_directory() {
    let names = [
        "objects",
        "tmp",
        "tmp/cache",
        "refs",
        "refs/heads",
        "refs/remotes",
        "refs/mirrors",
        "state",
        "extensions",
    ];
    for name in names {
        let tmp = TmpDir::new("create-link");
        let repo = tmp.path().join("repo");
        let link = repo.join(name);
        std::fs::create_dir_all(link.parent().unwrap()).unwrap();
        let target = tmp.path().join("target");
        std::fs::create_dir(&target).unwrap();
        std::os::unix::fs::symlink(&target, &link).unwrap();

        let err = block_on(Repo::create(&repo, CreateOptions::new(RepoMode::BareUser)))
            .expect_err("the create refuses");
        match err {
            Error::InvalidFormat(m) => assert_eq!(m, format!("{name} {SYMLINK_TEXT}")),
            other => panic!("{name}: {other}"),
        }
        assert!(!repo.join("config").exists(), "{name}");
        assert!(entry_names(&target).is_empty(), "{name}");
    }
}

/// A file at a directory of the layout fails the create before it writes
/// `config`.
#[test]
fn create_refuses_a_file_at_a_layout_directory() {
    for name in ["state", "refs/heads"] {
        let tmp = TmpDir::new("create-file");
        let repo = tmp.path().join("repo");
        let file = repo.join(name);
        std::fs::create_dir_all(file.parent().unwrap()).unwrap();
        std::fs::write(&file, b"x").unwrap();

        let err = block_on(Repo::create(&repo, CreateOptions::new(RepoMode::Archive)))
            .expect_err("the create refuses");
        match err {
            Error::InvalidFormat(m) => assert_eq!(m, format!("{name} is not a directory")),
            other => panic!("{name}: {other}"),
        }
        assert!(!repo.join("config").exists(), "{name}");
    }
}

/// After a create, `tmp/` holds the directory `cache` and no other entry.
/// On a file system with `O_TMPFILE`, the temp file of `config` has no name,
/// so the test cannot find it there. On such a file system, the test checks
/// the other entries of `tmp/` alone.
#[test]
fn create_leaves_only_cache_in_tmp() {
    let tmp = TmpDir::new("create-temp");
    let repo = tmp.path().join("repo");
    block_on(Repo::create(&repo, CreateOptions::new(RepoMode::BareUser))).expect("create");
    assert_eq!(entry_names(&repo.join("tmp")), ["cache"]);
}

/// Asserts that `err` is `Error::InvalidFormat` with the message `<path>
/// <text>`. `path` is relative to the repository.
fn assert_invalid_at(err: &Error, path: &str, text: &str, what: &str) {
    match err {
        Error::InvalidFormat(m) => assert_eq!(m, &format!("{path} {text}"), "{what}"),
        other => panic!("{what}: {other}"),
    }
}

/// Each open mode refuses a metadata object that is a symlink.
#[test]
fn each_open_refuses_a_symlinked_metadata_object() {
    let tmp = TmpDir::new("symlinked-meta");
    let parent = strict_fixture(&tmp);
    let fanout = tmp.path().join("repo/objects/ab");
    std::fs::create_dir_all(&fanout).unwrap();
    let rest = "c".repeat(62);
    std::os::unix::fs::symlink("../../config", fanout.join(format!("{rest}.dirtree"))).unwrap();
    let checksum: ostrya::Checksum = format!("ab{rest}").parse().unwrap();
    let path = format!("objects/ab/{rest}.dirtree");

    let fd = std::os::fd::AsFd::as_fd(&parent);
    let plain = block_on(Repo::open_at(fd, Path::new("repo"))).unwrap();
    let strict = block_on(Repo::open_at_strict(fd, Path::new("repo"))).unwrap();
    for (what, repo) in [("open_at", plain), ("open_at_strict", strict)] {
        let err =
            block_on(repo.load_object_bytes(ostrya::ObjectType::DirTree, &checksum)).unwrap_err();
        assert_invalid_at(&err, &path, SYMLINK_TEXT, what);
        let err = block_on(repo.metadata_reader(ostrya::ObjectType::DirTree, &checksum))
            .err()
            .expect("the reader refuses the symlink");
        assert_invalid_at(&err, &path, SYMLINK_TEXT, what);
    }
}

/// Each open mode refuses each object whose fan-out directory `objects/<xx>`
/// is a symlink: a commit, a dirtree, a dirmeta, and a file, in `bare-user`
/// and in `bare`.
#[test]
fn each_open_refuses_a_symlinked_fanout() {
    use ostrya::ObjectType;

    for mode in ["bare-user", "bare"] {
        let tmp = TmpDir::new("symlinked-fanout");
        let status = Command::new("cp")
            .arg("-a")
            .arg(fixture_repo(mode))
            .arg(tmp.path().join("repo"))
            .status()
            .unwrap();
        assert!(status.success(), "cp -a of the {mode} fixture");
        let parent = std::fs::File::open(tmp.path()).unwrap();
        let fd = parent.as_fd();
        let plain = block_on(Repo::open_at(fd, Path::new("repo"))).unwrap();
        let strict = block_on(Repo::open_at_strict(fd, Path::new("repo"))).unwrap();
        // The commit of the fixture, its root dirtree and dirmeta, and the
        // first file that a walk of the tree finds.
        let commit = block_on(plain.list_objects())
            .unwrap()
            .into_iter()
            .find(|name| name.ty == ObjectType::Commit)
            .expect("the fixture holds a commit")
            .checksum;
        let (commit_obj, _) = block_on(plain.load_commit(&commit)).unwrap();
        let mut dirtree = commit_obj.root_dirtree;
        let file = loop {
            let tree = block_on(plain.load_dirtree(&dirtree)).unwrap();
            if let Some((_, file)) = tree.files.first() {
                break *file;
            }
            dirtree = tree.dirs.first().expect("the tree holds a file").1;
        };
        let objects = [
            (ObjectType::Commit, commit),
            (ObjectType::DirTree, commit_obj.root_dirtree),
            (ObjectType::DirMeta, commit_obj.root_dirmeta),
            (ObjectType::File, file),
        ];
        let repo_mode = plain.mode();
        for (ty, checksum) in objects {
            let hex = checksum.to_hex();
            let fanout = tmp.path().join("repo/objects").join(&hex[..2]);
            let moved = tmp.path().join("moved");
            std::fs::rename(&fanout, &moved).unwrap();
            std::os::unix::fs::symlink(&moved, &fanout).unwrap();
            let path = format!("objects/{}", ostrya::loose_path(&checksum, ty, repo_mode));

            for (open, repo) in [("open_at", &plain), ("open_at_strict", &strict)] {
                let what = format!("{mode} {open} {ty:?}");
                if ty == ObjectType::File {
                    let err = block_on(repo.load_file(&checksum)).err().unwrap();
                    assert_invalid_at(&err, &path, SYMLINK_TEXT, &what);
                } else {
                    let err = block_on(repo.load_object_bytes(ty, &checksum)).unwrap_err();
                    assert_invalid_at(&err, &path, SYMLINK_TEXT, &what);
                    let err = block_on(repo.metadata_reader(ty, &checksum))
                        .err()
                        .expect("the reader refuses the symlink");
                    assert_invalid_at(&err, &path, SYMLINK_TEXT, &what);
                }
            }

            std::fs::remove_file(&fanout).unwrap();
            std::fs::rename(&moved, &fanout).unwrap();
        }
    }
}

/// The reader of a regular file opens the object again, and follows no
/// symlink at `objects/<xx>`. A symlink that replaces `objects/<xx>` after
/// the load fails the reader, in each open mode.
#[test]
fn each_reader_refuses_a_fanout_symlinked_after_the_load() {
    use ostrya::ObjectType;

    for mode in ["bare-user", "bare"] {
        let tmp = TmpDir::new("reader-fanout");
        let status = Command::new("cp")
            .arg("-a")
            .arg(fixture_repo(mode))
            .arg(tmp.path().join("repo"))
            .status()
            .unwrap();
        assert!(status.success(), "cp -a of the {mode} fixture");
        let parent = std::fs::File::open(tmp.path()).unwrap();
        let fd = parent.as_fd();
        let plain = block_on(Repo::open_at(fd, Path::new("repo"))).unwrap();
        let strict = block_on(Repo::open_at_strict(fd, Path::new("repo"))).unwrap();
        let (strict_file, plain_file) = block_on(strict.list_objects())
            .unwrap()
            .into_iter()
            .filter(|name| name.ty == ObjectType::File)
            .find_map(|name| {
                let file = block_on(strict.load_file(&name.checksum)).unwrap();
                (!file.is_symlink())
                    .then(|| (file, block_on(plain.load_file(&name.checksum)).unwrap()))
            })
            .expect("the fixture holds a regular file");

        let hex = strict_file.checksum().to_hex();
        let fanout = tmp.path().join("repo/objects").join(&hex[..2]);
        let copy = tmp.path().join("copy");
        let status = Command::new("cp")
            .arg("-a")
            .arg(&fanout)
            .arg(&copy)
            .status()
            .unwrap();
        assert!(status.success(), "cp -a of objects/{}", &hex[..2]);
        std::fs::remove_dir_all(&fanout).unwrap();
        std::os::unix::fs::symlink(&copy, &fanout).unwrap();

        let path = format!(
            "objects/{}",
            ostrya::loose_path(strict_file.checksum(), ObjectType::File, plain.mode())
        );
        for (open, file) in [("open_at", &plain_file), ("open_at_strict", &strict_file)] {
            let err = block_on(file.reader())
                .err()
                .expect("the reader refuses the symlink");
            assert_invalid_at(&err, &path, SYMLINK_TEXT, &format!("{mode} {open}"));
        }
    }
}

/// Creates a repository `repo` of `mode` under `tmp` with one regular file
/// object. Returns the file object that a strict handle loaded, the same
/// object that a handle of the default open loaded, and the path of the
/// object file.
fn strict_reader_fixture(
    tmp: &TmpDir,
    mode: RepoMode,
) -> (ostrya::FileObject, ostrya::FileObject, PathBuf) {
    let repo = block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(mode),
    ))
    .expect("create");
    let checksum = block_on(async {
        let txn = repo.transaction().await.unwrap();
        let checksum = txn
            .write_regfile_inline(None, &ostrya::FileMeta::regular(0, 0, 0o644), b"payload\n")
            .await
            .unwrap();
        txn.commit().await.unwrap();
        checksum
    });
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let fd = parent.as_fd();
    let strict = block_on(Repo::open_at_strict(fd, Path::new("repo"))).unwrap();
    let plain = block_on(Repo::open_at(fd, Path::new("repo"))).unwrap();
    let strict_file = block_on(strict.load_file(&checksum)).unwrap();
    let plain_file = block_on(plain.load_file(&checksum)).unwrap();
    let path = tmp.path().join("repo/objects").join(ostrya::loose_path(
        &checksum,
        ostrya::ObjectType::File,
        mode,
    ));
    (strict_file, plain_file, path)
}

/// Returns the path of the object file `path` relative to the repository
/// `repo` under `tmp`.
fn repo_relative(tmp: &TmpDir, path: &Path) -> String {
    path.strip_prefix(tmp.path().join("repo"))
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// The reader of a regular file follows no symlink at the object path. A
/// symlink that replaces the object file after the load fails the reader, in
/// each open mode.
#[test]
fn each_reader_refuses_an_object_symlinked_after_the_load() {
    for mode in [RepoMode::Archive, RepoMode::BareUser] {
        let tmp = TmpDir::new("reader-object");
        let (strict_file, plain_file, path) = strict_reader_fixture(&tmp, mode);
        let outside = tmp.path().join("outside");
        std::fs::rename(&path, &outside).unwrap();
        std::os::unix::fs::symlink(&outside, &path).unwrap();

        let relative = repo_relative(&tmp, &path);
        for (open, file) in [("open_at", &plain_file), ("open_at_strict", &strict_file)] {
            let err = block_on(file.reader())
                .err()
                .expect("the reader refuses the symlink");
            assert_invalid_at(&err, &relative, SYMLINK_TEXT, &format!("{mode:?} {open}"));
        }
    }
}

/// The reader of a regular file refuses a FIFO that replaces the object file
/// after the load, in each open mode, and does not wait for a writer.
#[test]
fn each_reader_refuses_a_fifo_swapped_in_after_the_load() {
    for mode in [RepoMode::Archive, RepoMode::BareUser] {
        let tmp = TmpDir::new("reader-fifo");
        let (strict_file, plain_file, path) = strict_reader_fixture(&tmp, mode);
        std::fs::remove_file(&path).unwrap();
        common::mkfifo(&path);

        let relative = repo_relative(&tmp, &path);
        for (open, file) in [("open_at", plain_file), ("open_at_strict", strict_file)] {
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx.send(block_on(file.reader()).map(drop));
            });
            let timeout = std::time::Duration::from_secs(10);
            let result = match rx.recv_timeout(timeout) {
                Ok(result) => result,
                Err(_) => {
                    // A writer releases the blocked open, so the thread ends.
                    let _ = rustix::fs::open(
                        &path,
                        rustix::fs::OFlags::WRONLY
                            | rustix::fs::OFlags::NONBLOCK
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    );
                    let _ = rx.recv_timeout(timeout);
                    panic!("{mode:?} {open}: the reader waits on the FIFO");
                }
            };
            let err = result.expect_err("the reader refuses the FIFO");
            assert_invalid_at(
                &err,
                &relative,
                "is not a regular file",
                &format!("{mode:?} {open}"),
            );
        }
    }
}

/// Copies the fixture of `mode` to `repo` under `tmp`, and returns the
/// repository and its commit.
fn fixture_copy(tmp: &TmpDir, mode: &str) -> (Repo, ostrya::Checksum) {
    let status = Command::new("cp")
        .arg("-a")
        .arg(fixture_repo(mode))
        .arg(tmp.path().join("repo"))
        .status()
        .unwrap();
    assert!(status.success(), "cp -a of the {mode} fixture");
    let repo = block_on(Repo::open(&tmp.path().join("repo"))).unwrap();
    let commit = block_on(repo.list_objects())
        .unwrap()
        .into_iter()
        .find(|name| name.ty == ostrya::ObjectType::Commit)
        .expect("the fixture holds a commit")
        .checksum;
    (repo, commit)
}

/// Replaces the fan-out directory of `checksum` in `repo` under `tmp` with
/// a symlink to a copy of it, and returns its path relative to the
/// repository.
fn symlink_fanout(tmp: &TmpDir, checksum: &ostrya::Checksum) -> String {
    let fanout = format!("objects/{}", &checksum.to_hex()[..2]);
    let path = tmp.path().join("repo").join(&fanout);
    let moved = tmp.path().join("moved");
    std::fs::rename(&path, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    fanout
}

/// The listing of the objects, the device and inode cache, the resolve of an
/// abbreviated checksum, the presence check, the object sizes of a diff, and
/// a checkout each fail at a symlinked fan-out directory, and the error names
/// the path.
#[test]
fn the_object_reads_refuse_a_symlinked_fanout() {
    use ostrya::ObjectType;

    let tmp = TmpDir::new("fanout-reads");
    let (repo, commit) = fixture_copy(&tmp, "bare-user");
    let hex = commit.to_hex();
    let fanout = symlink_fanout(&tmp, &commit);
    let object = format!(
        "objects/{}",
        ostrya::loose_path(&commit, ObjectType::Commit, repo.mode())
    );

    let err = block_on(repo.list_objects()).unwrap_err();
    assert_invalid_at(&err, &fanout, SYMLINK_TEXT, "list_objects");
    let err = block_on(repo.devino_cache()).err().unwrap();
    assert_invalid_at(&err, &fanout, SYMLINK_TEXT, "devino_cache");
    for prefix in [&hex[..1], &hex[..2], &hex[..8]] {
        let err = block_on(repo.resolve_rev(prefix, false)).unwrap_err();
        assert_invalid_at(&err, &fanout, SYMLINK_TEXT, prefix);
    }
    let err = block_on(repo.has_object(ObjectType::Commit, &commit)).unwrap_err();
    assert_invalid_at(&err, &object, SYMLINK_TEXT, "has_object");
    let err = block_on(repo.diff_stats(&commit, &commit)).unwrap_err();
    assert_invalid_at(&err, &object, SYMLINK_TEXT, "diff_stats");
    let err = block_on(repo.commit_sizes(&commit)).unwrap_err();
    assert_invalid_at(&err, &object, SYMLINK_TEXT, "commit_sizes");

    let base = std::fs::File::open(tmp.path()).unwrap();
    for force_copy in [false, true] {
        let mut opts = ostrya::CheckoutOptions::new(ostrya::CheckoutMode::User);
        opts.force_copy = force_copy;
        let err = block_on(repo.checkout_at(&mut opts, base.as_fd(), Path::new("dest"), &commit))
            .unwrap_err();
        assert_invalid_at(&err, &object, SYMLINK_TEXT, "checkout");
    }
}

/// The listing of the objects and the resolve of an abbreviated checksum fail
/// at an entry of two hexadecimal characters in `objects/` that is not a
/// directory.
#[test]
fn the_object_reads_refuse_a_file_at_a_fanout() {
    let tmp = TmpDir::new("fanout-file");
    let (repo, _) = fixture_copy(&tmp, "bare-user");
    let free = (0..=255u8)
        .map(|b| format!("{b:02x}"))
        .find(|name| !tmp.path().join("repo/objects").join(name).exists())
        .expect("a free fan-out name");
    std::fs::write(tmp.path().join("repo/objects").join(&free), b"").unwrap();
    let fanout = format!("objects/{free}");

    let err = block_on(repo.list_objects()).unwrap_err();
    assert_invalid_at(&err, &fanout, "is not a directory", "list_objects");
    let err = block_on(repo.devino_cache()).err().unwrap();
    assert_invalid_at(&err, &fanout, "is not a directory", "devino_cache");
    let err = block_on(repo.resolve_rev(&free, false)).unwrap_err();
    assert_invalid_at(&err, &fanout, "is not a directory", "resolve_rev");
}

/// The presence check gives `false` for an object whose fan-out directory
/// is absent, and `true` for a symlink content object of a `bare`
/// repository.
#[test]
fn has_object_sees_an_absent_fanout_and_a_symlink_object() {
    use ostrya::ObjectType;

    let tmp = TmpDir::new("has-object");
    let repo = block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::Bare),
    ))
    .unwrap();
    let absent: ostrya::Checksum = "ab".repeat(32).parse().unwrap();
    assert!(!block_on(repo.has_object(ObjectType::File, &absent)).unwrap());

    let owner = std::fs::metadata(tmp.path()).unwrap();
    let link = block_on(async {
        let txn = repo.transaction().await.unwrap();
        let link = txn
            .write_symlink(
                "target",
                &ostrya::FileMeta::regular(
                    std::os::unix::fs::MetadataExt::uid(&owner),
                    std::os::unix::fs::MetadataExt::gid(&owner),
                    0o777,
                ),
                None,
            )
            .await
            .unwrap();
        txn.commit().await.unwrap();
        link
    });
    let path = tmp.path().join("repo/objects").join(ostrya::loose_path(
        &link,
        ObjectType::File,
        RepoMode::Bare,
    ));
    assert!(std::fs::symlink_metadata(&path).unwrap().is_symlink());
    assert!(block_on(repo.has_object(ObjectType::File, &link)).unwrap());
    let file = block_on(repo.load_file(&link)).unwrap();
    assert_eq!(
        file.kind,
        ostrya::FileKind::Symlink {
            target: "target".to_owned()
        }
    );
}

/// The load of a `bare-user` symlink object refuses a content of more than
/// 65536 bytes, and does not truncate it.
#[test]
fn a_bare_user_symlink_object_over_its_cap_fails_the_load() {
    use ostrya::ObjectType;

    let tmp = TmpDir::new("bare-user-link-cap");
    let repo = block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::BareUser),
    ))
    .unwrap();
    let link = block_on(async {
        let txn = repo.transaction().await.unwrap();
        let link = txn
            .write_symlink("target", &ostrya::FileMeta::regular(0, 0, 0o777), None)
            .await
            .unwrap();
        txn.commit().await.unwrap();
        link
    });
    let relative = format!(
        "objects/{}",
        ostrya::loose_path(&link, ObjectType::File, RepoMode::BareUser)
    );
    let path = tmp.path().join("repo").join(&relative);
    let mut perms = std::fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o644);
    std::fs::set_permissions(&path, perms).unwrap();

    // The write keeps the inode, so the object keeps its `user.ostreemeta`.
    std::fs::write(&path, vec![b'a'; 65536]).unwrap();
    let file = block_on(repo.load_file(&link)).unwrap();
    assert_eq!(
        file.kind,
        ostrya::FileKind::Symlink {
            target: "a".repeat(65536)
        }
    );
    std::fs::write(&path, vec![b'a'; 65537]).unwrap();
    let err = block_on(repo.load_file(&link)).unwrap_err();
    assert_invalid_at(
        &err,
        &relative,
        "is larger than its cap of 65536 bytes",
        "load_file",
    );
}

/// The read of the state of a commit, and so the load of a commit, refuses a
/// symlink at `state`.
#[test]
fn the_commit_state_refuses_a_symlinked_state() {
    let tmp = TmpDir::new("state-symlink");
    let (repo, commit) = fixture_copy(&tmp, "bare-user");
    let state = tmp.path().join("repo/state");
    let moved = tmp.path().join("moved");
    std::fs::create_dir_all(&state).unwrap();
    std::fs::rename(&state, &moved).unwrap();
    std::os::unix::fs::symlink(&moved, &state).unwrap();
    let marker = format!("state/{}.commitpartial", commit.to_hex());

    let err = block_on(repo.commit_state(&commit)).unwrap_err();
    assert_invalid_at(&err, &marker, SYMLINK_TEXT, "commit_state");
    let err = block_on(repo.load_commit(&commit)).unwrap_err();
    assert_invalid_at(&err, &marker, SYMLINK_TEXT, "load_commit");
}

/// The begin of a transaction refuses a symlink at `tmp` and at
/// `tmp/cache`, and makes each of them that is absent.
#[test]
fn a_transaction_refuses_a_symlinked_tmp() {
    let tmp = TmpDir::new("tmp-symlink");
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::BareUser))).unwrap();
    for name in ["tmp", "tmp/cache"] {
        let target = path.join(name);
        let moved = tmp.path().join("moved");
        std::fs::rename(&target, &moved).unwrap();
        std::os::unix::fs::symlink(&moved, &target).unwrap();
        let repo = block_on(Repo::open(&path)).unwrap();
        let err = block_on(repo.transaction()).err().unwrap();
        assert_invalid_at(&err, name, SYMLINK_TEXT, name);
        std::fs::remove_file(&target).unwrap();
        std::fs::rename(&moved, &target).unwrap();
    }

    std::fs::remove_dir_all(path.join("tmp")).unwrap();
    let repo = block_on(Repo::open(&path)).unwrap();
    drop(block_on(repo.transaction()).unwrap());
    assert!(path.join("tmp/cache").is_dir());
}

/// Each begin of a transaction on one handle opens `tmp` again. A `tmp`
/// that is removed after a transaction comes back at the next begin, with
/// `tmp/cache`. A symlink that replaces `tmp` after a transaction fails the
/// next begin.
#[test]
fn each_begin_opens_tmp_again() {
    let tmp = TmpDir::new("tmp-again");
    let path = tmp.path().join("repo");
    let repo = block_on(Repo::create(&path, CreateOptions::new(RepoMode::BareUser))).unwrap();
    block_on(async { repo.transaction().await.unwrap().commit().await.unwrap() });

    std::fs::remove_dir_all(path.join("tmp")).unwrap();
    block_on(async { repo.transaction().await.unwrap().commit().await.unwrap() });
    assert!(path.join("tmp/cache").is_dir());

    let moved = tmp.path().join("moved");
    std::fs::rename(path.join("tmp"), &moved).unwrap();
    std::os::unix::fs::symlink(&moved, path.join("tmp")).unwrap();
    let err = block_on(repo.transaction()).err().unwrap();
    assert_invalid_at(&err, "tmp", SYMLINK_TEXT, "tmp");
}

/// Returns the error number `ELOOP`.
fn eloop() -> i32 {
    rustix::io::Errno::LOOP.raw_os_error()
}

/// Asserts that `got` is `want`: the same variant and the same path, or for a
/// descriptor, the same shared descriptor.
fn assert_same_dir(got: Option<&RemotesDir>, want: &RemotesDir) {
    match (got, want) {
        (Some(RemotesDir::Path(a)), RemotesDir::Path(b)) => assert_eq!(a, b),
        (Some(RemotesDir::InRepo(a)), RemotesDir::InRepo(b)) => assert_eq!(a, b),
        (Some(RemotesDir::Fd(a)), RemotesDir::Fd(b)) => assert!(Arc::ptr_eq(a, b)),
        (got, want) => panic!("got {got:?}, want {want:?}"),
    }
}

/// Returns a descriptor of a new directory `name` under `tmp`.
fn scratch_dir_fd(tmp: &TmpDir, name: &str) -> OwnedFd {
    let path = tmp.path().join(name);
    std::fs::create_dir(&path).unwrap();
    std::fs::File::open(&path).unwrap().into()
}

/// Returns the value of `[ex-ostrya] remotes-config-dir` in the `config` of
/// the repository at `path`.
fn remotes_config_dir_key(path: &Path) -> Option<String> {
    let repo = block_on(Repo::open(path)).expect("open");
    repo.config()
        .keyfile()
        .get_string("ex-ostrya", "remotes-config-dir")
        .unwrap()
}

/// The handle keeps the remotes directory of the options, in each form,
/// through each setter, and through `open` and `open_at`.
#[test]
fn open_keeps_the_remotes_dir_of_the_options() {
    let tmp = TmpDir::new("rdopen");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    block_on(Repo::create(
        &tmp.path().join("repo"),
        CreateOptions::new(RepoMode::Archive),
    ))
    .expect("create");
    let values = [
        RemotesDir::path(tmp.path().join("remotes.d")),
        RemotesDir::InRepo(PathBuf::from("remotes.d")),
        RemotesDir::from(scratch_dir_fd(&tmp, "scratch")),
    ];
    for value in &values {
        for opts in [
            OpenOptions::new().remotes_dir(value.clone()),
            OpenOptions::new().default_remotes_dir(value.clone()),
        ] {
            let opened = block_on(opts.open(&tmp.path().join("repo"))).expect("open");
            assert_same_dir(opened.remotes_dir(), value);
            let opened =
                block_on(opts.open_at(parent.as_fd(), Path::new("repo"))).expect("open_at");
            assert_same_dir(opened.remotes_dir(), value);
        }
    }
}

/// `remotes_dir` comes before `default_remotes_dir`, in either call order.
#[test]
fn open_selects_remotes_dir_before_the_default() {
    let tmp = TmpDir::new("rdorder");
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let chosen = RemotesDir::path(tmp.path().join("chosen.d"));
    let default = RemotesDir::path(tmp.path().join("default.d"));
    for opts in [
        OpenOptions::new()
            .remotes_dir(chosen.clone())
            .default_remotes_dir(default.clone()),
        OpenOptions::new()
            .default_remotes_dir(default.clone())
            .remotes_dir(chosen.clone()),
    ] {
        let opened = block_on(opts.open(&path)).expect("open");
        assert_same_dir(opened.remotes_dir(), &chosen);
    }
}

/// An open or a create with no remotes directory value gives a handle with
/// no remotes directory.
#[test]
fn open_with_no_remotes_dir_gives_none() {
    let tmp = TmpDir::new("rdnone");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let path = tmp.path().join("repo");
    let created =
        block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    assert!(created.remotes_dir().is_none());
    let repo = Path::new("repo");
    for opened in [
        block_on(Repo::open(&path)),
        block_on(Repo::open_at(parent.as_fd(), repo)),
        block_on(OpenOptions::new().open(&path)),
        block_on(OpenOptions::new().open_at(parent.as_fd(), repo)),
        block_on(Repo::open_at_strict(parent.as_fd(), repo)),
    ] {
        assert!(opened.expect("open").remotes_dir().is_none());
    }
}

/// An open with a remotes directory that does not exist succeeds and creates
/// nothing. A value that is not valid UTF-8 opens too.
#[test]
fn open_takes_an_absent_remotes_dir_and_creates_nothing() {
    let tmp = TmpDir::new("rdabsent");
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let absent = tmp.path().join("absent").join("remotes.d");
    for value in [
        RemotesDir::path(&absent),
        RemotesDir::InRepo(PathBuf::from("absent.d")),
        RemotesDir::path(tmp.path().join(OsStr::from_bytes(b"\xff"))),
    ] {
        let opened = block_on(OpenOptions::new().remotes_dir(value.clone()).open(&path))
            .expect("open with an absent remotes directory");
        assert_same_dir(opened.remotes_dir(), &value);
        assert!(opened.config().sections::<remote::Group>().next().is_none());
    }
    assert!(!tmp.path().join("absent").exists());
    assert!(!path.join("absent.d").exists());
}

/// The values that an open and a create refuse: an empty path, a path that
/// holds a NUL byte, a relative path, an absolute in-repository path, and an
/// in-repository path with a `..` component.
fn refused_values() -> [RemotesDir; 8] {
    [
        RemotesDir::path(""),
        RemotesDir::InRepo(PathBuf::new()),
        RemotesDir::path("/remotes\0.d"),
        RemotesDir::InRepo(PathBuf::from("remotes\0.d")),
        RemotesDir::InRepo(PathBuf::from("/abs/remotes.d")),
        RemotesDir::path("rel.d"),
        RemotesDir::InRepo(PathBuf::from("../x")),
        RemotesDir::InRepo(PathBuf::from("a/../b")),
    ]
}

/// An open refuses an empty path, a path that holds a NUL byte, a relative
/// path, an absolute in-repository path, and an in-repository path with a
/// `..` component in each setter, with `Error::InvalidInput`. An absolute
/// path with a `..` component opens.
#[test]
fn open_refuses_an_empty_nul_or_absolute_in_repo_remotes_dir() {
    let tmp = TmpDir::new("rdrefopen");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    for value in refused_values() {
        for opts in [
            OpenOptions::new().remotes_dir(value.clone()),
            OpenOptions::new().default_remotes_dir(value.clone()),
            OpenOptions::new()
                .remotes_dir(RemotesDir::path(tmp.path().join("ok.d")))
                .default_remotes_dir(value.clone()),
        ] {
            let err = block_on(opts.open(&path)).expect_err("open refuses");
            assert!(matches!(err, Error::InvalidInput(_)), "{value:?}: {err}");
            let err = block_on(opts.open_at(parent.as_fd(), Path::new("repo")))
                .expect_err("open_at refuses");
            assert!(matches!(err, Error::InvalidInput(_)), "{value:?}: {err}");
        }
    }
    let dotted = RemotesDir::path(tmp.path().join("repo").join("..").join("dotted.d"));
    let opened = block_on(OpenOptions::new().remotes_dir(dotted.clone()).open(&path))
        .expect("an absolute path with `..` opens");
    assert_same_dir(opened.remotes_dir(), &dotted);
}

/// A create refuses an empty path, a path that holds a NUL byte, an absolute
/// in-repository path, and a path that is not valid UTF-8, with
/// `Error::InvalidInput`, and writes nothing.
#[test]
fn create_refuses_a_bad_remotes_dir_and_writes_nothing() {
    let tmp = TmpDir::new("rdrefcreate");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let mut values = refused_values().to_vec();
    values.push(RemotesDir::path(OsStr::from_bytes(b"\xff")));
    values.push(RemotesDir::InRepo(PathBuf::from(OsStr::from_bytes(
        b"\xff",
    ))));
    for value in values {
        let opts = CreateOptions::new(RepoMode::Archive).remotes_dir(value.clone());
        let err = block_on(opts.create(&tmp.path().join("repo"))).expect_err("create refuses");
        assert!(matches!(err, Error::InvalidInput(_)), "{value:?}: {err}");
        let err = block_on(opts.create_at(parent.as_fd(), Path::new("repo")))
            .expect_err("create_at refuses");
        assert!(matches!(err, Error::InvalidInput(_)), "{value:?}: {err}");
        assert!(!tmp.path().join("repo").exists(), "{value:?}");
    }
}

/// A create writes `[ex-ostrya] remotes-config-dir` in the form of the value,
/// and the handle holds the value as given. A create refuses a relative
/// path, and writes nothing.
#[test]
fn create_writes_the_remotes_config_dir_key() {
    let tmp = TmpDir::new("rdkey");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let absolute = tmp.path().join("remotes.d");
    let relative = PathBuf::from("ostrya-test-relative-remotes.d");
    let cwd = std::env::current_dir().expect("current dir");
    let cases = [
        (
            "abs",
            RemotesDir::path(&absolute),
            Some(absolute.to_str().unwrap().to_owned()),
        ),
        (
            "inrepo",
            RemotesDir::InRepo(PathBuf::from("etc/remotes.d")),
            Some("etc/remotes.d".to_owned()),
        ),
        ("fd", RemotesDir::from(scratch_dir_fd(&tmp, "fd.d")), None),
    ];
    for (name, value, expected) in cases {
        let opts = CreateOptions::new(RepoMode::Archive).remotes_dir(value.clone());
        let created = block_on(opts.create(&tmp.path().join(name))).expect("create");
        assert_same_dir(created.remotes_dir(), &value);
        assert_eq!(
            remotes_config_dir_key(&tmp.path().join(name)),
            expected,
            "{name}"
        );

        let at = format!("{name}-at");
        let created = block_on(opts.create_at(parent.as_fd(), Path::new(&at))).expect("create_at");
        assert_same_dir(created.remotes_dir(), &value);
        assert_eq!(
            remotes_config_dir_key(&tmp.path().join(&at)),
            expected,
            "{at}"
        );
    }
    let opts = CreateOptions::new(RepoMode::Archive).remotes_dir(RemotesDir::path(&relative));
    let err = block_on(opts.create(&tmp.path().join("rel"))).expect_err("create refuses");
    assert!(matches!(err, Error::InvalidInput(_)), "{err}");
    assert!(!tmp.path().join("rel").exists());
    assert!(
        !cwd.join(&relative).exists(),
        "the create writes no remotes directory"
    );

    let bytes = std::fs::read(tmp.path().join("abs").join("config")).unwrap();
    let expected = format!(
        "[core]\nrepo_version=1\nmode=archive-z2\n\n[ex-ostrya]\nremotes-config-dir={}\n",
        absolute.display()
    );
    assert_eq!(bytes, expected.as_bytes());
    let bytes = std::fs::read(tmp.path().join("fd").join("config")).unwrap();
    assert_eq!(bytes, b"[core]\nrepo_version=1\nmode=archive-z2\n");
}

/// A create writes a key value with a leading space, an inner space, and a
/// backslash, and the `config` of the repository gives back the same text.
#[test]
fn create_writes_a_key_value_that_reads_back() {
    let tmp = TmpDir::new("rdescape");
    let path = tmp.path().join("repo");
    let text = " my remotes\\d";
    let opts =
        CreateOptions::new(RepoMode::Archive).remotes_dir(RemotesDir::InRepo(PathBuf::from(text)));
    block_on(opts.create(&path)).expect("create");
    assert_eq!(remotes_config_dir_key(&path).as_deref(), Some(text));
}

/// Writes the file `name` with `text` in the directory `dir`, and creates
/// the directory if it is absent.
fn write_conf(dir: &Path, name: &str, text: &str) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join(name), text).unwrap();
}

/// Returns the text of a `.conf` file with one remote `name`.
fn remote_text(name: &str) -> String {
    format!("[remote \"{name}\"]\nurl=https://example.com/{name}\n")
}

/// Creates an archive repository at `path` whose `config` ends with
/// `[ex-ostrya] remotes-config-dir=` and `value`.
fn create_with_key(path: &Path, value: &str) {
    block_on(Repo::create(path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let mut config = std::fs::read_to_string(path.join("config")).unwrap();
    config.push_str(&format!("\n[ex-ostrya]\nremotes-config-dir={value}\n"));
    std::fs::write(path.join("config"), config).unwrap();
}

/// Returns the names of the remotes of `repo`.
fn remote_names(repo: &Repo) -> Vec<String> {
    repo.config()
        .sections::<remote::Group>()
        .map(|s| s.name())
        .map(str::to_owned)
        .collect()
}

/// Asserts that `result` is an `Error::InvalidFormat` whose message holds
/// `part`.
fn assert_invalid_format(result: ostrya::Result<Repo>, part: &str) {
    match result {
        Err(Error::InvalidFormat(m)) => assert!(m.contains(part), "{m:?} lacks {part:?}"),
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the open succeeds"),
    }
}

/// Returns the `std::io::Error` of an `Error::Io` result.
fn io_error(result: ostrya::Result<Repo>) -> std::io::Error {
    match result {
        Err(Error::Io(e)) => e,
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the open succeeds"),
    }
}

/// Returns `true` if the test runs as root, which reads each file whatever
/// its mode.
fn is_root() -> bool {
    rustix::process::geteuid().is_root()
}

/// The open selects the option, then the key, then the default, and reads
/// the remotes of the selected directory alone.
#[test]
fn open_selects_the_option_then_the_key_then_the_default() {
    let tmp = TmpDir::new("rdselect");
    let path = tmp.path().join("repo");
    let option = tmp.path().join("option.d");
    let default = tmp.path().join("default.d");
    create_with_key(&path, "key.d");
    write_conf(&option, "o.conf", &remote_text("option"));
    write_conf(&path.join("key.d"), "k.conf", &remote_text("key"));
    write_conf(&default, "d.conf", &remote_text("default"));

    let opened = block_on(
        OpenOptions::new()
            .remotes_dir(RemotesDir::path(&option))
            .default_remotes_dir(RemotesDir::path(&default))
            .open(&path),
    )
    .expect("open");
    assert_same_dir(opened.remotes_dir(), &RemotesDir::path(&option));
    assert_eq!(remote_names(&opened), ["option"]);

    let opened = block_on(
        OpenOptions::new()
            .default_remotes_dir(RemotesDir::path(&default))
            .open(&path),
    )
    .expect("open");
    assert_same_dir(
        opened.remotes_dir(),
        &RemotesDir::InRepo(PathBuf::from("key.d")),
    );
    assert_eq!(remote_names(&opened), ["key"]);

    let plain = tmp.path().join("plain");
    block_on(Repo::create(&plain, CreateOptions::new(RepoMode::Archive))).expect("create");
    let opened = block_on(
        OpenOptions::new()
            .default_remotes_dir(RemotesDir::path(&default))
            .open(&plain),
    )
    .expect("open");
    assert_same_dir(opened.remotes_dir(), &RemotesDir::path(&default));
    assert_eq!(remote_names(&opened), ["default"]);

    let opened = block_on(Repo::open(&plain)).expect("open");
    assert!(opened.remotes_dir().is_none());
    assert!(remote_names(&opened).is_empty());
}

/// An absolute value of the key gives a path, and a relative value a path in
/// the repository, also through `open_at` from another directory.
#[test]
fn open_reads_the_key_as_a_path_or_a_path_in_the_repository() {
    let tmp = TmpDir::new("rdkeyread");
    let absolute = tmp.path().join("abs.d");
    write_conf(&absolute, "a.conf", &remote_text("abs"));
    let path = tmp.path().join("abs");
    create_with_key(&path, absolute.to_str().unwrap());
    let opened = block_on(Repo::open(&path)).expect("open");
    assert_same_dir(opened.remotes_dir(), &RemotesDir::path(&absolute));
    assert_eq!(remote_names(&opened), ["abs"]);

    let path = tmp.path().join("rel");
    create_with_key(&path, "etc/remotes.d");
    write_conf(&path.join("etc/remotes.d"), "r.conf", &remote_text("rel"));
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let opened = block_on(Repo::open_at(parent.as_fd(), Path::new("rel"))).expect("open_at");
    assert_same_dir(
        opened.remotes_dir(),
        &RemotesDir::InRepo(PathBuf::from("etc/remotes.d")),
    );
    assert_eq!(remote_names(&opened), ["rel"]);
}

/// The open refuses an empty value of the key, also when an option comes
/// before the key.
#[test]
fn open_refuses_an_empty_key() {
    let tmp = TmpDir::new("rdkeyempty");
    let path = tmp.path().join("repo");
    create_with_key(&path, "");
    assert_invalid_format(block_on(Repo::open(&path)), "is empty");
    assert_invalid_format(
        block_on(
            OpenOptions::new()
                .remotes_dir(RemotesDir::path(tmp.path().join("r.d")))
                .open(&path),
        ),
        "is empty",
    );
}

/// The open refuses a relative value of the key with a `..` component, with
/// `Error::InvalidFormat`, also when an option comes before the key. An
/// absolute value with a `..` component opens.
#[test]
fn open_refuses_a_dot_dot_in_the_key() {
    let tmp = TmpDir::new("rdkeydotdot");
    for (name, value) in [("up", "../remotes.d"), ("inner", "a/../b")] {
        let path = tmp.path().join(name);
        create_with_key(&path, value);
        assert_invalid_format(block_on(Repo::open(&path)), "has a `..` component");
        assert_invalid_format(
            block_on(
                OpenOptions::new()
                    .remotes_dir(RemotesDir::path(tmp.path().join("r.d")))
                    .open(&path),
            ),
            "has a `..` component",
        );
    }
    let path = tmp.path().join("abs");
    let dir = tmp.path().join("abs").join("..").join("abs.d");
    write_conf(&dir, "a.conf", &remote_text("abs"));
    create_with_key(&path, dir.to_str().unwrap());
    let opened = block_on(Repo::open(&path)).expect("open");
    assert_eq!(remote_names(&opened), ["abs"]);
}

/// The open follows a symlink at an in-repository remotes directory and at a
/// component of its path, also to a directory outside the repository.
#[test]
fn open_follows_a_symlinked_in_repo_remotes_dir() {
    let tmp = TmpDir::new("rdinrepolink");
    let outside = tmp.path().join("outside.d");
    write_conf(&outside, "o.conf", &remote_text("outside"));
    let path = tmp.path().join("leaf");
    create_with_key(&path, "remotes.d");
    std::os::unix::fs::symlink(&outside, path.join("remotes.d")).unwrap();
    let opened = block_on(Repo::open(&path)).expect("open");
    assert_eq!(remote_names(&opened), ["outside"]);

    let path = tmp.path().join("component");
    create_with_key(&path, "etc/remotes.d");
    std::os::unix::fs::symlink(tmp.path(), path.join("etc")).unwrap();
    std::fs::rename(&outside, tmp.path().join("remotes.d")).unwrap();
    let opened = block_on(Repo::open(&path)).expect("open");
    assert_eq!(remote_names(&opened), ["outside"]);
}

/// The strict open reads no key and no remotes directory.
#[test]
fn the_strict_open_reads_no_key() {
    let tmp = TmpDir::new("rdstrict");
    let path = tmp.path().join("repo");
    create_with_key(&path, "remotes.d");
    write_conf(&path.join("remotes.d"), "bad.conf", "not a key file\n");
    let parent = std::fs::File::open(tmp.path()).unwrap();
    let strict =
        block_on(Repo::open_at_strict(parent.as_fd(), Path::new("repo"))).expect("strict open");
    assert!(strict.remotes_dir().is_none());
    assert!(remote_names(&strict).is_empty());
    assert_invalid_format(
        block_on(Repo::open_at(parent.as_fd(), Path::new("repo"))),
        "bad.conf",
    );

    // A key that the open refuses does not stop the strict open.
    let empty = tmp.path().join("empty");
    create_with_key(&empty, "");
    let strict =
        block_on(Repo::open_at_strict(parent.as_fd(), Path::new("empty"))).expect("strict open");
    assert!(strict.remotes_dir().is_none());
    assert_invalid_format(
        block_on(Repo::open_at(parent.as_fd(), Path::new("empty"))),
        "remotes-config-dir",
    );
}

/// The remotes of `config` come first, then the remotes of each file in the
/// byte order of the file names. Two groups of one name in one file give one
/// remote.
#[test]
fn open_lists_remotes_in_source_order() {
    let tmp = TmpDir::new("rdlist");
    let path = tmp.path().join("repo");
    create_with_key(&path, "remotes.d");
    let mut config = std::fs::read_to_string(path.join("config")).unwrap();
    config.push_str(&format!("\n{}", remote_text("main")));
    std::fs::write(path.join("config"), config).unwrap();
    let dir = path.join("remotes.d");
    write_conf(&dir, "b.conf", &remote_text("b"));
    write_conf(
        &dir,
        "a.conf",
        &format!(
            "{}\n{}\n[remote \"a2\"]\nurl=https://example.com/second\n",
            remote_text("a2"),
            remote_text("a1")
        ),
    );
    write_conf(&dir, "C.conf", &remote_text("upper"));
    write_conf(&dir, ".x.conf", &remote_text("hidden"));

    let opened = block_on(Repo::open(&path)).expect("open");
    assert_eq!(
        remote_names(&opened),
        ["main", "hidden", "upper", "a2", "a1", "b"]
    );
    let a2 = opened.config().section::<remote::Group>("a2").unwrap();
    assert_eq!(
        a2.get::<remote::Url>().unwrap().as_deref(),
        Some("https://example.com/second")
    );
    assert_eq!(a2.source(), ostrya::RemoteSource::File("a.conf"));
    assert_eq!(
        opened
            .config()
            .section::<remote::Group>("main")
            .unwrap()
            .source(),
        ostrya::RemoteSource::Config
    );
}

/// A remote of a `.conf` file of the remotes directory that the open options
/// give is a section of the remote group: a typed read gives its keys, and
/// its source is the file. The `config` of the repository does not hold it.
#[test]
fn a_remote_of_a_conf_file_is_a_section() {
    let tmp = TmpDir::new("rdsection");
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let dir = tmp.path().join("remotes.d");
    write_conf(
        &dir,
        "a.conf",
        "[remote \"a2\"]\nurl=https://example.com/second\ngpg-verify=false\n\
         tls-ca-path=ca.pem\n",
    );
    let opened = block_on(
        OpenOptions::new()
            .remotes_dir(RemotesDir::path(&dir))
            .open(&path),
    )
    .expect("open");
    let config = opened.config();
    let a2 = config
        .section::<remote::Group>("a2")
        .expect("the remote a2");
    assert_eq!(a2.name(), "a2");
    assert_eq!(a2.source(), ostrya::RemoteSource::File("a.conf"));
    assert_eq!(
        a2.get::<remote::Url>().unwrap().as_deref(),
        Some("https://example.com/second")
    );
    assert!(!a2.get::<remote::GpgVerify>().unwrap());
    assert_eq!(
        a2.get::<remote::TlsCaPath>()
            .unwrap()
            .as_ref()
            .map(ostrya::config::ConfigPath::as_str),
        Some("ca.pem")
    );
    assert!(!config.keyfile().has_group("remote \"a2\""));
    assert_eq!(remote_names(&opened), ["a2"]);
}

/// The open skips each entry whose name does not end in `.conf` and each
/// entry that is not a regular file after a symlink, and reads no
/// subdirectory. A symlink to a FIFO and a symlink to a socket are skipped
/// with no block.
#[test]
fn open_skips_entries_that_are_not_conf_files() {
    let tmp = TmpDir::new("rdskip");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    for name in ["x.CONF", "x.conf~", "x.conf.swp", "noconf"] {
        write_conf(&dir, name, "not a key file\n");
    }
    std::fs::create_dir(dir.join("d.conf")).unwrap();
    write_conf(&dir.join("sub"), "in.conf", "not a key file\n");
    std::os::unix::fs::symlink("sub", dir.join("linkdir.conf")).unwrap();
    std::os::unix::fs::symlink("absent", dir.join("dangling.conf")).unwrap();
    common::mkfifo(&dir.join("f.conf"));
    // The path of a socket has a short length limit, so the bind uses a short
    // path and a rename moves the socket into place.
    let short = tmp.path().join("s");
    let _socket = std::os::unix::net::UnixListener::bind(&short).unwrap();
    std::fs::rename(&short, dir.join("s.conf")).unwrap();
    std::os::unix::fs::symlink("f.conf", dir.join("linkfifo.conf")).unwrap();
    std::os::unix::fs::symlink("s.conf", dir.join("linksocket.conf")).unwrap();
    write_conf(&tmp.path().join("real"), "target", &remote_text("linked"));
    std::os::unix::fs::symlink("../real/target", dir.join("link.conf")).unwrap();
    write_conf(&dir, ".conf", &remote_text("bare"));

    let opened = open_in_time(move || block_on(Repo::open(&path))).expect("open");
    assert_eq!(remote_names(&opened), ["bare", "linked"]);
}

/// The open fails on a `.conf` symlink loop.
#[test]
fn open_refuses_a_conf_symlink_loop() {
    let tmp = TmpDir::new("rdloop");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    std::fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink("loop.conf", dir.join("loop.conf")).unwrap();
    let err = io_error(block_on(Repo::open(&path)));
    assert!(
        err.to_string()
            .starts_with(&format!("{}: ", dir.join("loop.conf").display())),
        "{err}"
    );
    assert_eq!(
        err.kind(),
        std::io::Error::from_raw_os_error(eloop()).kind(),
        "{err}"
    );
}

/// The open fails with `Error::Io` of the kind `NotADirectory` on a `.conf`
/// symlink whose target passes through a regular file, and the message
/// names the `.conf` file.
#[test]
fn open_refuses_a_conf_symlink_through_a_file() {
    let tmp = TmpDir::new("rdnotdir");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    let file = tmp.path().join("file");
    std::fs::write(&file, b"").unwrap();
    std::fs::create_dir(&dir).unwrap();
    std::os::unix::fs::symlink(file.join("sub"), dir.join("x.conf")).unwrap();
    let err = io_error(block_on(Repo::open(&path)));
    assert!(
        err.to_string()
            .starts_with(&format!("{}: ", dir.join("x.conf").display())),
        "{err}"
    );
    assert_eq!(err.kind(), std::io::ErrorKind::NotADirectory, "{err}");
}

/// A `.conf` file of 1 MiB opens, and a larger file fails the open.
#[test]
fn open_refuses_a_conf_file_over_the_size_cap() {
    let tmp = TmpDir::new("rdcap");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    let mut text = remote_text("big");
    text.push('#');
    text.push_str(&"x".repeat(1024 * 1024 - text.len() - 1));
    text.push('\n');
    assert_eq!(text.len(), 1024 * 1024);
    write_conf(&dir, "big.conf", &text);
    let opened = block_on(Repo::open(&path)).expect("a file of 1 MiB opens");
    assert_eq!(remote_names(&opened), ["big"]);

    text.push('\n');
    write_conf(&dir, "big.conf", &text);
    assert_invalid_format(
        block_on(Repo::open(&path)),
        &format!("{} exceeds", dir.join("big.conf").display()),
    );
}

/// The open refuses a `.conf` file whose name is not valid UTF-8, and skips
/// another entry with such a name.
#[cfg(target_os = "linux")]
#[test]
fn open_refuses_a_conf_name_that_is_not_utf8() {
    let tmp = TmpDir::new("rdname");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(dir.join(OsStr::from_bytes(b"\xff.txt")), "x").unwrap();
    std::fs::write(dir.join(OsStr::from_bytes(b"\xff.conf")), remote_text("x")).unwrap();
    assert_invalid_format(
        block_on(Repo::open(&path)),
        "the file name is not valid UTF-8",
    );
    std::fs::remove_file(dir.join(OsStr::from_bytes(b"\xff.conf"))).unwrap();
    block_on(Repo::open(&path)).expect("the other name is skipped");
}

/// The open refuses a `.conf` file whose content is not valid UTF-8, in a
/// value or in a group name.
#[test]
fn open_refuses_conf_content_that_is_not_utf8() {
    let tmp = TmpDir::new("rdcontent");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    std::fs::create_dir(&dir).unwrap();
    for bytes in [
        &b"[remote \"x\"]\nurl=\xff\n"[..],
        &b"[remote \"\xff\"]\nurl=https://x\n"[..],
    ] {
        std::fs::write(dir.join("x.conf"), bytes).unwrap();
        assert_invalid_format(
            block_on(Repo::open(&path)),
            &format!(
                "{}: the content is not valid UTF-8",
                dir.join("x.conf").display()
            ),
        );
    }
}

/// The open refuses a remotes directory path that is not a directory with
/// `Error::InvalidFormat` and the message `<path> is not a directory`.
#[test]
fn open_refuses_a_remotes_dir_that_is_not_a_directory() {
    let tmp = TmpDir::new("rdnotdir");
    let file = tmp.path().join("remotes.d");
    std::fs::write(&file, "x").unwrap();
    let path = tmp.path().join("repo");
    create_with_key(&path, file.to_str().unwrap());
    match block_on(Repo::open(&path)) {
        Err(Error::InvalidFormat(m)) => {
            assert_eq!(m, format!("{} is not a directory", file.display()));
        }
        Err(other) => panic!("{other}"),
        Ok(_) => panic!("the open succeeds"),
    }
}

/// The open fails on a remotes directory or a `.conf` file that it cannot
/// read.
#[test]
fn open_refuses_an_unreadable_remotes_dir_or_conf_file() {
    if is_root() {
        eprintln!("skipped: root reads each file whatever its mode");
        return;
    }
    let tmp = TmpDir::new("rdunread");
    let dir = tmp.path().join("remotes.d");
    let path = tmp.path().join("repo");
    create_with_key(&path, dir.to_str().unwrap());
    write_conf(&dir, "x.conf", &remote_text("x"));

    std::fs::set_permissions(dir.join("x.conf"), std::fs::Permissions::from_mode(0o0)).unwrap();
    let err = io_error(block_on(Repo::open(&path)));
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(
        err.to_string()
            .starts_with(&format!("{}: ", dir.join("x.conf").display())),
        "{err}"
    );
    std::fs::set_permissions(dir.join("x.conf"), std::fs::Permissions::from_mode(0o644)).unwrap();

    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o0)).unwrap();
    let err = io_error(block_on(Repo::open(&path)));
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied, "{err}");
    assert!(
        err.to_string().starts_with(&format!("{}: ", dir.display())),
        "{err}"
    );
}

/// The open refuses a `.conf` file that is not a valid key file, and names
/// the file.
#[test]
fn open_refuses_a_broken_conf_file() {
    let tmp = TmpDir::new("rdbroken");
    let path = tmp.path().join("repo");
    create_with_key(&path, "remotes.d");
    write_conf(&path.join("remotes.d"), "x.conf", "not a key file\n");
    assert_invalid_format(block_on(Repo::open(&path)), "remotes.d/x.conf: ");
}

/// The open refuses a remote name that `config` and a file, or two files,
/// define.
#[test]
fn open_refuses_a_name_in_two_sources() {
    let tmp = TmpDir::new("rdtwice");
    let path = tmp.path().join("repo");
    create_with_key(&path, "remotes.d");
    let dir = path.join("remotes.d");
    write_conf(&dir, "a.conf", &remote_text("x"));
    write_conf(&dir, "b.conf", &remote_text("x"));
    assert_invalid_format(
        block_on(Repo::open(&path)),
        "remote \"x\" is defined in remotes.d/a.conf and in remotes.d/b.conf",
    );

    std::fs::remove_file(dir.join("b.conf")).unwrap();
    let mut config = std::fs::read_to_string(path.join("config")).unwrap();
    config.push_str(&format!("\n{}", remote_text("x")));
    std::fs::write(path.join("config"), config).unwrap();
    assert_invalid_format(
        block_on(Repo::open(&path)),
        "remote \"x\" is defined in config and in remotes.d/a.conf",
    );
}

/// The open reads a remotes directory that a descriptor gives, and an error
/// names a file by its name alone.
#[test]
fn open_reads_a_remotes_dir_given_by_descriptor() {
    let tmp = TmpDir::new("rdfd");
    let path = tmp.path().join("repo");
    block_on(Repo::create(&path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let fd = scratch_dir_fd(&tmp, "remotes.d");
    let dir = tmp.path().join("remotes.d");
    write_conf(&dir, "x.conf", &remote_text("x"));
    let opts = OpenOptions::new().remotes_dir(RemotesDir::from(fd));
    let opened = block_on(opts.open(&path)).expect("open");
    assert_eq!(remote_names(&opened), ["x"]);
    assert_eq!(
        opened
            .config()
            .section::<remote::Group>("x")
            .unwrap()
            .source(),
        ostrya::RemoteSource::File("x.conf")
    );

    write_conf(&dir, "y.conf", "not a key file\n");
    match block_on(opts.open(&path)) {
        Err(Error::InvalidFormat(m)) => assert!(m.starts_with("y.conf: "), "{m}"),
        other => panic!("{:?}", other.map(|_| ())),
    }
}

/// `UpdateGuard::read_config` reads the remotes directory again, and the
/// handle keeps the remotes of the open.
#[test]
fn read_config_reads_the_remotes_dir_again() {
    let tmp = TmpDir::new("rdreread");
    let path = tmp.path().join("repo");
    create_with_key(&path, "remotes.d");
    let dir = path.join("remotes.d");
    write_conf(&dir, "a.conf", &remote_text("a"));
    let repo = block_on(Repo::open(&path)).expect("open");
    write_conf(&dir, "b.conf", &remote_text("b"));
    assert_eq!(remote_names(&repo), ["a"]);
    let guard = block_on(repo.begin_update()).expect("begin_update");
    let read = block_on(guard.read_config()).expect("read_config");
    assert_eq!(
        read.sections::<remote::Group>()
            .map(|s| s.name())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
    let file = block_on(guard.read_config_file()).expect("read_config_file");
    assert_eq!(file.sections::<remote::Group>().count(), 0);
}

/// A create reads the remotes directory of its value. An open of the new
/// repository takes the key that the create wrote.
#[test]
fn create_reads_the_remotes_dir() {
    let tmp = TmpDir::new("rdcreate");
    let dir = tmp.path().join("remotes.d");
    write_conf(&dir, "x.conf", &remote_text("x"));
    let path = tmp.path().join("repo");
    let created = block_on(
        CreateOptions::new(RepoMode::Archive)
            .remotes_dir(RemotesDir::path(&dir))
            .create(&path),
    )
    .expect("create");
    assert_eq!(remote_names(&created), ["x"]);

    let again = block_on(Repo::open(&path)).expect("open");
    assert_same_dir(again.remotes_dir(), &RemotesDir::path(&dir));
    assert_eq!(remote_names(&again), ["x"]);
}

/// A create refuses a collection id that holds a line break, and writes
/// nothing.
#[test]
fn create_refuses_a_collection_id_with_a_line_break() {
    let tmp = TmpDir::new("rdcid");
    let path = tmp.path().join("repo");
    for id in [
        "org.example.Os\n[ex-ostrya]\nremotes-config-dir=x",
        "org.example\rOs",
    ] {
        let err = block_on(
            CreateOptions::new(RepoMode::Archive)
                .collection_id(id)
                .create(&path),
        )
        .expect_err("create refuses");
        assert!(matches!(err, Error::InvalidInput(_)), "{err}");
        assert!(!path.exists());
    }
}

// ---------------------------------------------------------------------------
// The overrides of a handle and the values of a create.
// ---------------------------------------------------------------------------

/// Creates an archive repository at `path` and appends the `[core]` lines
/// `core` to its `config`.
fn create_with_core(path: &Path, core: &str) {
    block_on(Repo::create(path, CreateOptions::new(RepoMode::Archive))).expect("create");
    let mut config = std::fs::read_to_string(path.join("config")).unwrap();
    config.push_str(core);
    std::fs::write(path.join("config"), config).unwrap();
}

/// A forced value wins over the value of the file, and also applies when the
/// file does not set the key. `file_value` and `keyfile` give the file.
#[test]
fn a_forced_value_wins_over_the_file() {
    use ostrya::config::Lookup;
    let tmp = TmpDir::new("ov-force");
    let path = tmp.path().join("repo");
    create_with_core(&path, "fsync=true\n");
    let repo = block_on(
        OpenOptions::new()
            .force::<repo::Fsync>(false)
            .force::<repo::TmpExpirySecs>(5)
            .open(&path),
    )
    .expect("open");
    let cfg = repo.config();
    assert!(!cfg.get::<repo::Fsync>().unwrap());
    assert_eq!(
        cfg.lookup::<repo::Fsync>().unwrap(),
        Some(Lookup::Forced(false))
    );
    assert_eq!(cfg.file_value::<repo::Fsync>().unwrap(), Some(true));
    assert_eq!(cfg.keyfile().get_value("core", "fsync"), Some("true"));
    assert_eq!(cfg.get::<repo::TmpExpirySecs>().unwrap(), 5);
    assert_eq!(
        cfg.lookup::<repo::TmpExpirySecs>().unwrap(),
        Some(Lookup::Forced(5))
    );
    assert_eq!(cfg.file_value::<repo::TmpExpirySecs>().unwrap(), None);
    assert_eq!(cfg.keyfile().get_value("core", "tmp-expiry-secs"), None);
}

/// A forced read does not parse the value of the file, so a bad value of the
/// file does not fail it.
#[test]
fn a_forced_read_ignores_a_bad_value_of_the_file() {
    use ostrya::config::Lookup;
    let tmp = TmpDir::new("ov-force-bad");
    let path = tmp.path().join("repo");
    create_with_core(&path, "fsync=maybe\n");
    let repo = block_on(OpenOptions::new().force::<repo::Fsync>(false).open(&path)).expect("open");
    assert_eq!(
        repo.config().lookup::<repo::Fsync>().unwrap(),
        Some(Lookup::Forced(false))
    );
    assert!(repo.config().file_value::<repo::Fsync>().is_err());
}

/// A fallback value loses to the value of the file, and applies when the
/// file does not set the key. With no override, an absent key gives its
/// default.
#[test]
fn a_fallback_value_loses_to_the_file() {
    use ostrya::config::Lookup;
    let tmp = TmpDir::new("ov-fallback");
    let path = tmp.path().join("repo");
    create_with_core(&path, "fsync=true\n");
    let opts = OpenOptions::new()
        .fallback::<repo::Fsync>(false)
        .fallback::<repo::AutoUpdateSummary>(true);
    let repo = block_on(opts.open(&path)).expect("open");
    let cfg = repo.config();
    assert!(cfg.get::<repo::Fsync>().unwrap());
    assert_eq!(
        cfg.lookup::<repo::Fsync>().unwrap(),
        Some(Lookup::File(true))
    );
    assert!(cfg.get::<repo::AutoUpdateSummary>().unwrap());
    assert_eq!(
        cfg.lookup::<repo::AutoUpdateSummary>().unwrap(),
        Some(Lookup::Fallback(true))
    );
    assert_eq!(cfg.file_value::<repo::AutoUpdateSummary>().unwrap(), None);

    let plain = block_on(Repo::open(&path)).expect("open");
    assert_eq!(
        plain.config().lookup::<repo::AutoUpdateSummary>().unwrap(),
        Some(Lookup::Default(false))
    );
}

/// A repeat of an override of one key replaces the value. A later call
/// wins.
#[test]
fn a_repeated_override_replaces_the_value() {
    let tmp = TmpDir::new("ov-repeat");
    let path = tmp.path().join("repo");
    create_with_core(&path, "");
    let repo = block_on(
        OpenOptions::new()
            .force::<repo::TmpExpirySecs>(5)
            .force::<repo::TmpExpirySecs>(7)
            .open(&path),
    )
    .expect("open");
    assert_eq!(repo.config().get::<repo::TmpExpirySecs>().unwrap(), 7);
}

/// A create writes each key of `set` into the new `config`: the `[core]`
/// keys after `collection-id`, the other groups in the order of their first
/// use, and the key of `remotes_dir` last in its group. A key of `fallback`
/// is not in the file, and the handle reads it as a fallback.
#[test]
fn a_create_writes_each_set_key() {
    use ostrya::config::{Lookup, archive, ex_ostrya};
    let tmp = TmpDir::new("ov-create-set");
    let cases = [
        (
            CreateOptions::new(RepoMode::Bare).set::<repo::Locking>(false),
            "[core]\nrepo_version=1\nmode=bare\nlocking=false\n",
        ),
        (
            CreateOptions::new(RepoMode::Archive)
                .set::<repo::Locking>(false)
                .set::<archive::ZlibLevel>(9)
                .collection_id("org.example.Os")
                .set::<ex_ostrya::KeepDetachedRelated>(false)
                .set::<repo::Fsync>(true)
                .set::<repo::Locking>(true)
                .remotes_dir(RemotesDir::InRepo("remotes.d".into())),
            "[core]\nrepo_version=1\nmode=archive-z2\ncollection-id=org.example.Os\n\
             locking=true\nfsync=true\n\n[archive]\nzlib-level=9\n\n\
             [ex-ostrya]\nkeep-detached-related=false\nremotes-config-dir=remotes.d\n",
        ),
    ];
    for (i, (opts, expected)) in cases.into_iter().enumerate() {
        let path = tmp.path().join(format!("repo{i}"));
        block_on(opts.create(&path)).expect("create");
        let bytes = std::fs::read_to_string(path.join("config")).unwrap();
        assert_eq!(bytes, expected, "case {i}");
    }

    let path = tmp.path().join("fallback");
    let repo = block_on(
        CreateOptions::new(RepoMode::Bare)
            .fallback::<repo::AutoUpdateSummary>(true)
            .create(&path),
    )
    .expect("create");
    assert_eq!(
        std::fs::read_to_string(path.join("config")).unwrap(),
        "[core]\nrepo_version=1\nmode=bare\n"
    );
    assert_eq!(
        repo.config().lookup::<repo::AutoUpdateSummary>().unwrap(),
        Some(Lookup::Fallback(true))
    );
}

/// `collection_id` and `set::<repo::CollectionId>` store one value, and the
/// last call wins, in both orders.
#[test]
fn the_last_collection_id_call_wins() {
    use ostrya::config::CollectionIdValue;
    let tmp = TmpDir::new("ov-create-cid");
    let id = |s: &str| CollectionIdValue::try_from(s).unwrap();
    let cases = [
        (
            CreateOptions::new(RepoMode::Bare)
                .collection_id("org.example.First")
                .set::<repo::CollectionId>(id("org.example.Last")),
            "org.example.Last",
        ),
        (
            CreateOptions::new(RepoMode::Bare)
                .set::<repo::CollectionId>(id("org.example.First"))
                .collection_id("org.example.Last"),
            "org.example.Last",
        ),
    ];
    for (i, (opts, want)) in cases.into_iter().enumerate() {
        let path = tmp.path().join(format!("repo{i}"));
        let repo = block_on(opts.create(&path)).expect("create");
        assert_eq!(repo.config().collection_id(), Some(want), "case {i}");
        assert_eq!(
            std::fs::read_to_string(path.join("config")).unwrap(),
            format!("[core]\nrepo_version=1\nmode=bare\ncollection-id={want}\n"),
            "case {i}"
        );
    }
}

/// A create refuses a collection id that fails the collection-id rule, and
/// writes nothing.
#[test]
fn create_refuses_an_invalid_collection_id() {
    let tmp = TmpDir::new("ov-create-bad-cid");
    let path = tmp.path().join("repo");
    for id in ["a b", "nodot", "org..example", ""] {
        let err = block_on(
            CreateOptions::new(RepoMode::Archive)
                .collection_id(id)
                .create(&path),
        )
        .expect_err("create refuses");
        assert!(matches!(err, Error::InvalidInput(_)), "{id:?}: {err}");
        assert!(!path.exists(), "{id:?}");
    }
}

/// A create with `remotes_dir` and `set::<ex_ostrya::RemotesConfigDir>`
/// fails with `InvalidInput` and writes nothing, for each kind of the
/// remotes directory.
#[test]
fn create_refuses_remotes_dir_with_the_key() {
    use ostrya::config::{RemotesConfigPath, ex_ostrya};
    let tmp = TmpDir::new("ov-create-dir-key");
    let path = tmp.path().join("repo");
    let dirs = [
        RemotesDir::path(tmp.path().join("remotes.d")),
        RemotesDir::InRepo("remotes.d".into()),
        RemotesDir::from(scratch_dir_fd(&tmp, "fd.d")),
    ];
    for dir in dirs {
        let err = block_on(
            CreateOptions::new(RepoMode::Archive)
                .set::<ex_ostrya::RemotesConfigDir>(
                    RemotesConfigPath::try_from("remotes.d").unwrap(),
                )
                .remotes_dir(dir.clone())
                .create(&path),
        )
        .expect_err("create refuses");
        assert!(matches!(err, Error::InvalidInput(_)), "{dir:?}: {err}");
        assert!(!path.exists(), "{dir:?}");
    }
}

/// A create with `set::<ex_ostrya::RemotesConfigDir>` gives the handle the
/// directory of the key: an absolute value gives a `Path` value, and a
/// relative value an `InRepo` value.
#[test]
fn create_with_the_key_takes_its_directory() {
    use ostrya::config::{RemotesConfigPath, ex_ostrya};
    let tmp = TmpDir::new("ov-create-key-dir");
    let dir = tmp.path().join("remotes.d");
    write_conf(&dir, "x.conf", &remote_text("x"));
    let path = tmp.path().join("abs");
    let value = RemotesConfigPath::try_from(dir.to_str().unwrap()).unwrap();
    let repo = block_on(
        CreateOptions::new(RepoMode::Archive)
            .set::<ex_ostrya::RemotesConfigDir>(value)
            .create(&path),
    )
    .expect("create");
    assert_same_dir(repo.remotes_dir(), &RemotesDir::path(&dir));
    assert_eq!(remote_names(&repo), ["x"]);

    let path = tmp.path().join("rel");
    let repo = block_on(
        CreateOptions::new(RepoMode::Archive)
            .set::<ex_ostrya::RemotesConfigDir>(RemotesConfigPath::try_from("remotes.d").unwrap())
            .create(&path),
    )
    .expect("create");
    assert_same_dir(repo.remotes_dir(), &RemotesDir::InRepo("remotes.d".into()));
    assert_eq!(
        std::fs::read_to_string(path.join("config")).unwrap(),
        "[core]\nrepo_version=1\nmode=archive-z2\n\n[ex-ostrya]\nremotes-config-dir=remotes.d\n"
    );
}

/// A forced `fsync=false` reaches the write path: with `fsync=maybe` in the
/// file, a transaction, `begin_update`, and `write_config` fail, and with
/// the override they pass.
#[test]
fn a_forced_fsync_reaches_the_write_path() {
    let tmp = TmpDir::new("ov-fsync");
    let path = tmp.path().join("repo");
    create_with_core(&path, "fsync=maybe\n");

    let plain = block_on(Repo::open(&path)).expect("open");
    assert!(matches!(block_on(plain.transaction()), Err(Error::Core(_))));
    assert!(matches!(
        block_on(plain.begin_update()),
        Err(Error::Core(_))
    ));
    let keyfile = plain.config().keyfile().clone();
    assert!(matches!(
        block_on(plain.write_config(&keyfile)),
        Err(Error::Core(_))
    ));

    let forced =
        block_on(OpenOptions::new().force::<repo::Fsync>(false).open(&path)).expect("open");
    block_on(async {
        forced.transaction().await.unwrap().abort().await.unwrap();
        forced.begin_update().await.unwrap().finish().await.unwrap();
        forced.write_config(&keyfile).await.unwrap();
    });
    assert_eq!(
        std::fs::read_to_string(path.join("config")).unwrap(),
        "[core]\nrepo_version=1\nmode=archive-z2\nfsync=maybe\n"
    );
}
