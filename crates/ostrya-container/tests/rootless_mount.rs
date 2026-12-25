#![forbid(unsafe_code)]

//! Tests of the mount directory and of the request of the launcher for rootless
//! Podman.
//!
//! No test mounts. A test that needs the mount daemon plays it at a socket of its
//! own, and each launcher is a child process with that socket in its environment.
//! The tests need no Podman, no daemon, and no privilege. The tests of the request
//! skip for root in the initial user namespace, because such a process does not
//! read the variable of the socket path.

#![cfg(target_os = "linux")]

mod common;

use std::ffi::OsString;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use common::{HELLO, write_commit, write_tree};
use ostrya::{Checksum, CreateOptions, Repo, RepoMode};
use ostrya_container_launcher::namespaces::Namespaces;
use ostrya_container_launcher::rootless::{mount, mount_dir};
use ostrya_mount::proto::{
    self, Failure, KIND_HELLO, KIND_HELLO_REPLY, KIND_MOUNTED, MAX_REQUEST, Op, REQUEST_FDS,
    Request, VERSION,
};
use ostrya_mount::{Access, HelperCode};
use ostrya_mountd_shared::prepare::Resolved;
use rustix::fs::{OFlags, fcntl_setfl, fstat};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept, bind, listen, socket_with,
    sockopt::{Timeout, set_socket_timeout},
};

/// The name of the ignored test that runs as the launcher.
const CHILD: &str = "launcher_child";
/// The variables that give the child its repository, its commit, and its runtime
/// directory.
const REPO: &str = "OSTRYA_CONTAINER_TEST_REPO";
const REV: &str = "OSTRYA_CONTAINER_TEST_REV";
const RUNTIME: &str = "OSTRYA_CONTAINER_TEST_RUNTIME";
/// The start of the line that gives the result of the launcher.
const MARK: &str = "@launcher ";

/// The time that a launcher has for each message, for the wait for the lock, and
/// for its end. It ends a test whose launcher does not go on.
const TIMEOUT: Duration = Duration::from_secs(60);
/// The pause between two checks of the state of a launcher.
const PAUSE: Duration = Duration::from_millis(5);

/// A directory with a tree to commit and with the runtime directory `run`. Its
/// path is not UTF-8. The drop removes it.
struct Scratch(PathBuf);

impl Scratch {
    fn new(tag: &str) -> Scratch {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("ostrya-container-{}-{tag}-{n}-", std::process::id());
        let name = OsString::from_vec([name.as_bytes(), b"\xff"].concat());
        let path = PathBuf::from("/var/tmp").join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::create_dir(path.join("tree")).unwrap();
        std::fs::write(path.join("tree/hello.txt"), HELLO).unwrap();
        std::fs::create_dir(path.join("run")).unwrap();
        Scratch(path)
    }

    fn run(&self) -> PathBuf {
        self.0.join("run")
    }

    /// Creates the repository `name`, and returns its path, a commit with the
    /// attachment `composefs`, and a commit with no image. The commits are the
    /// same in each repository.
    fn repo(&self, name: &str, mode: RepoMode) -> (PathBuf, Checksum, Checksum) {
        let path = self.0.join(name);
        let (named, built) = ostrya_rt::block_on(async {
            let repo = Repo::create(&path, CreateOptions::new(mode)).await.unwrap();
            let txn = repo.transaction().await.unwrap();
            let tree = write_tree(&txn, &self.0, "tree").await;
            let (image, _) = txn.write_composefs_commit(&tree, None).await.unwrap();
            let named = write_commit(&txn, &tree, Some(image)).await;
            let built = write_commit(&txn, &tree, None).await;
            txn.commit().await.unwrap();
            (named, built)
        });
        (path, named, built)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn open(repo: &Path, commit: &Checksum) -> Resolved {
    ostrya_rt::block_on(Resolved::open(repo, &commit.to_hex())).unwrap()
}

/// Returns the mount directory below `/run/user/7`.
fn dir(repo: &Path, commit: &Checksum) -> PathBuf {
    mount_dir(Path::new("/run/user/7"), &open(repo, commit)).unwrap()
}

/// Replaces the section `[ex-integrity]` of the config with `line`.
fn set_integrity(repo: &Path, line: &str) {
    let config = repo.join("config");
    let text = std::fs::read_to_string(&config).unwrap();
    let text = text.split("[ex-integrity]").next().unwrap();
    std::fs::write(&config, format!("{text}[ex-integrity]\n{line}\n")).unwrap();
}

#[test]
fn the_mount_directory_names_the_store_the_policy_and_the_commit() {
    let scratch = Scratch::new("names");
    let (repo, named, built) = scratch.repo("repo", RepoMode::BareUser);
    let objects = repo.join("objects").metadata().unwrap();
    let store = format!("{}-{}", objects.dev(), objects.ino());
    let want = |policy: &str, commit: &Checksum| {
        PathBuf::from(format!(
            "/run/user/7/ostrya-container/{store}/{policy}/{commit}"
        ))
    };
    assert_eq!(dir(&repo, &named), want("bare-user-no", &named));
    assert_eq!(dir(&repo, &built), want("bare-user-no", &built));

    for (line, policy) in [
        ("fsverity=no", "bare-user-no"),
        ("fsverity=maybe", "bare-user-maybe"),
        ("fsverity=yes", "bare-user-yes"),
        ("composefs=yes", "bare-user-maybe"),
        ("composefs=yes\nfsverity=no", "bare-user-no"),
    ] {
        set_integrity(&repo, line);
        assert_eq!(dir(&repo, &named), want(policy, &named), "{line}");
    }
    set_integrity(&repo, "fsverity=perhaps");
    let error = mount_dir(Path::new("/run/user/7"), &open(&repo, &named)).unwrap_err();
    assert!(error.contains("perhaps"), "{error}");
}

#[test]
fn only_paths_of_one_store_give_one_mount_directory() {
    let scratch = Scratch::new("alias");
    let (repo, commit, _) = scratch.repo("repo", RepoMode::BareUser);
    let (other, same, _) = scratch.repo("other", RepoMode::BareUser);
    assert_eq!(commit, same);
    symlink("repo", scratch.0.join("link")).unwrap();
    symlink(".", scratch.0.join("parent")).unwrap();
    let want = dir(&repo, &commit);
    for alias in ["link", "parent/repo", "tree/../repo", "./repo/."] {
        assert_eq!(dir(&scratch.0.join(alias), &commit), want, "{alias}");
    }
    assert_ne!(dir(&other, &commit), want);
}

#[test]
fn an_archive_repository_is_refused() {
    let scratch = Scratch::new("archive");
    let (repo, _, commit) = scratch.repo("repo", RepoMode::Archive);
    assert_eq!(
        mount_dir(&scratch.run(), &open(&repo, &commit)).unwrap_err(),
        "a repository of the mode archive-z2 cannot be mounted"
    );
}

/// The listening socket of the mount daemon that a test plays.
struct Daemon(OwnedFd);

impl Daemon {
    fn new(scratch: &Scratch) -> Daemon {
        let flags = SocketFlags::CLOEXEC;
        let sock = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
        bind(&sock, &SocketAddrUnix::new(scratch.0.join("sock")).unwrap()).unwrap();
        listen(&sock, 8).unwrap();
        // The limit also applies to an accept.
        set_socket_timeout(&sock, Timeout::Recv, Some(TIMEOUT)).unwrap();
        Daemon(sock)
    }

    /// Reads one request, and calls `reply` for the reply.
    fn serve(
        &self,
        reply: impl FnOnce(&Request) -> Result<(), Failure>,
    ) -> (Request, Vec<OwnedFd>) {
        let conn = accept(&self.0).expect("a launcher that connects");
        set_socket_timeout(&conn, Timeout::Recv, Some(TIMEOUT)).unwrap();
        let hello = proto::recv(conn.as_fd(), MAX_REQUEST, REQUEST_FDS).unwrap();
        assert_eq!(proto::decode_hello(KIND_HELLO, &hello.bytes), Ok(VERSION));
        let hello = proto::encode_hello(KIND_HELLO_REPLY, VERSION);
        proto::send(conn.as_fd(), &hello, &[]).unwrap();
        let message = proto::recv(conn.as_fd(), MAX_REQUEST, REQUEST_FDS).unwrap();
        let request = Request::decode(&message.bytes).unwrap();
        match reply(&request) {
            Ok(()) => {
                let root = std::fs::File::open(&request.target).unwrap();
                proto::send(conn.as_fd(), &[KIND_MOUNTED], &[root.as_fd()]).unwrap();
            }
            Err(failure) => proto::send(conn.as_fd(), &failure.encode(), &[]).unwrap(),
        }
        (request, message.fds)
    }

    /// Returns `true` if a launcher waits for the accept, and closes its
    /// connection.
    fn has_client(&self) -> bool {
        fcntl_setfl(&self.0, OFlags::NONBLOCK).unwrap();
        let client = accept(&self.0).is_ok();
        fcntl_setfl(&self.0, OFlags::empty()).unwrap();
        client
    }
}

/// Starts a launcher in a child process, with the scratch directory as its
/// working directory.
fn start(scratch: &Scratch, repo: &str, commit: &Checksum) -> Child {
    Command::new(std::env::current_exe().unwrap())
        .args([CHILD, "--exact", "--ignored", "--nocapture"])
        .current_dir(&scratch.0)
        .env(REPO, repo)
        .env(REV, commit.to_hex())
        .env(RUNTIME, scratch.run())
        .env(ostrya_mount::SOCKET_ENV, scratch.0.join("sock"))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap()
}

/// Returns `true` if one of `children` waits for a `flock` of another process.
fn waits_for_lock(children: &[Child]) -> bool {
    let locks = std::fs::read_to_string("/proc/locks").unwrap();
    // The fields of a lock that waits: `1: -> FLOCK ADVISORY WRITE <pid> ...`.
    locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().skip(1).take(5).collect();
        fields.starts_with(&["->", "FLOCK"])
            && children
                .iter()
                .any(|child| fields.last() == Some(&child.id().to_string().as_str()))
    })
}

/// Waits for a launcher and returns the result of its mount.
fn finish(mut child: Child) -> Result<(), String> {
    let deadline = Instant::now() + TIMEOUT;
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            panic!("the launcher does not end: {:?}", child.wait_with_output());
        }
        std::thread::sleep(PAUSE);
    }
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let report = stdout.lines().find_map(|line| line.split_once(MARK));
    match report.expect("the report of the launcher").1 {
        "mounted" => Ok(()),
        error => Err(error.to_owned()),
    }
}

/// The body of the launcher process. In a run with no variables, the test does
/// nothing.
#[test]
#[ignore = "runs as the launcher in a child process"]
fn launcher_child() {
    let Some(repo) = std::env::var_os(REPO) else {
        return;
    };
    let ns = |name| std::fs::File::open(format!("/proc/self/ns/{name}")).unwrap();
    let namespaces = Namespaces {
        user: ns("user").into(),
        mount: ns("mnt").into(),
    };
    let runtime = PathBuf::from(std::env::var_os(RUNTIME).unwrap());
    let rev = std::env::var(REV).unwrap();
    let (resolved, source) = ostrya_rt::block_on(async {
        let resolved = Resolved::open(Path::new(&repo), &rev).await.unwrap();
        let source = resolved.image_source().await.unwrap();
        (resolved, source)
    });
    let result = mount(&resolved, source, namespaces, &runtime);
    // An open descriptor of the mount directory keeps the lock.
    let runtime = runtime.canonicalize().unwrap();
    for entry in std::fs::read_dir("/proc/self/fd").unwrap() {
        // Another thread can close a descriptor during the read.
        if let Ok(file) = std::fs::read_link(entry.unwrap().path()) {
            assert!(!file.starts_with(&runtime), "{}", file.display());
        }
    }
    match result {
        Ok(()) => println!("\n{MARK}mounted"),
        Err(error) => println!("\n{MARK}{error}"),
    }
}

/// The launcher reads the variable of the socket only if it is not root in the
/// initial user namespace.
fn require_socket_variable() -> bool {
    let reads = !ostrya_mount::is_privileged();
    if !reads {
        eprintln!("skipped: root in the initial user namespace does not read the socket variable");
    }
    reads
}

#[test]
fn a_request_asks_for_a_read_only_mount_of_the_commit() {
    if !require_socket_variable() {
        return;
    }
    let scratch = Scratch::new("request");
    let (repo, named, built) = scratch.repo("repo", RepoMode::BareUser);
    symlink("repo", scratch.0.join("link")).unwrap();
    let daemon = Daemon::new(&scratch);
    for (path, commit, op) in [("repo", named, Op::Stored), ("link", built, Op::Built)] {
        let child = start(&scratch, path, &commit);
        let (request, fds) = daemon.serve(|_| Ok(()));
        assert_eq!(finish(child), Ok(()));
        let target = mount_dir(&scratch.run(), &open(&repo, &commit)).unwrap();
        assert_eq!(request.op, op);
        assert_eq!(request.access, Access::ReadOnly);
        assert_eq!(request.commit, commit);
        assert_eq!(request.source, commit.to_hex());
        assert_eq!(request.repo, repo.canonicalize().unwrap());
        assert_eq!(request.target, target);
        assert!(target.starts_with(scratch.run()));
        let inodes: Vec<u64> = fds.iter().map(|fd| fstat(fd).unwrap().st_ino).collect();
        let own = |name| {
            std::fs::metadata(format!("/proc/self/ns/{name}"))
                .unwrap()
                .ino()
        };
        assert_eq!(inodes, [own("user"), own("mnt")]);
        let below = target.ancestors().take_while(|path| *path != scratch.run());
        let modes: Vec<u32> = below
            .map(|path| path.symlink_metadata().unwrap().mode() & 0o7777)
            .collect();
        assert_eq!(modes, [0o700; 4]);
    }
}

#[test]
fn an_error_of_the_daemon_is_the_error_of_the_launcher() {
    if !require_socket_variable() {
        return;
    }
    let scratch = Scratch::new("error");
    let (_, commit, _) = scratch.repo("repo", RepoMode::BareUser);
    let socket = scratch.0.join("sock");
    let error = finish(start(&scratch, "repo", &commit)).unwrap_err();
    let absent = format!("connect to {}: ", socket.display());
    assert!(error.starts_with(&absent), "{error}");
    assert!(
        error.ends_with("(no mount daemon listens at the socket)"),
        "{error}"
    );

    let daemon = Daemon::new(&scratch);
    let child = start(&scratch, "repo", &commit);
    daemon.serve(|_| Err(Failure::new(HelperCode::Repository, "a refusal")));
    assert_eq!(
        finish(child).unwrap_err(),
        "mount daemon: a refusal (repository)"
    );
}

/// No daemon listens, so a launcher that starts the request gets the error of
/// the connect.
#[test]
fn an_unsafe_directory_is_refused_before_the_request() {
    if !require_socket_variable() {
        return;
    }
    let scratch = Scratch::new("unsafe");
    let (repo, commit, _) = scratch.repo("repo", RepoMode::BareUser);
    let target = mount_dir(&scratch.run(), &open(&repo, &commit)).unwrap();
    std::fs::create_dir_all(&target).unwrap();
    let dirs: Vec<&Path> = target
        .ancestors()
        .take_while(|path| *path != scratch.run())
        .collect();
    for path in &dirs {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for path in dirs {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o750)).unwrap();
        assert_eq!(
            finish(start(&scratch, "repo", &commit)).unwrap_err(),
            format!(
                "the directory {} has the mode 0750, and the launcher needs the mode 0700",
                path.display()
            )
        );
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
}

/// The second launcher waits for the lock, and does not connect before the first
/// one has its reply.
#[test]
fn launchers_of_one_target_ask_one_after_the_other() {
    if !require_socket_variable() {
        return;
    }
    let scratch = Scratch::new("lock");
    let (_, commit, _) = scratch.repo("repo", RepoMode::BareUser);
    let daemon = Daemon::new(&scratch);
    let children = [(); 2].map(|()| start(&scratch, "repo", &commit));
    daemon.serve(|_| {
        let deadline = Instant::now() + TIMEOUT;
        while !waits_for_lock(&children) {
            assert!(!daemon.has_client(), "the second launcher does not wait");
            assert!(Instant::now() < deadline, "no launcher waits for the lock");
            std::thread::sleep(PAUSE);
        }
        Ok(())
    });
    daemon.serve(|_| Ok(()));
    for child in children {
        assert_eq!(finish(child), Ok(()));
    }
}
