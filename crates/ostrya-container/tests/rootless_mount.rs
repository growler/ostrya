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

use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use common::daemon::{Daemon, Launcher, TIMEOUT, UserScratch, require_socket_variable};
use ostrya::{Checksum, RepoMode};
use ostrya_container_launcher::namespaces::Namespaces;
use ostrya_container_launcher::rootless::{mount, mount_dir};
use ostrya_mount::proto::{Failure, Op};
use ostrya_mount::{Access, HelperCode};
use ostrya_mountd_shared::prepare::Resolved;
use rustix::fs::fstat;

/// The name of the ignored test that runs as the launcher.
const CHILD: &str = "launcher_child";
/// The variables that give the child its repository, its commit, and its runtime
/// directory.
const REPO: &str = "OSTRYA_CONTAINER_TEST_REPO";
const REV: &str = "OSTRYA_CONTAINER_TEST_REV";
const RUNTIME: &str = "OSTRYA_CONTAINER_TEST_RUNTIME";
/// The start of the line that gives the result of the launcher.
const MARK: &str = "@launcher ";

/// The pause between two checks for a launcher that waits for the lock.
const PAUSE: Duration = Duration::from_millis(5);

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
    let scratch = UserScratch::new("names");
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
    let scratch = UserScratch::new("alias");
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
    let scratch = UserScratch::new("archive");
    let (repo, _, commit) = scratch.repo("repo", RepoMode::Archive);
    assert_eq!(
        mount_dir(&scratch.run(), &open(&repo, &commit)).unwrap_err(),
        "a repository of the mode archive-z2 cannot be mounted"
    );
}

/// Starts a launcher in a child process, with the scratch directory as its
/// working directory.
fn start(scratch: &UserScratch, repo: &str, commit: &Checksum) -> Launcher {
    Launcher::start(
        Command::new(std::env::current_exe().unwrap())
            .args([CHILD, "--exact", "--ignored", "--nocapture"])
            .current_dir(&scratch.0)
            .env(REPO, repo)
            .env(REV, commit.to_hex())
            .env(RUNTIME, scratch.run())
            .env(ostrya_mount::SOCKET_ENV, scratch.0.join("sock")),
    )
}

/// Returns `true` if one of `launchers` waits for a `flock` of another process.
fn waits_for_lock(launchers: &[Launcher]) -> bool {
    let locks = std::fs::read_to_string("/proc/locks").unwrap();
    // The fields of a lock that waits: `1: -> FLOCK ADVISORY WRITE <pid> ...`.
    locks.lines().any(|line| {
        let fields: Vec<&str> = line.split_whitespace().skip(1).take(5).collect();
        fields.starts_with(&["->", "FLOCK"])
            && launchers
                .iter()
                .any(|launcher| fields.last() == Some(&launcher.id.to_string().as_str()))
    })
}

/// Waits for a launcher and returns the result of its mount.
fn finish(launcher: Launcher) -> Result<(), String> {
    let out = launcher.wait();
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

#[test]
fn a_request_asks_for_a_read_only_mount_of_the_commit() {
    if !require_socket_variable() {
        return;
    }
    let scratch = UserScratch::new("request");
    let (repo, named, built) = scratch.repo("repo", RepoMode::BareUser);
    symlink("repo", scratch.0.join("link")).unwrap();
    let daemon = Daemon::new(&scratch);
    for (path, commit, op) in [("repo", named, Op::Stored), ("link", built, Op::Built)] {
        let launcher = start(&scratch, path, &commit);
        let (request, fds) = daemon.serve(|_| Ok(()));
        assert_eq!(finish(launcher), Ok(()));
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
    let scratch = UserScratch::new("error");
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
    let launcher = start(&scratch, "repo", &commit);
    daemon.serve(|_| Err(Failure::new(HelperCode::Repository, "a refusal")));
    assert_eq!(
        finish(launcher).unwrap_err(),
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
    let scratch = UserScratch::new("unsafe");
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
    let scratch = UserScratch::new("lock");
    let (_, commit, _) = scratch.repo("repo", RepoMode::BareUser);
    let daemon = Daemon::new(&scratch);
    let launchers = [(); 2].map(|()| start(&scratch, "repo", &commit));
    daemon.serve(|_| {
        let deadline = Instant::now() + TIMEOUT;
        while !waits_for_lock(&launchers) {
            assert!(!daemon.has_client(), "the second launcher does not wait");
            assert!(Instant::now() < deadline, "no launcher waits for the lock");
            std::thread::sleep(PAUSE);
        }
        Ok(())
    });
    daemon.serve(|_| Ok(()));
    for launcher in launchers {
        assert_eq!(finish(launcher), Ok(()));
    }
}
