#![forbid(unsafe_code)]

//! Tests of the mount of a root caller. Each launcher is a child process, so
//! the test compares the mount namespace of the launcher with its own.
//!
//! The tests need root in the initial user namespace, EROFS, and loop devices.
//! They keep their repositories and their directories in `/var/tmp`, and do not
//! use `/run/ostrya-container`.

#![cfg(target_os = "linux")]

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, symlink};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::{Mutex, MutexGuard, PoisonError};

use common::{Fixture, HELLO, loop_devices, mounts_below, require_root, wait_loop_devices};
use ostrya::Checksum;
use ostrya_container_launcher::root;
use ostrya_mountd_shared::prepare::{DirectImage, Resolved};

/// The name of the ignored test that runs as the launcher.
const CHILD: &str = "launcher_child";

/// The variables of the launcher child: the repository, the commit, the
/// directory that stands for `/run`, and the order of the steps.
const REPO: &str = "OSTRYA_CONTAINER_TEST_REPO";
const COMMIT: &str = "OSTRYA_CONTAINER_TEST_COMMIT";
const RUN: &str = "OSTRYA_CONTAINER_TEST_RUN";
const ORDER: &str = "OSTRYA_CONTAINER_TEST_ORDER";

/// The start of each line that the launcher child reports.
const MARK: &str = "@launcher ";

/// The order of the steps of a launcher child.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Order {
    /// The namespace first, then the open of the repository.
    NamespaceFirst,
    /// The open of the repository and the preparation of the image first, then
    /// the namespace.
    OpenFirst,
}

/// Keeps the tests apart, because each one compares the loop devices of the
/// host before and after a mount.
fn serial() -> MutexGuard<'static, ()> {
    static LOCK: Mutex<()> = Mutex::new(());
    LOCK.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A launcher child that made its mount, or failed, and waits.
struct Launcher {
    child: Child,
    stdin: Option<ChildStdin>,
    stdout: BufReader<ChildStdout>,
    /// The result of the steps: the text of the failure, or `None`.
    failure: Option<String>,
    /// The content of `hello.txt` below the mount directory, if the child can
    /// read it.
    hello: Option<String>,
    /// The mountinfo lines of the child at and below the directory `run`.
    mounts: Vec<String>,
    /// The descriptors of the child that refer to a file of the repository or
    /// of the directory `run`, to an image in memory, to a loop device, or to
    /// the root of a mount with no place in the tree.
    descriptors: Vec<String>,
}

impl Launcher {
    fn start(fx: &Fixture, commit: &Checksum, order: Order) -> Launcher {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([CHILD, "--exact", "--ignored", "--nocapture"])
            .env(REPO, &fx.repo)
            .env(COMMIT, commit.to_hex())
            .env(RUN, &fx.run)
            .env(
                ORDER,
                match order {
                    Order::NamespaceFirst => "namespace",
                    Order::OpenFirst => "open",
                },
            )
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut launcher = Launcher {
            stdin: child.stdin.take(),
            stdout: BufReader::new(child.stdout.take().unwrap()),
            failure: None,
            hello: None,
            mounts: Vec::new(),
            descriptors: Vec::new(),
            child,
        };
        loop {
            let mut line = String::new();
            if launcher.stdout.read_line(&mut line).unwrap() == 0 {
                panic!("the launcher child stopped before its report");
            }
            let line = line.trim_end_matches('\n');
            let Some(report) = line.strip_prefix(MARK) else {
                continue;
            };
            let (key, value) = report.split_once(' ').unwrap_or((report, ""));
            let value = value.to_owned();
            match key {
                "failure" => launcher.failure = Some(value),
                "hello" => launcher.hello = Some(value),
                "mount" => launcher.mounts.push(value),
                "descriptor" => launcher.descriptors.push(value),
                "ready" => return launcher,
                _ => panic!("the launcher child reported {line}"),
            }
        }
    }

    /// Lets the child exit and waits for it. The child writes its last lines
    /// before the exit, so the call reads them first.
    fn finish(mut self) {
        drop(self.stdin.take());
        self.stdout.read_to_string(&mut String::new()).unwrap();
        assert!(self.child.wait().unwrap().success());
    }
}

impl Drop for Launcher {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The body of a launcher child. Outside such a child, the test does nothing.
///
/// The child waits until its standard input closes, so the test reads the
/// mounts of both namespaces while the mount is in place.
#[test]
#[ignore = "runs in a child process of the other tests"]
fn launcher_child() {
    let Some(repo) = std::env::var_os(REPO) else {
        return;
    };
    let commit = std::env::var(COMMIT).unwrap();
    let run = PathBuf::from(std::env::var_os(RUN).unwrap());
    let prepare = || -> Result<DirectImage, String> {
        ostrya_rt::block_on(async {
            Resolved::open_strict(Path::new(&repo), &commit)
                .await?
                .prepare_image(false)
                .await
        })
    };
    let result = if std::env::var(ORDER).unwrap() == "open" {
        prepare().and_then(|image| {
            root::enter_private_namespace()?;
            root::mount(image, &run)
        })
    } else {
        root::enter_private_namespace()
            .and_then(|()| prepare())
            .and_then(|image| root::mount(image, &run))
    };

    // The test harness writes the name of the test with no newline.
    println!();
    if let Err(text) = result {
        println!("{MARK}failure {text}");
    }
    let target = root::mount_dir(&run, &commit.parse().unwrap());
    if let Ok(hello) = std::fs::read_to_string(target.join("hello.txt")) {
        println!("{MARK}hello {hello}");
    }
    for line in mounts_below("/proc/thread-self/mountinfo", &run) {
        println!("{MARK}mount {line}");
    }
    let repo = Path::new(&repo);
    for entry in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let Ok(file) = std::fs::read_link(entry.path()) else {
            continue;
        };
        let text = file.to_string_lossy();
        if file.starts_with(repo)
            || file.starts_with(&run)
            || text.starts_with("/memfd:")
            || text.starts_with("/dev/loop")
            // The link of a mount with no place in the tree.
            || text == "/"
        {
            println!("{MARK}descriptor {text}");
        }
    }
    println!("{MARK}ready");
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_line(&mut String::new()).unwrap();
}

/// Expects no mount at or below the directory `run` in the namespace of the
/// test.
fn assert_no_mount(fx: &Fixture) {
    assert_eq!(
        mounts_below("/proc/self/mountinfo", &fx.run),
        Vec::<String>::new(),
        "the namespace of the test has a mount of the launcher"
    );
}

/// Expects the mount directory of `commit` to be an empty directory of root
/// with the mode 0700, in the namespace of the test.
fn assert_empty_target(fx: &Fixture, commit: &Checksum) {
    let target = root::mount_dir(&fx.run, commit);
    for dir in [target.parent().unwrap(), &target] {
        let meta = dir.symlink_metadata().unwrap();
        assert!(meta.is_dir());
        assert_eq!((meta.uid(), meta.mode() & 0o7777), (0, 0o700));
    }
    assert_eq!(std::fs::read_dir(&target).unwrap().count(), 0);
}

/// Expects the mount of `commit` in the namespace of `launcher` alone.
fn assert_mounted(fx: &Fixture, commit: &Checksum, launcher: &Launcher) {
    assert_eq!(launcher.failure, None);
    assert_eq!(launcher.hello.as_deref(), Some(HELLO));
    assert_no_mount(fx);
    assert_empty_target(fx, commit);

    let [line] = &launcher.mounts[..] else {
        panic!("the launcher has the mounts {:?}", launcher.mounts);
    };
    // `ID PARENT DEV ROOT TARGET OPTIONS [PROPAGATION...] - TYPE SOURCE SUPER`
    let (mount, fs) = line.split_once(" - ").unwrap();
    let mount: Vec<&str> = mount.split(' ').collect();
    assert_eq!(
        Path::new(mount[4]),
        root::mount_dir(&fx.run, commit),
        "{line}"
    );
    let options: Vec<&str> = mount[5].split(',').collect();
    assert!(options.contains(&"ro"), "{line}");
    for flag in ["nosuid", "nodev", "noexec"] {
        assert!(!options.contains(&flag), "{line}");
    }
    assert_eq!(mount.len(), 6, "the mount is not private: {line}");
    let fs: Vec<&str> = fs.split(' ').collect();
    assert_eq!(fs[..2], ["overlay", &commit.to_hex()], "{line}");
    assert_eq!(launcher.descriptors, Vec::<String>::new());
}

/// Expects a failure of `launcher` that leaves no mount in the two namespaces,
/// and returns the text.
fn assert_failed(fx: &Fixture, launcher: &Launcher) -> String {
    let text = launcher.failure.clone().expect("the launcher mounted");
    assert_eq!(launcher.hello, None, "{text}");
    assert_eq!(launcher.mounts, Vec::<String>::new(), "{text}");
    assert_eq!(launcher.descriptors, Vec::<String>::new(), "{text}");
    assert_no_mount(fx);
    text
}

/// Starts two launchers of `commit` at the same mount directory. The end of a
/// launcher removes its mount and its loop device.
fn mount_in_two_launchers(tag: &str, commit: impl Fn(&Fixture) -> Checksum) {
    let _serial = serial();
    if !require_root() {
        return;
    }
    let before = loop_devices();
    let fx = Fixture::new(tag);
    let commit = commit(&fx);
    let first = Launcher::start(&fx, &commit, Order::NamespaceFirst);
    assert_mounted(&fx, &commit, &first);
    assert_eq!(loop_devices().len(), before.len() + 1);
    let second = Launcher::start(&fx, &commit, Order::NamespaceFirst);
    assert_mounted(&fx, &commit, &second);
    first.finish();
    second.finish();
    wait_loop_devices(&before);
    assert_no_mount(&fx);
    assert_empty_target(&fx, &commit);
}

#[test]
fn a_named_image_is_mounted_in_the_namespace_of_the_launcher_alone() {
    mount_in_two_launchers("named", |fx| fx.named);
}

#[test]
fn a_built_image_is_mounted_in_the_namespace_of_the_launcher_alone() {
    mount_in_two_launchers("built", |fx| fx.built);
}

/// An `objects` directory that the process opened before it entered its
/// namespace is in the old namespace. The kernel decides if the overlay takes
/// it. A refusal leaves no mount and no loop device, and an accepted mount is
/// in the new namespace alone.
#[test]
fn a_repository_open_before_the_namespace_leaks_no_mount() {
    let _serial = serial();
    if !require_root() {
        return;
    }
    let before = loop_devices();
    let fx = Fixture::new("open-first");
    let launcher = Launcher::start(&fx, &fx.named, Order::OpenFirst);
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    if launcher.failure.is_some() {
        let text = assert_failed(&fx, &launcher);
        eprintln!("kernel {}: refused: {text}", kernel.trim_end());
        assert!(text.contains("fsconfig composefs overlay"), "{text}");
        wait_loop_devices(&before);
    } else {
        eprintln!("kernel {}: accepted", kernel.trim_end());
        assert_mounted(&fx, &fx.named, &launcher);
    }
    launcher.finish();
    wait_loop_devices(&before);
}

/// The EROFS mount fails after the attach of the loop device. The launcher
/// still runs when the test reads the devices, so its exit does not detach
/// them.
#[test]
fn a_failed_mount_leaves_no_mount_and_no_loop_device() {
    let _serial = serial();
    if !require_root() {
        return;
    }
    let before = loop_devices();
    let fx = Fixture::new("broken");
    let launcher = Launcher::start(&fx, &fx.broken, Order::NamespaceFirst);
    let text = assert_failed(&fx, &launcher);
    assert!(text.contains("fsconfig erofs"), "{text}");
    wait_loop_devices(&before);
    assert_empty_target(&fx, &fx.broken);
    launcher.finish();
}

/// Each refusal comes from the check of a directory, with no change to it and
/// no mount.
#[test]
fn an_unsafe_directory_is_refused() {
    let _serial = serial();
    if !require_root() {
        return;
    }
    let before = loop_devices();
    let fx = Fixture::new("unsafe");
    let target = root::mount_dir(&fx.run, &fx.named);
    let outer = target.parent().unwrap();
    let elsewhere = fx.scratch.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::set_permissions(&elsewhere, std::fs::Permissions::from_mode(0o700)).unwrap();
    let refusal = || {
        let launcher = Launcher::start(&fx, &fx.named, Order::NamespaceFirst);
        let text = assert_failed(&fx, &launcher);
        assert_eq!(loop_devices(), before);
        launcher.finish();
        text
    };

    symlink(&elsewhere, outer).unwrap();
    assert_eq!(refusal(), format!("{} is not a directory", outer.display()));
    assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);
    std::fs::remove_file(outer).unwrap();

    std::fs::create_dir(outer).unwrap();
    std::fs::set_permissions(outer, std::fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&elsewhere, &target).unwrap();
    assert_eq!(
        refusal(),
        format!("{} is not a directory", target.display())
    );
    std::fs::remove_file(&target).unwrap();

    std::fs::create_dir(&target).unwrap();
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        refusal(),
        format!(
            "the directory {} has the mode 0755, and the launcher needs the mode 0700",
            target.display()
        )
    );
    assert_eq!(target.metadata().unwrap().mode() & 0o7777, 0o755);

    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o700)).unwrap();
    chown(&target, Some(65534), None).unwrap();
    assert_eq!(
        refusal(),
        format!(
            "the directory {} has the owner 65534, and the launcher needs the owner 0",
            target.display()
        )
    );
    assert_eq!(target.metadata().unwrap().uid(), 65534);
}
