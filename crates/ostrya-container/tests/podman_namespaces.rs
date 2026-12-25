//! Tests of the namespaces of rootless Podman, with the `podman` command of
//! the host.
//!
//! They skip for root, outside the initial user namespace, and on a host where
//! `podman unshare` does not work. If `OSTRYA_REQUIRE_PODMAN` is set, a missing
//! requirement fails them.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::OwnedFd;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use ostrya_container_launcher::namespaces::{Namespaces, discover};
use rustix::fs::fstat;

/// The environment variable that turns the skip of a test into a failure.
const REQUIRE_PODMAN: &str = "OSTRYA_REQUIRE_PODMAN";

/// The name of the ignored test that runs with the private directories.
const CHILD: &str = "first_start_child";

/// The variable that marks the child process of [`CHILD`].
const MARKER: &str = "OSTRYA_CONTAINER_PODMAN_CHILD";

/// Prints the user namespace and the mount namespace of the process.
const SHOW: &str = "readlink /proc/self/ns/user /proc/self/ns/mnt";

/// Returns `true` if `podman unshare` works for the user of the process.
///
/// The check of the user namespace comes before the first command of Podman. In
/// another user namespace, Podman can remove the file that names the pause
/// process of the user.
fn require_podman() -> bool {
    if !ostrya_mount::in_initial_user_namespace() || ostrya_mount::is_privileged() {
        assert!(
            std::env::var_os(REQUIRE_PODMAN).is_none(),
            "{REQUIRE_PODMAN} is set and the process is root or not in the initial user namespace"
        );
        eprintln!("skipped: the test needs a user who is not root in the initial user namespace");
        return false;
    }
    let out = Command::new("podman").args(["unshare", "true"]).output();
    let works = out.as_ref().is_ok_and(|out| out.status.success());
    if !works {
        assert!(
            std::env::var_os(REQUIRE_PODMAN).is_none(),
            "{REQUIRE_PODMAN} is set and `podman unshare` does not work: {out:?}"
        );
        eprintln!("skipped: the test needs rootless podman");
    }
    works
}

/// Returns the text that [`SHOW`] prints in `namespaces`.
fn text(namespaces: &Namespaces) -> String {
    let ino = |fd: &OwnedFd| fstat(fd).unwrap().st_ino;
    format!(
        "user:[{}]\nmnt:[{}]\n",
        ino(&namespaces.user),
        ino(&namespaces.mount)
    )
}

#[test]
fn the_namespaces_are_those_of_a_live_podman_unshare_process() {
    if !require_podman() {
        return;
    }
    let mut live = Command::new("podman")
        .args(["unshare", "/bin/sh", "-c", &format!("{SHOW}; read _")])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut output = BufReader::new(live.stdout.take().unwrap());
    let mut shown = String::new();
    for _ in 0..2 {
        output.read_line(&mut shown).unwrap();
    }
    let found = discover();
    // The end of its standard input ends the shell.
    drop(live.stdin.take());
    live.wait().unwrap();
    assert_eq!(text(&found.unwrap()), shown);
}

/// The private directories of a Podman that never ran. The drop ends the pause
/// process that Podman started for them, and removes them.
struct Private(PathBuf);

impl Private {
    fn new() -> Private {
        let path =
            std::env::temp_dir().join(format!("ostrya-container-podman-{}", std::process::id()));
        let _ = fs::remove_dir_all(&path);
        let private = Private(path);
        for name in ["run", "data", "config", "cache"] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(private.0.join(name))
                .unwrap();
        }
        // The configuration of the host can name a storage for all users.
        let config = private.0.join("config/containers");
        fs::create_dir(&config).unwrap();
        fs::write(
            config.join("storage.conf"),
            format!(
                "[storage]\ndriver = \"vfs\"\ngraphroot = {:?}\nrunroot = {:?}\n",
                private.0.join("data/storage"),
                private.run().join("containers")
            ),
        )
        .unwrap();
        // The default lock type uses one segment of shared memory for each user
        // id, also with private directories.
        fs::write(
            config.join("containers.conf"),
            "[engine]\nlock_type = \"file\"\n",
        )
        .unwrap();
        private
    }

    fn run(&self) -> PathBuf {
        self.0.join("run")
    }

    /// Returns the process id of the pause process of the private directories,
    /// or `None` if Podman started none. The environment of the process must
    /// name the private directory, so that the process of another Podman is
    /// never the result.
    fn pause(&self) -> Option<String> {
        let pid = fs::read_to_string(self.run().join("libpod/tmp/pause.pid")).ok()?;
        let environ = fs::read(Path::new("/proc").join(&pid).join("environ")).ok()?;
        let own = format!("XDG_RUNTIME_DIR={}", self.run().display());
        environ
            .split(|b| *b == 0)
            .any(|entry| entry == own.as_bytes())
            .then_some(pid)
    }
}

impl Drop for Private {
    fn drop(&mut self) {
        if let Some(pid) = self.pause() {
            let _ = Command::new("/bin/sh")
                .args(["-c", "kill \"$0\"", &pid])
                .status();
            let process = Path::new("/proc").join(pid);
            let deadline = Instant::now() + Duration::from_secs(5);
            while process.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Podman makes the namespaces for the probe, and a later command of Podman
/// runs in them.
///
/// The child process gets the private directories through its environment.
#[test]
fn a_first_start_gives_the_namespaces_of_the_next_podman() {
    if !require_podman() {
        return;
    }
    let private = Private::new();
    let out = Command::new(std::env::current_exe().unwrap())
        .args([CHILD, "--exact", "--ignored", "--nocapture"])
        .env(MARKER, "1")
        .env("XDG_RUNTIME_DIR", private.run())
        .env("XDG_DATA_HOME", private.0.join("data"))
        .env("XDG_CONFIG_HOME", private.0.join("config"))
        .env("XDG_CACHE_HOME", private.0.join("cache"))
        .env_remove("CONTAINERS_CONF")
        .env_remove("CONTAINERS_CONF_OVERRIDE")
        .env_remove("CONTAINERS_STORAGE_CONF")
        .env_remove("DBUS_SESSION_BUS_ADDRESS")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{}\n{stdout}\n{}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );

    let pause = private.pause().expect("a pause process of the first start");
    let path = private.0.clone();
    drop(private);
    assert!(!Path::new("/proc").join(pause).exists());
    assert!(!path.exists());
}

/// The body of the child process of
/// [`a_first_start_gives_the_namespaces_of_the_next_podman`]. Outside that
/// child, the test does nothing.
#[test]
#[ignore = "runs in a child process with private directories of podman"]
fn first_start_child() {
    if std::env::var_os(MARKER).is_none() {
        return;
    }
    let run = PathBuf::from(std::env::var_os("XDG_RUNTIME_DIR").unwrap());
    assert_eq!(fs::read_dir(run).unwrap().count(), 0);
    // The open descriptors keep the inode numbers in use. Without them, new
    // namespaces can get the numbers of namespaces that are gone.
    let namespaces = discover().unwrap();
    let next = Command::new("podman")
        .args(["unshare", "/bin/sh", "-c", SHOW])
        .output()
        .unwrap();
    assert!(next.status.success(), "{next:?}");
    assert_eq!(text(&namespaces), String::from_utf8(next.stdout).unwrap());
}
