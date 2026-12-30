//! Tests of the namespaces of rootless Podman, with the `podman` command of
//! the host.
//!
//! They skip for root, outside the initial user namespace, and on a host where
//! `podman unshare` does not work. If `OSTRYA_REQUIRE_PODMAN` is set, a missing
//! requirement fails them.

#![cfg(target_os = "linux")]
#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::fd::OwnedFd;
use std::path::PathBuf;
use std::process::{Command, Stdio};

use common::image::REQUIRE_PODMAN;
use common::podman::{Private, process};
use ostrya_container_launcher::namespaces::{Namespaces, discover};
use rustix::fs::fstat;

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

/// Podman makes the namespaces for the probe, and a later command of Podman
/// runs in them.
///
/// The child process gets the private directories through its environment.
#[test]
fn a_first_start_gives_the_namespaces_of_the_next_podman() {
    if !require_podman() {
        return;
    }
    let private = Private::new(None);
    let out = private
        .command(std::env::current_exe().unwrap())
        .args([CHILD, "--exact", "--ignored", "--nocapture"])
        .env(MARKER, "1")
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
    let path = private.path().to_owned();
    drop(private);
    assert!(!process(pause).exists());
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
