#![forbid(unsafe_code)]

//! Tests of the program `ostrya-container` with the real Podman, as root.
//!
//! They need root in the initial user namespace, loop devices, EROFS, overlayfs,
//! Podman, and a static `busybox` on `PATH`. If `OSTRYA_REQUIRE_PODMAN` is set, a missing
//! requirement fails them.
//!
//! Podman uses its default storage for root. The launcher mounts in
//! `/run/ostrya-container`, and that directory stays there. A test removes its
//! container and the mount directory of its commit.

#![cfg(target_os = "linux")]

mod common;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

use common::daemon::{Launcher, bounded_output};
use common::image::{Image, require_root_podman, unique};
use common::{mounts_below, wait_no_loop_device_below};
use ostrya_container_launcher::root;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_ostrya-container");

/// The container of one launch, and the mount directory of its commit. The drop
/// removes the two.
struct Run {
    name: String,
    target: PathBuf,
}

impl Run {
    fn new(image: &Image) -> Run {
        Run {
            name: format!("ostrya-container-{}", unique()),
            target: root::mount_dir(Path::new(root::RUN_DIR), &image.container),
        }
    }

    /// Runs `podman` with `args` and the name of the container.
    fn podman(&self, args: &[&str]) -> std::io::Result<Output> {
        bounded_output(Command::new("podman").args(args).arg(&self.name))
    }

    /// Returns `true` if Podman has the container, or if Podman exits with an
    /// error.
    fn exists(&self) -> std::io::Result<bool> {
        let out = self.podman(&["container", "exists"])?;
        Ok(out.status.code() != Some(1))
    }

    /// Ends and removes the container.
    ///
    /// The file of its network namespace is mounted in the mount namespace of the
    /// launcher alone. After a kill, Podman removes the container and its network
    /// in that namespace. A `podman rm -f` from here removes the container, but
    /// leaves network state on the host.
    fn remove_container(&self) {
        let kill = self.podman(&["kill"]);
        let deadline = Instant::now() + Duration::from_secs(10);
        while self.exists().unwrap_or(true) {
            if Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(100));
                continue;
            }
            let rm = self.podman(&["rm", "-f", "-v", "-t", "0"]);
            let stays = if rm.as_ref().is_ok_and(|out| out.status.success()) {
                "the network state"
            } else {
                "the container and the network state"
            };
            eprintln!("{stays} of {} can stay: {kill:?}, {rm:?}", self.name);
            return;
        }
    }
}

impl Drop for Run {
    /// A second panic during a panic aborts the process, so a failure gives a
    /// message alone.
    fn drop(&mut self) {
        match self.exists() {
            Ok(false) => {}
            Ok(true) => self.remove_container(),
            Err(e) => eprintln!(
                "the container {} and its network state can stay: {e}",
                self.name
            ),
        }
        // The mount is in the namespace of the launcher, so the directory is
        // empty here. If it is not empty, the removal fails and deletes nothing.
        match std::fs::remove_dir(&self.target) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                eprintln!("the directory {} stays: {e}", self.target.display());
            }
            _ => {}
        }
    }
}

#[test]
fn the_default_command_of_the_image_runs() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("podman", &busybox);
    // The drop of the container comes before the drop of the repository.
    let run = Run::new(&image);
    let launcher = Launcher::start(
        Command::new(PROGRAM)
            .args(["podman", "run", "--rm", "--name", &run.name])
            .args(["--rootfs", "repo:host#container/web"])
            .current_dir(&image.scratch.0),
    );
    let out = launcher.wait();
    assert_eq!(out.status.code(), Some(0), "{out:?}");
    assert_eq!(out.stdout, b"ready\n", "{out:?}");
    let mounts = mounts_below("/proc/self/mountinfo", &run.target);
    assert!(mounts.is_empty(), "{mounts:?}");
    wait_no_loop_device_below(&image.scratch.0);
}
