#![forbid(unsafe_code)]

//! Tests of the program `ostrya-container` with the real Podman and the real
//! mount daemon, as a user who is not root.
//!
//! They need rootless Podman in the initial user namespace, a static `busybox` on
//! `PATH`, and the socket of `ostrya-mountd`. The variable `OSTRYA_MOUNTD_SOCKET`
//! gives another absolute path of the socket. The test of a writable root also needs
//! `fuse-overlayfs` on `PATH`. If `OSTRYA_REQUIRE_PODMAN` is set, a missing
//! requirement fails them.
//!
//! Each test has a Podman with private directories, so the mounts of a test go
//! away with the namespaces of that Podman.

#![cfg(target_os = "linux")]

mod common;

use std::io::Write;
use std::path::{Path, PathBuf};

use common::image::{Image, REQUIRE_PODMAN, present, require_rootless_podman, unique};
use common::podman::{Private, expect_success, finish, process, remove_container};
use common::{built_image, loop_devices, mounts_below, wait_no_loop_device};
use ostrya::config::repo::Fsync;
use ostrya::{CreateOptions, PullOptions, Repo, RepoMode};
use ostrya_container_launcher::rootless::mount_dir;
use ostrya_mountd_shared::prepare::Resolved;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_ostrya-container");

/// The spec of the commit with a stored image, which an attachment names.
const WEB: &str = "repo:host#container/web";

/// The spec of the commit with no stored image and no OCI config.
const PLAIN: &str = "repo:plain";

/// A command that writes the mountinfo line of the root of the container.
const SHOW_ROOT: &[&str] = &["busybox", "awk", r#"$5 == "/""#, "/proc/self/mountinfo"];

/// A repository, a Podman, and the name of the one container that the Podman can
/// have. The drop removes the container.
struct Host {
    name: String,
    // The end of the namespaces comes before the drop of the repository.
    podman: Private,
    image: Image,
}

impl Host {
    /// Returns `None` if a requirement is missing. The commit of [`WEB`] runs
    /// [`SHOW_ROOT`].
    fn new(tag: &str, mount_program: Option<&Path>) -> Option<Host> {
        let podman = Private::new(mount_program);
        let busybox = require_rootless_podman(&podman)?;
        let config = format!(r#"{{"Entrypoint": {SHOW_ROOT:?}}}"#);
        Some(Host {
            name: format!("ostrya-container-{}", unique()),
            podman,
            image: Image::new(tag, &busybox, &config),
        })
    }

    /// Runs `args` in a container on the commit of `spec`, and returns the exit
    /// status and the output.
    fn launch(&self, spec: &str, args: &[&str]) -> (Option<i32>, String, String) {
        let mut command = self.podman.command(PROGRAM);
        command
            .args(["podman", "run", "--rm", "--name", &self.name])
            .args(["--rootfs", spec])
            .args(args)
            .current_dir(&self.image.scratch.0);
        finish(&mut command)
    }

    /// Runs `podman` with `args`, expects success, and returns its output.
    fn podman(&self, args: &[&str]) -> String {
        expect_success(self.podman.command("podman"), args)
    }

    /// Returns the mount directory of the commit of `spec`, which has no mount
    /// option.
    fn target(&self, spec: &str) -> PathBuf {
        let (repo, rev) = spec.split_once(':').unwrap();
        let repo = self.image.scratch.0.join(repo);
        let resolved = ostrya_rt::block_on(Resolved::open(&repo, rev)).unwrap();
        mount_dir(&self.podman.run(), &resolved).unwrap()
    }

    /// Returns the mountinfo lines at `target` and below it, in the namespace of
    /// the containers.
    fn mounts(&self, target: &Path) -> Vec<String> {
        let pause = self.podman.pause().expect("the pause process");
        mounts_below(process(pause).join("mountinfo"), target)
    }

    /// Runs [`SHOW_ROOT`] on the commit of `spec`. Expects one mount at the mount
    /// directory, with the checksum of the commit as its source, and that mount as
    /// the root of the container. Returns the mountinfo line of the mount.
    fn show_root(&self, spec: &str) -> String {
        let args = if spec == WEB { &[] } else { SHOW_ROOT };
        let out = self.launch(spec, args);
        assert_eq!(out.0, Some(0), "{spec}: {out:?}");
        let target = self.target(spec);
        let mounts = self.mounts(&target);
        assert_eq!(mounts.len(), 1, "{spec}: {mounts:?}");
        let commit = target.file_name().unwrap().to_str().unwrap();
        assert_eq!(identity(&mounts[0]).1, commit, "{spec}: {mounts:?}");
        assert_eq!(identity(&out.1), identity(&mounts[0]), "{spec}");
        mounts.into_iter().next().unwrap()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        remove_container(self.podman.command("podman"), &self.name);
    }
}

/// Returns the device number and the source of a mountinfo line. Two mounts at
/// the same time have the same device number only if they show one file system.
fn identity(line: &str) -> (&str, &str) {
    let device = line.split(' ').nth(2).unwrap();
    let (_, end) = line.split_once(" - ").unwrap();
    (device, end.split(' ').nth(1).unwrap())
}

/// Pulls `plain` of the repository `repo` into the new repository `other`.
fn copy_plain(scratch: &Path) {
    ostrya_rt::block_on(async {
        let repo = Repo::open(&scratch.join("repo")).await.unwrap();
        // The drop of the scratch directory removes the repository.
        let opts = CreateOptions::new(RepoMode::BareUser).set::<Fsync>(false);
        let other = Repo::create(&scratch.join("other"), opts).await.unwrap();
        let opts = PullOptions {
            refs: vec!["plain".to_owned()],
            ..PullOptions::default()
        };
        other.pull_local(&repo, opts).await.unwrap();
    });
}

/// The two images are a stored one, which a revision chain selects, and one that
/// the daemon builds.
#[test]
fn a_second_launch_uses_the_mount_of_the_first() {
    let Some(host) = Host::new("reuse", None) else {
        return;
    };
    let built = built_image(&host.image.plain);
    for spec in [WEB, PLAIN] {
        assert!(!host.target(spec).exists());
        let first = host.show_root(spec);
        assert_eq!(host.show_root(spec), first);
    }
    assert_eq!(loop_devices(&built).len(), 1);
    // The daemon builds no image if the commit has a stored one.
    let stored = loop_devices(&built_image(&host.image.container));
    assert!(stored.is_empty(), "{stored:?}");
    let mounts = mounts_below("/proc/self/mountinfo", host.podman.path());
    assert!(mounts.is_empty(), "{mounts:?}");
    assert_eq!(host.podman(&["ps", "--all", "--quiet"]), "");
    drop(host);
    wait_no_loop_device(&built);
}

/// A mount goes away with an unmount in the namespace of Podman, and with that
/// namespace.
#[test]
fn an_absent_mount_is_made_again() {
    let Some(host) = Host::new("again", None) else {
        return;
    };
    let stays = host.show_root(WEB);
    host.show_root(PLAIN);
    let (web, plain) = (host.target(WEB), host.target(PLAIN));
    host.podman(&["unshare", "umount", plain.to_str().unwrap()]);
    assert_eq!(host.mounts(&plain), [""; 0]);
    host.show_root(PLAIN);
    assert_eq!(host.mounts(&web), [stays]);

    assert!(host.podman.end_pause());
    host.show_root(PLAIN);
    // The namespace is a new one, because the mount of the other commit is absent.
    assert_eq!(host.mounts(&web), [""; 0]);
}

#[test]
fn each_store_and_each_verity_setting_has_a_mount_of_its_own() {
    let Some(host) = Host::new("identity", None) else {
        return;
    };
    let scratch = &host.image.scratch.0;
    copy_plain(scratch);
    let mut lines = vec![host.show_root(PLAIN), host.show_root("other:plain")];
    let mut config = std::fs::File::options()
        .append(true)
        .open(scratch.join("repo/config"))
        .unwrap();
    config
        .write_all(b"\n[ex-integrity]\nfsverity=maybe\n")
        .unwrap();
    lines.push(host.show_root(PLAIN));

    let all = host.podman.run().join("ostrya-container");
    assert_eq!(host.mounts(&all), lines);
    // The mount id is the first field.
    let mut ids: Vec<&str> = lines.iter().map(|l| l.split(' ').next().unwrap()).collect();
    let mut devices: Vec<&str> = lines.iter().map(|l| identity(l).0).collect();
    for values in [&mut ids, &mut devices] {
        values.sort_unstable();
        values.dedup();
        assert_eq!(values.len(), 3, "{lines:?}");
    }
}

/// The container writes to a layer of its own, and the next run does not see it.
/// The mount of the commit stays read-only.
#[test]
fn a_writable_root_works_with_fuse_overlayfs() {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let program = std::env::split_paths(&path)
        .map(|dir| dir.join("fuse-overlayfs"))
        .find(|program| program.is_file());
    let Some(program) = present(REQUIRE_PODMAN, program.ok_or("fuse-overlayfs on PATH")) else {
        return;
    };
    let Some(host) = Host::new("writable", Some(&program)) else {
        return;
    };
    let shell = |spec: &str, script: &str| host.launch(spec, &["sh", "-c", script]);
    let out = shell(
        "repo:plain:O",
        "echo x >/work/file; busybox cat /work/file; exit 7",
    );
    assert_eq!((out.0, &*out.1), (Some(7), "x"), "{out:?}");
    let out = shell("repo:plain:O", "test -e /work/file");
    assert_eq!((out.0, &*out.1), (Some(1), ""), "{out:?}");
    let out = shell(PLAIN, "echo x >/work/file || exit 7");
    assert_eq!((out.0, &*out.1), (Some(7), ""), "{out:?}");
    assert!(out.2.contains("Read-only file system"), "{out:?}");
    assert_eq!(host.mounts(&host.target(PLAIN)).len(), 1);
}

#[test]
fn podman_create_makes_no_container_and_no_mount() {
    let Some(host) = Host::new("create", None) else {
        return;
    };
    let mut command = host.podman.command(PROGRAM);
    command
        .args(["podman", "create", "--name", &host.name])
        .args(["--rootfs", PLAIN, "true"])
        .current_dir(&host.image.scratch.0);
    let out = finish(&mut command);
    assert_eq!((out.0, &*out.1), (Some(125), ""), "{out:?}");
    assert!(out.2.contains("podman create is not supported"), "{out:?}");
    let mounts = host.podman.run().join("ostrya-container");
    assert!(!mounts.exists());
    assert_eq!(host.mounts(&mounts), [""; 0]);
    assert_eq!(host.podman(&["ps", "--all", "--quiet"]), "");
}
