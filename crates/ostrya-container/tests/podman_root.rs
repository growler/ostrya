#![forbid(unsafe_code)]

//! Tests of the program `ostrya-container` with the real Podman, as root.
//!
//! They need root in the initial user namespace, loop devices, EROFS, overlayfs,
//! Podman, and a static `busybox` on `PATH`. If `OSTRYA_REQUIRE_PODMAN` is set, a missing
//! requirement fails them.
//!
//! Podman uses its default storage for root. The launcher mounts in
//! `/run/ostrya-container`, and that directory stays there. A test removes its
//! containers and the mount directory of its commit.

#![cfg(target_os = "linux")]

mod common;

use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::daemon::bounded_output;
use common::image::{Image, require_root_podman, unique};
use common::{Scratch, mounts_below, wait_no_loop_device};
use ostrya::Checksum;
use ostrya_container_launcher::root;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_ostrya-container");

/// The directory where Podman keeps a file for each container that has firewall
/// rules. The name of the file ends with the id of the container.
const FIREWALL_STATE: &str = "/run/containers/networks/firewall/ports";

/// The revision of [`Image::container`].
const WEB: &str = "repo:host#container/web";

/// A shell program that writes one line for its name, its arguments, its user, its
/// directory, each mount, and each variable.
const REPORT: &str = r#"echo "name=$0"
printf args=; printf '[%s]' "$@"; echo
echo "user=$(busybox id)"
echo "pwd=$(busybox pwd)"
busybox awk '{ print "mount=" $4 " " $5 }' /proc/self/mountinfo
busybox env | busybox sed 's/^/env:/'"#;

/// A shell program that makes the file `/tmp/ready` and waits for `SIGUSR1`. Its
/// exit status is then 41.
const WAIT: &str = "trap 'exit 41' USR1; >/tmp/ready; while :; do busybox sleep 0.1; done";

/// The name of one container, and the mount directory of its commit. The drop
/// removes the two.
struct Run {
    name: String,
    target: PathBuf,
}

impl Run {
    fn new(commit: &Checksum) -> Run {
        Run {
            name: format!("ostrya-container-{}", unique()),
            target: root::mount_dir(Path::new(root::RUN_DIR), commit),
        }
    }

    /// Returns the command `podman run` for the container, with the options
    /// `options` of the launcher and with no `--rootfs`.
    fn command(&self, image: &Image, options: &[&str]) -> Command {
        let mut command = Command::new(PROGRAM);
        command
            .args(options)
            .args(["podman", "run", "--name", &self.name])
            .current_dir(&image.scratch.0);
        command
    }

    /// Returns the labels, the exposed ports, the stop signal, and then the
    /// sorted volumes of the container.
    fn inspect(&self) -> Vec<String> {
        let format = "{{json .Config.Labels}}\n{{json .Config.ExposedPorts}}\n\
                      {{.Config.StopSignal}}{{range .Mounts}}\n{{.Type}} {{.Destination}}{{end}}";
        let out = podman(&["inspect", "--format", format, &self.name]);
        let mut lines: Vec<String> = out.lines().map(str::to_owned).collect();
        lines[3..].sort();
        lines
    }
}

impl Drop for Run {
    /// A second panic during a panic aborts the process, so a failure gives a
    /// message alone.
    fn drop(&mut self) {
        // The command succeeds if there is no container.
        let rm = ["rm", "-f", "-v", "-t", "0", &self.name];
        let rm = bounded_output(Command::new("podman").args(rm));
        if !rm.as_ref().is_ok_and(|out| out.status.success()) {
            eprintln!("the container {} can stay: {rm:?}", self.name);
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

/// Runs `podman` with `args`, expects success, and returns the output with no
/// newline at its end.
fn podman(args: &[&str]) -> String {
    let out = bounded_output(Command::new("podman").args(args)).unwrap();
    assert_eq!(out.status.code(), Some(0), "podman {args:?}: {out:?}");
    text(&out.stdout)
}

/// Runs `command` to its end, and returns its exit status and its output.
fn finish(command: &mut Command) -> (Option<i32>, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = bounded_output(command).unwrap();
    (status.code(), text(&stdout), text(&stderr))
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_owned()
}

/// Returns the number of the firewall state files of the container `id`.
fn firewall_files(id: &str) -> usize {
    std::fs::read_dir(FIREWALL_STATE)
        .unwrap()
        .filter(|file| {
            let name = file.as_ref().unwrap().file_name();
            name.to_string_lossy().ends_with(id)
        })
        .count()
}

/// Returns the JSON array of a shell that runs `script` with the name `name`.
///
/// The debug form of a text is a JSON string if the text has printable ASCII
/// characters and newlines alone.
fn shell_array(script: &str, name: &str) -> String {
    format!(r#"["sh", "-c", {script:?}, "{name}"]"#)
}

/// Returns an OCI config that sets each field that the launcher reads. Its
/// program is [`REPORT`].
fn report_config() -> String {
    let entrypoint = shell_array(REPORT, "image");
    format!(
        r#"{{
            "Entrypoint": {entrypoint},
            "Cmd": ["default", "two words"],
            "User": "probe:probegrp",
            "WorkingDir": "/work",
            "Env": ["NAME=image", "HOSTED=image", "KEPT=a=b"],
            "Labels": {{"k": "image", "z": "1"}},
            "ExposedPorts": {{"80/tcp": {{}}, "53/udp": {{}}}},
            "Volumes": {{"/data": {{}}, "/data2": {{}}}},
            "StopSignal": "SIGUSR1"
        }}"#
    )
}

/// Expects each line of `lines` in `report`, and an anonymous volume at each path
/// of `volumes`.
fn assert_report(report: &str, lines: &[&str], volumes: &[&str]) {
    for line in lines {
        assert!(report.lines().any(|l| l == *line), "{line}: {report}");
    }
    for path in volumes {
        let end = format!("/_data {path}");
        let volume = |l: &str| l.starts_with("mount=") && l.ends_with(&end);
        assert!(report.lines().any(volume), "{path}: {report}");
    }
}

#[test]
fn the_default_command_of_the_image_runs() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let config = r#"{"Entrypoint": ["/usr/bin/busybox"], "Cmd": ["echo", "ready"]}"#;
    let image = Image::new("podman", &busybox, config);
    // The drop of the container comes before the drop of the repository.
    let run = Run::new(&image.container);
    let out = finish(run.command(&image, &[]).args(["--rm", "--rootfs", WEB]));
    assert_eq!((out.0, &*out.1), (Some(0), "ready"), "{out:?}");
    let mounts = mounts_below("/proc/self/mountinfo", &run.target);
    assert!(mounts.is_empty(), "{mounts:?}");
    wait_no_loop_device(image.scratch.0.file_name().unwrap());
}

#[test]
fn each_field_of_the_image_reaches_the_container() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("fields", &busybox, &report_config());
    let run = Run::new(&image.container);
    let out = finish(run.command(&image, &[]).args(["--rootfs", WEB]));
    assert_eq!(out.0, Some(0), "{out:?}");
    let lines = [
        "name=image",
        "args=[default][two words]",
        "user=uid=1234(probe) gid=1234(probegrp) groups=1234(probegrp)",
        "pwd=/work",
        "env:NAME=image",
        "env:HOSTED=image",
        "env:KEPT=a=b",
    ];
    assert_report(&out.1, &lines, &["/data", "/data2"]);
    let expected = [
        r#"{"k":"image","z":"1"}"#,
        r#"{"53/udp":{},"80/tcp":{}}"#,
        "SIGUSR1",
        "volume /data",
        "volume /data2",
    ];
    assert_eq!(run.inspect(), expected);
}

/// Podman uses the last value of an option that has one value, and adds the
/// ports and the volumes together.
#[test]
fn an_option_of_the_operator_replaces_a_default_of_the_image() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("options", &busybox, &report_config());
    let run = Run::new(&image.container);
    let entrypoint = format!("--entrypoint={}", shell_array(REPORT, "operator"));
    let out = finish(
        run.command(&image, &[])
            .args(["--entrypoint=absent", &entrypoint])
            .args(["--user=root", "--user=2345:2345"])
            .args(["--workdir=/tmp", "--workdir=/work2"])
            .args(["--env=NAME=first", "--env=NAME=second", "--env=HOSTED"])
            .args(["--label=k=first", "--label=k=second", "--label=new=2"])
            .args(["--stop-signal=SIGTERM", "--stop-signal=SIGUSR2"])
            .args(["--expose=90", "--volume=/cache"])
            .args(["--rootfs", WEB, "word"])
            .env("HOSTED", "host"),
    );
    assert_eq!(out.0, Some(0), "{out:?}");
    let lines = [
        "name=operator",
        "args=[word]",
        "user=uid=2345(other) gid=2345(othergrp) groups=2345(othergrp)",
        "pwd=/work2",
        "env:NAME=second",
        "env:HOSTED=host",
        "env:KEPT=a=b",
    ];
    assert_report(&out.1, &lines, &["/data", "/data2", "/cache"]);
    let expected = [
        r#"{"k":"second","new":"2","z":"1"}"#,
        r#"{"53/udp":{},"80/tcp":{},"90/tcp":{}}"#,
        "SIGUSR2",
        "volume /cache",
        "volume /data",
        "volume /data2",
    ];
    assert_eq!(run.inspect(), expected);
}

#[test]
fn a_second_mount_at_a_volume_of_the_image_is_refused() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("volume", &busybox, &report_config());
    let run = Run::new(&image.container);
    let host = Scratch::new("host");
    std::fs::write(host.path().join("file"), "of the host").unwrap();
    let host = host.path().display();
    let volume = format!("--volume={host}:/data");
    for option in [
        &volume,
        "--tmpfs=/data",
        &format!("--mount=type=bind,source={host},destination=/data"),
    ] {
        let mut command = run.command(&image, &[]);
        let out = finish(command.args(["--rm", option, "--rootfs", WEB]));
        assert_eq!((out.0, &*out.1), (Some(125), ""), "{option}: {out:?}");
        assert!(
            out.2.contains("/data: duplicate mount destination"),
            "{option}: {out:?}"
        );
    }
    let mut command = run.command(&image, &["--no-volumes", "--entrypoint=busybox"]);
    let out = finish(command.args(["--rm", &volume, "--rootfs", WEB, "cat", "/data/file"]));
    assert_eq!((out.0, &*out.1), (Some(0), "of the host"), "{out:?}");
}

/// The root of the container is read-only. With `:O`, the container writes to a
/// layer of its own, and the next run does not see it.
#[test]
fn a_commit_with_no_config_runs_the_command_of_the_operator() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("plain", &busybox, "{}");
    let run = Run::new(&image.plain);
    let shell = |spec: &str, script: &str| {
        let mut command = run.command(&image, &[]);
        finish(command.args(["--rm", "--rootfs", spec, "sh", "-c", script]))
    };
    let out = shell("repo:plain", "echo x >/work/file || exit 7");
    assert_eq!((out.0, &*out.1), (Some(7), ""), "{out:?}");
    assert!(out.2.contains("Read-only file system"), "{out:?}");
    let out = shell("repo:plain:O", "echo x >/work/file; busybox cat /work/file");
    assert_eq!((out.0, &*out.1), (Some(0), "x"), "{out:?}");
    let out = shell("repo:plain:O", "test -e /work/file");
    assert_eq!((out.0, &*out.1), (Some(1), ""), "{out:?}");
}

/// The commands of the host work on the container of a launcher that ended, and
/// they remove its network. The exit status 41 shows the stop signal of the image.
#[test]
fn the_host_stops_and_removes_a_detached_container() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let entrypoint = shell_array(WAIT, "wait");
    let config = format!(r#"{{"Entrypoint": {entrypoint}, "StopSignal": "SIGUSR1"}}"#);
    let image = Image::new("detached", &busybox, &config);
    let run = Run::new(&image.container);
    let start = |option: &str| {
        let mut command = run.command(&image, &[]);
        let out = finish(command.args(["-d", option, "--tmpfs=/tmp", "--rootfs", WEB]));
        assert_eq!(out.0, Some(0), "{out:?}");
        let ready = "until [ -e /tmp/ready ]; do busybox sleep 0.1; done; echo up";
        assert_eq!(podman(&["exec", &run.name, "sh", "-c", ready]), "up");
        let mounts = mounts_below("/proc/self/mountinfo", &run.target);
        assert!(mounts.is_empty(), "{mounts:?}");
        assert_eq!(firewall_files(&out.1), 1, "{out:?}");
        out.1
    };
    let first = start("--replace=false");
    let second = start("--replace");
    assert_ne!(first, second);
    assert_eq!(firewall_files(&first), 0);

    podman(&["stop", &run.name]);
    let status = podman(&["inspect", "--format", "{{.State.ExitCode}}", &run.name]);
    assert_eq!(status, "41");
    assert_eq!(firewall_files(&second), 0);
    podman(&["rm", &run.name]);
    wait_no_loop_device(image.scratch.0.file_name().unwrap());
}

#[test]
fn podman_create_makes_no_container() {
    let Some(busybox) = require_root_podman() else {
        return;
    };
    let image = Image::new("create", &busybox, "{}");
    let run = Run::new(&image.plain);
    let mut command = Command::new(PROGRAM);
    command
        .args(["podman", "create", "--name", &run.name])
        .args(["--rootfs", "repo:plain", "true"])
        .current_dir(&image.scratch.0);
    let out = finish(&mut command);
    assert_eq!((out.0, &*out.1), (Some(125), ""), "{out:?}");
    assert!(out.2.contains("podman create is not supported"), "{out:?}");
    assert!(!run.target.exists());
    let exists = ["container", "exists", &run.name];
    let exists = finish(Command::new("podman").args(exists));
    assert_eq!(exists.0, Some(1), "{exists:?}");
}
