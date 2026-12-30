#![forbid(unsafe_code)]

//! A test of the program `ostrya-container` with the real `systemd-nspawn`, as
//! root.
//!
//! It needs root in the initial user namespace, loop devices, EROFS, overlayfs,
//! `systemd-nspawn`, and a static `busybox` on `PATH`. If `OSTRYA_REQUIRE_NSPAWN` is
//! set, a missing requirement fails it.
//!
//! `systemd-nspawn` registers each container with `systemd-machined`, and that
//! service is active after a run. The launcher mounts in `/run/ostrya-container`,
//! and that directory stays there. The test removes the mount directory of its
//! commit.
//!
//! The test stops `systemd-nspawn` with `SIGTERM` alone. After a `SIGKILL`,
//! `systemd-nspawn` cannot stop its container, so the container continues with
//! its mounts, its loop device, and its volume directories.

#![cfg(target_os = "linux")]

mod common;

use std::fs::File;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use common::daemon::TIMEOUT;
use common::image::{
    Image, MountDir, REPORT, assert_lines, read_start, require_root_nspawn, shell_array, unique,
};
use common::{loop_devices, mounts_below, wait_no_loop_device};
use rustix::process::{Pid, Signal, kill_process};

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_ostrya-container");

/// The revision of [`Image::container`].
const WEB: &str = "repo:host#container/web";

/// A shell program that writes the host name of the container.
const HOST: &str = r#"echo "host=$(busybox uname -n)""#;

/// A shell program that writes to a volume and to the root, writes the line
/// `ready`, and waits for `SIGUSR1`. Its exit status is then 41. With no signal,
/// it ends after 300 seconds with the exit status 42.
const WAIT: &str = r#"trap 'exit 41' USR1
echo x >/data/file && echo "volume=$(busybox cat /data/file)"
echo x >/work/file || echo root=read-only
echo ready
busybox sleep 300 & wait; exit 42"#;

/// The largest part of an output file that the test reads.
const OUTPUT_LIMIT: u64 = 1 << 20;

/// The time between two looks at a process or at its output.
const POLL: Duration = Duration::from_millis(20);

/// The time that the drop of a [`Container`] waits after each `SIGTERM`.
const STOP: Duration = Duration::from_secs(3);

/// A launcher that became `systemd-nspawn`, and the files of its two outputs.
///
/// If the process still runs at the drop, the drop sends `SIGTERM` to it two
/// times. On the first one, `systemd-nspawn` sends the stop signal to the
/// program. On the second one, it ends the container. The drop never sends
/// `SIGKILL`, because the container continues after a `SIGKILL` of
/// `systemd-nspawn`.
struct Container {
    process: Child,
    out: PathBuf,
    err: PathBuf,
}

impl Container {
    /// Starts `command` with no input. Its outputs go to the new files
    /// `<tag>.out` and `<tag>.err` in `dir`.
    fn start(command: &mut Command, dir: &Path, tag: &str) -> Container {
        let out = dir.join(format!("{tag}.out"));
        let err = dir.join(format!("{tag}.err"));
        let process = command
            // The process gets a group of its own, so the terminal of the test
            // sends it no signal.
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(File::create_new(&out).unwrap())
            .stderr(File::create_new(&err).unwrap())
            .spawn()
            .unwrap();
        Container { process, out, err }
    }

    /// Returns `true` if the process did not end.
    fn runs(&mut self) -> bool {
        matches!(self.process.try_wait(), Ok(None))
    }

    /// Waits up to [`TIMEOUT`] for the line `ready` of the program, and returns
    /// the output up to that time.
    fn wait_ready(&mut self) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            // The process can write the line and then end.
            let runs = self.runs();
            let out = text(&self.out);
            if out.lines().any(|line| line == "ready") {
                return out;
            }
            assert!(
                runs && Instant::now() < deadline,
                "no line `ready`, the process runs: {runs}: {out}: {}",
                text(&self.err)
            );
            std::thread::sleep(POLL);
        }
    }

    /// Sends `SIGTERM` to the process. The caller makes sure that the process
    /// runs, because the number of a process that ended can name another process.
    fn terminate(&self) {
        let pid = Pid::from_raw(self.process.id() as i32).unwrap();
        let _ = kill_process(pid, Signal::TERM);
    }

    /// Waits up to `limit` for the end of the process, and returns its status.
    fn end(&mut self, limit: Duration) -> Option<ExitStatus> {
        let deadline = Instant::now() + limit;
        loop {
            match self.process.try_wait() {
                Ok(None) if Instant::now() < deadline => std::thread::sleep(POLL),
                status => return status.ok().flatten(),
            }
        }
    }

    /// Waits up to [`TIMEOUT`] for the end of the process, and returns its exit
    /// status and its two outputs with no newline at their ends.
    fn finish(mut self) -> (Option<i32>, String, String) {
        let status = self.end(TIMEOUT);
        let (out, err) = (text(&self.out), text(&self.err));
        let status = status.unwrap_or_else(|| panic!("the process does not end: {out}: {err}"));
        (status.code(), out, err)
    }
}

impl Drop for Container {
    /// A second panic during a panic aborts the process, so a failure gives a
    /// message alone.
    fn drop(&mut self) {
        for _ in 0..2 {
            if !self.runs() {
                return;
            }
            self.terminate();
            self.end(STOP);
        }
        if self.runs() {
            let id = self.process.id();
            eprintln!(
                "the process {id} runs after two SIGTERM signals, and its container can stay"
            );
        }
    }
}

/// Returns the first [`OUTPUT_LIMIT`] bytes of the output file `file`, with no
/// newline at the end.
fn text(file: &Path) -> String {
    let bytes = read_start(file, OUTPUT_LIMIT).unwrap();
    String::from_utf8_lossy(&bytes).trim_end().to_owned()
}

/// Returns the lines of the mounts of this mount namespace whose mount point has
/// a component that is one of `names`.
fn mounts_named(names: &[&str]) -> Vec<String> {
    let mut mounts = mounts_below("/proc/self/mountinfo", Path::new("/"));
    mounts.retain(|line| {
        let at = Path::new(line.split(' ').nth(4).unwrap());
        at.iter().any(|part| names.iter().any(|name| part == *name))
    });
    mounts
}

/// Returns an OCI config that sets each field that the launcher reads. Its
/// program is [`REPORT`], [`HOST`], and then [`WAIT`].
fn config() -> String {
    let entrypoint = shell_array(&format!("{REPORT}\n{HOST}\n{WAIT}"), "image");
    format!(
        r#"{{
            "Entrypoint": {entrypoint},
            "Cmd": ["default", "two words"],
            "User": "probe",
            "WorkingDir": "/work",
            "Env": ["NAME=image", "HOSTED=image", "KEPT=a=b"],
            "Labels": {{"k": "image"}},
            "ExposedPorts": {{"80/tcp": {{}}}},
            "Volumes": {{"/data": {{}}, "/data2": {{}}}},
            "StopSignal": "SIGUSR1"
        }}"#
    )
}

/// Returns `true` if `line` is the line of [`REPORT`] for a mount at `path`.
fn is_mount_at(line: &str, path: &str) -> bool {
    line.starts_with("mount=") && line.ends_with(&format!(" {path}"))
}

/// Returns the name of the directory that `systemd-nspawn` made on the host for
/// the volume at `path`, from the mount line of `report`.
fn volume_dir<'a>(report: &'a str, path: &str) -> &'a str {
    let line = report.lines().find(|line| is_mount_at(line, path));
    let line = line.unwrap_or_else(|| panic!("{path}: {report}"));
    let dir = line
        .split('/')
        .find(|part| part.starts_with("nspawn-temp-"));
    dir.unwrap_or_else(|| panic!("{line}: {report}"))
}

/// The first container has the default machine name, which is the checksum of
/// the commit, and the user of the operator. The second one runs while the first
/// one runs. It has a machine name, no volumes, the user of the image, and the
/// options and the command of the operator. `SIGTERM` to the first
/// `systemd-nspawn` then gives its program the stop signal of the image, which
/// the exit status 41 shows.
#[test]
fn two_containers_of_one_commit_run_at_the_same_time() {
    let Some(busybox) = require_root_nspawn() else {
        return;
    };
    let image = Image::new("nspawn", &busybox, &config());
    // The removal of the mount directory comes before the drop of the repository.
    let target = MountDir::new(&image.container);
    let dir = &image.scratch.0;
    let commit = image.container.to_string();

    let mut command = Command::new(PROGRAM);
    command
        .args(["nspawn", "--pipe", "-u", "root", "-D", WEB])
        .current_dir(dir);
    let mut first = Container::start(&mut command, dir, "first");
    let report = first.wait_ready();
    let lines = [
        "name=image",
        "args=[default][two words]",
        &format!("host={commit}"),
        "user=uid=0(root) gid=0(root)",
        "pwd=/work",
        "env:NAME=image",
        "env:HOSTED=image",
        "env:KEPT=a=b",
        "volume=x",
        "root=read-only",
    ];
    assert_lines(&report, &lines);
    let volumes =
        ["/data", "/data2"].map(|path| Path::new("/var/tmp").join(volume_dir(&report, path)));
    assert!(volumes[0].join("src/file").exists(), "{report}");
    assert!(volumes[1].exists(), "{report}");
    let mounts = mounts_below("/proc/self/mountinfo", &target.0);
    assert!(mounts.is_empty(), "{mounts:?}");
    let devices = loop_devices(dir.file_name().unwrap());
    assert!(!devices.is_empty(), "no loop device of the commit");

    let name = format!("ostrya-container-{}", unique());
    let program = format!("{REPORT}\n{HOST}\nexit 7");
    let entrypoint = format!("--entrypoint={}", shell_array(&program, "operator"));
    let mut command = Command::new(PROGRAM);
    command
        .args(["--no-volumes", &entrypoint, "nspawn", "--pipe"])
        .arg(format!("--machine={name}"))
        .args(["--chdir=/tmp", "--chdir=/work2"])
        .args(["-E", "NAME=first", "-E", "NAME=second", "-E", "HOSTED"])
        .args(["-D", WEB, "-x", "two words"])
        .env("HOSTED", "host")
        .current_dir(dir);
    let out = Container::start(&mut command, dir, "second").finish();
    assert_eq!(out.0, Some(7), "{out:?}");
    let lines = [
        "name=operator",
        "args=[-x][two words]",
        &format!("host={name}"),
        "user=uid=1234(probe) gid=1234(probegrp) groups=3456(extra)",
        "pwd=/work2",
        "env:NAME=second",
        "env:HOSTED=host",
        "env:KEPT=a=b",
    ];
    assert_lines(&out.1, &lines);
    assert!(out.1.lines().any(|line| is_mount_at(line, "/")), "{out:?}");
    let volume_line = |line: &str| is_mount_at(line, "/data") || is_mount_at(line, "/data2");
    assert!(!out.1.lines().any(volume_line), "{out:?}");

    assert!(first.runs(), "the first container ended");
    first.terminate();
    let out = first.finish();
    assert_eq!(out.0, Some(41), "{out:?}");

    let mounts = mounts_named(&[&commit, &name]);
    assert!(mounts.is_empty(), "{mounts:?}");
    for volume in &volumes {
        assert!(!volume.exists(), "{}", volume.display());
    }
    wait_no_loop_device(dir.file_name().unwrap());
}
