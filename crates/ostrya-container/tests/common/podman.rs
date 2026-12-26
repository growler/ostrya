//! The runs of the commands of Podman, and a Podman of a user who is not root
//! with private directories. That Podman has its own storage, its own pause
//! process, and its own namespaces, so a test does not change the Podman of the
//! user.

use std::fs::{self, DirBuilder};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use rustix::process::{Pid, PidfdFlags, Signal, pidfd_open, pidfd_send_signal};

use super::daemon::{TIMEOUT, bounded_output};
use super::image::unique;

/// The configuration of Podman. The default lock type uses one segment of shared
/// memory for each user id, also with private directories. With the other
/// settings, the logs, the events, and the cgroups of a container do not use the
/// services of the user. Podman still puts its pause process in a systemd scope of
/// the user, which ends with the process.
const CONTAINERS_CONF: &str = r#"[containers]
log_driver = "k8s-file"
[engine]
lock_type = "file"
cgroup_manager = "cgroupfs"
events_logger = "file"
"#;

/// The variables that can give Podman another configuration, a service, or
/// another mode.
const REMOVED: &[&str] = &[
    "CONTAINERS_CONF",
    "CONTAINERS_CONF_OVERRIDE",
    "CONTAINERS_STORAGE_CONF",
    "CONTAINER_CONNECTION",
    "CONTAINER_HOST",
    "DBUS_SESSION_BUS_ADDRESS",
    "PODMAN_NO_PAUSE_PROCESS",
    "PODMAN_USERNS",
    "STORAGE_DRIVER",
    "STORAGE_OPTS",
];

/// Runs `command` to its end, and returns its exit status and its two outputs with
/// no newline at their ends.
pub fn finish(command: &mut Command) -> (Option<i32>, String, String) {
    let out = bounded_output(command).unwrap();
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim_end().to_owned();
    (out.status.code(), text(&out.stdout), text(&out.stderr))
}

/// Runs the command `podman` with `args`, expects success, and returns its output
/// with no newline at its end.
pub fn expect_success(mut podman: Command, args: &[&str]) -> String {
    let out = finish(podman.args(args));
    assert_eq!(out.0, Some(0), "podman {args:?}: {out:?}");
    out.1
}

/// Removes the container `name` with the command `podman`, if there is one.
///
/// A drop calls the function. A second panic during a panic aborts the process, so
/// a failure gives a message alone.
pub fn remove_container(mut podman: Command, name: &str) {
    // The command succeeds if there is no container.
    let rm = bounded_output(podman.args(["rm", "-f", "-v", "-t", "0", name]));
    if !rm.as_ref().is_ok_and(|out| out.status.success()) {
        eprintln!("the container {name} can stay: {rm:?}");
    }
}

/// The private directories of a Podman that never ran. The drop ends the pause
/// process that Podman started for them, and removes them.
pub struct Private(PathBuf);

impl Private {
    /// Makes the directories. The overlay driver of the storage uses
    /// `mount_program`, or the overlay of the kernel if it is `None`.
    pub fn new(mount_program: Option<&Path>) -> Private {
        let path = std::env::temp_dir().join(format!("ostrya-container-podman-{}", unique()));
        let private = Private(path);
        for name in ["", "run", "data", "config", "cache"] {
            DirBuilder::new()
                .mode(0o700)
                .create(private.0.join(name))
                .unwrap();
        }
        // The configuration of the host can name a storage for all users.
        let mut storage = format!(
            "[storage]\ndriver = \"overlay\"\ngraphroot = {:?}\nrunroot = {:?}\n",
            private.0.join("data/storage"),
            private.run().join("containers")
        );
        if let Some(program) = mount_program {
            storage += &format!("[storage.options.overlay]\nmount_program = {program:?}\n");
        }
        let config = private.0.join("config/containers");
        fs::create_dir(&config).unwrap();
        fs::write(config.join("storage.conf"), storage).unwrap();
        fs::write(config.join("containers.conf"), CONTAINERS_CONF).unwrap();
        private
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// Returns the runtime directory.
    pub fn run(&self) -> PathBuf {
        self.0.join("run")
    }

    /// Returns a command that runs `program` with the private directories.
    pub fn command(&self, program: impl AsRef<Path>) -> Command {
        let mut command = Command::new(program.as_ref());
        for name in REMOVED {
            command.env_remove(name);
        }
        command
            .env("XDG_RUNTIME_DIR", self.run())
            .env("XDG_DATA_HOME", self.0.join("data"))
            .env("XDG_CONFIG_HOME", self.0.join("config"))
            .env("XDG_CACHE_HOME", self.0.join("cache"));
        command
    }

    /// Returns the pause process of the private directories, or `None` if Podman
    /// started none.
    ///
    /// The process must have the mount namespace that Podman enters with these
    /// directories. If the pause process ended, Podman starts a new one here. But
    /// Podman enters the namespaces of each process that has the number in its file,
    /// so [`end_pause`](Private::end_pause) removes the file of a process that ended.
    pub fn pause(&self) -> Option<Pid> {
        let file = self.pause_file();
        if !file.exists() {
            return None;
        }
        let mut show = self.command("podman");
        show.args(["unshare", "readlink", "/proc/self/ns/mnt"]);
        let shown = bounded_output(&mut show).ok()?.stdout;
        let pid = fs::read_to_string(file).ok()?.trim_end().parse().ok()?;
        let pid = Pid::from_raw(pid)?;
        (mount_namespace(&process(pid))?.as_os_str().as_bytes() == shown.trim_ascii_end())
            .then_some(pid)
    }

    /// Returns the file where Podman keeps the number of its pause process.
    fn pause_file(&self) -> PathBuf {
        self.run().join("libpod/tmp/pause.pid")
    }

    /// Ends the pause process, and thus the namespaces with their mounts. Returns
    /// `false` if a process can still run in them.
    ///
    /// Podman starts a cleanup process at the end of a container, and that process
    /// can run after `podman run` returns. If the directories are absent, it makes
    /// them again. The function thus waits for each other process first.
    pub fn end_pause(&self) -> bool {
        let Some(pid) = self.pause() else {
            return !self.pause_file().exists();
        };
        let namespace = mount_namespace(&process(pid));
        // During the wait, the process can end, and another one can get its number.
        let pidfd = pidfd_open(pid, PidfdFlags::empty());
        let (Some(namespace), Ok(pidfd)) = (namespace, pidfd) else {
            return false;
        };
        let alone = wait_until(|| processes_in(&namespace) <= 1);
        let _ = pidfd_send_signal(&pidfd, Signal::TERM);
        // A process leaves its namespaces before it leaves `/proc`.
        let ended = wait_until(|| !process(pid).exists() && processes_in(&namespace) == 0);
        if ended {
            let _ = fs::remove_file(self.pause_file());
        }
        ended && alone
    }
}

impl Drop for Private {
    /// A second panic during a panic aborts the process, so a failure gives a
    /// message alone.
    fn drop(&mut self) {
        if !self.end_pause() {
            eprintln!("a process of {} can stay", self.0.display());
        }
        if let Err(e) = fs::remove_dir_all(&self.0) {
            eprintln!("the directory {} stays: {e}", self.0.display());
        }
    }
}

/// Returns the directory of the process `pid` in `/proc`.
pub fn process(pid: Pid) -> PathBuf {
    Path::new("/proc").join(pid.as_raw_pid().to_string())
}

/// Returns the name of the mount namespace of the process with the directory
/// `process` in `/proc`, or `None` if the process ended or if the user cannot see
/// it.
fn mount_namespace(process: &Path) -> Option<PathBuf> {
    fs::read_link(process.join("ns/mnt")).ok()
}

/// Returns the number of the processes in the mount namespace `namespace`.
fn processes_in(namespace: &Path) -> usize {
    let processes = fs::read_dir("/proc").unwrap().flatten();
    processes
        .filter(|entry| mount_namespace(&entry.path()).as_deref() == Some(namespace))
        .count()
}

/// Waits up to [`TIMEOUT`] until `done` returns `true`. Returns `false` at the
/// limit.
fn wait_until(done: impl Fn() -> bool) -> bool {
    let deadline = Instant::now() + TIMEOUT;
    while !done() {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    true
}
