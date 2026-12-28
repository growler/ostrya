//! The namespaces of rootless Podman.
//!
//! Rootless Podman has one user namespace and one mount namespace for a user. It
//! enters them for each command that uses containers or storage, `podman run`
//! included. A pause process of Podman keeps the two alive. A container sees a
//! mount of the launcher only if the mount is in that mount namespace.

use std::io::{ErrorKind, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{CWD, Mode, OFlags, fstat, openat};
use rustix::io::Errno;
use rustix::process::{Pid, PidfdFlags, Signal, kill_process, pidfd_open};

/// The script of the probe. The shell writes its process id and then waits for
/// the end of its standard input. `read` gets a name, because some shells
/// refuse it without one.
const PROBE: &str = "echo $$ && read _";

/// The largest size of the output of the probe, with its newline.
const MAX_OUTPUT: usize = 32;

/// The time that the probe has to write its process id. The first command of
/// Podman after a boot makes the namespaces, and Podman can wait for the lock
/// of its storage.
const PROBE_TIMEOUT: Duration = Duration::from_secs(60);

/// The time that the probe has to exit after its standard input ends, and again
/// after the SIGTERM that follows. After the second time, the launcher sends
/// SIGKILL. The unit tests use a shorter time.
const EXIT_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 2 } else { 5 });

/// The user namespace and the mount namespace of rootless Podman. The user
/// namespace owns the mount namespace.
#[derive(Debug)]
pub struct Namespaces {
    /// The user namespace.
    pub user: OwnedFd,
    /// The mount namespace.
    pub mount: OwnedFd,
}

/// Returns the namespaces that `podman run` of the calling user runs in.
///
/// The function starts `podman unshare` with a shell that writes its process
/// id, and opens the namespaces of that shell. Podman enters its namespaces for
/// `podman unshare` and for `podman run` in the same way, and makes them if they
/// do not exist. The probe has the environment and the working directory of the
/// launcher, as a later `podman run` has. The messages of Podman go to the
/// standard error of the launcher.
///
/// The function blocks until the probe exits. It gives the probe about 60
/// seconds to write the process id, and sends SIGTERM at that limit. In each
/// other case, the probe has 5 seconds to exit after its standard input ends,
/// and then gets the SIGTERM. If the probe still runs 5 seconds after the
/// SIGTERM, it gets SIGKILL. The function thus blocks for about 70 seconds at
/// most.
///
/// The process that the function starts does not stay. If no pause process
/// exists, that Podman starts a second one, and ends it at a SIGTERM. A Podman
/// that ignores SIGTERM can leave the second process. The pause process of
/// Podman stays.
///
/// # Errors
///
/// The text for the user, if Podman does not start, if the probe gives no
/// process id, or if its namespaces are not those of rootless Podman: the
/// initial user namespace, or a mount namespace that the user namespace does
/// not own.
pub fn discover() -> Result<Namespaces, String> {
    let mut command = Command::new("podman");
    command.args(["unshare", "/bin/sh", "-c", PROBE]);
    probe(command, PROBE_TIMEOUT)
}

/// Runs `command`, which writes the process id of a process and keeps that
/// process until its standard input ends, and returns the namespaces of the
/// process.
fn probe(mut command: Command, timeout: Duration) -> Result<Namespaces, String> {
    // A socket has a read timeout, and a pipe has none.
    let (mut output, stdout) =
        UnixStream::pair().map_err(|e| format!("make a socket pair for podman: {e}"))?;
    command
        .stdin(Stdio::piped())
        .stdout(OwnedFd::from(stdout))
        .stderr(Stdio::inherit());
    let mut child = Running(command.spawn().map_err(|e| format!("start podman: {e}"))?);
    // The command keeps its end of the socket, and the output does not end
    // while that end is open.
    drop(command);

    let text = match read_line(&mut output, timeout) {
        Ok(text) => text,
        Err(e) if e.kind() == ErrorKind::TimedOut => {
            let _ = child.end(Duration::ZERO);
            return Err(format!("podman unshare gave no process id in {timeout:?}"));
        }
        Err(e) => return Err(format!("read the output of podman unshare: {e}")),
    };
    if text.is_empty() {
        return Err(match child.end(EXIT_TIMEOUT) {
            Ok(status) => format!("podman unshare gave no process id: {status}"),
            Err(e) => format!("podman unshare gave no process id: {e}"),
        });
    }
    let pid = parse_pid(&text).ok_or_else(|| {
        format!(
            "podman unshare gave an unexpected output: {:?}",
            String::from_utf8_lossy(&text)
        )
    })?;
    // The process waits for the end of its standard input, which `child` holds.
    let process =
        open_process(pid).map_err(|e| format!("open the podman unshare process {pid}: {e}"))?;
    namespaces_of(process.as_fd(), pid)
}

/// Reads up to and including a newline, to the end of the output, or up to
/// [`MAX_OUTPUT`] bytes. The time limit is for all reads together, and its error
/// is [`ErrorKind::TimedOut`].
fn read_line(output: &mut UnixStream, timeout: Duration) -> std::io::Result<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = [0; MAX_OUTPUT];
    let mut len = 0;
    while len < buf.len() && !buf[..len].contains(&b'\n') {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Err(ErrorKind::TimedOut.into());
        }
        output.set_read_timeout(Some(left))?;
        match output.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e)
                if matches!(
                    e.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
    Ok(buf[..len].to_vec())
}

/// Returns the process id in `text`, which is a positive decimal number and one
/// newline.
fn parse_pid(text: &[u8]) -> Option<i32> {
    let digits = text.strip_suffix(b"\n")?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let pid = str::from_utf8(digits).ok()?.parse().ok()?;
    (pid > 0).then_some(pid)
}

/// Opens the directory of the process `pid` in `/proc`.
///
/// The descriptor stays bound to the process. After the process is reaped, an
/// open below the descriptor fails, also if a new process has the same id. For a
/// process that ended and is not reaped, the user namespace opens and the mount
/// namespace does not.
fn open_process(pid: i32) -> rustix::io::Result<OwnedFd> {
    openat(
        CWD,
        format!("/proc/{pid}"),
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
}

/// Opens and checks the namespaces of the process `pid`, whose directory in
/// `/proc` is `process`.
fn namespaces_of(process: BorrowedFd<'_>, pid: i32) -> Result<Namespaces, String> {
    let failed = |e| format!("open the namespaces of the podman unshare process {pid}: {e}");
    let open = |name| {
        let flags = OFlags::RDONLY | OFlags::CLOEXEC;
        openat(process, name, flags, Mode::empty()).map_err(failed)
    };
    let user = open("ns/user")?;
    let mount = open("ns/mnt")?;

    let id = |fd: BorrowedFd<'_>| {
        fstat(fd)
            .map(|stat| (stat.st_dev, stat.st_ino))
            .map_err(failed)
    };
    let user_id = id(user.as_fd())?;
    if ostrya_mount::in_initial_user_namespace() {
        let own = openat(
            CWD,
            "/proc/self/ns/user",
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|e| format!("open the user namespace of the launcher: {e}"))?;
        if id(own.as_fd())? == user_id {
            return Err(format!(
                "the podman unshare process {pid} is in the initial user namespace"
            ));
        }
    }
    let owner = ostrya_sys::ns_owner_userns(&mount).map_err(|e| {
        format!("get the owner of the mount namespace of the podman unshare process {pid}: {e}")
    })?;
    if id(owner.as_fd())? != user_id {
        return Err(format!(
            "the user namespace of the podman unshare process {pid} does not own its mount \
             namespace"
        ));
    }
    Ok(Namespaces { user, mount })
}

/// A child process that the drop ends and reaps.
struct Running(Child);

impl Running {
    /// Closes the standard input of the child, waits for its exit, and reaps it.
    /// After `grace`, the child gets SIGTERM, and [`EXIT_TIMEOUT`] later SIGKILL.
    ///
    /// The signals go to the child alone. A child that gets SIGKILL cannot end
    /// its own children, so they can stay.
    fn end(&mut self, grace: Duration) -> std::io::Result<ExitStatus> {
        drop(self.0.stdin.take());
        if let Some(status) = self.wait(grace)? {
            return Ok(status);
        }
        // The child is not reaped, so its process id is still its own. If the
        // signal fails, the SIGKILL follows.
        let _ = kill_process(Pid::from_child(&self.0), Signal::TERM);
        if let Some(status) = self.wait(EXIT_TIMEOUT)? {
            return Ok(status);
        }
        self.0.kill()?;
        self.0.wait()
    }

    /// Waits up to `timeout` for the exit of the child, and reaps it. Returns
    /// `None` if the child still runs. If the open or the poll of the pidfd
    /// fails, the wait ends early, and the next signal follows. An interrupted
    /// poll continues with the time that is left.
    fn wait(&mut self, timeout: Duration) -> std::io::Result<Option<ExitStatus>> {
        let deadline = Instant::now() + timeout;
        let status = self.0.try_wait()?;
        if status.is_some() {
            return Ok(status);
        }
        if let Ok(pidfd) = pidfd_open(Pid::from_child(&self.0), PidfdFlags::empty()) {
            let left = || Timespec::try_from(deadline.saturating_duration_since(Instant::now()));
            let mut fds = [PollFd::new(&pidfd, PollFlags::IN)];
            while poll(&mut fds, Some(&left().unwrap_or_default())) == Err(Errno::INTR) {}
        }
        self.0.try_wait()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.end(EXIT_TIMEOUT);
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    use rustix::process::pidfd_send_signal;

    use super::*;

    /// The environment variable that turns the skip of a test that needs a
    /// user namespace into a failure.
    const REQUIRE_USERNS: &str = "OSTRYA_REQUIRE_USERNS";

    /// A time limit that a probe with an output does not reach.
    const LONG: Duration = Duration::from_secs(30);

    /// A file name below the temp directory. The drop removes the file.
    struct File(PathBuf);

    impl File {
        fn new() -> File {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let n = COUNTER.fetch_add(1, Ordering::Relaxed);
            let name = format!("ostrya-container-probe-{}-{n}", std::process::id());
            File(std::env::temp_dir().join(name))
        }

        fn read(&self) -> String {
            std::fs::read_to_string(&self.0).unwrap()
        }
    }

    impl Drop for File {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    /// Runs `script` as a probe that also writes its process id into a file.
    /// Checks that the process does not stay, not even as a zombie, and returns
    /// the error of the probe and the process id.
    fn refused(script: &str, timeout: Duration) -> (String, String) {
        let file = File::new();
        let mut command = Command::new("/bin/sh");
        command
            .args(["-c", &format!("echo $$ >\"$0\"; {script}")])
            .arg(&file.0);
        let error = probe(command, timeout).unwrap_err();
        let pid = file.read().trim_end().to_owned();
        assert!(!Path::new("/proc").join(&pid).exists(), "{script}: {pid}");
        (error, pid)
    }

    /// Returns a command that runs `script` with `unshare` and the options
    /// `options`, or `None` if the host cannot make a user namespace.
    fn unshare(options: &str, script: &str) -> Option<Command> {
        let out = Command::new("unshare").args([options, "true"]).output();
        if !out.as_ref().is_ok_and(|out| out.status.success()) {
            assert!(
                std::env::var_os(REQUIRE_USERNS).is_none(),
                "{REQUIRE_USERNS} is set and the host cannot make a user namespace: {out:?}"
            );
            eprintln!("skipped: the test needs unshare and a user namespace");
            return None;
        }
        let mut command = Command::new("unshare");
        command.args([options, "/bin/sh", "-c", script]);
        Some(command)
    }

    #[test]
    fn a_process_id_is_a_positive_decimal_number_and_a_newline() {
        assert_eq!(parse_pid(b"776847\n"), Some(776_847));
        assert_eq!(parse_pid(b"2147483647\n"), Some(i32::MAX));
        for text in [
            "",
            "\n",
            "776847",
            "0\n",
            "+5\n",
            "-1\n",
            " 5\n",
            "5 \n",
            "5\n\n",
            "5\n6\n",
            "5\0\n",
            "0x5\n",
            "2147483648\n",
        ] {
            assert_eq!(parse_pid(text.as_bytes()), None, "{text:?}");
        }
    }

    /// The child is a zombie after the kill, and is gone after the wait.
    #[test]
    fn a_process_that_ended_gives_no_namespaces() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", PROBE])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id().try_into().unwrap();
        let process = open_process(pid).unwrap();
        child.kill().unwrap();
        // The state follows the name, which is in parentheses.
        let stat = || std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
        while !stat().contains(") Z ") {
            thread::sleep(Duration::from_millis(1));
        }
        let text = format!("open the namespaces of the podman unshare process {pid}: ");
        for _ in 0..2 {
            let error = namespaces_of(process.as_fd(), pid).unwrap_err();
            assert!(error.starts_with(&text), "{error}");
            child.wait().unwrap();
        }
        assert!(open_process(pid).is_err());
    }

    #[test]
    fn a_wrong_output_is_refused_and_the_probe_is_reaped() {
        let digits = "1".repeat(40);
        for (script, shown) in [
            ("echo podman && read _", "podman\\n".to_owned()),
            ("echo 0 && read _", "0\\n".to_owned()),
            ("printf 12", "12".to_owned()),
            (&format!("echo {digits} && read _"), "1".repeat(MAX_OUTPUT)),
        ] {
            let (error, _) = refused(script, LONG);
            assert_eq!(
                error,
                format!("podman unshare gave an unexpected output: \"{shown}\"")
            );
        }
    }

    #[test]
    fn a_probe_that_exits_early_gives_its_status() {
        let (error, _) = refused("exit 7", LONG);
        assert_eq!(error, "podman unshare gave no process id: exit status: 7");
    }

    /// The second script writes a byte before each read reaches the time limit.
    /// Each script ignores the end of its input, so only a signal ends it.
    #[test]
    fn a_probe_with_no_line_is_killed_at_the_time_limit() {
        let timeout = Duration::from_secs(1);
        thread::scope(|scope| {
            for script in ["exec sleep 60", "while :; do printf 1; sleep 0.05; done"] {
                scope.spawn(move || {
                    let start = Instant::now();
                    let (error, _) = refused(script, timeout);
                    assert_eq!(error, "podman unshare gave no process id in 1s");
                    let time = start.elapsed();
                    let limits = timeout..timeout + EXIT_TIMEOUT;
                    assert!(limits.contains(&time), "{script}: {time:?}");
                });
            }
        });
    }

    #[test]
    fn a_probe_that_ignores_the_end_of_its_input_is_killed_later() {
        let start = Instant::now();
        let (error, _) = refused("echo podman; exec sleep 60", LONG);
        assert_eq!(
            error,
            "podman unshare gave an unexpected output: \"podman\\n\""
        );
        let time = start.elapsed();
        assert!((EXIT_TIMEOUT..LONG).contains(&time), "{time:?}");
    }

    /// Starts `script`, waits for its first line, and returns the process and the
    /// line with no newline.
    fn started(script: &str) -> (Running, String) {
        let (mut output, stdout) = UnixStream::pair().unwrap();
        let child = Command::new("/bin/sh")
            .args(["-c", script])
            .stdin(Stdio::piped())
            .stdout(OwnedFd::from(stdout))
            .spawn()
            .unwrap();
        let child = Running(child);
        let line = read_line(&mut output, LONG).unwrap();
        let line = String::from_utf8(line).unwrap().trim_end().to_owned();
        (child, line)
    }

    /// Podman without a pause process is two processes, and the first one waits
    /// for the second one. SIGTERM lets the first one end the second one.
    #[test]
    fn a_probe_ends_its_child_at_the_time_limit() {
        let script = "sleep 60 & trap 'kill $!; wait; exit' TERM; echo $!; wait";
        let (mut probe, child) = started(script);
        let child = Pid::from_raw(child.parse().unwrap()).unwrap();
        let child = pidfd_open(child, PidfdFlags::empty()).unwrap();
        probe.end(Duration::ZERO).unwrap();
        // If the child still runs, the signal ends it, and the test fails.
        let sent = pidfd_send_signal(&child, Signal::KILL);
        assert_eq!(sent, Err(Errno::SRCH), "the child of the probe stayed");
    }

    /// The process keeps the ignored signal through its `exec`.
    #[test]
    fn a_probe_that_ignores_sigterm_is_killed() {
        let (mut probe, _) = started("trap '' TERM; echo; exec sleep 60");
        let start = Instant::now();
        let status = probe.end(Duration::ZERO).unwrap();
        assert_eq!(status.signal(), Some(Signal::KILL.as_raw()));
        let time = start.elapsed();
        assert!((EXIT_TIMEOUT..LONG).contains(&time), "{time:?}");
    }

    #[test]
    fn an_absent_program_is_an_error() {
        let command = Command::new("/nonexistent/podman");
        let error = probe(command, LONG).unwrap_err();
        assert!(error.starts_with("start podman: "), "{error}");
    }

    #[test]
    fn a_process_in_the_initial_user_namespace_is_refused() {
        if !ostrya_mount::in_initial_user_namespace() {
            eprintln!("skipped: the test needs the initial user namespace");
            return;
        }
        let (error, pid) = refused(PROBE, LONG);
        assert_eq!(
            error,
            format!("the podman unshare process {pid} is in the initial user namespace")
        );
    }

    /// The last line of the file shows that the shell read the end of its input
    /// and that no kill ended it.
    #[test]
    fn the_probe_gives_the_namespaces_of_its_process_and_ends_its_input() {
        let script = "readlink /proc/$$/ns/user /proc/$$/ns/mnt >\"$0\"; echo $$; read _; \
                      echo end >>\"$0\"";
        let Some(mut command) = unshare("-Urm", script) else {
            return;
        };
        let file = File::new();
        command.arg(&file.0);
        let namespaces = probe(command, LONG).unwrap();
        let ino = |fd: &OwnedFd| fstat(fd).unwrap().st_ino;
        assert_eq!(
            file.read(),
            format!(
                "user:[{}]\nmnt:[{}]\nend\n",
                ino(&namespaces.user),
                ino(&namespaces.mount)
            )
        );
    }

    /// The process has a new user namespace and the mount namespace of the test.
    /// If the test runs in a user namespace that does not own its mount
    /// namespace, the kernel does not give the owner.
    #[test]
    fn a_mount_namespace_of_another_owner_is_refused() {
        let Some(command) = unshare("-Ur", PROBE) else {
            return;
        };
        let error = probe(command, LONG).unwrap_err();
        let other = error.starts_with("the user namespace of the podman unshare process ")
            && error.ends_with(" does not own its mount namespace");
        let hidden = error
            .starts_with("get the owner of the mount namespace of the podman unshare process ")
            && error.ends_with(&format!(": {}", rustix::io::Errno::PERM));
        assert!(other || hidden, "{error}");
    }
}
