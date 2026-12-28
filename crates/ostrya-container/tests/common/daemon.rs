//! The parts of the tests that play the mount daemon: a scratch directory for a
//! user who is not root, a launcher that runs, and the socket of the daemon.

use std::ffi::OsString;
use std::fs::DirBuilder;
use std::io::ErrorKind;
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::Duration;

use ostrya::{Checksum, CreateOptions, Repo, RepoMode};
use ostrya_mount::proto::{
    self, Failure, KIND_HELLO, KIND_HELLO_REPLY, KIND_MOUNTED, MAX_REQUEST, REQUEST_FDS, Request,
    VERSION,
};
use rustix::fs::{OFlags, fcntl_setfl};
use rustix::net::{
    AddressFamily, SocketAddrUnix, SocketFlags, SocketType, accept_with, bind, listen, socket_with,
    sockopt::{Timeout, set_socket_timeout},
};
use rustix::process::{Pid, Signal, WaitOptions, kill_process, waitpid};

use super::{HELLO, write_commit, write_tree};

/// The time limit of each wait of a test for a launcher: for its connection, for
/// each of its messages, for its wait for the lock, and for its end. At the
/// limit, the test fails, and the drop of the [`Launcher`] kills the process. It
/// is also the limit of [`bounded_output`], of
/// [`wait_no_loop_device`](super::wait_no_loop_device), and of each wait of
/// [`Private::end_pause`](super::podman::Private::end_pause).
///
/// The test with `systemd-nspawn` uses it for the line `ready` of a container
/// and for the end of a container. At the limit, that test fails, and the drop
/// of its container sends `SIGTERM` to the process.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// A launcher that runs in a child process. If the process still runs at the
/// drop, the drop kills it.
pub struct Launcher {
    pub id: u32,
    /// The output, which a thread reads while the process runs. A full pipe thus
    /// does not stop the process.
    output: Receiver<std::io::Result<Output>>,
    ended: bool,
}

impl Launcher {
    /// Starts `command` with no input and with its output in pipes.
    pub fn start(command: &mut Command) -> Launcher {
        Launcher::spawn(command, Stdio::piped()).unwrap()
    }

    /// Starts `command` with no input, with its standard output in a pipe, and
    /// with the standard error `stderr`.
    pub fn start_with_stderr(command: &mut Command, stderr: impl Into<Stdio>) -> Launcher {
        Launcher::spawn(command, stderr.into()).unwrap()
    }

    fn spawn(command: &mut Command, stderr: Stdio) -> std::io::Result<Launcher> {
        let child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()?;
        let id = child.id();
        let (sender, output) = channel();
        std::thread::spawn(move || sender.send(child.wait_with_output()));
        Ok(Launcher {
            id,
            output,
            ended: false,
        })
    }

    /// Waits up to [`TIMEOUT`] for the end of the process, and returns its
    /// output.
    pub fn wait(mut self) -> Output {
        self.end().expect("the end of the launcher").unwrap()
    }

    fn end(&mut self) -> Result<std::io::Result<Output>, RecvTimeoutError> {
        let output = self.output.recv_timeout(TIMEOUT);
        self.ended = output.is_ok();
        output
    }
}

/// Runs `command` to its end, and returns its output. If the process still runs
/// after [`TIMEOUT`], the function kills it, and the error is
/// [`ErrorKind::TimedOut`].
pub fn bounded_output(command: &mut Command) -> std::io::Result<Output> {
    let mut process = Launcher::spawn(command, Stdio::piped())?;
    process
        .end()
        .unwrap_or_else(|_| Err(ErrorKind::TimedOut.into()))
}

impl Drop for Launcher {
    fn drop(&mut self) {
        if !self.ended && self.output.try_recv().is_err() {
            let pid = Pid::from_raw(self.id as i32).unwrap();
            let _ = kill_process(pid, Signal::KILL);
            let output = self.output.recv_timeout(Duration::from_secs(5));
            if output.is_err() {
                // A child of the process can hold the pipes open. The thread then
                // still reads, and does not reap the process.
                let _ = waitpid(Some(pid), WaitOptions::NOHANG);
            }
            eprintln!("the test killed the process {}: {output:?}", self.id);
        }
    }
}

/// A directory with a tree to commit and with the runtime directory `run`. Its
/// path is not UTF-8. The drop removes it.
pub struct UserScratch(pub PathBuf);

impl UserScratch {
    pub fn new(tag: &str) -> UserScratch {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let name = format!("ostrya-container-{}-{tag}-{n}-", std::process::id());
        let name = OsString::from_vec([name.as_bytes(), b"\xff"].concat());
        let path = PathBuf::from("/var/tmp").join(name);
        std::fs::create_dir(&path).unwrap();
        std::fs::create_dir(path.join("tree")).unwrap();
        std::fs::write(path.join("tree/hello.txt"), HELLO).unwrap();
        // The launcher refuses a runtime directory that the group can write.
        let mut private = DirBuilder::new();
        private.mode(0o700).create(path.join("run")).unwrap();
        UserScratch(path)
    }

    pub fn run(&self) -> PathBuf {
        self.0.join("run")
    }

    /// Creates the repository `name`, and returns its path, a commit with the
    /// attachment `composefs`, and a commit with no image. The commits are the
    /// same in each repository.
    pub fn repo(&self, name: &str, mode: RepoMode) -> (PathBuf, Checksum, Checksum) {
        let path = self.0.join(name);
        let (named, built) = ostrya_rt::block_on(async {
            let repo = Repo::create(&path, CreateOptions::new(mode)).await.unwrap();
            let txn = repo.transaction().await.unwrap();
            let tree = write_tree(&txn, &self.0, "tree").await;
            let (image, _) = txn.write_composefs_commit(&tree, None).await.unwrap();
            let named = write_commit(&txn, &tree, Some(image)).await;
            let built = write_commit(&txn, &tree, None).await;
            txn.commit().await.unwrap();
            (named, built)
        });
        (path, named, built)
    }
}

impl Drop for UserScratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// The launcher reads the variable of the socket only if it is not root in the
/// initial user namespace.
pub fn require_socket_variable() -> bool {
    let reads = !ostrya_mount::is_privileged();
    if !reads {
        eprintln!("skipped: root in the initial user namespace does not read the socket variable");
    }
    reads
}

/// The listening socket of the mount daemon that a test plays.
pub struct Daemon(OwnedFd);

impl Daemon {
    pub fn new(scratch: &UserScratch) -> Daemon {
        let flags = SocketFlags::CLOEXEC;
        let sock = socket_with(AddressFamily::UNIX, SocketType::SEQPACKET, flags, None).unwrap();
        bind(&sock, &SocketAddrUnix::new(scratch.0.join("sock")).unwrap()).unwrap();
        listen(&sock, 8).unwrap();
        // The limit also applies to an accept.
        set_socket_timeout(&sock, Timeout::Recv, Some(TIMEOUT)).unwrap();
        Daemon(sock)
    }

    /// Reads one request, and calls `reply` for the reply.
    pub fn serve(
        &self,
        reply: impl FnOnce(&Request) -> Result<(), Failure>,
    ) -> (Request, Vec<OwnedFd>) {
        // A child of another test must not inherit the connection.
        let conn = accept_with(&self.0, SocketFlags::CLOEXEC).expect("a launcher that connects");
        set_socket_timeout(&conn, Timeout::Recv, Some(TIMEOUT)).unwrap();
        let hello = proto::recv(conn.as_fd(), MAX_REQUEST, REQUEST_FDS).unwrap();
        assert_eq!(proto::decode_hello(KIND_HELLO, &hello.bytes), Ok(VERSION));
        let hello = proto::encode_hello(KIND_HELLO_REPLY, VERSION);
        proto::send(conn.as_fd(), &hello, &[]).unwrap();
        let message = proto::recv(conn.as_fd(), MAX_REQUEST, REQUEST_FDS).unwrap();
        let request = Request::decode(&message.bytes).unwrap();
        match reply(&request) {
            Ok(()) => {
                let root = std::fs::File::open(&request.target).unwrap();
                proto::send(conn.as_fd(), &[KIND_MOUNTED], &[root.as_fd()]).unwrap();
            }
            Err(failure) => proto::send(conn.as_fd(), &failure.encode(), &[]).unwrap(),
        }
        (request, message.fds)
    }

    /// Returns `true` if a launcher waits for the accept, and closes its
    /// connection.
    pub fn has_client(&self) -> bool {
        fcntl_setfl(&self.0, OFlags::NONBLOCK).unwrap();
        let client = accept_with(&self.0, SocketFlags::CLOEXEC).is_ok();
        fcntl_setfl(&self.0, OFlags::empty()).unwrap();
        client
    }
}
