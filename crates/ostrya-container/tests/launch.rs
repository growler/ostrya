#![forbid(unsafe_code)]

//! Tests of the program `ostrya-container` with a script in place of each
//! engine.
//!
//! The scripts are the first `podman` and the first `systemd-nspawn` on the
//! `PATH` of the program. For `podman unshare`, the script makes a user namespace
//! and a mount namespace. For `podman run` and for `systemd-nspawn`, the script
//! records its arguments and its descriptors. A test of a complete run without
//! root plays the mount daemon, and makes no mount.

#![cfg(target_os = "linux")]

mod common;

use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use common::daemon::{Daemon, Launcher, UserScratch, require_socket_variable};
use common::{
    HELLO, architecture, built_image, mounts_below, require_root, run, wait_no_loop_device,
    write_commit, write_tree,
};
use ostrya::{
    Checksum, CommitOptions, CreateOptions, OCI_CONFIG_RELATION, Ref, Repo, RepoMode, Transaction,
};
use ostrya_mount::HelperCode;
use ostrya_mount::proto::Failure;
use rustix::fs::OFlags;

/// The program.
const PROGRAM: &str = env!("CARGO_BIN_EXE_ostrya-container");
/// The environment variable that turns the skip of a test into a failure.
const REQUIRE_USERNS: &str = "OSTRYA_REQUIRE_USERNS";
/// The directory where the script writes its records.
const OUT: &str = "OSTRYA_CONTAINER_TEST_OUT";
/// A shell command that the script runs at each start, after the record of its
/// arguments.
const HOOK: &str = "OSTRYA_CONTAINER_TEST_HOOK";

/// The script of Podman. The exit status of `podman run` is 7.
///
/// `find` writes the number and the file of each descriptor of the shell. It
/// opens the record itself, because a redirection adds a descriptor to some
/// shells.
const PODMAN: &str = r#"#!/bin/sh
out=$OSTRYA_CONTAINER_TEST_OUT
printf '%s\0' "$@" >"$out/$1"
eval "$OSTRYA_CONTAINER_TEST_HOOK"
if [ "$1" = unshare ]; then
    shift
    exec unshare -Ur -m "$@"
fi
echo $$ >"$out/pid"
find "/proc/$$/fd" -type l -fprintf "$out/descriptors" '%f %l\0'
exit 7
"#;

/// The script of `systemd-nspawn`, with the records of `podman run`. Its
/// arguments start with no subcommand, so their record has the name `nspawn`.
/// The exit status is 7.
const NSPAWN: &str = r#"#!/bin/sh
out=$OSTRYA_CONTAINER_TEST_OUT
printf '%s\0' "$@" >"$out/nspawn"
eval "$OSTRYA_CONTAINER_TEST_HOOK"
echo $$ >"$out/pid"
find "/proc/$$/fd" -type l -fprintf "$out/descriptors" '%f %l\0'
exit 7
"#;

/// The text of the launcher for a caller of nspawn who is not root in the
/// initial user namespace.
const NSPAWN_NEEDS_ROOT: &str = "nspawn needs root in the initial user namespace: without root, \
    systemd-nspawn runs no directory tree, or only a tree whose files have owners in the foreign \
    UID range, and a mounted commit keeps the owners of its files";

/// Returns an OCI config for the platform of the build with the program `tool`
/// as its `Entrypoint`.
fn config(tool: &str) -> String {
    let architecture = architecture();
    format!(
        r#"{{"architecture":"{architecture}","os":"linux","config":{{"Entrypoint":["{tool}"],"Cmd":["default"]}},"rootfs":{{"type":"layers","diff_ids":[]}}}}"#
    )
}

/// A repository, a runtime directory, and a directory with the scripts.
struct Host {
    scratch: UserScratch,
    repo: PathBuf,
}

impl Host {
    fn new(tag: &str) -> Host {
        let scratch = UserScratch::new(tag);
        let repo = scratch.0.join("repo");
        ostrya_rt::block_on(Repo::create(&repo, CreateOptions::new(RepoMode::BareUser))).unwrap();
        for name in ["bin", "out", "empty"] {
            std::fs::create_dir(scratch.0.join(name)).unwrap();
        }
        // Another process writes the two scripts. If this process had a write
        // descriptor of one, a child of another test could inherit the
        // descriptor until its own exec, and the start of the script would fail.
        let bin = scratch.0.join("bin");
        let write = r#"printf %s "$2" >"$0" && printf %s "$3" >"$1" && chmod 755 "$0" "$1""#;
        let status = Command::new("/bin/sh")
            .args(["-c", write])
            .args([bin.join("podman"), bin.join("systemd-nspawn")])
            .args([PODMAN, NSPAWN])
            .status()
            .unwrap();
        assert!(status.success());
        Host { scratch, repo }
    }

    /// Writes a commit of the directory `tree` that names the config `text`.
    fn commit(&self, text: &str) -> Checksum {
        self.write(async |txn| {
            let tree = write_tree(txn, &self.scratch.0, "tree").await;
            let config = txn.write_oci_config_commit(text.as_bytes()).await.unwrap();
            attach(txn, &tree, OCI_CONFIG_RELATION, config).await
        })
    }

    /// Runs `body` in a transaction, and commits it.
    fn write(&self, body: impl AsyncFnOnce(&Transaction) -> Checksum) -> Checksum {
        ostrya_rt::block_on(async {
            let repo = Repo::open(&self.repo).await.unwrap();
            let mut txn = repo.transaction().await.unwrap();
            txn.set_fsync(false);
            let commit = body(&txn).await;
            txn.commit().await.unwrap();
            commit
        })
    }

    /// Returns the command of `podman run --rootfs` with the revision `rev`.
    fn run(&self, rev: &str) -> Command {
        let mut spec = OsString::from("repo:");
        spec.push(rev);
        let mut command = self.command(&["podman", "run", "--rm", "--rootfs"]);
        command.arg(spec);
        command
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut path = self.scratch.0.join("bin").into_os_string();
        path.push(":");
        path.push(std::env::var_os("PATH").unwrap());
        let mut command = Command::new(PROGRAM);
        command
            .args(args)
            .current_dir(&self.scratch.0)
            .env("PATH", path)
            .env("XDG_RUNTIME_DIR", self.scratch.run())
            .env(ostrya_mount::SOCKET_ENV, self.scratch.0.join("sock"))
            .env(OUT, self.scratch.0.join("out"))
            .env(HOOK, "");
        command
    }

    /// Returns the command of `command` in a new user namespace, where the user
    /// is root.
    ///
    /// The command runs a copy of the program in the directory of the test. Root
    /// of the new namespace has no privilege over the files of another user, so
    /// it cannot reach the program below a private home directory. The program
    /// `cp` makes the copy, so this process never holds a write descriptor of the
    /// copy. A child of another thread could inherit such a descriptor, and an
    /// `exec` of the copy in that time fails with `ETXTBSY`.
    fn in_user_namespace(&self, command: &Command) -> Command {
        let program = self.scratch.0.join("ostrya-container");
        run("cp", &["--", PROGRAM], &program);
        let mut unshare = Command::new("unshare");
        unshare
            .arg("-Ur")
            .arg(program)
            .args(command.get_args())
            .current_dir(&self.scratch.0)
            .envs(
                command
                    .get_envs()
                    .filter_map(|(key, value)| Some((key, value?))),
            );
        unshare
    }

    /// Returns the record `name` of a script, or `None` if there is none.
    fn record(&self, name: &str) -> Option<Vec<u8>> {
        std::fs::read(self.scratch.0.join("out").join(name)).ok()
    }

    /// Expects that the script `name` got no descriptor of the launcher. The
    /// shell has the standard streams, the script, and each descriptor that this
    /// process gives to its children.
    fn assert_no_launcher_descriptor(&self, name: &str) {
        let script = self.scratch.0.join("bin").join(name);
        let script = script.canonicalize().unwrap();
        let descriptors = self.record("descriptors").unwrap();
        let mut standard = 0;
        let records = descriptors.strip_suffix(b"\0").unwrap();
        for record in records.split(|b| *b == 0) {
            let mut parts = record.splitn(2, |b| *b == b' ').map(OsStr::from_bytes);
            let [number, file] = [(); 2].map(|()| parts.next().unwrap());
            if ["0", "1", "2"].iter().any(|stream| number == *stream) {
                standard += 1;
            } else {
                assert!(
                    file == script || is_inherited(number, file),
                    "{number:?} {file:?}"
                );
            }
        }
        assert_eq!(standard, 3);
    }

    /// Expects that no script started.
    fn assert_no_engine(&self) {
        let out = self.scratch.0.join("out");
        assert_eq!(std::fs::read_dir(out).unwrap().count(), 0);
    }
}

async fn attach(
    txn: &Transaction,
    tree: &ostrya::RepoTree,
    name: &str,
    target: Checksum,
) -> Checksum {
    let opts = CommitOptions {
        timestamp: Some(1),
        attachments: vec![(name.to_owned(), target)],
        ..CommitOptions::default()
    };
    txn.write_commit(opts, tree).await.unwrap()
}

/// Returns `true` if this process has the descriptor `number` of `file`, and a
/// child process gets it.
fn is_inherited(number: &OsStr, file: &OsStr) -> bool {
    let own = Path::new("/proc/self");
    if !std::fs::read_link(own.join("fd").join(number)).is_ok_and(|link| link == file) {
        return false;
    }
    let info = std::fs::read_to_string(own.join("fdinfo").join(number)).unwrap();
    let flags = info.lines().find_map(|line| line.strip_prefix("flags:"));
    let flags = u32::from_str_radix(flags.unwrap().trim(), 8).unwrap();
    flags & OFlags::CLOEXEC.bits() == 0
}

/// Runs a launcher to its end, and returns its output.
fn output(command: &mut Command) -> Output {
    Launcher::start(command).wait()
}

/// Expects the exit status 125 and no standard output, and returns the text of
/// the launcher.
fn refusal(out: &Output) -> String {
    assert_eq!(out.status.code(), Some(125), "{out:?}");
    assert_eq!(out.stdout, b"", "{out:?}");
    let text = String::from_utf8_lossy(&out.stderr);
    let text = text.strip_prefix("ostrya-container: ").expect(&text);
    text.strip_suffix('\n').expect(text).to_owned()
}

/// Returns `true` if the script can make its namespaces.
fn require_userns() -> bool {
    let out = Command::new("unshare").args(["-Ur", "-m", "true"]).output();
    let works = out.as_ref().is_ok_and(|out| out.status.success());
    if !works {
        assert!(
            std::env::var_os(REQUIRE_USERNS).is_none(),
            "{REQUIRE_USERNS} is set and the host cannot make a user namespace: {out:?}"
        );
        eprintln!("skipped: the test needs unshare and a user namespace");
    }
    works
}

/// Returns `true` if the launcher goes on after its check of the user
/// namespace.
fn require_initial_namespace() -> bool {
    let initial = ostrya_mount::in_initial_user_namespace();
    if !initial {
        eprintln!("skipped: the test needs the initial user namespace");
    }
    initial
}

/// Returns `true` if the launcher also reads the variable of the socket.
fn require_user() -> bool {
    require_initial_namespace() && require_socket_variable()
}

/// The ref of the containing commit moves after the resolution. The script moves
/// it, before the launcher asks for the mount.
#[test]
fn a_run_becomes_podman_with_the_commit_of_one_resolution() {
    if !require_user() || !require_userns() {
        return;
    }
    let host = Host::new("run");
    let [web, other] = ["first", "second"].map(|tool| host.commit(&config(tool)));
    let [first, second] = [web, other].map(|target| {
        host.write(async |txn| {
            let tree = write_tree(txn, &host.scratch.0, "tree").await;
            attach(txn, &tree, "container/web", target).await
        })
    });
    ostrya_rt::block_on(async {
        let repo = Repo::open(&host.repo).await.unwrap();
        let name = Ref::local("host");
        repo.set_ref_immediate(&name, Some(&first)).await.unwrap();
    });
    let daemon = Daemon::new(&host.scratch);
    let launcher = Launcher::start(
        host.run("host#container/web:O")
            .arg("")
            .env(HOOK, format!("echo {second} >repo/refs/heads/host")),
    );
    let pid = launcher.id;
    let (request, _) = daemon.serve(|_| Ok(()));
    let out = launcher.wait();
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!((&out.stdout[..], &out.stderr[..]), (&b""[..], &b""[..]));
    let moved = std::fs::read_to_string(host.repo.join("refs/heads/host")).unwrap();
    assert_eq!(moved.trim_end(), second.to_hex());

    assert_eq!(request.commit, web);
    let mut root = request.target.into_os_string();
    root.push(":O");
    let words: [&OsStr; 6] = [
        "run".as_ref(),
        "--entrypoint=[\"first\"]".as_ref(),
        "--rm".as_ref(),
        "--rootfs".as_ref(),
        &root,
        "".as_ref(),
    ];
    let mut argv = Vec::new();
    for word in words {
        argv.extend_from_slice(word.as_bytes());
        argv.push(0);
    }
    assert_eq!(host.record("run").unwrap(), argv);
    assert_eq!(host.record("pid").unwrap(), format!("{pid}\n").as_bytes());
    host.assert_no_launcher_descriptor("podman");
}

/// One argument of 128 KiB is larger than the kernel accepts with pages of 4
/// KiB, so the start of Podman fails after the mount.
#[test]
fn arguments_that_are_too_large_give_an_error_after_the_mount() {
    if !require_user() || !require_userns() {
        return;
    }
    let host = Host::new("large");
    let commit = host.commit(&config(&"x".repeat(128 * 1024)));
    let daemon = Daemon::new(&host.scratch);
    let launcher = Launcher::start(&mut host.run(&commit.to_hex()));
    let (request, _) = daemon.serve(|_| Ok(()));
    assert_eq!(request.commit, commit);
    assert_eq!(
        refusal(&launcher.wait()),
        "start podman: Argument list too long (os error 7)"
    );
    assert_eq!(host.record("run"), None);
}

/// The start of Podman fails as in the test above. The failed `exec` sets SIGPIPE
/// to its default action, so a write that gets EPIPE ends the launcher with that
/// signal. The pipe has no reader, and each write to it gets EPIPE. The peer of
/// the TCP socket is closed, and each write after the first one gets EPIPE.
#[test]
fn a_failed_start_with_no_reader_of_standard_error_gives_the_exit_status_125() {
    if !require_user() || !require_userns() {
        return;
    }
    let host = Host::new("unread");
    let commit = host.commit(&config(&"x".repeat(128 * 1024)));
    let daemon = Daemon::new(&host.scratch);
    let (reader, pipe) = std::io::pipe().unwrap();
    drop(reader);
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    drop(listener.accept().unwrap());
    for (name, stderr) in [("pipe", OwnedFd::from(pipe)), ("socket", socket.into())] {
        let launcher = Launcher::start_with_stderr(&mut host.run(&commit.to_hex()), stderr);
        let (request, _) = daemon.serve(|_| Ok(()));
        assert_eq!(request.commit, commit);
        let out = launcher.wait();
        assert_eq!(out.status.code(), Some(125), "{name}: {out:?}");
        assert_eq!(host.record("run"), None);
    }
}

#[test]
fn a_refusal_of_the_daemon_starts_no_container() {
    if !require_user() || !require_userns() {
        return;
    }
    let host = Host::new("daemon");
    let commit = host.commit(&config("x"));
    let daemon = Daemon::new(&host.scratch);
    let launcher = Launcher::start(&mut host.run(&commit.to_hex()));
    daemon.serve(|_| Err(Failure::new(HelperCode::Repository, "a refusal")));
    assert_eq!(
        refusal(&launcher.wait()),
        "mount daemon: a refusal (repository)"
    );
    assert_eq!(host.record("run"), None);
}

#[test]
fn a_wrong_commit_or_config_is_refused_before_podman_starts() {
    if !require_initial_namespace() {
        return;
    }
    let host = Host::new("refused");
    let refused = |rev: &str| {
        let text = refusal(&output(&mut host.run(rev)));
        host.assert_no_engine();
        assert!(!Path::new("/run/ostrya-container").join(rev).exists());
        text
    };

    let absent = "0".repeat(64);
    assert_eq!(
        refused(&absent),
        format!("resolve {absent}: object not found: Commit {absent}")
    );

    let other = config("x").replace(architecture(), "other");
    let text = refused(&host.commit(&other).to_hex());
    assert!(
        text.starts_with("the image is for the platform \"linux/other\""),
        "{text}"
    );

    std::fs::create_dir(host.scratch.0.join("oci")).unwrap();
    std::fs::write(host.scratch.0.join("oci/oci.json"), "{").unwrap();
    let invalid = host.write(async |txn| {
        let oci = write_tree(txn, &host.scratch.0, "oci").await;
        let oci = write_commit(txn, &oci, None).await;
        let tree = write_tree(txn, &host.scratch.0, "tree").await;
        attach(txn, &tree, OCI_CONFIG_RELATION, oci).await
    });
    let text = refused(&invalid.to_hex());
    let start = format!("read the OCI config: OCI config of commit {invalid}: ");
    assert!(text.starts_with(&start), "{text}");

    // The root test has the directory of its own commit in `/run`.
    let partial = host.commit(&config("partial"));
    let marker = format!("state/{partial}.commitpartial");
    std::fs::write(host.repo.join(marker), "").unwrap();
    let text = refused(&partial.to_hex());
    assert!(
        text.starts_with(&format!("commit {partial} is partial")),
        "{text}"
    );
}

#[test]
fn an_absent_podman_is_an_error() {
    if !require_user() {
        return;
    }
    let host = Host::new("absent");
    let commit = host.commit(&config("x"));
    let mut command = host.run(&commit.to_hex());
    command.env("PATH", host.scratch.0.join("empty"));
    assert_eq!(
        refusal(&output(&mut command)),
        "start podman: No such file or directory (os error 2)"
    );
}

/// The user is root in the namespace, and the launcher has no mount daemon and no
/// `podman unshare` for such a caller.
#[test]
fn a_run_in_another_user_namespace_is_refused_before_podman_starts() {
    if !require_userns() {
        return;
    }
    let host = Host::new("userns");
    let commit = host.commit(&config("x"));
    let mut command = host.in_user_namespace(&host.run(&commit.to_hex()));
    let text = refusal(&output(&mut command));
    assert!(
        text.starts_with("the launcher starts podman from the initial user namespace alone"),
        "{text}"
    );
    host.assert_no_engine();
}

/// The refusal comes before the open of the repository, so the launcher makes no
/// directory and starts no program.
#[test]
fn nspawn_without_root_is_refused_before_a_mount() {
    if ostrya_mount::is_privileged() {
        eprintln!("skipped: the test needs a user who is not root in the initial user namespace");
        return;
    }
    let host = Host::new("unprivileged");
    let commit = host.commit(&config("x"));
    let mut command = host.command(&["nspawn", "-D", &format!("repo:{commit}")]);
    assert_eq!(refusal(&output(&mut command)), NSPAWN_NEEDS_ROOT);
    host.assert_no_engine();
    assert!(!host.scratch.run().join("ostrya-container").exists());
}

/// A user who is root in another user namespace gets the refusal of a user who
/// is not root.
#[test]
fn nspawn_in_another_user_namespace_is_refused_before_a_mount() {
    if !require_userns() {
        return;
    }
    let host = Host::new("nspawn-userns");
    let commit = host.commit(&config("x"));
    let command = host.command(&["nspawn", "-D", &format!("repo:{commit}")]);
    let mut command = host.in_user_namespace(&command);
    assert_eq!(refusal(&output(&mut command)), NSPAWN_NEEDS_ROOT);
    host.assert_no_engine();
    assert!(!host.scratch.run().join("ostrya-container").exists());
}

/// The program runs with no environment and in the root directory, so it finds no
/// repository, no engine, and no daemon.
#[test]
fn the_command_line_alone_decides_a_wrong_command() {
    let run = |args: &[&str]| {
        output(
            Command::new(PROGRAM)
                .args(args)
                .env_clear()
                .current_dir("/"),
        )
    };
    for word in ["create", "start", "restart"] {
        assert_eq!(
            refusal(&run(&["podman", word, "--rootfs", "absent:main"])),
            format!(
                "podman {word} is not supported: the launcher supports podman run alone, with \
                 run directly after podman"
            )
        );
    }
    // Root in the initial user namespace gets the error of the absent
    // repository.
    let text = refusal(&run(&["nspawn", "-D", "absent:main"]));
    if ostrya_mount::is_privileged() {
        assert!(text.starts_with("open the repository absent: "), "{text}");
    } else {
        assert_eq!(text, NSPAWN_NEEDS_ROOT);
    }
    let out = run(&["--bogus"]);
    assert_eq!(out.status.code(), Some(125));
    assert!(out.stdout.is_empty() && !out.stderr.is_empty(), "{out:?}");
    for option in ["--help", "--version"] {
        let out = run(&[option]);
        assert_eq!(out.status.code(), Some(0));
        assert!(!out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    }
}

/// Each write to `/dev/full` fails.
#[test]
fn a_text_that_cannot_be_written_gives_the_exit_status_125() {
    let lines: [(&str, &[&str]); 5] = [
        (">", &["--help"]),
        (">", &["--version"]),
        ("2>", &["--bogus"]),
        ("2>", &["podman", "create"]),
        ("2>", &["nspawn", "-D", "absent:main"]),
    ];
    for (stream, args) in lines {
        let script = format!(r#"exec "$0" "$@" {stream}/dev/full"#);
        let out = output(
            Command::new("/bin/sh")
                .args(["-c", &script, PROGRAM])
                .args(args),
        );
        assert_eq!(out.status.code(), Some(125), "{args:?}: {out:?}");
        assert!(out.stdout.is_empty() && out.stderr.is_empty(), "{out:?}");
    }
}

/// The launcher mounts in `/run/ostrya-container`, and the directory stays there.
/// The test removes the directory of its commit.
#[test]
fn a_root_run_becomes_podman_in_a_private_mount_namespace() {
    if !require_root() {
        return;
    }
    let host = Host::new("root");
    let commit = host.commit(&config("x"));
    let target = Path::new("/run/ostrya-container").join(commit.to_hex());
    let hook = r#"cat "$5/hello.txt" >"$out/hello"; cat /proc/self/mountinfo >"$out/mounts""#;
    let out = output(host.run(&commit.to_hex()).env(HOOK, hook));
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    assert_eq!(host.record("hello").unwrap(), HELLO.as_bytes());
    let mounts = host.scratch.0.join("out/mounts");
    assert_eq!(mounts_below(mounts, &target).len(), 1);
    host.assert_no_launcher_descriptor("podman");

    let mut absent = host.run(&commit.to_hex());
    absent.env("PATH", host.scratch.0.join("empty"));
    assert_eq!(
        refusal(&output(&mut absent)),
        "start podman: No such file or directory (os error 2)"
    );
    wait_no_loop_device(&built_image(&commit));
    let own = mounts_below("/proc/self/mountinfo", &target);
    assert!(own.is_empty(), "{own:?}");
    std::fs::remove_dir(&target).unwrap();
}

/// The spec of nspawn has no mount option, so `:O` is a part of the revision. The
/// launcher mounts in `/run/ostrya-container`, and the directory stays there. The
/// test removes the directory of its commit.
#[test]
fn a_root_run_becomes_nspawn_in_a_private_mount_namespace() {
    if !require_root() {
        return;
    }
    let host = Host::new("nspawn");
    // The root test of Podman has the directory of its own commit in `/run`.
    let commit = host.commit(&config("tool"));
    let target = Path::new("/run/ostrya-container").join(commit.to_hex());

    let spec = format!("repo:{commit}:O");
    let text = refusal(&output(&mut host.command(&["nspawn", "-D", &spec])));
    assert!(text.contains(&format!("{commit}:O")), "{text}");
    host.assert_no_engine();

    let spec = format!("repo:{commit}");
    let line = ["nspawn", "-q", "-D", &spec, "-l", ""];
    let hook = r#"cat "$4/hello.txt" >"$out/hello"; cat /proc/self/mountinfo >"$out/mounts""#;
    let out = output(host.command(&line).env(HOOK, hook));
    assert_eq!(out.status.code(), Some(7), "{out:?}");
    let words: [&OsStr; 8] = [
        "--read-only".as_ref(),
        "-q".as_ref(),
        "-D".as_ref(),
        target.as_ref(),
        "--".as_ref(),
        "tool".as_ref(),
        "-l".as_ref(),
        "".as_ref(),
    ];
    let mut argv = Vec::new();
    for word in words {
        argv.extend_from_slice(word.as_bytes());
        argv.push(0);
    }
    assert_eq!(host.record("nspawn").unwrap(), argv);
    assert_eq!(host.record("hello").unwrap(), HELLO.as_bytes());
    let mounts = host.scratch.0.join("out/mounts");
    assert_eq!(mounts_below(mounts, &target).len(), 1);
    host.assert_no_launcher_descriptor("systemd-nspawn");

    let mut absent = host.command(&line);
    absent.env("PATH", host.scratch.0.join("empty"));
    assert_eq!(
        refusal(&output(&mut absent)),
        "start systemd-nspawn: No such file or directory (os error 2)"
    );
    wait_no_loop_device(&built_image(&commit));
    let own = mounts_below("/proc/self/mountinfo", &target);
    assert!(own.is_empty(), "{own:?}");
    std::fs::remove_dir(&target).unwrap();
}
