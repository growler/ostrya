//! An image that an engine can run: a small tree with a static BusyBox, and a
//! repository with a commit of it. The guards of the tests that run it with
//! Podman or with `systemd-nspawn` are here too, the shell texts that these
//! tests run in it, the check of their output, and the mount directory of a
//! launch as root.

use std::io::{ErrorKind, Read};
use std::os::unix::fs::FileTypeExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use ostrya::{
    COMPOSEFS_RELATION, Checksum, CommitOptions, CreateOptions, DirMeta, FileMeta, MutableTree,
    OCI_CONFIG_RELATION, Ref, Repo, RepoMode, RepoTree, Transaction, Xattrs,
};
use ostrya_container_launcher::root;
use ostrya_mount::{DEFAULT_SOCKET, SOCKET_ENV};
use rustix::fs::{Access, access};

use super::daemon::{UserScratch, bounded_output};
use super::podman::Private;
use super::{architecture, can_mount};

/// The environment variable that turns the skip of a test with Podman into a
/// failure.
pub const REQUIRE_PODMAN: &str = "OSTRYA_REQUIRE_PODMAN";

/// The environment variable that turns the skip of a test with `systemd-nspawn`
/// into a failure.
pub const REQUIRE_NSPAWN: &str = "OSTRYA_REQUIRE_NSPAWN";

/// The requirement of [`static_busybox`].
const STATIC_BUSYBOX: &str = "a static busybox on PATH";

/// The number of bytes at the start of a program that [`is_native_static`]
/// reads. A linker puts the program headers directly after the ELF header.
const ELF_START: u64 = 4096;

/// The size of the part of the ELF header with the class, the byte order, and the
/// machine.
const ELF_IDENTITY: u64 = 20;

/// The size of a program header of a 64-bit file.
const PROGRAM_HEADER: usize = 56;

/// The type of the program header that names the program interpreter.
const PT_INTERP: u32 = 3;

/// The path, the owner, and the mode of each directory. A directory comes after
/// its parent. The group has the number of the owner.
///
/// The root of a container can be read-only, so the tree has each directory and
/// each file that Podman mounts on in a default run and in a run with
/// `--read-only`. It also has each directory that `systemd-nspawn` mounts on:
/// `/proc`, `/sys`, `/dev`, `/run`, and `/tmp`. For a user of the image,
/// `systemd-nspawn` needs the home directory of the user, and the program
/// [`GETENT`].
const DIRS: &[(&str, u32, u32)] = &[
    ("", 0, 0o755),
    ("dev", 0, 0o755),
    ("proc", 0, 0o755),
    ("sys", 0, 0o755),
    ("run", 0, 0o755),
    ("etc", 0, 0o755),
    ("usr", 0, 0o755),
    ("usr/bin", 0, 0o755),
    ("var", 0, 0o755),
    ("var/tmp", 0, 0o1777),
    ("tmp", 0, 0o1777),
    ("root", 0, 0o700),
    ("home", 0, 0o755),
    ("home/probe", 1234, 0o755),
    ("home/other", 2345, 0o755),
    ("work", 0, 0o755),
    ("work2", 0, 0o755),
    ("data", 0, 0o755),
    ("data2", 0, 0o755),
    ("cache", 0, 0o755),
    ("owned", 1234, 0o775),
    ("oth", 2345, 0o750),
];

/// The path, the owner, and the text of each file. The mode is 0644, and the
/// group has the number of the owner.
const FILES: &[(&str, u32, &str)] = &[
    (
        "etc/os-release",
        0,
        "ID=ostrya-test\nNAME=\"Ostrya test image\"\nVERSION_ID=1\n",
    ),
    (
        "etc/passwd",
        0,
        "root:x:0:0:root:/root:/bin/sh\n\
         probe:x:1234:1234::/home/probe:/bin/sh\n\
         other:x:2345:2345::/home/other:/bin/sh\n",
    ),
    (
        "etc/group",
        0,
        "root:x:0:\nprobegrp:x:1234:\nothergrp:x:2345:\nextra:x:3456:probe\n",
    ),
    ("etc/hostname", 0, ""),
    ("etc/hosts", 0, ""),
    ("etc/resolv.conf", 0, ""),
    ("run/.containerenv", 0, ""),
    ("owned/seed", 1234, "seed\n"),
    ("oth/seed", 2345, "seed\n"),
];

/// The program `/usr/bin/getent`, with the databases `passwd` and `initgroups`.
/// `systemd-nspawn` runs it in the tree to find a user. The tree has no applet
/// link for `awk`, so the program calls `busybox awk`.
const GETENT: &str = r#"#!/bin/sh
case $1 in
passwd) l=$(busybox awk -F: -v k="$2" '$1==k||$3==k{print;exit}' /etc/passwd) ;;
initgroups) l=$(busybox awk -F: -v k="$2" 'BEGIN{printf "%-21s",k} {n=split($4,m,","); for(i=1;i<=n;i++) if(m[i]==k) printf " %s",$3}' /etc/group) ;;
*) exit 1 ;;
esac
[ -n "$l" ] || exit 2
printf '%s\n' "$l"
"#;

/// A shell program that writes one line for its name, its arguments, its user, its
/// directory, each mount, and each variable.
pub const REPORT: &str = r#"echo "name=$0"
printf args=; printf '[%s]' "$@"; echo
echo "user=$(busybox id)"
echo "pwd=$(busybox pwd)"
busybox awk '{ print "mount=" $4 " " $5 }' /proc/self/mountinfo
busybox env | busybox sed 's/^/env:/'"#;

/// Expects each line of `lines` in `report`.
pub fn assert_lines(report: &str, lines: &[&str]) {
    for line in lines {
        assert!(report.lines().any(|l| l == *line), "{line}: {report}");
    }
}

/// The path and the target of each symlink.
const LINKS: &[(&str, &str)] = &[
    ("bin", "usr/bin"),
    ("usr/bin/sh", "busybox"),
    ("etc/mtab", "/proc/mounts"),
];

/// Returns the first `busybox` in the directories of `PATH` that is a static
/// program for this host. A `busybox` that needs an interpreter does not end the
/// search.
pub fn static_busybox() -> Option<PathBuf> {
    let own = read_start(Path::new("/proc/self/exe"), ELF_IDENTITY).unwrap();
    std::env::split_paths(&std::env::var_os("PATH")?)
        .map(|dir| dir.join("busybox"))
        .find(|program| is_native_static(program, &own))
}

/// Returns `true` if the process can execute the regular file `program`, and the
/// file is an ELF program for this host with no program interpreter. `own` is
/// the start of the ELF header of a program for this host.
///
/// The tree has no interpreter and no shared library, so a dynamic program
/// cannot start in it.
fn is_native_static(program: &Path, own: &[u8]) -> bool {
    // The open of a FIFO blocks, so the check of the file type comes first.
    if !std::fs::metadata(program).is_ok_and(|file| file.is_file())
        || access(program, Access::EXEC_OK).is_err()
    {
        return false;
    }
    let Ok(elf) = read_start(program, ELF_START) else {
        return false;
    };
    // The class and the byte order, then the machine.
    let native = elf.starts_with(b"\x7fELF")
        && [4..6, 18..20]
            .into_iter()
            .all(|field| elf.get(field.clone()) == own.get(field));
    native && has_interpreter(&elf) == Some(false)
}

/// Returns the first `limit` bytes of `program`, or the full file if it is
/// smaller.
pub fn read_start(program: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(limit as usize);
    std::fs::File::open(program)?
        .take(limit)
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Returns `true` if a program header of `elf` names a program interpreter. `elf`
/// is the start of a 64-bit ELF file with the byte order of this host. The result
/// is `None` if there is no program header, or if a header is not complete in
/// `elf`.
fn has_interpreter(elf: &[u8]) -> Option<bool> {
    let half = |at: usize| {
        let bytes = elf.get(at..at + 2)?;
        Some(usize::from(u16::from_ne_bytes(bytes.try_into().unwrap())))
    };
    let offset = u64::from_ne_bytes(elf.get(32..40)?.try_into().unwrap());
    let offset = usize::try_from(offset).ok()?;
    let (entry, count) = (half(54)?, half(56)?);
    if entry != PROGRAM_HEADER || count == 0 {
        return None;
    }
    let headers = elf.get(offset..offset.checked_add(count * PROGRAM_HEADER)?)?;
    // The type is the first field of a header.
    let interpreter = PT_INTERP.to_ne_bytes();
    let mut headers = headers.chunks_exact(PROGRAM_HEADER);
    Some(headers.any(|header| header.starts_with(&interpreter)))
}

/// Returns the static BusyBox for an [`Image`], if the process can run the image
/// with Podman as root. A missing requirement has the result that [`present`]
/// describes for [`REQUIRE_PODMAN`]. A Podman that does not end always fails the
/// test.
pub fn require_root_podman() -> Option<PathBuf> {
    require_root_engine(REQUIRE_PODMAN, "podman")
}

/// Returns the static BusyBox for an [`Image`], if the process can run the image
/// with `systemd-nspawn` as root. A missing requirement has the result that
/// [`present`] describes for [`REQUIRE_NSPAWN`]. A `systemd-nspawn` that does not
/// end always fails the test.
pub fn require_root_nspawn() -> Option<PathBuf> {
    require_root_engine(REQUIRE_NSPAWN, "systemd-nspawn")
}

/// Returns the static BusyBox for an [`Image`], if the process is root and can
/// mount a commit, and if `program --version` succeeds. A missing requirement has
/// the result that [`present`] describes for `variable`.
fn require_root_engine(variable: &str, program: &str) -> Option<PathBuf> {
    let engine = || match bounded_output(Command::new(program).arg("--version")) {
        Err(e) if e.kind() == ErrorKind::TimedOut => panic!("`{program} --version` does not end"),
        out => out.is_ok_and(|out| out.status.success()),
    };
    let works = format!("a {program} that works");
    let busybox = if !can_mount() {
        Err("root in the initial user namespace, loop devices, EROFS, and overlayfs")
    } else {
        match static_busybox() {
            None => Err(STATIC_BUSYBOX),
            Some(_) if !engine() => Err(&*works),
            Some(busybox) => Ok(busybox),
        }
    };
    present(variable, busybox)
}

/// Returns the static BusyBox for an [`Image`], if the process can run the image
/// with `podman` through the mount daemon. The mount daemon is the one that the
/// launcher finds. A missing requirement has the result that [`present`]
/// describes for [`REQUIRE_PODMAN`]. A Podman that does not end always fails the
/// test.
///
/// The check of the user namespace comes before the first command of Podman. The
/// function makes no connection to the daemon, because an installed daemon starts
/// one service for each connection.
pub fn require_rootless_podman(podman: &Private) -> Option<PathBuf> {
    let unshare = || {
        let out = bounded_output(podman.command("podman").args(["unshare", "true"]));
        match out {
            Err(e) if e.kind() == ErrorKind::TimedOut => panic!("`podman unshare` does not end"),
            Ok(out) if out.status.success() => true,
            out => {
                eprintln!("`podman unshare`: {out:?}");
                false
            }
        }
    };
    let socket = std::env::var_os(SOCKET_ENV).filter(|path| !path.is_empty());
    let socket = socket.map_or_else(|| DEFAULT_SOCKET.into(), PathBuf::from);
    let daemon = || {
        std::fs::metadata(&socket).is_ok_and(|file| file.file_type().is_socket())
            && access(&socket, Access::WRITE_OK).is_ok()
    };
    let busybox = if !ostrya_mount::in_initial_user_namespace() || ostrya_mount::is_privileged() {
        Err("a user who is not root in the initial user namespace")
    } else if !daemon() {
        Err("the socket of ostrya-mountd, with write permission")
    } else {
        match static_busybox() {
            None => Err(STATIC_BUSYBOX),
            Some(_) if !unshare() => Err("a rootless podman that works"),
            Some(busybox) => Ok(busybox),
        }
    };
    present(REQUIRE_PODMAN, busybox)
}

/// Returns the requirement `item`. If it is missing, the test skips and prints a
/// message with the text of the error. If the environment variable `variable` is
/// set, a missing requirement fails the test.
pub fn present<T>(variable: &str, item: Result<T, &str>) -> Option<T> {
    item.map_err(|item| {
        assert!(
            std::env::var_os(variable).is_none(),
            "{variable} is set and the test needs {item}"
        );
        eprintln!("skipped: the test needs {item}");
    })
    .ok()
}

/// Returns the JSON array of a shell that runs `script` with the name `name`.
///
/// The debug form of a text is a JSON string if the text has printable ASCII
/// characters and newlines alone.
pub fn shell_array(script: &str, name: &str) -> String {
    format!(r#"["sh", "-c", {script:?}, "{name}"]"#)
}

/// Returns a text that no other call returns, also in another process.
pub fn unique() -> String {
    let uuid = std::fs::read_to_string("/proc/sys/kernel/random/uuid").unwrap();
    uuid.trim_end().to_owned()
}

/// A scratch directory with the repository `repo`, whose commits hold the tree
/// with BusyBox.
///
/// The ref `host` is a commit with the attachment `container/web`, which is the
/// commit `container`. That commit has a composefs image and an OCI config. The
/// ref `plain` is a commit with no attachment.
///
/// The name of a mount directory comes from the checksum of the commit. The
/// subjects of `container` and `plain` are thus unique, so each image has its own
/// mount directories.
pub struct Image {
    pub scratch: UserScratch,
    pub container: Checksum,
    pub plain: Checksum,
}

impl Image {
    /// Writes the repository. `config` is the member `config` of the OCI config.
    pub fn new(tag: &str, busybox: &Path, config: &str) -> Image {
        let scratch = UserScratch::new(tag);
        let (container, plain) = ostrya_rt::block_on(async {
            let opts = CreateOptions::new(RepoMode::BareUser);
            let repo = Repo::create(&scratch.0.join("repo"), opts).await.unwrap();
            let mut txn = repo.transaction().await.unwrap();
            // The drop of the scratch directory removes the repository.
            txn.set_fsync(false);
            let tree = write_image_tree(&txn, busybox).await;
            let (image, _) = txn.write_composefs_commit(&tree, None).await.unwrap();
            let config = txn
                .write_oci_config_commit(oci_config(config).as_bytes())
                .await
                .unwrap();
            let attachments = [(COMPOSEFS_RELATION, image), (OCI_CONFIG_RELATION, config)];
            let container = write_attached_commit(&txn, &tree, &unique(), &attachments).await;
            let attachments = [("container/web", container)];
            let host = write_attached_commit(&txn, &tree, "host", &attachments).await;
            txn.set_ref(&Ref::local("host"), Some(&host));
            let plain = write_attached_commit(&txn, &tree, &unique(), &[]).await;
            txn.set_ref(&Ref::local("plain"), Some(&plain));
            txn.commit().await.unwrap();
            (container, plain)
        });
        Image {
            scratch,
            container,
            plain,
        }
    }
}

/// The directory where a launcher of root mounts a commit. The drop removes it.
pub struct MountDir(pub PathBuf);

impl MountDir {
    pub fn new(commit: &Checksum) -> MountDir {
        MountDir(root::mount_dir(Path::new(root::RUN_DIR), commit))
    }
}

impl Drop for MountDir {
    /// A second panic during a panic aborts the process, so a failure gives a
    /// message alone.
    fn drop(&mut self) {
        // The mount is in the namespace of the launcher, so the directory is
        // empty here. If it is not empty, the removal fails and deletes nothing.
        match std::fs::remove_dir(&self.0) {
            Err(e) if e.kind() != ErrorKind::NotFound => {
                eprintln!("the directory {} stays: {e}", self.0.display());
            }
            _ => {}
        }
    }
}

/// Returns an OCI config for the platform of the build, with the member `config`.
fn oci_config(config: &str) -> String {
    let architecture = architecture();
    format!(
        r#"{{"architecture":"{architecture}","os":"linux","config":{config},"rootfs":{{"type":"layers","diff_ids":[]}}}}"#
    )
}

/// Writes the tree of [`DIRS`], [`FILES`], and [`LINKS`], with [`GETENT`] and
/// with the program `busybox` as `/usr/bin/busybox`. The owners come from the
/// tables, so the caller does not need root.
async fn write_image_tree(txn: &Transaction, busybox: &Path) -> RepoTree {
    let mut root = MutableTree::new();
    for (path, owner, mode) in DIRS {
        let meta = DirMeta {
            uid: *owner,
            gid: *owner,
            mode: 0o040000 | mode,
            xattrs: Xattrs::empty(),
        };
        let meta = txn.write_dirmeta(&meta).await.unwrap();
        dir(&mut root, path).await.set_metadata_checksum(meta);
    }
    for (path, owner, text) in FILES {
        let meta = FileMeta::regular(*owner, *owner, 0o644);
        let file = txn.write_regfile_inline(None, &meta, text.as_bytes()).await;
        put(&mut root, path, file.unwrap()).await;
    }
    let meta = FileMeta::regular(0, 0, 0o755);
    let getent = txn
        .write_regfile_inline(None, &meta, GETENT.as_bytes())
        .await;
    put(&mut root, "usr/bin/getent", getent.unwrap()).await;
    for (path, target) in LINKS {
        let meta = FileMeta {
            mode: 0o120777,
            ..FileMeta::regular(0, 0, 0)
        };
        let link = txn.write_symlink(target, &meta, None).await.unwrap();
        put(&mut root, path, link).await;
    }
    let program = ostrya_rt::File::from(std::fs::File::open(busybox).unwrap());
    let meta = FileMeta::regular(0, 0, 0o755);
    let program = txn.write_content(None, &meta, program).await.unwrap();
    put(&mut root, "usr/bin/busybox", program).await;
    txn.write_mtree(&mut root).await.unwrap()
}

/// Returns the directory `path` of `root`. The path of the root is empty.
async fn dir<'a>(root: &'a mut MutableTree, path: &str) -> &'a mut MutableTree {
    let mut dir = root;
    for name in path.split('/').filter(|name| !name.is_empty()) {
        dir = dir.ensure_dir(name).await.unwrap();
    }
    dir
}

/// Puts the content object `file` at `path`.
async fn put(root: &mut MutableTree, path: &str, file: Checksum) {
    let (parent, name) = path.rsplit_once('/').unwrap_or(("", path));
    let parent = dir(root, parent).await;
    parent.replace_file(name, file).unwrap();
}

async fn write_attached_commit(
    txn: &Transaction,
    tree: &RepoTree,
    subject: &str,
    attachments: &[(&str, Checksum)],
) -> Checksum {
    let opts = CommitOptions {
        subject: Some(subject.to_owned()),
        timestamp: Some(1),
        attachments: attachments
            .iter()
            .map(|(name, target)| ((*name).to_owned(), *target))
            .collect(),
        ..CommitOptions::default()
    };
    txn.write_commit(opts, tree).await.unwrap()
}
