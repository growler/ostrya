//! The fixtures of the integration tests of `ostrya-container`: a scratch
//! directory on a shared mount, a repository with commits, an image that an
//! engine can run, a Podman with private directories, the guards of the tests
//! that need root, Podman, or `systemd-nspawn`, and the reads of the mounts and
//! the loop devices.

// Each test binary uses a part of the module.
#![allow(dead_code)]

pub mod daemon;
pub mod image;
pub mod podman;

use std::ffi::{OsStr, OsString};
use std::os::fd::AsFd;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ostrya::{
    COMPOSEFS_RELATION, Checksum, CommitOptions, CreateOptions, MutableTree, Repo, RepoMode,
    Transaction,
};
use rustix::fs::{CWD, Mode, OFlags};
use rustix::mount::{FsOpenFlags, MountPropagationFlags, fsopen, mount_bind, mount_change};

/// The environment variable that turns the skip of a test into a failure.
pub const REQUIRE_MOUNT: &str = "OSTRYA_REQUIRE_MOUNT";

/// The content of `hello.txt` in the committed tree.
pub const HELLO: &str = "hello container";

/// Returns the OCI name of the architecture of the build.
pub fn architecture() -> &'static str {
    match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    }
}

/// Returns `true` if the process is root in the initial user namespace, and
/// can attach a loop device and mount EROFS and overlayfs.
pub fn can_mount() -> bool {
    let loop_control = || {
        let flags = OFlags::RDWR | OFlags::CLOEXEC;
        rustix::fs::openat(CWD, "/dev/loop-control", flags, Mode::empty())
    };
    ostrya_mount::is_privileged()
        && loop_control().is_ok()
        && fsopen("erofs", FsOpenFlags::FSOPEN_CLOEXEC).is_ok()
        && fsopen("overlay", FsOpenFlags::FSOPEN_CLOEXEC).is_ok()
}

/// Returns the result of [`can_mount`]. If it is `false`, the test skips and
/// prints a message. If [`REQUIRE_MOUNT`] is set, a missing requirement fails
/// the test.
pub fn require_root() -> bool {
    let capable = can_mount();
    if !capable {
        assert!(
            std::env::var_os(REQUIRE_MOUNT).is_none(),
            "{REQUIRE_MOUNT} is set and the process cannot mount"
        );
        eprintln!("skipped: the tests need root and mounts");
    }
    capable
}

/// Runs `program` with `args` and `path`, and expects success.
pub fn run(program: &str, args: &[&str], path: &Path) {
    let out = Command::new(program)
        .args(args)
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{program} {args:?} {}: {}",
        path.display(),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Makes the directory `path` the root of a shared mount.
pub fn make_shared_mount(path: &Path) {
    mount_bind(path, path).unwrap();
    // The bind mount is in the peer group of its source. The private step
    // takes it out, so the shared mount is in a group of its own.
    mount_change(path, MountPropagationFlags::PRIVATE).unwrap();
    mount_change(path, MountPropagationFlags::SHARED).unwrap();
}

/// A scratch directory under `/var/tmp` that is the root of a shared mount.
///
/// A mount below it appears in each mount namespace that has a copy of the
/// shared mount. The drop removes the mount, each mount below it, and the
/// directory.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = PathBuf::from("/var/tmp")
            .join(format!("ostrya-container-{}-{tag}-{n}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        let scratch = Scratch(path);
        make_shared_mount(scratch.path());
        scratch
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = Command::new("umount")
            .arg("-l")
            .arg(&self.0)
            .stderr(Stdio::null())
            .status();
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A repository on a shared mount, and the directory that stands for `/run`,
/// which is a shared mount of its own.
pub struct Fixture {
    pub scratch: Scratch,
    pub repo: PathBuf,
    pub run: PathBuf,
    /// A commit whose attachment `composefs` holds its image.
    pub named: Checksum,
    /// A commit of the same tree that names no image.
    pub built: Checksum,
    /// A commit of the same tree whose attachment `composefs` holds 4096 zero
    /// bytes, which are no EROFS image.
    pub broken: Checksum,
}

impl Fixture {
    pub fn new(tag: &str) -> Fixture {
        let scratch = Scratch::new(tag);
        let base = scratch.path();
        let run = base.join("run");
        std::fs::create_dir(&run).unwrap();
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o755)).unwrap();
        make_shared_mount(&run);
        std::fs::create_dir(base.join("tree")).unwrap();
        std::fs::write(base.join("tree/hello.txt"), HELLO).unwrap();
        // The commits are unique, because the name of a built image has the checksum
        // of its commit.
        let name = base.as_os_str().as_bytes();
        std::fs::write(base.join("tree/name.txt"), name).unwrap();
        std::fs::create_dir(base.join("zeros")).unwrap();
        std::fs::write(base.join("zeros/root.cfs"), [0; 4096]).unwrap();

        // The scratch directory is the root of a mount, so a path from that root
        // does not have its name. The repository thus has the same name.
        let repo = base.join(base.file_name().unwrap());
        let (named, built, broken) = ostrya_rt::block_on(async {
            let repo = Repo::create(&repo, CreateOptions::new(RepoMode::BareUser))
                .await
                .unwrap();
            let mut txn = repo.transaction().await.unwrap();
            // The drop of the scratch directory removes the repository.
            txn.set_fsync(false);
            let tree = write_tree(&txn, base, "tree").await;
            let (image, _) = txn.write_composefs_commit(&tree, None).await.unwrap();
            let named = write_commit(&txn, &tree, Some(image)).await;
            let built = write_commit(&txn, &tree, None).await;
            let zeros = write_tree(&txn, base, "zeros").await;
            let zeros = write_commit(&txn, &zeros, None).await;
            let broken = write_commit(&txn, &tree, Some(zeros)).await;
            txn.commit().await.unwrap();
            (named, built, broken)
        });
        Fixture {
            scratch,
            repo,
            run,
            named,
            built,
            broken,
        }
    }
}

/// Writes the directory `base/name` and returns its root tree.
pub async fn write_tree(txn: &Transaction, base: &Path, name: &str) -> ostrya::RepoTree {
    let mut mtree = MutableTree::new();
    let dfd = std::fs::File::open(base).unwrap();
    txn.write_dfd_to_mtree(dfd.as_fd(), Path::new(name), &mut mtree, None)
        .await
        .unwrap();
    txn.write_mtree(&mut mtree).await.unwrap()
}

/// Writes a commit of `root` whose attachment `composefs` is `image`.
pub async fn write_commit(
    txn: &Transaction,
    root: &ostrya::RepoTree,
    image: Option<Checksum>,
) -> Checksum {
    let opts = CommitOptions {
        timestamp: Some(1),
        attachments: image
            .map(|image| (COMPOSEFS_RELATION.to_owned(), image))
            .into_iter()
            .collect(),
        ..CommitOptions::default()
    };
    txn.write_commit(opts, root).await.unwrap()
}

/// Returns the lines of the mountinfo file `mountinfo` for the mounts at
/// `target` and below it.
///
/// The function reads the full file. The kernel limits the number of mounts of
/// a mount namespace (`fs.mount-max`), so the file has a bounded size.
pub fn mounts_below(mountinfo: impl AsRef<Path>, target: &Path) -> Vec<String> {
    // The path of another mount can be not UTF-8.
    String::from_utf8_lossy(&std::fs::read(mountinfo).unwrap())
        .lines()
        .filter(|line| {
            line.split(' ')
                .nth(4)
                .is_some_and(|at| Path::new(at).starts_with(target))
        })
        .map(str::to_owned)
        .collect()
}

/// Returns the name of the image that a launcher builds in memory for `commit`,
/// as [`loop_devices`] takes it.
pub fn built_image(commit: &Checksum) -> OsString {
    format!("memfd:ostrya-cfs-{commit} (deleted)").into()
}

/// Returns the backing file of each attached loop device whose backing file has
/// `name` as a part of its path.
///
/// After the end of a mount namespace, the kernel gives the path from the root of
/// the mount that held the file. The start of the path is then absent.
pub fn loop_devices(name: &OsStr) -> Vec<PathBuf> {
    std::fs::read_dir("/sys/block")
        .unwrap()
        .flatten()
        .filter_map(|entry| {
            // The path can be not UTF-8. The kernel adds one newline.
            let mut file = std::fs::read(entry.path().join("loop/backing_file")).ok()?;
            file.pop();
            Some(PathBuf::from(OsString::from_vec(file)))
        })
        .filter(|file| file.iter().any(|part| part == name))
        .collect()
}

/// Waits up to [`daemon::TIMEOUT`] until [`loop_devices`] gives no device for
/// `name`. The release of a device can finish after the last close returns, and
/// the cleanup of a container can finish after `podman run` returns.
pub fn wait_no_loop_device(name: &OsStr) {
    let deadline = Instant::now() + daemon::TIMEOUT;
    loop {
        let devices = loop_devices(name);
        if devices.is_empty() {
            return;
        }
        assert!(Instant::now() < deadline, "attached: {devices:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}
