//! The mount of a commit for a root caller.
//!
//! The launcher mounts in its own process, in a mount namespace that it does
//! not share, and the engine takes its place in that namespace. The mount goes
//! away with the last process of the namespace.
//!
//! The directory `ostrya-container` is a private mount of the namespace, so the
//! mount of the commit does not reach the host. Each mount of the host keeps its
//! peer group. A command of the engine on the host thus sees the mounts that the
//! engine makes in the namespace, for example the file of the network namespace
//! of a container. A layer that the engine mounts on the commit is one of these
//! mounts. It keeps the loop device in use until the engine removes it.
//!
//! A mount namespace belongs to a thread. The launcher does these steps in one
//! thread, in this order:
//!
//! 1. [`enter_mount_namespace`].
//! 2. The open of the repository and the preparation of the image, with
//!    `ostrya_mountd_shared::prepare`. The overlay takes a layer only from the
//!    mount namespace of the process that mounts it, so the open of the
//!    repository comes after the first step.
//! 3. [`mount`].
//! 4. The start of the engine in place of the launcher.

use std::os::fd::AsFd;
use std::path::{Path, PathBuf};

use ostrya::Checksum;
use ostrya_mount::{Direct, MountOptions};
use ostrya_mountd_shared::prepare::DirectImage;
use rustix::fs::CWD;
use rustix::io::Errno;
use rustix::mount::{
    MountPropagationFlags, MoveMountFlags, OpenTreeFlags, mount_bind, mount_change, move_mount,
    open_tree,
};

use crate::dirs::{self, NAME};

/// The directory that holds the directory `ostrya-container` of the launcher.
pub const RUN_DIR: &str = "/run";

/// Returns the directory where [`mount`] mounts `commit`:
/// `<run>/ostrya-container/<commit>`.
///
/// `run` is [`RUN_DIR`] in the launcher.
pub fn mount_dir(run: &Path, commit: &Checksum) -> PathBuf {
    run.join(NAME).join(commit.to_hex())
}

/// Gives the calling thread its own mount namespace, a copy of the one that it
/// is in.
///
/// A mount of the copy stays in the peer group of its original. A later mount or
/// unmount below a shared mount thus occurs in the two namespaces. [`mount`]
/// makes an exception for the directory of the launcher.
///
/// Call the function before the process starts another thread. A thread that
/// exists stays in the old namespace, and a mount that it makes appears on the
/// host.
///
/// # Errors
///
/// The text for the user, if the caller is not root.
pub fn enter_mount_namespace() -> Result<(), String> {
    ostrya_sys::unshare_mount_ns().map_err(|e| format!("unshare the mount namespace: {e}"))
}

/// Creates and checks the directories of the launcher below `run`, makes the
/// first of them a private mount of the namespace, and mounts `image` read-only
/// on [`mount_dir`]. The source label of the mount is the checksum of the
/// commit.
///
/// If `run` is not a mount point or is a private mount, the function makes each
/// mount of the namespace private. A command of the engine on the host then does
/// not see the mounts that the engine makes in the namespace. This is also the
/// result if `run` is a slave of the mount of the host, for example in a systemd
/// unit with a sandbox.
///
/// The directories must have the owner root and the mode 0700, as
/// [`dirs::ensure`] describes.
///
/// The function blocks until the mount is in place. It must run in the thread
/// that called [`enter_mount_namespace`]. A thread of a blocking pool can be
/// in another mount namespace, and the mount then appears on the host.
///
/// The function closes each descriptor of `image`. After a failure, no mount of
/// the commit and no loop device stays. The directories stay after a failure and
/// after a success, because another launcher can use them at the same time.
///
/// # Errors
///
/// The text for the user, if `image` holds no image, if a directory fails the
/// check, or if a step of the mount fails.
pub fn mount(image: DirectImage, run: &Path) -> Result<(), String> {
    let commit = image.commit.to_hex();
    let Some(file) = &image.image else {
        return Err(format!("the mount of commit {commit} has no image"));
    };
    dirs::ensure(run, &[NAME, &commit], 0)?;
    isolate(run)?;
    let target = mount_dir(run, &image.commit);
    let mut opts = MountOptions::default();
    opts.source = Some(commit);
    Direct::new()
        .mount_image(
            file.as_fd(),
            image.objects.as_fd(),
            image.verity,
            &target,
            &opts,
        )
        .map(drop)
        .map_err(|e| e.to_string())
}

/// Makes the directory of the launcher below `run` a private mount, which the
/// host does not have. The mount `run` keeps its peer group.
///
/// If the directory is already a mount point, for example of a tmpfs of the
/// host, the function makes the copy of that mount private, with each mount below
/// it.
///
/// Else the function binds the directory on itself. A new mount below a shared
/// mount appears in each peer. The function thus makes `run` private for the time
/// of the bind mount, and then puts it back in its peer group. A detached copy of
/// `run` keeps the group for this step.
fn isolate(run: &Path) -> Result<(), String> {
    let own = run.join(NAME);
    match mount_change(
        &own,
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    ) {
        // `own` is not a mount point.
        Err(Errno::INVAL) => {}
        result => return result.map_err(|e| format!("make {} private: {e}", own.display())),
    }
    let copy = open_tree(
        CWD,
        run,
        OpenTreeFlags::OPEN_TREE_CLONE | OpenTreeFlags::OPEN_TREE_CLOEXEC,
    )
    .map_err(|e| format!("copy the mount of {}: {e}", run.display()))?;
    match mount_change(run, MountPropagationFlags::PRIVATE) {
        // `run` is not a mount point.
        Err(Errno::INVAL) => return make_all_private(),
        result => result.map_err(|e| format!("make {} private: {e}", run.display()))?,
    }
    mount_bind(&own, &own).map_err(|e| format!("bind {} on itself: {e}", own.display()))?;
    match move_mount(
        &copy,
        "",
        CWD,
        run,
        MoveMountFlags::MOVE_MOUNT_F_EMPTY_PATH | MoveMountFlags::MOVE_MOUNT_SET_GROUP,
    ) {
        // `run` was a private mount.
        Err(Errno::INVAL) => make_all_private(),
        result => result.map_err(|e| format!("restore the peer group of {}: {e}", run.display())),
    }
}

/// Makes each mount of the namespace private. A later mount or unmount then
/// occurs in one of the two namespaces alone.
fn make_all_private() -> Result<(), String> {
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .map_err(|e| format!("make the mounts of the new mount namespace private: {e}"))
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    use ostrya_mount::Verity;
    use ostrya_mountd_shared::prepare::ImageSource;
    use rustix::mount::{UnmountFlags, unmount};

    use super::*;

    /// The name of the ignored test that runs in a user namespace.
    const CHILD: &str = "root::tests::mount_namespace_child";

    /// The variable of the child process of [`CHILD`]. Its value is the directory
    /// that stands for `/run`.
    const CHILD_RUN: &str = "OSTRYA_CONTAINER_NAMESPACE_CHILD_RUN";

    /// The environment variable that turns the skip of a test that needs a
    /// user namespace into a failure.
    const REQUIRE_USERNS: &str = "OSTRYA_REQUIRE_USERNS";

    fn commit() -> Checksum {
        "0a".repeat(32).parse().unwrap()
    }

    #[test]
    fn the_mount_directory_is_named_by_the_full_checksum() {
        assert_eq!(
            mount_dir(Path::new(RUN_DIR), &commit()),
            Path::new("/run/ostrya-container").join("0a".repeat(32))
        );
    }

    /// The refusal comes before the create of a directory.
    #[test]
    fn a_mount_without_an_image_is_refused() {
        let image = DirectImage {
            commit: commit(),
            verity: Verity::Off,
            objects: OwnedFd::from(std::fs::File::open("/").unwrap()),
            image: None,
            source: ImageSource::Built,
        };
        assert_eq!(
            mount(image, Path::new("/nonexistent")).unwrap_err(),
            format!("the mount of commit {} has no image", "0a".repeat(32))
        );
    }

    /// Root in a user namespace has the privilege, so the test needs no root
    /// on the host.
    ///
    /// The child process runs a copy of the test binary in `/var/tmp`. Root of
    /// the new namespace has no privilege over the files of another user, so it
    /// cannot reach the binary below a private home directory. The program `cp`
    /// makes the copy, so this process never holds a write descriptor of the
    /// copy. A child of another thread could inherit such a descriptor, and an
    /// `exec` of the copy in that time fails with `ETXTBSY`.
    #[test]
    fn the_directory_of_the_launcher_alone_is_a_private_mount() {
        let run = std::env::temp_dir().join(format!("ostrya-container-run-{}", std::process::id()));
        std::fs::create_dir(&run).unwrap();
        // A new directory can have the set-group-ID bit of the temp directory.
        std::fs::set_permissions(&run, std::fs::Permissions::from_mode(0o700)).unwrap();
        let copy = format!("/var/tmp/ostrya-container-test-{}", std::process::id());
        let cp = Command::new("cp")
            .arg("--")
            .arg(std::env::current_exe().unwrap())
            .arg(&copy)
            .status()
            .unwrap();
        assert!(cp.success(), "cp to {copy}: {cp}");
        let out = Command::new("unshare")
            .args(["-Ur", &copy])
            .args([CHILD, "--exact", "--ignored", "--nocapture"])
            .env(CHILD_RUN, &run)
            .output();
        std::fs::remove_file(&copy).unwrap();
        std::fs::remove_dir_all(&run).unwrap();
        let refused = match &out {
            Ok(out) => String::from_utf8_lossy(&out.stderr).starts_with("unshare:"),
            Err(_) => true,
        };
        if refused {
            assert!(
                std::env::var_os(REQUIRE_USERNS).is_none(),
                "{REQUIRE_USERNS} is set and the host cannot make a user namespace: {out:?}"
            );
            eprintln!("skipped: the test needs unshare and a user namespace");
            return;
        }
        let out = out.unwrap();
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "{}\n{stdout}\n{}",
            out.status,
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// Returns the path and the propagation of each mount of the thread, in the
    /// order of the paths.
    fn mounts() -> Vec<(PathBuf, String)> {
        let mounts = std::fs::read_to_string("/proc/thread-self/mountinfo").unwrap();
        let mut mounts: Vec<_> = mounts
            .lines()
            .map(|line| {
                // The optional fields end at the field `-`.
                let (mount, _) = line.split_once(" - ").unwrap();
                let mut fields = mount.splitn(7, ' ').skip(4);
                let path = fields.next().unwrap();
                (path.into(), fields.nth(1).unwrap_or("").to_owned())
            })
            .collect();
        mounts.sort();
        mounts
    }

    /// The body of the child process of
    /// [`the_directory_of_the_launcher_alone_is_a_private_mount`]. Outside that
    /// child, the test does nothing.
    ///
    /// The thread first makes a namespace where each mount is shared and has no
    /// master, so a mount or an unmount on the host does not change the result.
    #[test]
    #[ignore = "runs in a child process with a user namespace"]
    fn mount_namespace_child() {
        let Some(run) = std::env::var_os(CHILD_RUN).map(PathBuf::from) else {
            return;
        };
        let namespace = || std::fs::read_link("/proc/thread-self/ns/mnt").unwrap();
        let old = namespace();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    ostrya_sys::unshare_mount_ns().unwrap();
                    make_all_private().unwrap();
                    dirs::ensure(&run, &[NAME], 0).unwrap();
                    mount_bind(&run, &run).unwrap();
                    let shared = MountPropagationFlags::REC | MountPropagationFlags::SHARED;
                    mount_change("/", shared).unwrap();
                    let origin = namespace();
                    let mut expected = mounts();
                    assert!(expected.iter().all(|(_, group)| !group.is_empty()));

                    enter_mount_namespace().unwrap();
                    assert_ne!(namespace(), origin);
                    isolate(&run).unwrap();
                    let own = run.join(NAME);
                    expected.push((own.clone(), String::new()));
                    expected.sort();
                    assert_eq!(mounts(), expected);

                    // The directory is a shared mount, with a mount below it.
                    let below = own.join("below");
                    std::fs::create_dir(&below).unwrap();
                    mount_bind(&below, &below).unwrap();
                    mount_change("/", shared).unwrap();
                    let mut expected = mounts();
                    isolate(&run).unwrap();
                    for (path, group) in &mut expected {
                        if path.starts_with(&own) {
                            assert!(!group.is_empty());
                            group.clear();
                        }
                    }
                    assert_eq!(mounts(), expected, "a directory that is a mount point");
                    unmount(&below, UnmountFlags::empty()).unwrap();
                    unmount(&own, UnmountFlags::empty()).unwrap();

                    let is_private = |(_, group): &(PathBuf, String)| group.is_empty();
                    mount_change("/", shared).unwrap();
                    mount_change(&run, MountPropagationFlags::PRIVATE).unwrap();
                    isolate(&run).unwrap();
                    assert!(
                        mounts().iter().all(is_private),
                        "a run that is a private mount"
                    );

                    mount_change("/", shared).unwrap();
                    let plain = run.join("plain");
                    std::fs::create_dir(&plain).unwrap();
                    dirs::ensure(&plain, &[NAME], 0).unwrap();
                    isolate(&plain).unwrap();
                    assert!(
                        mounts().iter().all(is_private),
                        "a run that is no mount point"
                    );
                })
                .join()
                .unwrap();
        });
        assert_eq!(namespace(), old);
    }
}
