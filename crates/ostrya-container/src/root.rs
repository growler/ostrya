//! The mount of a commit for a root caller.
//!
//! The launcher mounts in its own process, in a mount namespace that it does
//! not share, and the engine takes its place in that namespace. The mount goes
//! away with the last process of the namespace.
//!
//! A mount namespace belongs to a thread. The launcher does these steps in one
//! thread, in this order:
//!
//! 1. [`enter_private_namespace`].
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
use rustix::mount::{MountPropagationFlags, mount_change};

use crate::dirs;

/// The directory that holds the directory `ostrya-container` of the launcher.
pub const RUN_DIR: &str = "/run";

/// The directory of the launcher, which holds one directory for each commit.
const NAME: &str = "ostrya-container";

/// Returns the directory where [`mount`] mounts `commit`:
/// `<run>/ostrya-container/<commit>`.
///
/// `run` is [`RUN_DIR`] in the launcher.
pub fn mount_dir(run: &Path, commit: &Checksum) -> PathBuf {
    run.join(NAME).join(commit.to_hex())
}

/// Gives the calling thread its own mount namespace, and makes each mount in it
/// private.
///
/// A later mount of the thread then stays in the namespace, and a later mount
/// or unmount outside the namespace does not change it.
///
/// Call the function before the process starts another thread. A thread that
/// exists stays in the old namespace, and a mount that it makes appears on the
/// host.
///
/// # Errors
///
/// The text for the user, if the caller is not root, or if the root directory
/// of the process is not a mount point. If the second step fails, the thread
/// stays in the new namespace, and its mounts keep their propagation.
pub fn enter_private_namespace() -> Result<(), String> {
    ostrya_sys::unshare_mount_ns().map_err(|e| format!("unshare the mount namespace: {e}"))?;
    mount_change(
        "/",
        MountPropagationFlags::REC | MountPropagationFlags::PRIVATE,
    )
    .map_err(|e| format!("make the mounts of the new mount namespace private: {e}"))
}

/// Creates and checks the directories of the launcher below `run`, and mounts
/// `image` read-only on [`mount_dir`]. The source label of the mount is the
/// checksum of the commit.
///
/// The directories must have the owner root and the mode 0700, as
/// [`dirs::ensure`] describes.
///
/// The function blocks until the mount is in place. It must run in the thread
/// that called [`enter_private_namespace`]. A thread of a blocking pool can be
/// in another mount namespace, and the mount then appears on the host.
///
/// The function closes each descriptor of `image`. After a failure, no mount
/// and no loop device stays. The directories stay after a failure and after a
/// success, because another launcher can use them at the same time.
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

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;
    use std::process::Command;

    use ostrya_mount::Verity;
    use ostrya_mountd_shared::prepare::ImageSource;

    use super::*;

    /// The name of the ignored test that runs in a user namespace.
    const CHILD: &str = "root::tests::private_namespace_child";

    /// The variable that marks the child process of [`CHILD`].
    const MARKER: &str = "OSTRYA_CONTAINER_NAMESPACE_CHILD";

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
    #[test]
    fn the_namespace_of_the_thread_is_new_and_has_private_mounts() {
        let out = Command::new("unshare")
            .arg("-Ur")
            .arg(std::env::current_exe().unwrap())
            .args([CHILD, "--exact", "--ignored", "--nocapture"])
            .env(MARKER, "1")
            .output();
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

    /// The body of the child process of
    /// [`the_namespace_of_the_thread_is_new_and_has_private_mounts`]. Outside
    /// that child, the test does nothing.
    ///
    /// The thread first makes a namespace where each mount is shared, so the
    /// result does not depend on the propagation of the mounts of the host.
    #[test]
    #[ignore = "runs in a child process with a user namespace"]
    fn private_namespace_child() {
        if std::env::var_os(MARKER).is_none() {
            return;
        }
        let namespace = || std::fs::read_link("/proc/thread-self/ns/mnt").unwrap();
        let old = namespace();
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    ostrya_sys::unshare_mount_ns().unwrap();
                    let shared = MountPropagationFlags::REC | MountPropagationFlags::SHARED;
                    mount_change("/", shared).unwrap();
                    let origin = namespace();

                    enter_private_namespace().unwrap();
                    assert_ne!(namespace(), origin);
                    let mounts = std::fs::read_to_string("/proc/thread-self/mountinfo").unwrap();
                    assert!(!mounts.is_empty());
                    for line in mounts.lines() {
                        // The optional fields end at the field `-`.
                        let propagation = line.split(' ').skip(6).take_while(|f| *f != "-");
                        assert_eq!(propagation.count(), 0, "{line}");
                    }
                })
                .join()
                .unwrap();
        });
        assert_eq!(namespace(), old);
    }
}
