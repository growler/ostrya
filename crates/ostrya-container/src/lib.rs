#![forbid(unsafe_code)]

//! The parts of `ostrya-container`, the launcher of a commit as a container
//! with `podman run` or `systemd-nspawn`. The package has no program at
//! present. It holds the parser of the command line, the checks before a mount,
//! the arguments of Podman, the directories of the launcher, the mount of a
//! root caller, the search for the namespaces of rootless Podman, and the mount
//! of a user who is not root.
//!
//! - [`args`] parses the command line into the options of the launcher, the
//!   engine and its options, the spec, and the command of the container.
//! - [`checks`] refuses an engine that the caller cannot use, a caller outside
//!   the initial user namespace, and an image for another platform.
//! - [`argv`] makes the arguments of `podman run` from the command line and the
//!   OCI image configuration.
//! - [`dirs`] creates and checks the directories of the launcher.
//! - [`namespaces`] finds the namespaces that rootless Podman runs a container
//!   in.
//! - [`root`] gives the calling thread a private mount namespace, and mounts a
//!   commit in it.
//! - [`rootless`] selects the mount directory of rootless Podman, and asks the
//!   mount daemon for the mount.
//!
//! The package is not published, and the library has no stable API.
//!
//! The crate has content on Linux alone. On other targets it is empty.

#![cfg_attr(not(target_os = "linux"), allow(rustdoc::broken_intra_doc_links))]
#![cfg(target_os = "linux")]

pub mod args;
pub mod argv;
pub mod checks;
pub mod dirs;
pub mod namespaces;
pub mod root;
pub mod rootless;
