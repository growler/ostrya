#![forbid(unsafe_code)]

//! The parts of `ostrya-container`, the launcher of a commit as a container
//! with `podman run` or `systemd-nspawn`. The program parses the command line
//! and calls [`launch::launch`].
//!
//! - [`launch`] does the steps from the parsed command line to the start of
//!   the engine.
//! - [`args`] parses the command line into the options of the launcher, the
//!   engine and its options, the spec, and the command of the container.
//! - [`checks`] refuses an engine that the caller cannot use, a caller outside
//!   the initial user namespace, and an image for another platform.
//! - [`argv`] makes the arguments of `podman run` and of `systemd-nspawn` from
//!   the command line and the OCI image configuration.
//! - [`dirs`] creates and checks the directories of the launcher.
//! - [`namespaces`] finds the namespaces that rootless Podman runs a container
//!   in.
//! - [`root`] gives the calling thread its own mount namespace, and mounts a
//!   commit in it.
//! - [`rootless`] selects the mount directory of rootless Podman, and asks the
//!   mount daemon for the mount.
//!
//! The crate is not published to crates.io, and the library has no stable API.
//!
//! The crate has content on Linux alone. On other targets it is empty.

#![cfg_attr(not(target_os = "linux"), allow(rustdoc::broken_intra_doc_links))]
#![cfg(target_os = "linux")]

pub mod args;
pub mod argv;
pub mod checks;
pub mod dirs;
pub mod launch;
#[cfg(test)]
#[path = "../../ostrya-mountd/src/man.rs"]
mod man;
pub mod namespaces;
pub mod root;
pub mod rootless;
