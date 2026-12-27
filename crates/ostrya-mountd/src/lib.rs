#![forbid(unsafe_code)]

//! The steps before a mount: the parse of a spec, the resolution of its
//! revision, and the repository reads. The programs of `ostrya-mountd`
//! and the launcher `ostrya-container` use this library.
//!
//! - [`spec`] splits the spec `REPO:REV` into the repository path and the
//!   revision. The helper `mount.ostrya` and the launcher `ostrya-container`
//!   use it.
//! - [`prepare`] opens a repository, resolves a revision in it, and selects,
//!   opens, or builds the image of the commit. The helper `mount.ostrya` and the
//!   launcher `ostrya-container` use it.
//! - [`repo`] checks the mode of a repository, reads its verity choice, and
//!   opens or builds the image of a commit. The daemon `ostrya-mountd` and the
//!   module `prepare` use it.
//!
//! The crate is not published to crates.io, and the library has no stable API.
//!
//! The crate has content on Linux alone. On other targets it is empty.

#![cfg_attr(not(target_os = "linux"), allow(rustdoc::broken_intra_doc_links))]
#![cfg(target_os = "linux")]

pub mod prepare;
pub mod repo;
pub mod spec;
