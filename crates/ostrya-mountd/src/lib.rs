#![forbid(unsafe_code)]

//! The repository reads that the two programs of `ostrya-mountd` share.
//!
//! The daemon `ostrya-mountd` and the helper `mount.ostrya` use the module
//! [`repo`] to check the mode of a repository, to read its verity choice, and
//! to open or build the image of a commit.
//!
//! The package is not published, and the library has no stable API.
//!
//! The crate has content on Linux alone. On other targets it is empty.

#![cfg_attr(not(target_os = "linux"), allow(rustdoc::broken_intra_doc_links))]
#![cfg(target_os = "linux")]

pub mod repo;
