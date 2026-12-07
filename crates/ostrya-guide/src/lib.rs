//! The Rust examples of the library guide.
//!
//! Each item below takes one page of the library guide as its doc, so
//! `cargo test --doc -p ostrya-guide` compiles each Rust block of the page.
//! The crate has no other content.

#![forbid(unsafe_code)]

/// The page "Library guide".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/index.md")]
pub struct Index;

/// The page "Read a repository".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/read.md")]
pub struct Read;

/// The page "Write a repository".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/write.md")]
pub struct Write;

/// The page "Check out and export".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/checkout.md")]
pub struct Checkout;

/// The page "Pull, push, and serve".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/transfer.md")]
pub struct Transfer;

/// The page "Sign and verify".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/signing.md")]
pub struct Signing;

/// The page "Runtime, cancellation, and errors".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/runtime.md")]
pub struct Runtime;

/// The page "The crates".
#[cfg(doctest)]
#[doc = include_str!("../../../docs/en/library/crates.md")]
pub struct Crates;
