//! The link arguments of the `ostrya` binary.
//!
//! On macOS the `libc` crate names `libiconv` for each build, and the binary
//! uses no item of it. `-dead_strip_dylibs` tells the linker to drop each
//! dynamic library that the binary does not use, so the binary links no
//! such library.

#![forbid(unsafe_code)]

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        println!("cargo:rustc-link-arg-bin=ostrya=-Wl,-dead_strip_dylibs");
    }
}
