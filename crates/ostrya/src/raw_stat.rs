//! Conversions between the fields of `rustix::fs::Stat` and the fixed-width
//! integers of the crate.
//!
//! The width of `mode_t` and `dev_t` changes with the platform. On Linux,
//! `mode_t` is `u32` and `dev_t` is `u64`. On macOS, `mode_t` is `u16` and
//! `dev_t` is `i32`. The crate keeps a mode as `u32` and a device number as
//! `u64` on each platform.

use rustix::fs::{Dev, Mode, RawMode};

/// Returns the `st_mode` value `mode` as a `u32`.
#[cfg(target_os = "linux")]
pub(crate) fn mode_u32(mode: RawMode) -> u32 {
    mode
}

/// Returns the `st_mode` value `mode` as a `u32`.
#[cfg(target_os = "macos")]
pub(crate) fn mode_u32(mode: RawMode) -> u32 {
    u32::from(mode)
}

/// Returns the device number `dev` as a `u64`.
#[cfg(target_os = "linux")]
pub(crate) fn dev_u64(dev: Dev) -> u64 {
    dev
}

/// Returns the device number `dev` as a `u64`. The value is zero-extended
/// from the 32 bits of `dev_t`, so a negative `dev_t` gives a value below
/// 2^32.
#[cfg(target_os = "macos")]
pub(crate) fn dev_u64(dev: Dev) -> u64 {
    u64::from(dev.cast_unsigned())
}

/// Returns the mode `mode` as a `Mode`. `Mode::from_raw_mode` removes the
/// file-type bits and keeps each other bit.
#[cfg(target_os = "linux")]
pub(crate) const fn mode_from_u32(mode: u32) -> Mode {
    Mode::from_raw_mode(mode)
}

/// Returns the mode `mode` as a `Mode`.
///
/// `mode_t` has 16 bits, so the cast to `u16` removes the bits 16 to 31.
/// `Mode::from_raw_mode` then removes the file-type bits, so the result
/// holds the bits `0o7777` alone. Each caller gives a value with no bit
/// above `0o7777`, so this body and the Linux body give the same result.
#[cfg(target_os = "macos")]
pub(crate) const fn mode_from_u32(mode: u32) -> Mode {
    Mode::from_raw_mode(mode as u16)
}
