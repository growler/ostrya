//! The platform form of the names in the repository layout.
//!
//! The names of the delta directories and of the delta index files hold a
//! checksum. The format writes it in modified base64, which holds upper and
//! lower case letters. A volume that folds case, as the default volume of
//! macOS does, holds `deltas/Ab/` and `deltas/aB/` as one directory. On
//! macOS these names thus hold the checksum in lowercase hex.

/// `true` where the names of the delta directories and of the delta index
/// files hold each checksum in lowercase hex. Where it is `false`, they hold
/// it in modified base64, as the format states.
pub(crate) const HEX_DELTA_NAMES: bool = cfg!(target_os = "macos");
