//! The platform rules of the names in the repository layout.
//!
//! The names of the delta directories and of the delta index files hold a
//! checksum. The format writes it in modified base64, which holds upper and
//! lower case letters. A volume that folds case, as the default volume of
//! macOS does, holds `deltas/Ab/` and `deltas/aB/` as one directory. On
//! macOS these names thus hold the checksum in lowercase hex.
//!
//! On such a volume, a ref name can also find an entry of another name, for
//! example `refs/heads/Foo` for the ref `foo`. On macOS a commit thus checks
//! the stored names of its ref paths before it writes a ref.

/// `true` where the names of the delta directories and of the delta index
/// files hold each checksum in lowercase hex. Where it is `false`, they hold
/// it in modified base64, as the format states.
pub(crate) const HEX_DELTA_NAMES: bool = cfg!(target_os = "macos");

/// `true` where the volume can fold names: two names that differ only in
/// letter case or in Unicode normalization can find one entry. Where it is
/// `true`, a commit and a removal of refs check the stored name of each
/// existing entry of each ref path before they write or remove a ref. Where
/// it is `false`, the check makes no call.
pub(crate) const PRECHECK_REF_NAMES: bool = cfg!(target_os = "macos");
