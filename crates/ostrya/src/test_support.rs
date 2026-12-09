//! Helpers of the unit tests of the crate.

use std::path::Path;

/// Makes a FIFO at `path` with the mode 0600, which the umask reduces. A
/// failure panics.
///
/// On Linux it is one `mknodat`.
#[cfg(target_os = "linux")]
pub(crate) fn mkfifo(path: &Path) {
    rustix::fs::mknodat(
        rustix::fs::CWD,
        path,
        rustix::fs::FileType::Fifo,
        rustix::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .unwrap();
}

/// Makes a FIFO at `path` with the mode 0600. A failure panics.
///
/// `rustix` gives no `mknodat` and no `mkfifo` on macOS, so the function runs
/// `/usr/bin/mkfifo`.
#[cfg(target_os = "macos")]
pub(crate) fn mkfifo(path: &Path) {
    let status = std::process::Command::new("/usr/bin/mkfifo")
        .args(["-m", "600", "--"])
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success(), "mkfifo {} gives {status}", path.display());
}
