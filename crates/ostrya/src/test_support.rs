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

/// A file flag of a file, such as `uchg`, that the drop clears.
#[cfg(target_os = "macos")]
pub(crate) struct FileFlag {
    /// The path of the file.
    path: std::path::PathBuf,
    /// The name of the flag.
    flag: &'static str,
}

#[cfg(target_os = "macos")]
impl FileFlag {
    /// Sets the file flag `flag` on the file at `path`. A failure panics.
    ///
    /// `rustix` gives no `chflags` on macOS, so the function runs
    /// `/usr/bin/chflags`.
    pub(crate) fn set(path: &Path, flag: &'static str) -> FileFlag {
        let status = std::process::Command::new("/usr/bin/chflags")
            .arg(flag)
            .arg(path)
            .status()
            .unwrap();
        assert!(
            status.success(),
            "chflags {flag} {} gives {status}",
            path.display()
        );
        FileFlag {
            path: path.to_owned(),
            flag,
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for FileFlag {
    /// Clears the flag, also when the test panics, so that the removal of the
    /// test directory can remove the file. A failure does not panic, so that
    /// it does not stop a panic that unwinds.
    fn drop(&mut self) {
        let _ = std::process::Command::new("/usr/bin/chflags")
            .arg(format!("no{}", self.flag))
            .arg(&self.path)
            .status();
    }
}
