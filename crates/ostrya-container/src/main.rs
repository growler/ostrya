#![forbid(unsafe_code)]

//! `ostrya-container`, the launcher of a commit as a container.
//!
//! The launcher works on Linux alone. On other targets, the program writes a
//! message to standard error and exits with status 125.

use std::io::Write;
use std::process::ExitCode;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{FileType, fstat};

/// The name of the launcher in each message.
const NAME: &str = "ostrya-container";

/// Writes `text` to standard error, with the name of the launcher.
///
/// If the write fails, the exit status alone reports the failure. A failed `exec`
/// of the standard library sets SIGPIPE to its default action, so a write that
/// gets EPIPE then ends the launcher with that signal. The function thus writes
/// nothing if standard error is a pipe with no reader, a Unix socket whose peer
/// is closed, or a TCP socket whose connection is reset.
///
/// The peer of a TCP socket can be closed with no reset. The first data then
/// gets no error, and the reset is the answer to it. The function writes the line
/// with one call, so that no second write gets EPIPE.
///
/// The signal stays possible in these cases:
///
/// - The reader goes away between the poll and the end of the write.
/// - The peer of a Unix socket closed its read side alone.
/// - The reset of a TCP connection arrives between the poll and the end of the
///   write. It is the answer to an earlier message, or to the first part of a
///   line that is too large for one write.
fn report(text: &str) {
    let stderr = std::io::stderr();
    // The poll of another file, such as a device, can also give an error.
    let can_signal = fstat(&stderr).is_ok_and(|stat| {
        let file_type = FileType::from_raw_mode(stat.st_mode);
        matches!(file_type, FileType::Fifo | FileType::Socket)
    });
    let mut fds = [PollFd::new(&stderr, PollFlags::empty())];
    let polled = poll(&mut fds, Some(&Timespec::default()));
    let gone = PollFlags::ERR | PollFlags::HUP;
    if can_signal && polled.is_ok() && fds[0].revents().intersects(gone) {
        return;
    }
    let line = format!("{NAME}: {text}\n");
    let _ = (&stderr).write_all(line.as_bytes());
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    use ostrya_container_launcher::args::{ArgsError, FAILURE_STATUS, parse};
    use ostrya_container_launcher::launch::launch;

    let args = match parse(std::env::args_os()) {
        Ok(args) => args,
        Err(error) => {
            let mut status = error.status();
            match error {
                ArgsError::Clap(error) => {
                    // Standard output has a buffer, so the flush can give the
                    // error of the write.
                    let printed = error.print().and_then(|()| std::io::stdout().flush());
                    if printed.is_err() {
                        status = FAILURE_STATUS;
                    }
                }
                ArgsError::Usage(text) => report(&text),
            }
            return ExitCode::from(status);
        }
    };
    let Err(text) = launch(&args);
    report(&text);
    ExitCode::from(FAILURE_STATUS)
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    report("this program runs on Linux alone");
    ExitCode::from(125)
}
