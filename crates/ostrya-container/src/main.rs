#![forbid(unsafe_code)]

//! `ostrya-container`, the launcher of a commit as a container.
//!
//! The launcher works on Linux alone. On other targets, the program writes a
//! message to standard error and exits with status 125.

use std::io::Write;
use std::process::ExitCode;

/// The name of the launcher in each message.
const NAME: &str = "ostrya-container";

/// Writes `text` to standard error, with the name of the launcher.
///
/// If the write fails, the exit status alone reports the failure.
fn report(text: &str) {
    let _ = writeln!(std::io::stderr(), "{NAME}: {text}");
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
