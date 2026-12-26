//! The parse of the command line.
//!
//! ```text
//! ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]
//! ostrya-container [OPTIONS] nspawn [NSPAWN OPTIONS] -D SPEC [COMMAND...]
//! ```
//!
//! The launcher reads its own options before the engine alone. It does not
//! interpret the options of the engine. The first word that is exactly
//! `--rootfs` (Podman) or `-D` (nspawn) ends these options, also where the
//! engine reads that word as the value of an option. The next word is SPEC.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use clap::Parser;
use ostrya_mountd_shared::spec::parse_spec;

/// The exit status of each failure of the launcher.
pub const FAILURE_STATUS: u8 = 125;

/// The program that runs the container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Engine {
    /// `podman run`.
    Podman,
    /// `systemd-nspawn`.
    Nspawn,
}

/// The parsed command line.
///
/// The words of the engine and of the container keep their bytes, their order,
/// and their count.
#[derive(Debug, PartialEq, Eq)]
pub struct LaunchArgs {
    /// The program and the first arguments that replace those of the image.
    /// `None` without `--entrypoint`. An empty vector clears the entrypoint of
    /// the image.
    pub entrypoint: Option<Vec<String>>,
    /// `--no-volumes`: the launcher gives the engine no volume of the image.
    pub no_volumes: bool,
    /// The engine.
    pub engine: Engine,
    /// The options of the engine: the words before `--rootfs` or `-D`.
    pub options: Vec<OsString>,
    /// The path of the repository.
    pub repo: PathBuf,
    /// The revision, which is not parsed.
    pub rev: String,
    /// The mount option after the last colon of the spec, with no colon: `O`,
    /// `idmap`, or `idmap=MAP`. Podman alone has one. MAP is not checked.
    pub suffix: Option<String>,
    /// The words after the spec.
    pub args: Vec<OsString>,
}

/// The reason why [`parse`] returns no arguments.
#[derive(Debug)]
pub enum ArgsError {
    /// Help, the version, or an error of the option parser. The caller prints
    /// it.
    Clap(clap::Error),
    /// The launcher refused the command line. The value is the text for the
    /// user.
    Usage(String),
}

impl ArgsError {
    /// Returns the exit status of the launcher: 0 for help and the version,
    /// and [`FAILURE_STATUS`] for each refusal.
    ///
    /// The status 0 applies only if the caller can write the text to standard
    /// output. If the write fails, the status is [`FAILURE_STATUS`].
    pub fn status(&self) -> u8 {
        match self {
            ArgsError::Clap(e) if !e.use_stderr() => 0,
            _ => FAILURE_STATUS,
        }
    }
}

/// Run a commit of an ostree repository as a container.
///
/// The launcher mounts the commit as a read-only composefs tree, and then
/// starts `podman run` or `systemd-nspawn` with the mount as the root of the
/// container. The attachment `oci/config` of the commit gives the defaults of
/// the container.
///
/// The engine takes the place of the launcher. The exit status is that of the
/// engine.
#[derive(Debug, Parser)]
#[command(
    name = "ostrya-container",
    version,
    override_usage = "ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]\n       \
                      ostrya-container [OPTIONS] nspawn [NSPAWN OPTIONS] -D SPEC [COMMAND...]"
)]
struct Cli {
    /// Replace the entrypoint of the image and clear its default arguments.
    /// VALUE is the name of a program or a JSON array of strings. An empty
    /// VALUE clears the entrypoint.
    #[arg(long, value_name = "VALUE", require_equals = true)]
    entrypoint: Option<OsString>,
    /// Do not make the volumes of the image.
    #[arg(long)]
    no_volumes: bool,
    /// The engine, which is `podman run` or `nspawn`, and its arguments.
    ///
    /// For `podman run`, the words between `run` and `--rootfs` are options of
    /// `podman run`. The word after `--rootfs` is SPEC, in the form REPO:REV or
    /// REPO:REV:OPTION. For `nspawn`, the words before `-D` are options of
    /// `systemd-nspawn`. The word after `-D` is SPEC, in the form REPO:REV. The
    /// words after SPEC are the command and the arguments of the container.
    // The first word of a trailing argument ends the options of the launcher.
    #[arg(value_name = "ENGINE", required = true, trailing_var_arg = true)]
    command: Vec<OsString>,
}

/// Parses the command line, which starts with the name of the program.
///
/// The call opens no repository. For Podman, it splits the mount option from
/// the end of the spec.
pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<LaunchArgs, ArgsError> {
    let cli = Cli::try_parse_from(args).map_err(ArgsError::Clap)?;
    launch_args(cli).map_err(ArgsError::Usage)
}

fn launch_args(cli: Cli) -> Result<LaunchArgs, String> {
    let mut words = cli.command.into_iter();
    let name = words.next().unwrap_or_default();
    let (engine, command, delimiter) = if name == "podman" {
        match words.next() {
            Some(word) if word == "run" => {}
            Some(word) => {
                return Err(format!(
                    "podman {} is not supported: the launcher supports podman run alone, \
                     with run directly after podman",
                    word.display()
                ));
            }
            None => return Err("podman has no subcommand: give podman run".to_owned()),
        }
        (Engine::Podman, "podman run", "--rootfs")
    } else if name == "nspawn" {
        (Engine::Nspawn, "nspawn", "-D")
    } else {
        return Err(format!(
            "the engine {} is not supported: give podman run or nspawn",
            name.display()
        ));
    };

    let mut options: Vec<OsString> = words.collect();
    let Some(at) = options.iter().position(|word| word == delimiter) else {
        return Err(format!(
            "{command} has no {delimiter} SPEC: give {delimiter} and SPEC as two arguments"
        ));
    };
    let mut rest = options.split_off(at).into_iter().skip(1);
    let Some(spec) = rest.next() else {
        return Err(format!("{delimiter} has no SPEC after it"));
    };

    let (repo, mut rev) = parse_spec(&spec)?;
    let mut suffix = None;
    if engine == Engine::Podman
        && let Some((head, tail)) = split_suffix(&rev)
    {
        if head.is_empty() {
            return Err(format!(
                "the spec {} has no revision before the suffix :{tail}",
                spec.display()
            ));
        }
        suffix = Some(tail.to_owned());
        rev = head.to_owned();
    }

    Ok(LaunchArgs {
        entrypoint: cli
            .entrypoint
            .as_deref()
            .map(parse_entrypoint)
            .transpose()?,
        no_volumes: cli.no_volumes,
        engine,
        options,
        repo,
        rev,
        suffix,
        args: rest.collect(),
    })
}

/// Splits the mount option of Podman from the end of the text after the
/// repository path. Returns `None` if the last part is no mount option, as in
/// `origin:main`.
///
/// The split comes before each parse of the revision, because a mapping can
/// hold the `#` that separates the steps of a revision.
fn split_suffix(rev: &str) -> Option<(&str, &str)> {
    rev.rsplit_once(':')
        .filter(|(_, tail)| *tail == "O" || *tail == "idmap" || tail.starts_with("idmap="))
}

/// Reads the value of `--entrypoint`: nothing, a JSON array of strings, or the
/// name of one program.
fn parse_entrypoint(value: &OsStr) -> Result<Vec<String>, String> {
    let Some(value) = value.to_str() else {
        return Err("the value of --entrypoint is not UTF-8".to_owned());
    };
    if value.is_empty() {
        return Ok(Vec::new());
    }
    if value.starts_with('[') {
        return serde_json::from_str(value).map_err(|e| {
            format!(
                "the value of --entrypoint starts with [ and is not a JSON array of strings: {e}"
            )
        });
    }
    Ok(vec![value.to_owned()])
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;

    use clap::CommandFactory;
    use clap::error::ErrorKind;

    use super::*;

    const USAGE: &str = "\
Usage: ostrya-container [OPTIONS] podman run [PODMAN OPTIONS] --rootfs SPEC [COMMAND...]
       ostrya-container [OPTIONS] nspawn [NSPAWN OPTIONS] -D SPEC [COMMAND...]
";
    const NO_ROOTFS: &str =
        "podman run has no --rootfs SPEC: give --rootfs and SPEC as two arguments";
    const NO_DIRECTORY: &str = "nspawn has no -D SPEC: give -D and SPEC as two arguments";

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    fn bytes(words: &[&[u8]]) -> Vec<OsString> {
        words
            .iter()
            .map(|word| OsStr::from_bytes(word).to_owned())
            .collect()
    }

    /// Parses the words that follow the name of the program.
    fn parse_words(line: Vec<OsString>) -> Result<LaunchArgs, ArgsError> {
        parse(std::iter::once(OsString::from("ostrya-container")).chain(line))
    }

    fn accept(line: &[&str]) -> LaunchArgs {
        parse_words(words(line)).unwrap_or_else(|e| panic!("{line:?}: {e:?}"))
    }

    /// Returns the error of a refused line, and checks its status.
    fn error(line: Vec<OsString>, status: u8) -> ArgsError {
        let e = parse_words(line.clone()).expect_err(&format!("{line:?}"));
        assert_eq!(e.status(), status, "{line:?}");
        e
    }

    fn usage(line: Vec<OsString>) -> String {
        match error(line, 125) {
            ArgsError::Usage(text) => text,
            ArgsError::Clap(e) => panic!("{e:?}"),
        }
    }

    fn refuse(line: &[&str], text: &str) {
        assert_eq!(usage(words(line)), text, "{line:?}");
    }

    /// Checks the kind of an error of the option parser, and returns its text.
    fn clap_error(line: &[&str], kind: ErrorKind, status: u8) -> String {
        match error(words(line), status) {
            ArgsError::Clap(e) => {
                assert_eq!(e.kind(), kind, "{line:?}");
                e.to_string()
            }
            ArgsError::Usage(text) => panic!("{line:?}: {text}"),
        }
    }

    /// Parses one spec in the Podman form, and returns the revision and the
    /// mount option.
    fn podman_spec(spec: &str) -> (String, Option<String>) {
        let parsed = accept(&["podman", "run", "--rootfs", spec]);
        assert_eq!(parsed.repo, Path::new("repo"), "{spec}");
        (parsed.rev, parsed.suffix)
    }

    /// Makes a line with one value of `--entrypoint`.
    fn entrypoint_line(value: &[u8]) -> Vec<OsString> {
        let option = [b"--entrypoint=", value].concat();
        bytes(&[&option, b"podman", b"run", b"--rootfs", b"repo:main"])
    }

    #[test]
    fn a_full_podman_line_parses() {
        assert_eq!(
            accept(&[
                "--no-volumes",
                "--entrypoint=sh",
                "podman",
                "run",
                "--rm",
                "--name=web",
                "--rootfs",
                "/srv/repo:host/main#container/web:O",
                "-c",
                "true",
            ]),
            LaunchArgs {
                entrypoint: Some(vec!["sh".to_owned()]),
                no_volumes: true,
                engine: Engine::Podman,
                options: words(&["--rm", "--name=web"]),
                repo: PathBuf::from("/srv/repo"),
                rev: "host/main#container/web".to_owned(),
                suffix: Some("O".to_owned()),
                args: words(&["-c", "true"]),
            }
        );
    }

    #[test]
    fn a_full_nspawn_line_parses() {
        assert_eq!(
            accept(&["nspawn", "-q", "-D", "/srv/repo:host/main#web", "ls", "-l"]),
            LaunchArgs {
                entrypoint: None,
                no_volumes: false,
                engine: Engine::Nspawn,
                options: words(&["-q"]),
                repo: PathBuf::from("/srv/repo"),
                rev: "host/main#web".to_owned(),
                suffix: None,
                args: words(&["ls", "-l"]),
            }
        );
    }

    #[test]
    fn launcher_options_are_read_before_the_engine_alone() {
        let run = ["podman", "run", "--rootfs", "repo:main"];
        for options in [
            ["--no-volumes", "--entrypoint=x"],
            ["--entrypoint=x", "--no-volumes"],
        ] {
            let parsed = accept(&[&options[..], &run[..]].concat());
            assert_eq!(parsed.entrypoint, Some(vec!["x".to_owned()]));
            assert!(parsed.no_volumes);
        }

        let parsed = accept(&run);
        assert_eq!(parsed.entrypoint, None);
        assert!(!parsed.no_volumes);

        let given = ["--no-volumes", "--entrypoint=y", "--help", "--version"];
        let parsed = accept(&[&["podman", "run"], &given[..], &["--rootfs", "repo:main"]].concat());
        assert_eq!(parsed.entrypoint, None);
        assert!(!parsed.no_volumes);
        assert_eq!(parsed.options, words(&given));

        let parsed = accept(&[&run[..], &given[..]].concat());
        assert_eq!(parsed.entrypoint, None);
        assert!(!parsed.no_volumes);
        assert_eq!(parsed.args, words(&given));

        // The word that ends the options of the launcher.
        let parsed = accept(&[&["--no-volumes", "--"], &run[..]].concat());
        assert!(parsed.no_volumes);
        assert_eq!(parsed.engine, Engine::Podman);
        refuse(
            &[&["--", "--no-volumes"], &run[..]].concat(),
            "the engine --no-volumes is not supported: give podman run or nspawn",
        );
    }

    #[test]
    fn a_wrong_launcher_option_is_refused() {
        let run = ["podman", "run", "--rootfs", "repo:main"];
        for (options, kind) in [
            (&["--bogus"][..], ErrorKind::UnknownArgument),
            (&["-x"], ErrorKind::UnknownArgument),
            // The two options have no short form.
            (&["-n"], ErrorKind::UnknownArgument),
            (&["-e"], ErrorKind::UnknownArgument),
            (&["--rootfs"], ErrorKind::UnknownArgument),
            // An abbreviated option is unknown.
            (&["--no-vol"], ErrorKind::UnknownArgument),
            (&["--no-volumes=1"], ErrorKind::TooManyValues),
            (
                &["--no-volumes", "--no-volumes"],
                ErrorKind::ArgumentConflict,
            ),
            (
                &["--entrypoint=a", "--entrypoint=b"],
                ErrorKind::ArgumentConflict,
            ),
            // The value is part of the word, so `podman` is never the value.
            (&["--entrypoint"], ErrorKind::NoEquals),
            (&["--entrypoint", "sh"], ErrorKind::NoEquals),
        ] {
            clap_error(&[options, &run[..]].concat(), kind, 125);
        }
        let text = clap_error(&["--bogus"], ErrorKind::UnknownArgument, 125);
        assert!(text.contains(USAGE), "{text}");
        clap_error(&[], ErrorKind::MissingRequiredArgument, 125);
        clap_error(&["--no-volumes"], ErrorKind::MissingRequiredArgument, 125);
        clap_error(&["--"], ErrorKind::MissingRequiredArgument, 125);

        let e = parse([]).unwrap_err();
        assert_eq!(e.status(), 125);
        assert!(
            matches!(&e, ArgsError::Clap(e) if e.kind() == ErrorKind::MissingRequiredArgument),
            "{e:?}"
        );
    }

    /// The committed page `ostrya-container.1` is the page that the `clap`
    /// definition renders.
    #[test]
    fn man_page_matches_the_committed_file() {
        crate::man::assert_page_matches(Cli::command(), "ostrya-container", "1");
    }

    #[test]
    fn help_and_version_have_status_0() {
        for line in [&["--help"][..], &["-h"], &["--help", "podman", "create"]] {
            let text = clap_error(line, ErrorKind::DisplayHelp, 0);
            for part in [USAGE, "--entrypoint=<VALUE>", "--no-volumes"] {
                assert!(text.contains(part), "{line:?}: {text}");
            }
        }
        for line in ["--version", "-V"] {
            assert_eq!(
                clap_error(&[line], ErrorKind::DisplayVersion, 0),
                concat!("ostrya-container ", env!("CARGO_PKG_VERSION"), "\n")
            );
        }
    }

    #[test]
    fn an_unknown_engine_is_refused() {
        for name in [
            "docker",
            "Podman",
            "/usr/bin/podman",
            "systemd-nspawn",
            "help",
            "-",
            "",
        ] {
            refuse(
                &[name, "run", "--rootfs", "repo:main"],
                &format!("the engine {name} is not supported: give podman run or nspawn"),
            );
        }
        assert_eq!(
            usage(bytes(&[b"\xff"])),
            "the engine \u{fffd} is not supported: give podman run or nspawn"
        );
    }

    #[test]
    fn a_podman_subcommand_other_than_run_is_refused() {
        refuse(&["podman"], "podman has no subcommand: give podman run");
        for word in [
            "create",
            "start",
            "restart",
            "exec",
            "unshare",
            "runx",
            "Run",
            "",
            "--help",
            "--log-level=debug",
            "--no-volumes",
            "--rootfs",
        ] {
            refuse(
                &["podman", word, "run", "--rootfs", "repo:main"],
                &format!(
                    "podman {word} is not supported: the launcher supports podman run alone, \
                     with run directly after podman"
                ),
            );
        }
    }

    #[test]
    fn a_line_with_no_delimiter_is_refused() {
        for rest in [
            &[][..],
            &["--help"],
            &["--rm", "image"],
            &["--rootfs=repo:main"],
            &["-D", "repo:main"],
        ] {
            refuse(&[&["podman", "run"], rest].concat(), NO_ROOTFS);
        }
        for rest in [
            &[][..],
            &["-Drepo:main"],
            &["-qD", "repo:main"],
            &["--directory=repo:main"],
            &["--directory", "repo:main"],
            &["--rootfs", "repo:main"],
        ] {
            refuse(&[&["nspawn"], rest].concat(), NO_DIRECTORY);
        }
    }

    #[test]
    fn the_word_after_the_first_delimiter_is_the_spec() {
        for (line, options, args) in [
            (
                &[
                    "podman",
                    "run",
                    "--rootfs=true",
                    "--name=--rootfs",
                    "--rootfs",
                    "repo:main",
                ][..],
                &["--rootfs=true", "--name=--rootfs"][..],
                &[][..],
            ),
            (
                &[
                    "podman",
                    "run",
                    "--rootfs",
                    "repo:main",
                    "--rootfs",
                    "other:x",
                ],
                &[],
                &["--rootfs", "other:x"],
            ),
            (
                &["podman", "run", "--", "--rootfs", "repo:main"],
                &["--"],
                &[],
            ),
            (
                &["podman", "run", "-D", "x", "--rootfs", "repo:main"],
                &["-D", "x"],
                &[],
            ),
            (
                &["nspawn", "run", "-D", "repo:main", "-D", "other:x"],
                &["run"],
                &["-D", "other:x"],
            ),
            (
                &["nspawn", "--rootfs", "x", "-D", "repo:main"],
                &["--rootfs", "x"],
                &[],
            ),
        ] {
            let parsed = accept(line);
            assert_eq!(parsed.repo, Path::new("repo"), "{line:?}");
            assert_eq!(parsed.rev, "main", "{line:?}");
            assert_eq!(parsed.options, words(options), "{line:?}");
            assert_eq!(parsed.args, words(args), "{line:?}");
        }
    }

    #[test]
    fn a_missing_or_wrong_spec_is_refused() {
        for (line, text) in [
            (
                &["podman", "run", "--rm", "--rootfs"][..],
                "--rootfs has no SPEC after it",
            ),
            (&["nspawn", "-D"], "-D has no SPEC after it"),
            (
                &["podman", "run", "--rootfs", "--rootfs", "repo:main"],
                "the spec --rootfs has no colon: give REPO:REV",
            ),
        ] {
            refuse(line, text);
        }
        let spec = b"repo:main:idmap=\xff";
        assert_eq!(
            usage(bytes(&[b"podman", b"run", b"--rootfs", spec])),
            "the revision of the spec repo:main:idmap=\u{fffd} is not UTF-8"
        );
    }

    #[test]
    fn the_words_of_the_engine_and_of_the_container_keep_their_bytes() {
        let options: &[&[u8]] = &[b"--env", b"", b"--name=\xff", b"a b", b"\xff"];
        let args: &[&[u8]] = &[b"", b"--", b"--flag", b"\xff", b"a b", b"a\0b", b""];
        for (engine, delimiter) in [
            (&[&b"podman"[..], b"run"][..], &b"--rootfs"[..]),
            (&[b"nspawn"], b"-D"),
        ] {
            let spec: &[u8] = b"/srv/\xff:main";
            let line = [engine, options, &[delimiter, spec], args].concat();
            let parsed = parse_words(bytes(&line)).unwrap();
            assert_eq!(parsed.options, bytes(options));
            assert_eq!(parsed.args, bytes(args));
            assert_eq!(parsed.repo.as_os_str().as_bytes(), b"/srv/\xff");
        }

        // One empty argument differs from no argument.
        let line = ["podman", "run", "--rootfs", "repo:main", ""];
        assert_eq!(accept(&line).args, words(&[""]));
        assert_eq!(accept(&line[..4]).args, words(&[]));
    }

    #[test]
    fn the_last_part_of_a_podman_spec_can_be_a_mount_option() {
        let commit = "a".repeat(64);
        for (spec, rev, suffix) in [
            ("main:O", "main", "O"),
            ("main:idmap", "main", "idmap"),
            ("main:idmap=", "main", "idmap="),
            (&format!("{commit}:O"), &*commit, "O"),
            // A remote or a collection with a ref of that name needs one more
            // part, because the last part is the mount option.
            ("origin:O", "origin", "O"),
            ("origin:O:O", "origin:O", "O"),
            ("origin:idmap", "origin", "idmap"),
            ("@org.example.Os:O", "@org.example.Os", "O"),
            (
                "@org.example.Os:os/stable:O",
                "@org.example.Os:os/stable",
                "O",
            ),
            ("host#web#db:O", "host#web#db", "O"),
            ("origin:main^#web:O", "origin:main^#web", "O"),
            // The first `#` separates a step, and the second is in the map.
            (
                "host#web:idmap=uids=0-1-10#10-11-10;gids=0-100-10",
                "host#web",
                "idmap=uids=0-1-10#10-11-10;gids=0-100-10",
            ),
            ("host:idmap=a:O", "host:idmap=a", "O"),
            ("main:O:idmap", "main:O", "idmap"),
        ] {
            assert_eq!(
                podman_spec(&format!("repo:{spec}")),
                (rev.to_owned(), Some(suffix.to_owned())),
                "{spec}"
            );
        }
    }

    #[test]
    fn another_last_part_of_a_podman_spec_is_in_the_revision() {
        for rev in [
            "main",
            "O",
            "idmap",
            "idmap=x",
            "origin:main",
            "@org.example.Os:os/stable",
            "origin:O#web",
            "host:idmap=a:b",
            "main:o",
            "main:Ox",
            "main:O,idmap",
            "main:idmapx",
            "main:",
        ] {
            assert_eq!(
                podman_spec(&format!("repo:{rev}")),
                (rev.to_owned(), None),
                "{rev}"
            );
        }
    }

    #[test]
    fn a_podman_spec_with_a_mount_option_alone_is_refused() {
        for suffix in ["O", "idmap", "idmap=x"] {
            refuse(
                &["podman", "run", "--rootfs", &format!("repo::{suffix}")],
                &format!("the spec repo::{suffix} has no revision before the suffix :{suffix}"),
            );
        }
    }

    #[test]
    fn an_nspawn_spec_has_no_mount_option() {
        for rev in ["main:O", "main:idmap=x", ":O"] {
            let parsed = accept(&["nspawn", "-D", &format!("repo:{rev}")]);
            assert_eq!(parsed.rev, rev);
            assert_eq!(parsed.suffix, None);
        }
    }

    #[test]
    fn an_entrypoint_is_empty_an_array_or_one_program() {
        for (value, expected) in [
            ("", &[][..]),
            ("[]", &[]),
            ("[ ]", &[]),
            ("sh", &["sh"]),
            ("other -v", &["other -v"]),
            (r#" ["a"]"#, &[r#" ["a"]"#]),
            ("a=b", &["a=b"]),
            ("=x", &["=x"]),
            (r#"{"a":1}"#, &[r#"{"a":1}"#]),
            (r#"["other","-v"]"#, &["other", "-v"]),
            ("[ \"other\",\n\"-v\" ] ", &["other", "-v"]),
            (r#"["","a b"]"#, &["", "a b"]),
            (r#"[""]"#, &[""]),
            (r#"["\u00e9"]"#, &["\u{e9}"]),
            // The parse keeps the character, which no argument of exec can
            // hold.
            (r#"["a\u0000b"]"#, &["a\0b"]),
        ] {
            let parsed = parse_words(entrypoint_line(value.as_bytes())).unwrap();
            assert_eq!(parsed.entrypoint.unwrap(), expected, "{value}");
        }
    }

    #[test]
    fn a_wrong_entrypoint_is_refused() {
        for value in [
            "[",
            "[1]",
            "[null]",
            r#"["a",["b"]]"#,
            r#"["a"] x"#,
            r#"["a",]"#,
            r#"["\ud800"]"#,
        ] {
            let text = usage(entrypoint_line(value.as_bytes()));
            let detail = text.strip_prefix(
                "the value of --entrypoint starts with [ and is not a JSON array of strings: ",
            );
            assert!(
                detail.is_some_and(|detail| !detail.is_empty()),
                "{value}: {text}"
            );
        }
        for value in [&b"\xff"[..], b"[\"\xff\"]"] {
            assert_eq!(
                usage(entrypoint_line(value)),
                "the value of --entrypoint is not UTF-8"
            );
        }
    }
}
