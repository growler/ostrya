//! The arguments of the engine.
//!
//! ```text
//! podman run [IMAGE OPTIONS] [PODMAN OPTIONS] --rootfs DIR[:SUFFIX] [COMMAND...]
//! systemd-nspawn --read-only [IMAGE OPTIONS] [NSPAWN OPTIONS] -D DIR [-- COMMAND...]
//! ```
//!
//! The options of the image come before the options of the operator. The engine
//! decides the effect of an option that occurs more than once.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use ostrya::OciConfig;

use crate::args::LaunchArgs;

/// Returns the arguments of Podman, which start with `run`. The name of the
/// program is not in the vector.
///
/// The caller gives a command line of the Podman form in `args`. `config` is
/// the image configuration of the commit, and `None` if the commit has none.
/// `dir` is the directory of the mounted commit. Its last component has no
/// colon, because Podman reads a last part such as `:O` as a mount option. The
/// mount directories of the launcher end with a checksum.
///
/// An empty field of the configuration gives no option. Podman checks the
/// values of the options: the call passes each path, port, and signal name
/// unchanged. The function opens nothing, mounts nothing, and starts nothing.
///
/// # Errors
///
/// The text for the user, if an argument contains a NUL character. A value of
/// the configuration that the arguments do not use has no effect.
pub fn podman(
    args: &LaunchArgs,
    config: Option<&OciConfig>,
    dir: &Path,
) -> Result<Vec<OsString>, String> {
    let (entrypoint, command) = command(args, config);

    let mut argv = vec![OsString::from("run")];
    if !entrypoint.is_empty() {
        let json = serde_json::to_string(entrypoint)
            .expect("the JSON text of an array of strings cannot fail");
        argv.push(format!("--entrypoint={json}").into());
    }
    if let Some(config) = config {
        let mut option = |name: &str, value: &str| argv.push(format!("--{name}={value}").into());
        if !config.user.is_empty() {
            option("user", &config.user);
        }
        if !config.working_dir.is_empty() {
            option("workdir", &config.working_dir);
        }
        for entry in &config.env {
            option("env", entry);
        }
        for (key, value) in &config.labels {
            option("label", &format!("{key}={value}"));
        }
        for port in &config.exposed_ports {
            option("expose", port);
        }
        if !args.no_volumes {
            for path in &config.volumes {
                option("volume", path);
            }
        }
        if !config.stop_signal.is_empty() {
            option("stop-signal", &config.stop_signal);
        }
    }
    argv.extend_from_slice(&args.options);
    argv.push("--rootfs".into());
    let mut root = dir.as_os_str().to_owned();
    if let Some(suffix) = &args.suffix {
        root.push(":");
        root.push(suffix);
    }
    argv.push(root);
    argv.extend(command);

    // The JSON text escapes a NUL, so the finished arguments do not show the
    // NUL of an entrypoint element.
    let elements = entrypoint.iter().map(OsStr::new);
    refuse_nul(elements.chain(argv.iter().map(OsString::as_os_str)))?;
    Ok(argv)
}

/// Returns the arguments of `systemd-nspawn`. The name of the program is not in
/// the vector.
///
/// The caller gives a command line of the nspawn form in `args`. `config` is
/// the image configuration of the commit, and `None` if the commit has none.
/// `dir` is the directory of the mounted commit.
///
/// The first argument is `--read-only`, also for a commit with no
/// configuration. Without it, `systemd-nspawn` locks the tree for one container,
/// and does not give the container the name servers of the host. The command
/// follows one `--`. With no command, the vector ends with the directory.
///
/// An empty field of the configuration gives no option, and the labels and the
/// ports give none. A volume is a bind mount of a new directory, and each
/// backslash in its path is doubled, because `systemd-nspawn` reads a backslash
/// as an escape. `systemd-nspawn` checks the other values. The function opens
/// nothing, mounts nothing, and starts nothing.
///
/// # Errors
///
/// The text for the user, in this order: if the first word of the command is
/// empty, if the user of the image has a group, and if an argument contains a
/// NUL character. A value of the configuration that the arguments do not use
/// has no effect.
pub fn nspawn(
    args: &LaunchArgs,
    config: Option<&OciConfig>,
    dir: &Path,
) -> Result<Vec<OsString>, String> {
    let (entrypoint, command) = command(args, config);
    let first = entrypoint.first().map(OsStr::new);
    if first.or(command.first().map(OsString::as_os_str)) == Some(OsStr::new("")) {
        return Err(
            "the first word of the command is empty, and an empty word names no program: give \
             --entrypoint=VALUE or a command after SPEC"
                .to_owned(),
        );
    }

    let mut argv = vec![OsString::from("--read-only")];
    if let Some(config) = config {
        if !config.user.is_empty() {
            if config.user.contains(':') {
                return Err(format!(
                    "the user {:?} of the image has a group, and systemd-nspawn accepts a user \
                     with no group alone",
                    config.user
                ));
            }
            argv.extend(["-u".into(), (&config.user).into()]);
        }
        if !config.working_dir.is_empty() {
            argv.push(format!("--chdir={}", config.working_dir).into());
        }
        for entry in &config.env {
            argv.extend(["-E".into(), entry.into()]);
        }
        if !args.no_volumes {
            for path in &config.volumes {
                argv.push(format!("--bind=:{}", path.replace('\\', r"\\")).into());
            }
        }
        if !config.stop_signal.is_empty() {
            argv.push(format!("--kill-signal={}", config.stop_signal).into());
        }
    }
    argv.extend_from_slice(&args.options);
    argv.extend(["-D".into(), dir.into()]);
    if !entrypoint.is_empty() || !command.is_empty() {
        argv.push("--".into());
        argv.extend(entrypoint.iter().map(OsString::from));
        argv.extend(command);
    }

    refuse_nul(argv.iter().map(OsString::as_os_str))?;
    Ok(argv)
}

/// Refuses an argument that contains a NUL character. The error is the text for
/// the user, and names the first such argument.
fn refuse_nul<'a>(mut args: impl Iterator<Item = &'a OsStr>) -> Result<(), String> {
    match args.find(|arg| arg.as_encoded_bytes().contains(&0)) {
        Some(arg) => Err(format!(
            "the argument {arg:?} contains a NUL character, which no program accepts in an \
             argument"
        )),
        None => Ok(()),
    }
}

/// Selects the entrypoint, and the arguments after it.
///
/// `--entrypoint` of the launcher replaces the entrypoint of the image and
/// clears its default arguments. The words after the spec replace the default
/// arguments. The two parts are empty if nothing gives a command.
fn command<'a>(
    args: &'a LaunchArgs,
    config: Option<&'a OciConfig>,
) -> (&'a [String], Vec<OsString>) {
    let (entrypoint, defaults) = match (&args.entrypoint, config) {
        (Some(entrypoint), _) => (&entrypoint[..], &[][..]),
        (None, Some(config)) => (&config.entrypoint[..], &config.cmd[..]),
        (None, None) => (&[][..], &[][..]),
    };
    let command = if args.args.is_empty() {
        defaults.iter().map(OsString::from).collect()
    } else {
        args.args.clone()
    };
    (entrypoint, command)
}

#[cfg(test)]
mod tests {
    use std::os::unix::ffi::OsStrExt;

    use super::*;
    use crate::args::parse;

    const DIR: &str = "/run/mnt";

    fn words(words: &[&str]) -> Vec<OsString> {
        words.iter().map(OsString::from).collect()
    }

    /// Makes a configuration from the text of its `config` object.
    fn image(config: &str) -> OciConfig {
        OciConfig::parse(
            format!(
                r#"{{"architecture":"amd64","os":"linux","rootfs":{{"type":"layers","diff_ids":[]}},"config":{config}}}"#
            )
            .as_bytes(),
        )
        .unwrap_or_else(|e| panic!("{config}: {e}"))
    }

    /// Parses a Podman line from the options of the launcher, the options of
    /// Podman, and the words after the spec.
    fn line(launcher: &[&str], options: &[&str], args: &[&str]) -> LaunchArgs {
        let line = [
            &["ostrya-container"],
            launcher,
            &["podman", "run"],
            options,
            &["--rootfs", "repo:main"],
            args,
        ]
        .concat();
        parse(words(&line)).unwrap_or_else(|e| panic!("{line:?}: {e:?}"))
    }

    fn accept(args: &LaunchArgs, config: Option<&OciConfig>) -> Vec<OsString> {
        podman(args, config, Path::new(DIR)).unwrap()
    }

    /// Checks the full vector: `run`, `options`, the directory, `command`.
    fn check(args: &LaunchArgs, config: Option<&OciConfig>, options: &[&str], command: &[&str]) {
        let expected = [&["run"], options, &["--rootfs", DIR], command].concat();
        assert_eq!(accept(args, config), words(&expected));
    }

    /// Parses an nspawn line from the options of the launcher, the options of
    /// nspawn, and the words after the spec.
    fn nspawn_line(launcher: &[&str], options: &[&str], args: &[&str]) -> LaunchArgs {
        let line = [
            &["ostrya-container"],
            launcher,
            &["nspawn"],
            options,
            &["-D", "repo:main"],
            args,
        ]
        .concat();
        parse(words(&line)).unwrap_or_else(|e| panic!("{line:?}: {e:?}"))
    }

    /// Checks the full vector of nspawn: `--read-only`, `options`, the
    /// directory, `tail`.
    fn check_nspawn(
        args: &LaunchArgs,
        config: Option<&OciConfig>,
        options: &[&str],
        tail: &[&str],
    ) {
        let expected = [&["--read-only"], options, &["-D", DIR], tail].concat();
        assert_eq!(
            nspawn(args, config, Path::new(DIR)).unwrap(),
            words(&expected)
        );
    }

    #[test]
    fn the_command_follows_the_entrypoint_option_and_the_arguments() {
        let config = image(r#"{"Entrypoint":["tool"],"Cmd":["default"]}"#);
        for (launcher, args, option, tail) in [
            (
                &[][..],
                &[][..],
                &[r#"--entrypoint=["tool"]"#][..],
                &["default"][..],
            ),
            (&[], &["--flag"], &[r#"--entrypoint=["tool"]"#], &["--flag"]),
            (
                &["--entrypoint=other"],
                &[],
                &[r#"--entrypoint=["other"]"#],
                &[],
            ),
            (
                &[r#"--entrypoint=["other","-v"]"#],
                &["file"],
                &[r#"--entrypoint=["other","-v"]"#],
                &["file"],
            ),
            (&["--entrypoint="], &["other"], &[], &["other"]),
        ] {
            check(&line(launcher, &[], args), Some(&config), option, tail);
        }
    }

    #[test]
    fn an_absent_part_of_the_command_stays_absent() {
        let tool = r#"--entrypoint=["tool"]"#;
        let both = r#"{"Entrypoint":["tool"],"Cmd":["default"]}"#;
        for (config, launcher, args, options, command) in [
            (
                r#"{"Cmd":["default"]}"#,
                &[][..],
                &[][..],
                &[][..],
                &["default"][..],
            ),
            (r#"{"Cmd":["default"]}"#, &[], &["x"], &[], &["x"]),
            (r#"{"Entrypoint":["tool"]}"#, &[], &[], &[tool], &[]),
            (both, &["--entrypoint="], &[], &[], &[]),
            (both, &["--entrypoint=[]"], &[], &[], &[]),
            ("{}", &[], &[], &[], &[]),
            // One empty argument replaces the default arguments.
            (both, &[], &[""], &[tool], &[""]),
        ] {
            check(
                &line(launcher, &[], args),
                Some(&image(config)),
                options,
                command,
            );
        }
    }

    #[test]
    fn each_field_gives_its_option() {
        for (config, options, command) in [
            (
                r#"{"Entrypoint":["tool","-v"]}"#,
                &[r#"--entrypoint=["tool","-v"]"#][..],
                &[][..],
            ),
            (r#"{"Cmd":["a","","b"]}"#, &[], &["a", "", "b"]),
            (r#"{"User":"web:www"}"#, &["--user=web:www"], &[]),
            (r#"{"WorkingDir":"/srv"}"#, &["--workdir=/srv"], &[]),
            (
                r#"{"Env":["B=1","A=x=y","E="]}"#,
                &["--env=B=1", "--env=A=x=y", "--env=E="],
                &[],
            ),
            (
                r#"{"Labels":{"b":"1=2","a":""}}"#,
                &["--label=a=", "--label=b=1=2"],
                &[],
            ),
            (
                r#"{"ExposedPorts":{"80/tcp":{},"53/udp":{}}}"#,
                &["--expose=53/udp", "--expose=80/tcp"],
                &[],
            ),
            (
                r#"{"Volumes":{"/srv":{},"/data":{}}}"#,
                &["--volume=/data", "--volume=/srv"],
                &[],
            ),
            (r#"{"StopSignal":"SIGINT"}"#, &["--stop-signal=SIGINT"], &[]),
        ] {
            check(&line(&[], &[], &[]), Some(&image(config)), options, command);
        }
    }

    #[test]
    fn an_empty_field_gives_no_option() {
        for config in [
            "null",
            "{}",
            r#"{"User":"","WorkingDir":"","StopSignal":"","Env":[],"Entrypoint":[],"Cmd":[],
                "Labels":{},"Volumes":{},"ExposedPorts":{}}"#,
        ] {
            check(&line(&[], &[], &[]), Some(&image(config)), &[], &[]);
        }
    }

    #[test]
    fn the_options_of_the_image_come_before_those_of_the_operator() {
        let config = image(
            r#"{"StopSignal":"SIGINT","Volumes":{"/b":{},"/a":{}},
                "ExposedPorts":{"8080":{},"80/tcp":{},"53/udp":{},"443":{}},
                "Labels":{"é":"3","a":"2","B":"1"},
                "Env":["Z=1","A=2","Z=3"],
                "WorkingDir":"/srv","User":"web","Cmd":["default"],"Entrypoint":["tool"]}"#,
        );
        let operator = [
            "--stop-signal=SIGHUP",
            "--volume=/a",
            "--expose=443",
            "--label=a=4",
            "--env=Z=5",
            "--env",
            "HOME",
            "--workdir=/",
            "--user=0",
            "--rm",
        ];
        let defaults = [
            r#"--entrypoint=["tool"]"#,
            "--user=web",
            "--workdir=/srv",
            "--env=Z=1",
            "--env=A=2",
            "--env=Z=3",
            "--label=B=1",
            "--label=a=2",
            "--label=é=3",
            "--expose=443",
            "--expose=53/udp",
            "--expose=80/tcp",
            "--expose=8080",
            "--volume=/a",
            "--volume=/b",
            "--stop-signal=SIGINT",
        ];
        check(
            &line(&[], &operator, &[]),
            Some(&config),
            &[&defaults[..], &operator[..]].concat(),
            &["default"],
        );
    }

    #[test]
    fn an_entrypoint_option_of_the_engine_passes_through() {
        let config = image(r#"{"Entrypoint":["tool"],"Cmd":["default"]}"#);
        for operator in [&["--entrypoint=sh"][..], &["--entrypoint", "sh"]] {
            check(
                &line(&[], operator, &[]),
                Some(&config),
                &[&[r#"--entrypoint=["tool"]"#], operator].concat(),
                &["default"],
            );
        }
    }

    #[test]
    fn no_volumes_removes_the_volumes_of_the_image_alone() {
        let config = image(r#"{"User":"web","Volumes":{"/data":{}},"StopSignal":"SIGINT"}"#);
        let operator = ["--volume=/srv:/data", "--mount", "type=tmpfs,dst=/tmp"];
        check(
            &line(&["--no-volumes"], &operator, &[]),
            Some(&config),
            &[&["--user=web", "--stop-signal=SIGINT"], &operator[..]].concat(),
            &[],
        );
    }

    #[test]
    fn no_config_gives_the_words_of_the_operator() {
        let operator = ["--rm", "--volume=/data"];
        check(&line(&[], &[], &[]), None, &[], &[]);
        check(&line(&[], &operator, &["ls"]), None, &operator, &["ls"]);
        check(
            &line(&["--no-volumes", "--entrypoint=sh"], &operator, &["-l"]),
            None,
            &[&[r#"--entrypoint=["sh"]"#], &operator[..]].concat(),
            &["-l"],
        );
        check(&line(&["--entrypoint="], &[], &[]), None, &[], &[]);
    }

    #[test]
    fn the_suffix_follows_the_directory() {
        for (spec, root) in [
            ("repo:main", "/run/mnt"),
            ("repo:main:O", "/run/mnt:O"),
            ("repo:main:idmap", "/run/mnt:idmap"),
            ("repo:main:idmap=", "/run/mnt:idmap="),
            (
                "repo:host#web:idmap=uids=0-1-10#10-11-10;gids=0-100-10",
                "/run/mnt:idmap=uids=0-1-10#10-11-10;gids=0-100-10",
            ),
        ] {
            let args = parse(words(&["x", "podman", "run", "--rootfs", spec, "ls"])).unwrap();
            assert_eq!(accept(&args, None), words(&["run", "--rootfs", root, "ls"]));
        }

        let args = parse(words(&["x", "podman", "run", "--rootfs", "repo:main:O"])).unwrap();
        let dir = Path::new(OsStr::from_bytes(b"/run/\xff"));
        let argv = podman(&args, None, dir).unwrap();
        assert_eq!(argv[..2], words(&["run", "--rootfs"]));
        assert_eq!(argv[2..], [OsStr::from_bytes(b"/run/\xff:O")]);
    }

    #[test]
    fn values_pass_unchanged() {
        let config = image(
            r#"{"Volumes":{"/data":{},"/data/":{},"/da,ta":{}},
                "ExposedPorts":{"81,82":{},"9000-9002":{},"notaport":{}},
                "Env":["PATH=/usr/bin"],"WorkingDir":"srv","Entrypoint":[""]}"#,
        );
        check(
            &line(&[], &[], &[]),
            Some(&config),
            &[
                r#"--entrypoint=[""]"#,
                "--workdir=srv",
                "--env=PATH=/usr/bin",
                "--expose=81,82",
                "--expose=9000-9002",
                "--expose=notaport",
                "--volume=/da,ta",
                "--volume=/data",
                "--volume=/data/",
            ],
            &[],
        );
        check(
            &line(&[r#"--entrypoint=[""]"#], &[], &[]),
            None,
            &[r#"--entrypoint=[""]"#],
            &[],
        );
    }

    #[test]
    fn the_entrypoint_is_one_json_array() {
        let config = image(r#"{"Entrypoint":["","a b","\"","\\","\n","\u00e9"]}"#);
        check(
            &line(&[], &[], &[]),
            Some(&config),
            &[r#"--entrypoint=["","a b","\"","\\","\n","é"]"#],
            &[],
        );
        check(
            &line(&[r#"--entrypoint=["["]"#], &[], &[]),
            None,
            &[r#"--entrypoint=["["]"#],
            &[],
        );
    }

    #[test]
    fn the_words_of_the_operator_keep_their_bytes() {
        let bytes = |words: &[&[u8]]| -> Vec<OsString> {
            words
                .iter()
                .map(|word| OsStr::from_bytes(word).to_owned())
                .collect()
        };
        let args = LaunchArgs {
            options: bytes(&[b"--env", b"", b"--name=\xff", b"a b"]),
            args: bytes(&[b"", b"--", b"--flag", b"\xff", b""]),
            ..line(&[], &[], &[])
        };
        let expected: &[&[u8]] = &[
            b"run",
            b"--user=web",
            b"--env",
            b"",
            b"--name=\xff",
            b"a b",
            b"--rootfs",
            DIR.as_bytes(),
            b"",
            b"--",
            b"--flag",
            b"\xff",
            b"",
        ];
        assert_eq!(
            accept(&args, Some(&image(r#"{"User":"web","Cmd":["x"]}"#))),
            bytes(expected)
        );
    }

    #[test]
    fn a_nul_in_an_argument_is_refused() {
        let refuse = |args: &LaunchArgs, config: &str, dir: &str, shown: &str| {
            assert_eq!(
                podman(args, Some(&image(config)), Path::new(dir)),
                Err(format!(
                    "the argument {shown} contains a NUL character, which no program accepts in \
                     an argument"
                ))
            );
        };

        let plain = line(&[], &[], &[]);
        for (config, shown) in [
            (r#"{"Entrypoint":["tool","a\u0000b"]}"#, r#""a\0b""#),
            (r#"{"Cmd":["x","a\u0000b"]}"#, r#""a\0b""#),
            (r#"{"User":"a\u0000"}"#, r#""--user=a\0""#),
            (r#"{"WorkingDir":"/\u0000"}"#, r#""--workdir=/\0""#),
            (r#"{"StopSignal":"\u0000"}"#, r#""--stop-signal=\0""#),
            (r#"{"Env":["A=\u0000"]}"#, r#""--env=A=\0""#),
            (r#"{"Labels":{"a\u0000":"b"}}"#, r#""--label=a\0=b""#),
            (r#"{"Labels":{"a":"\u0000"}}"#, r#""--label=a=\0""#),
            (r#"{"ExposedPorts":{"80\u0000":{}}}"#, r#""--expose=80\0""#),
            (r#"{"Volumes":{"/a\u0000":{}}}"#, r#""--volume=/a\0""#),
            // The error names the entrypoint before each other argument.
            (r#"{"User":"a\u0000","Entrypoint":["b\u0000"]}"#, r#""b\0""#),
        ] {
            refuse(&plain, config, DIR, shown);
        }
        refuse(
            &line(&[r#"--entrypoint=["a\u0000b"]"#], &[], &[]),
            "{}",
            DIR,
            r#""a\0b""#,
        );
        refuse(
            &line(&[], &["--name=a\0"], &[]),
            "{}",
            DIR,
            r#""--name=a\0""#,
        );
        refuse(&line(&[], &[], &["a\0"]), "{}", DIR, r#""a\0""#);
        refuse(&plain, "{}", "/run/\0", r#""/run/\0""#);
    }

    #[test]
    fn a_nul_in_an_unused_value_has_no_effect() {
        let config =
            image(r#"{"Entrypoint":["a\u0000"],"Cmd":["b\u0000"],"Volumes":{"/c\u0000":{}}}"#);
        check(
            &line(&["--no-volumes", "--entrypoint=sh"], &[], &[]),
            Some(&config),
            &[r#"--entrypoint=["sh"]"#],
            &[],
        );
        let config = image(r#"{"Cmd":["b\u0000"]}"#);
        check(&line(&[], &[], &["ls"]), Some(&config), &[], &["ls"]);
    }

    #[test]
    fn the_nspawn_command_is_the_entrypoint_and_the_arguments() {
        let config = image(r#"{"Entrypoint":["tool"],"Cmd":["default"]}"#);
        for (launcher, args, tail) in [
            (&[][..], &[][..], &["--", "tool", "default"][..]),
            (&[], &["--flag"], &["--", "tool", "--flag"]),
            (&["--entrypoint=other"], &[], &["--", "other"]),
            (
                &[r#"--entrypoint=["other","-v"]"#],
                &["file"],
                &["--", "other", "-v", "file"],
            ),
            (&["--entrypoint="], &["other"], &["--", "other"]),
        ] {
            check_nspawn(&nspawn_line(launcher, &[], args), Some(&config), &[], tail);
        }
    }

    #[test]
    fn an_nspawn_word_with_a_leading_dash_follows_the_separator() {
        check_nspawn(
            &nspawn_line(&[], &[], &["--flag"]),
            None,
            &[],
            &["--", "--flag"],
        );
        check_nspawn(
            &nspawn_line(&[], &[], &["--", "tool"]),
            None,
            &[],
            &["--", "--", "tool"],
        );
        check_nspawn(
            &nspawn_line(&["--entrypoint=-x"], &[], &[]),
            None,
            &[],
            &["--", "-x"],
        );
        check_nspawn(
            &nspawn_line(&[], &[], &[]),
            Some(&image(r#"{"Cmd":["-c","x"]}"#)),
            &[],
            &["--", "-c", "x"],
        );
    }

    #[test]
    fn an_nspawn_line_with_no_command_has_no_separator() {
        let both = image(r#"{"Entrypoint":["tool"],"Cmd":["default"]}"#);
        let plain = nspawn_line(&[], &[], &[]);
        check_nspawn(&plain, Some(&image("{}")), &[], &[]);
        for launcher in ["--entrypoint=", "--entrypoint=[]"] {
            check_nspawn(&nspawn_line(&[launcher], &[], &[]), Some(&both), &[], &[]);
        }
        check_nspawn(&plain, None, &[], &[]);
    }

    #[test]
    fn an_empty_first_word_of_an_nspawn_command_is_refused() {
        let refuse = |args: &LaunchArgs, config: &str| {
            assert_eq!(
                nspawn(args, Some(&image(config)), Path::new(DIR)),
                Err(
                    "the first word of the command is empty, and an empty word names no program: \
                     give --entrypoint=VALUE or a command after SPEC"
                        .to_owned()
                ),
                "{args:?} {config}"
            );
        };
        let plain = nspawn_line(&[], &[], &[]);
        refuse(&plain, r#"{"Entrypoint":[""]}"#);
        refuse(&plain, r#"{"Entrypoint":["","x"]}"#);
        refuse(&nspawn_line(&[r#"--entrypoint=[""]"#], &[], &[]), "{}");
        refuse(&plain, r#"{"Cmd":[""]}"#);
        refuse(&nspawn_line(&[], &[], &[""]), "{}");
        refuse(&nspawn_line(&[], &[], &["", "tool"]), "{}");
        // The words after the spec replace the default arguments, and the
        // entrypoint of the image stays.
        refuse(&nspawn_line(&[], &[], &["sh"]), r#"{"Entrypoint":[""]}"#);
        // The refusal of an empty first word comes before each other refusal.
        refuse(&plain, r#"{"User":"web:www","Entrypoint":[""]}"#);
        refuse(&plain, r#"{"Entrypoint":["","a\u0000"]}"#);

        // An empty word after the first word is an argument of the program.
        check_nspawn(
            &nspawn_line(&["--entrypoint=tool"], &[], &[""]),
            None,
            &[],
            &["--", "tool", ""],
        );
        check_nspawn(
            &plain,
            Some(&image(r#"{"Entrypoint":["tool",""]}"#)),
            &[],
            &["--", "tool", ""],
        );
    }

    #[test]
    fn a_backslash_in_an_nspawn_volume_is_doubled() {
        let config = image(
            r#"{"Volumes":{"/n,c":{},"/end\\":{},"/a\\b":{},"/$h":{},"/a\\\\b":{},
                "/\"q\"":{},"/a b":{}}}"#,
        );
        // The order is the byte order of the paths of the image.
        check_nspawn(
            &nspawn_line(&[], &[], &[]),
            Some(&config),
            &[
                r#"--bind=:/"q""#,
                "--bind=:/$h",
                "--bind=:/a b",
                r"--bind=:/a\\\\b",
                r"--bind=:/a\\b",
                r"--bind=:/end\\",
                "--bind=:/n,c",
            ],
            &[],
        );
    }

    #[test]
    fn no_volumes_removes_the_binds_of_the_image_alone() {
        let config = image(r#"{"User":"web","Volumes":{"/data":{}},"StopSignal":"SIGINT"}"#);
        let operator = ["--bind=/srv:/data", "--tmpfs=/tmp"];
        check_nspawn(
            &nspawn_line(&["--no-volumes"], &operator, &[]),
            Some(&config),
            &[&["-u", "web", "--kill-signal=SIGINT"], &operator[..]].concat(),
            &[],
        );
        check_nspawn(
            &nspawn_line(&[], &operator, &[]),
            Some(&config),
            &[
                &["-u", "web", "--bind=:/data", "--kill-signal=SIGINT"],
                &operator[..],
            ]
            .concat(),
            &[],
        );
    }

    #[test]
    fn labels_and_ports_give_no_nspawn_option() {
        let config = image(
            r#"{"Labels":{"a":"1","b\u0000":"\u0000"},
                "ExposedPorts":{"80/tcp":{},"53/udp":{}},"WorkingDir":"/srv"}"#,
        );
        check_nspawn(
            &nspawn_line(&[], &[], &[]),
            Some(&config),
            &["--chdir=/srv"],
            &[],
        );
    }

    #[test]
    fn an_nspawn_user_with_a_group_is_refused() {
        let plain = nspawn_line(&[], &[], &[]);
        for (user, shown) in [
            ("web:www", r#""web:www""#),
            ("1234:1234", r#""1234:1234""#),
            ("web:", r#""web:""#),
            (":www", r#"":www""#),
        ] {
            assert_eq!(
                nspawn(
                    &plain,
                    Some(&image(&format!(r#"{{"User":"{user}"}}"#))),
                    Path::new(DIR)
                ),
                Err(format!(
                    "the user {shown} of the image has a group, and systemd-nspawn accepts a \
                     user with no group alone"
                ))
            );
        }
        // The refusal of a group comes before the refusal of a NUL character.
        assert_eq!(
            nspawn(
                &plain,
                Some(&image(r#"{"User":"web:www","Cmd":["x\u0000"]}"#)),
                Path::new(DIR)
            ),
            Err(
                "the user \"web:www\" of the image has a group, and systemd-nspawn accepts a \
                 user with no group alone"
                    .to_owned()
            )
        );
        // No option of the launcher removes the user of the image.
        let replaced = nspawn_line(&["--no-volumes", "--entrypoint=sh"], &["-u", "root"], &[]);
        assert!(
            nspawn(
                &replaced,
                Some(&image(r#"{"User":"web:www"}"#)),
                Path::new(DIR)
            )
            .is_err()
        );

        check_nspawn(
            &plain,
            Some(&image(r#"{"User":"web"}"#)),
            &["-u", "web"],
            &[],
        );
    }

    #[test]
    fn no_config_gives_read_only_and_the_words_of_the_operator() {
        let operator = ["-q", "--bind=:/data"];
        check_nspawn(&nspawn_line(&[], &[], &[]), None, &[], &[]);
        check_nspawn(
            &nspawn_line(&[], &operator, &["ls"]),
            None,
            &operator,
            &["--", "ls"],
        );
        check_nspawn(
            &nspawn_line(&["--no-volumes", "--entrypoint=sh"], &operator, &["-l"]),
            None,
            &operator,
            &["--", "sh", "-l"],
        );

        let bytes = |words: &[&[u8]]| -> Vec<OsString> {
            words
                .iter()
                .map(|word| OsStr::from_bytes(word).to_owned())
                .collect()
        };
        let args = LaunchArgs {
            options: bytes(&[b"-E", b"", b"--machine=\xff", b"a b"]),
            args: bytes(&[b"tool", b"", b"--", b"\xff"]),
            ..nspawn_line(&[], &[], &[])
        };
        let expected: &[&[u8]] = &[
            b"--read-only",
            b"-E",
            b"",
            b"--machine=\xff",
            b"a b",
            b"-D",
            DIR.as_bytes(),
            b"--",
            b"tool",
            b"",
            b"--",
            b"\xff",
        ];
        assert_eq!(nspawn(&args, None, Path::new(DIR)), Ok(bytes(expected)));
    }

    #[test]
    fn the_last_part_of_an_nspawn_spec_stays_in_the_revision() {
        for rev in ["main:O", "main:idmap=x"] {
            let spec = format!("repo:{rev}");
            let args = parse(words(&["x", "nspawn", "-D", &spec, "ls"])).unwrap();
            assert_eq!(args.rev, rev);
            assert_eq!(args.suffix, None);
            assert_eq!(
                nspawn(&args, None, Path::new(DIR)),
                Ok(words(&["--read-only", "-D", DIR, "--", "ls"]))
            );
        }
    }

    #[test]
    fn the_nspawn_options_of_the_image_come_before_those_of_the_operator() {
        let config = image(
            r#"{"StopSignal":"SIGUSR1","Volumes":{"/data2":{},"/data":{}},
                "Env":["N=image","M=1"],"WorkingDir":"/work","User":"probe"}"#,
        );
        let operator = [
            "-u",
            "other",
            "--chdir=/work2",
            "-E",
            "N=operator",
            "-E",
            "PROBE_HOST_SET",
            "--bind=/host:/cache",
            "--kill-signal=SIGUSR2",
        ];
        let defaults = [
            "-u",
            "probe",
            "--chdir=/work",
            "-E",
            "N=image",
            "-E",
            "M=1",
            "--bind=:/data",
            "--bind=:/data2",
            "--kill-signal=SIGUSR1",
        ];
        check_nspawn(
            &nspawn_line(&[], &operator, &[]),
            Some(&config),
            &[&defaults[..], &operator[..]].concat(),
            &[],
        );
    }

    #[test]
    fn a_nul_in_an_nspawn_argument_is_refused() {
        let refuse = |args: &LaunchArgs, config: &str, dir: &str, shown: &str| {
            assert_eq!(
                nspawn(args, Some(&image(config)), Path::new(dir)),
                Err(format!(
                    "the argument {shown} contains a NUL character, which no program accepts in \
                     an argument"
                ))
            );
        };

        let plain = nspawn_line(&[], &[], &[]);
        for (config, shown) in [
            (r#"{"Entrypoint":["tool","a\u0000b"]}"#, r#""a\0b""#),
            (r#"{"Cmd":["x","a\u0000b"]}"#, r#""a\0b""#),
            (r#"{"User":"a\u0000"}"#, r#""a\0""#),
            (r#"{"WorkingDir":"/\u0000"}"#, r#""--chdir=/\0""#),
            (r#"{"Env":["A=\u0000"]}"#, r#""A=\0""#),
            (r#"{"Volumes":{"/a\u0000":{}}}"#, r#""--bind=:/a\0""#),
            (r#"{"StopSignal":"\u0000"}"#, r#""--kill-signal=\0""#),
            // The error names the first argument of the vector.
            (r#"{"User":"a\u0000","Entrypoint":["b\u0000"]}"#, r#""a\0""#),
        ] {
            refuse(&plain, config, DIR, shown);
        }
        refuse(
            &nspawn_line(&[], &["--machine=a\0"], &[]),
            "{}",
            DIR,
            r#""--machine=a\0""#,
        );
        refuse(&nspawn_line(&[], &[], &["a\0"]), "{}", DIR, r#""a\0""#);
        refuse(&plain, "{}", "/run/\0", r#""/run/\0""#);
    }
}
